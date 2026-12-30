//! Supervise separate workers for login evidence and credential storage.
//! No private key or unrestricted store. Only the scanner-facing socket
//! carries application errands. Readiness follows the PostgreSQL checks.
use super::*;
use crate::{
    errands,
    operators::quorum::{order::tokens::Storage, wire::supervision},
    porter::credentials::CredentialPorter,
    scanner::supervised::{Worker, screen},
};
use evidence::Reader;
use std::{
    os::fd::{AsFd, OwnedFd},
    process::Stdio,
    sync::Arc,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Health {
    pub epoch: u64,
    pub lease_current: bool,
    pub accepted: u64,
    pub refused: u64,
    pub alarms: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Monitor {
    Status,
}
pub struct Supervisor(Worker);
impl std::fmt::Debug for Supervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Supervisor").finish_non_exhaustive()
    }
}
impl Supervisor {
    /// Return only the scanner's application side. Keep the supervisor
    /// and the PostgreSQL password outside the HTTP and back-relay hosts.
    pub fn launch(
        binary: &Path,
        plan: &Plan,
        password: &str,
        holds: UnixStream,
    ) -> io::Result<(Self, UnixStream)> {
        Self::start(binary, plan, password, holds, None)
    }
    /// The reader receives the scanner-facing connection from a separately
    /// supervised credential writer. Never give it the writer password.
    pub fn evidence(
        binary: &Path,
        plan: &Plan,
        password: &str,
        writer: UnixStream,
        reporter: UnixStream,
    ) -> io::Result<(Self, UnixStream)> {
        Self::start(binary, plan, password, writer, Some(reporter))
    }
    fn start(
        binary: &Path,
        plan: &Plan,
        password: &str,
        peer: UnixStream,
        reporter: Option<UnixStream>,
    ) -> io::Result<(Self, UnixStream)> {
        let evidence = reporter.is_some();
        if plan.retry.is_some()
            || plan.subject.is_some() != evidence
            || plan.view(SystemClock.now()).is_none()
        {
            return Err(invalid());
        }
        let pin = plan.pin().ok_or_else(invalid)?;
        let mut command = std::process::Command::new(binary);
        command
            .arg(if evidence {
                "evidence-porter"
            } else {
                "credential-porter"
            })
            .stdin(OwnedFd::from(peer));
        command.arg(format!("--pin={pin}")).stdout(Stdio::null());
        let (worker, app) = Worker::launch(command, plan, |line| {
            // Do not transmit the restricted secret until after the
            // scanner has replaced its process image and reported ready.
            if let Some(socket) = reporter {
                line.pass(&[socket.into()])?;
            }
            line.send(&password, 4096)?;
            line.receive(16)
        })?;
        Ok((Self(worker), app))
    }
    pub fn processes(&self) -> [u32; 2] {
        self.0.processes()
    }
    pub fn status(&mut self) -> io::Result<Health> {
        self.0.query(&Monitor::Status, 512)
    }
    pub fn scan_failure(&self) -> Option<(&'static str, u64)> {
        self.0.scan_failure()
    }
    pub fn stop(&mut self) -> io::Result<()> {
        self.0.stop()
    }
}

enum Porter {
    Store(Box<CredentialPorter>),
    Read(Box<Reader>),
}
impl Porter {
    fn counts(&self) -> (u64, u64) {
        match self {
            Self::Store(p) => p.counts(),
            Self::Read(p) => p.counts(),
        }
    }
    async fn serve(&self, line: tokio::net::UnixStream) -> io::Result<()> {
        match self {
            Self::Store(p) => errands::serve_restricted(line, &**p).await,
            Self::Read(p) => errands::serve_scoped(line, &**p, 256 * 1024).await,
        }
    }
}
pub fn run(pin: &str) -> io::Result<()> {
    let _ = rustix::thread::set_name(c"iams-q-creds");
    serve(pin, false)
}
pub fn run_evidence(pin: &str) -> io::Result<()> {
    let _ = rustix::thread::set_name(c"iams-q-evidence");
    serve(pin, true)
}

fn serve(pin: &str, evidence: bool) -> io::Result<()> {
    // Service managers signal the entire group. Whoever started this one says when it ends.
    crate::keeper::ignore_signals().map_err(|_| invalid())?;
    let peer = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    peer.peer_addr()?;
    peer.set_nonblocking(true)?;
    let control = supervision()?;
    let mut line = Wire::new(control.try_clone()?)?;
    let plan: Plan = line.receive(MAX)?;
    if plan.retry.is_some()
        || plan.subject.is_some() != evidence
        || plan.pin().as_deref() != Some(pin)
    {
        return Err(invalid());
    }
    let view = plan.view(SystemClock.now()).ok_or_else(invalid)?;
    let (endpoint, journal) = if evidence {
        (Some(peer), None)
    } else {
        (None, Some(family::Gate::open(peer, &view)?))
    };
    let epoch = view.domain.epoch;
    let (mut scanner, private) = screen(&line)?;
    let reporter = if evidence {
        let [report] = line.take()?;
        Some(UnixStream::from(report))
    } else {
        None
    };
    let password = Zeroizing::new(line.receive::<String>(4096)?);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let pool = rt.block_on(plan.database.open(&password))?;
    drop(password);
    private.set_nonblocking(true)?;
    let exit = private.try_clone()?;
    let protected = confine::confine(&Needs::of_server()).map_err(|_| invalid())?;
    if !protected.gaps().is_empty() {
        return Err(invalid());
    }
    let permit = rt.block_on(plan.check(&pool, &view)).ok_or_else(invalid)?;
    let window = plan.lease.issued..plan.lease.until;
    let alarms = Arc::new(AtomicU64::new(0));
    let porter = if let Some(writer) = endpoint {
        let incident = family::Reporter::open(reporter.ok_or_else(invalid)?, &view)?;
        let service = rt.block_on(Reader::open(
            (plan, permit),
            view,
            pool,
            writer,
            exit.try_clone()?,
            alarms.clone(),
            incident,
        ))?;
        Porter::Read(Box::new(service))
    } else {
        let writer = Storage::new(
            pool,
            view.clone(),
            Box::new(journal.ok_or_else(invalid)?),
            permit,
        );
        let alarm = alarms.clone();
        Porter::Store(Box::new(CredentialPorter::new(view, writer, move |_| {
            alarm.fetch_add(1, Ordering::Relaxed);
        })))
    };
    let private = {
        let _enter = rt.enter();
        tokio::net::UnixStream::from_std(private)?
    };
    line.send(&scanner.0.id(), 16)?;
    std::thread::scope(|scope| {
        let watcher = scope.spawn(|| {
            let mut monitor = || -> io::Result<()> {
                while let Some(Monitor::Status) = line.accept(32)? {
                    let (accepted, refused) = porter.counts();
                    line.send(
                        &Health {
                            epoch,
                            lease_current: window.contains(&SystemClock.now()),
                            accepted,
                            refused,
                            alarms: alarms.load(Ordering::Relaxed),
                        },
                        512,
                    )?;
                }
                Ok(())
            };
            let result = monitor();
            let _ = exit.shutdown(std::net::Shutdown::Both);
            result
        });
        let result = rt.block_on(porter.serve(private));
        let _ = control.shutdown(std::net::Shutdown::Both);
        watcher.join().map_err(|_| invalid())??;
        result
    })?;
    if !scanner.0.wait()?.success() {
        return Err(invalid());
    }
    Ok(())
}
