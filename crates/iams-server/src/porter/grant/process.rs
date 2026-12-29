//! Grant-only Porter with no network access, signing key, Store or ordinary
//! errand fallback. The only application descriptor it hands out leads to
//! the confined scanner. Trusted launch and status never share that line.
mod profile;
pub use profile::Profile;
mod supervisor;
pub use supervisor::Supervisor;

use super::{Executor, GrantPorter, Request, ResultOfGrant, Source, Unavailable, View, Vote};
use crate::{
    confine::{self, Needs},
    errands,
    link::votes::submission::Channel,
    operators::quorum::{
        Snapshot, fingerprint,
        membership::lease::Lease,
        order::process::Submit,
        readiness::Proof,
        wire::{MAX, Wire, channels, invalid},
    },
};
use iams_core::{Clock, SystemClock};
use iams_crypto::b64;
use serde::{Deserialize, Serialize};
use std::{
    io,
    net::Shutdown,
    os::{
        fd::OwnedFd,
        unix::net::{UnixDatagram, UnixStream},
    },
    process::{Child, Command},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

/// One provisioned action. No switch, optional scanner, user-supplied
/// threshold, private transport identity or mutable roster.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub root: [u8; 32],
    pub startup: [u8; 32],
    pub lease: Lease,
    pub snapshot: Snapshot,
    pub request: Request,
}
impl std::fmt::Debug for Plan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Plan").finish_non_exhaustive()
    }
}
impl Plan {
    pub fn pin(&self) -> Option<String> {
        Some(b64::encode(fingerprint(&(
            "iams supervised grant v1",
            self,
        ))?))
    }
    fn checks(&self, proof: &Proof, challenge: [u8; 32]) -> bool {
        let Some(domain) = Lease::domain_pin(&self.request.proposal.domain) else {
            return false;
        };
        proof.covers(&self.request)
            && proof
                .verify(
                    self.root,
                    domain,
                    self.startup,
                    challenge,
                    SystemClock.now(),
                )
                .is_some()
    }

    fn observe(&self, boundary: &Boundary, challenge: [u8; 32]) -> Option<Proof> {
        let proof = boundary.submit.observe(challenge).ok()??;
        self.checks(&proof, challenge).then_some(proof)
    }

    pub fn view(&self) -> Option<View> {
        self.snapshot
            .leased(&self.request, &self.lease, self.root, SystemClock.now())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Status {
    pub epoch: u64,
    pub eligible: u8,
    pub current: bool,
    pub submissions: u64,
    pub alarms: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Query {
    Status,
    Observe([u8; 32]),
}
struct Boundary {
    submit: Submit,
    submissions: AtomicU64,
    alarms: AtomicU64,
}
#[async_trait::async_trait]
impl Executor for Boundary {
    async fn commit(
        &self,
        view: &View,
        request: &Request,
        votes: &[Vote],
    ) -> Result<ResultOfGrant, Unavailable> {
        if !view.permits(request, votes, SystemClock.now()) {
            return Ok(ResultOfGrant::Denied);
        }
        self.submissions.fetch_add(1, Ordering::Relaxed);
        self.submit
            .submit(request.proposal.ballot().digest, votes)
            .await
            .map_err(|_| Unavailable)
    }
    fn alarm(&self, _: &'static str) {
        self.alarms.fetch_add(1, Ordering::Relaxed);
    }
}

fn monitor(
    mut line: Wire,
    boundary: &Boundary,
    porter: &GrantPorter,
    plan: &Plan,
) -> io::Result<()> {
    while let Some(query) = line.accept::<Query>(256)? {
        if let Query::Observe(challenge) = query {
            line.send(&plan.observe(boundary, challenge), 4096)?;
            continue;
        }
        let current = porter.view.accepts(&porter.request, SystemClock.now());
        line.send(
            &Status {
                epoch: porter.request.proposal.domain.epoch,
                eligible: if current { 5 } else { 0 },
                current,
                submissions: boundary.submissions.load(Ordering::Relaxed),
                alarms: boundary.alarms.load(Ordering::Relaxed),
            },
            512,
        )?;
    }
    Ok(())
}

// On any return, including a launch failure, drop the private side before
// waiting. A supervised scanner observes closure even while the front is idle.
struct Scanner(Child);
impl Drop for Scanner {
    fn drop(&mut self) {
        let _ = self.0.wait();
    }
}
fn screen(line: &Wire) -> io::Result<(Scanner, UnixStream)> {
    let (front, input) = UnixStream::pair()?;
    let (output, private) = UnixStream::pair()?;
    let (report, status) = UnixDatagram::pair()?;
    report.set_read_timeout(Some(Duration::from_secs(3)))?;
    let mut child = Command::new(std::env::current_exe()?)
        .env_clear()
        .args(["scanner", "--supervised"])
        .stdin(OwnedFd::from(input))
        .stdout(OwnedFd::from(output))
        .stderr(OwnedFd::from(status))
        .spawn()?;
    let mut ready = [0; 10];
    let give = || -> io::Result<()> {
        if report.recv(&mut ready)? != 1 || ready[0] != 1 {
            return Err(invalid());
        }
        report.set_read_timeout(None)?;
        line.pass(&[OwnedFd::from(front), OwnedFd::from(report)])
    };
    if let Err(e) = give() {
        let _ = child.kill();
        let _ = child.wait();
        return Err(e);
    }
    Ok((Scanner(child), private))
}

pub fn run(profile: &std::path::Path, pin: &str) -> io::Result<()> {
    let _ = rustix::thread::set_name(c"iams-q-porter");
    let (collector, order, control) = channels()?;
    let profile = Profile::load(profile)?;
    let mut supervisor = Wire::new(control.try_clone()?)?;
    let (plan, challenge): (Plan, [u8; 32]) = supervisor.receive(MAX)?;
    if plan.pin().as_deref() != Some(pin) || !profile.matches(&plan) {
        return Err(invalid());
    }
    let view = plan.view().ok_or_else(invalid)?;
    let boundary = Arc::new(Boundary {
        submit: Submit::new(order)?,
        submissions: AtomicU64::new(0),
        alarms: AtomicU64::new(0),
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    collector.set_nonblocking(true)?;
    let (mut scanner, private) = screen(&supervisor)?;
    private.set_nonblocking(true)?;
    let exit = private.try_clone()?;
    let confinement = confine::confine(&Needs::of_server()).map_err(|_| invalid())?;
    if !confinement.gaps().is_empty() {
        return Err(invalid());
    }
    let socket = |line| {
        let _enter = runtime.enter();
        tokio::net::UnixStream::from_std(line)
    };
    let porter = GrantPorter {
        executor: boundary.clone(),
        view,
        request: plan.request.clone(),
        source: Source::External(Channel::new(socket(collector)?)),
    };
    let private = socket(private)?;
    let proof = plan.observe(&boundary, challenge).ok_or_else(invalid)?;
    supervisor.send(&(scanner.0.id(), proof), 4096)?;
    std::thread::scope(|scope| {
        let watcher = scope.spawn(|| {
            let result = monitor(supervisor, &boundary, &porter, &plan);
            let _ = exit.shutdown(Shutdown::Both);
            result
        });
        let result = runtime.block_on(errands::serve_restricted(private, &porter));
        let _ = control.shutdown(Shutdown::Both);
        watcher.join().map_err(|_| invalid())??;
        result
    })?;
    if !scanner.0.wait()?.success() {
        return Err(invalid());
    }
    Ok(())
}
