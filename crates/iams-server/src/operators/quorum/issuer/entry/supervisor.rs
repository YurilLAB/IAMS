//! Trusted Linux launcher. Provision the private verifier first, then
//! independently approve and publish its policy before handing any sockets
//! to the HTTP worker.
use super::*;
use crate::operators::quorum::order::tokens::process::Control;
use std::{
    net::TcpListener,
    os::fd::{AsFd, OwnedFd},
    process::{Child, Command},
    time::{Duration, Instant},
};

/// A question that is under way has to be over first, which takes up to 25 seconds.
const ENDS_WITHIN: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 30 });

struct Worker {
    child: Child,
    control: Option<Wire>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Worker {
    fn launch(mut cmd: Command, questions: UnixStream, audit: UnixStream) -> io::Result<Self> {
        let (control, other) = UnixStream::pair()?;
        let control = Wire::new(control)?;
        let child = cmd
            .env_clear()
            .stdin(OwnedFd::from(questions))
            .stdout(OwnedFd::from(audit))
            .stderr(OwnedFd::from(other))
            .spawn()?;
        Ok(Self {
            child,
            control: Some(control),
        })
    }
    fn line(&mut self) -> io::Result<&mut Wire> {
        self.control.as_mut().ok_or_else(invalid)
    }
    fn live(&mut self, plan: &Plan, view: &Issuance, order: &mut Control) -> io::Result<()> {
        let line = self.line()?;
        line.execution();
        let challenge = line.receive(256)?;
        let proof = order.observe(challenge)?.ok_or_else(invalid)?;
        if !plan.present(view, &proof, challenge) {
            return Err(invalid());
        }
        line.send(&proof, 4096)?;
        if !line.receive::<bool>(5)? {
            return Err(invalid());
        }
        Ok(())
    }
    fn stop(&mut self) -> io::Result<()> {
        if let Some(line) = self.control.take() {
            let _ = line.close();
        }
        let until = Instant::now() + ENDS_WITHIN;
        loop {
            match self.child.try_wait()? {
                Some(end) => return end.success().then_some(()).ok_or_else(invalid),
                None if Instant::now() < until => std::thread::sleep(Duration::from_millis(10)),
                None => {
                    self.child.kill()?;
                    self.child.wait()?;
                    return Err(io::ErrorKind::TimedOut.into());
                }
            }
        }
    }
}

/// Nothing here can serve an application before publication.
pub struct Prepared {
    verifier: Worker,
    enrollment: Enrollment,
    policy: Policy,
    questions: UnixStream,
    audit: UnixStream,
}

impl Prepared {
    pub fn new(
        binary: &Path,
        audit_file: &Path,
        enrollment: Enrollment,
        keys: &Material,
    ) -> io::Result<Self> {
        let mut cmd = Command::new(binary);
        cmd.arg("issuer-verifier")
            .arg(format!("--pin={}", enrollment.pin(keys)?))
            .arg("--audit")
            .arg(audit_file);
        let (questions, ask) = UnixStream::pair()?;
        let (audit, report) = UnixStream::pair()?;
        let mut verifier = Worker::launch(cmd, ask, report)?;
        let line = verifier.line()?;
        line.execution();
        line.send(&(&enrollment, keys), MAX)?;
        let run = line.receive(256)?;
        let policy = enrollment.policy(keys, run)?;
        Ok(Self {
            verifier,
            enrollment,
            policy,
            questions,
            audit,
        })
    }

    /// The public run mark must be included in the signed installation.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    pub fn start(
        mut self,
        binary: &Path,
        profile: &Path,
        plan: &Plan,
        order: &mut Control,
        links: Links,
    ) -> io::Result<Service> {
        let view = plan.view().ok_or_else(invalid)?;
        if !self.enrollment.permits(plan, &self.policy, &view) {
            return Err(invalid());
        }
        let link = self.verifier.line()?;
        link.start();
        link.send(plan, MAX)?;
        link.pass(&[links.ordering.into(), links.collector.into()])?;
        self.verifier.live(plan, &view, order)?;
        let mut cmd = Command::new(binary);
        let pin = plan.pin().ok_or_else(invalid)?;
        cmd.arg("serve")
            .arg("-c")
            .arg(profile)
            .arg(format!("--quorum-issuer={pin}"));
        let mut http = Worker::launch(cmd, self.questions, self.audit)?;
        let line = http.line()?;
        line.send(plan, MAX)?;
        line.pass(&[
            links.listener.as_fd().try_clone_to_owned()?,
            links.evidence.into(),
        ])?;
        http.live(plan, &view, order)?;
        Ok(Service {
            verifier: self.verifier,
            http,
            last: None,
        })
    }
}

/// Send only the scanner front, never the private evidence socket.
/// The collector has no authority to sign or order a release.
pub struct Links {
    pub listener: TcpListener,
    pub evidence: UnixStream,
    pub collector: UnixStream,
    pub ordering: UnixStream,
}

pub struct Service {
    verifier: Worker,
    http: Worker,
    /// What the verifier has said when it ended.
    last: Option<Head>,
}

/// What is left when both have ended.
#[derive(Debug)]
pub struct Stopped {
    /// Where the audit log ends. The next launch needs exactly this one.
    pub audit_head: Option<iams_audit::End>,
    /// Whether both have ended as they should.
    pub is_clean: bool,
}

impl Service {
    pub fn processes(&self) -> [u32; 2] {
        [self.verifier.child.id(), self.http.child.id()]
    }

    /// Record the head separately before losing the supervisor.
    pub fn checkpoint(&mut self) -> io::Result<Option<iams_audit::End>> {
        self.head(true).map(|head| head.end)
    }

    fn head(&mut self, ask: bool) -> io::Result<Head> {
        if let Some(last) = self.last {
            return Ok(last);
        }
        let line = self.verifier.line()?;
        // What it is doing at the moment comes first.
        line.execution();
        if ask {
            // If it has ended by itself, for example with its lease, the last one is there.
            let _ = line.send(&(), 4);
        }
        let head = line.receive::<Head>(192)?;
        self.last = head.is_last.then_some(head);
        Ok(head)
    }

    /// First the one that takes requests. After that, nothing is written to the log any more,
    /// and the verifier says where it ends. An error means that nobody knows.
    pub fn stop(mut self) -> io::Result<Stopped> {
        let http = self.http.stop();
        let mut last = self.head(false)?;
        while !last.is_last {
            last = self.head(false)?;
        }
        let verifier = self.verifier.stop();
        Ok(Stopped {
            audit_head: last.end,
            is_clean: http.is_ok() && verifier.is_ok(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn end(records: u8) -> iams_audit::End {
        let sink = Box::new(iams_audit::MemorySink::default());
        let log = iams_audit::AuditLog::new([1; 32], sink, None);
        for _ in 0..records {
            let event = iams_audit::Event::new("somebody", "test", iams_audit::Outcome::Success);
            log.record(1, event).unwrap();
        }
        log.end().unwrap()
    }

    /// The one that takes requests, and what the verifier has said so far.
    fn service(http: &str, said: &[(bool, u8)]) -> Service {
        let worker = |what: &str| {
            let (control, other) = UnixStream::pair().unwrap();
            let turn = crate::turns::programs_start();
            let child = Command::new("sh").args(["-c", what]).spawn().unwrap();
            drop(turn);
            let control = Some(Wire::new(control).unwrap());
            (Worker { child, control }, Wire::new(other).unwrap())
        };
        let (verifier, mut line) = worker("exit 0");
        for (is_last, records) in said {
            let (is_last, end) = (*is_last, Some(end(*records)));
            line.send(&Head { is_last, end }, 192).unwrap();
        }
        Service {
            verifier,
            http: worker(http).0,
            last: None,
        }
    }

    #[test]
    fn whoever_stops_it_hears_where_the_log_ends() {
        let records = |s: &Stopped| s.audit_head.unwrap().records();
        // An answer that nobody has waited for any more is not the end.
        let stopped = service("exit 0", &[(false, 3), (false, 4), (true, 5)]).stop();
        let stopped = stopped.unwrap();
        assert_eq!((records(&stopped), stopped.is_clean), (5, true));
        // It has ended by itself, and somebody asks.
        let mut early = service("exit 0", &[(true, 6)]);
        for _ in 0..2 {
            assert_eq!(early.checkpoint().unwrap().unwrap().records(), 6);
        }
        assert_eq!(records(&early.stop().unwrap()), 6);
        // One of them has a problem, or doesn't end. That keeps nobody waiting.
        for http in ["exit 1", "exec sleep 60"] {
            let began = Instant::now();
            let stopped = service(http, &[(true, 7)]).stop().unwrap();
            assert_eq!((records(&stopped), stopped.is_clean), (7, false));
            assert!(began.elapsed() < Duration::from_secs(10));
        }
        // Without the last one, nobody knows.
        assert!(service("exit 0", &[(false, 8)]).stop().is_err());
    }
}
