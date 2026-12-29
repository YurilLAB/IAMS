//! Trusted Linux launcher. Provision the private verifier first, then
//! independently approve and publish its policy before handing any sockets
//! to the HTTP worker.
use super::*;
use crate::operators::quorum::order::tokens::process::Control;
use std::{
    net::TcpListener,
    os::fd::{AsFd, OwnedFd},
    process::{Child, Command},
};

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
        if !self.child.wait()?.success() {
            return Err(invalid());
        }
        Ok(())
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
}

impl Service {
    pub fn processes(&self) -> [u32; 2] {
        [self.verifier.child.id(), self.http.child.id()]
    }

    /// Record the head separately before losing the supervisor.
    pub fn checkpoint(&mut self) -> io::Result<Option<iams_audit::End>> {
        let mut wire = self.verifier.control.take().ok_or_else(invalid)?;
        wire.start();
        wire.send(&(), 4)?;
        let end = wire.receive(128)?;
        self.verifier.control = Some(wire);
        Ok(end)
    }
    pub fn stop(mut self) -> io::Result<()> {
        self.http.stop()?;
        self.verifier.stop()
    }
}
