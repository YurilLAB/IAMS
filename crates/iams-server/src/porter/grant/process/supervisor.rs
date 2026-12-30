//! Launch API for the trusted supervisor. Transfer only the returned
//! application stream to an HTTP process or a split-host back relay.
//! Dropping the supervisor stops the Porter. There is no reconnect.
use super::*;
use crate::scanner::supervised::Worker;
use std::path::Path;

pub struct Supervisor(Worker);
impl std::fmt::Debug for Supervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Supervisor").finish_non_exhaustive()
    }
}

impl Supervisor {
    pub fn launch(
        binary: &Path,
        profile: &Path,
        plan: &Plan,
        collector: UnixStream,
        orderer: UnixStream,
    ) -> io::Result<(Self, UnixStream)> {
        if !Profile::load(profile)?.grants(plan.root, plan.startup, &plan.request.proposal.domain) {
            return Err(invalid());
        }
        let pin = plan.pin().ok_or_else(invalid)?;
        let mut command = Command::new(binary);
        command
            .args(["serve", "--config"])
            .arg(profile)
            .arg(format!("--quorum-grants={pin}"))
            .stdin(OwnedFd::from(collector))
            .stdout(OwnedFd::from(orderer));
        let challenge: [u8; 32] = *iams_crypto::random::bytes();
        let (worker, app) = Worker::launch(command, &(plan, challenge), |line| {
            let (scanner, proof): (u32, Proof) = line.receive(4096)?;
            plan.checks(&proof, challenge)
                .then_some(scanner)
                .ok_or_else(invalid)
        })?;
        Ok((Self(worker), app))
    }
    pub fn processes(&self) -> [u32; 2] {
        self.0.processes()
    }
    pub fn status(&mut self) -> io::Result<Status> {
        self.0.query(&Query::Status, 512)
    }
    /// A fresh challenge is required for every independent observation.
    /// Verify the returned proof with the retained management pins.
    pub fn observe(&mut self, challenge: [u8; 32]) -> io::Result<Option<Proof>> {
        self.0.query(&Query::Observe(challenge), 4096)
    }
    /// Read a bounded failure code and sequence number, never a payload.
    pub fn scan_failure(&self) -> Option<(&'static str, u64)> {
        self.0.scan_failure()
    }
    pub fn stop(&mut self) -> io::Result<()> {
        self.0.stop()
    }
}
