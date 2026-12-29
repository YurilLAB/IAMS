//! Launch API for the trusted supervisor. Transfer only the returned
//! application stream to an HTTP process or a split-host back relay.
//! Dropping the supervisor stops the Porter. There is no reconnect.
use super::*;
use std::path::Path;

pub struct Supervisor {
    worker: Child,
    scanner: u32,
    alarms: UnixDatagram,
    control: Option<Wire>,
}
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
        if !Profile::load(profile)?.matches(plan) {
            return Err(invalid());
        }
        let pin = plan.pin().ok_or_else(invalid)?;
        let (control, boot) = UnixStream::pair()?;
        let mut line = Wire::new(control)?;
        let mut worker = Command::new(binary)
            .env_clear()
            .args(["serve", "--config"])
            .arg(profile)
            .arg(format!("--quorum-grants={pin}"))
            .stdin(OwnedFd::from(collector))
            .stdout(OwnedFd::from(orderer))
            .stderr(OwnedFd::from(boot))
            .spawn()?;
        let ready = || -> io::Result<_> {
            let challenge: [u8; 32] = *iams_crypto::random::bytes();
            line.send(&(plan, challenge), MAX)?;
            let [app, reports] = line.take()?;
            let (scanner, proof): (u32, Proof) = line.receive(4096)?;
            if scanner == 0 || scanner == worker.id() || !plan.checks(&proof, challenge) {
                return Err(invalid());
            }
            let alarms = UnixDatagram::from(reports);
            alarms.set_nonblocking(true)?;
            let app = UnixStream::from(app);
            app.peer_addr()?;
            Ok((app, scanner, alarms, line))
        };
        let (app, scanner, alarms, line) = match ready() {
            Ok(value) => value,
            Err(error) => {
                let _ = worker.kill();
                let _ = worker.wait();
                return Err(error);
            }
        };
        Ok((
            Self {
                worker,
                scanner,
                alarms,
                control: Some(line),
            },
            app,
        ))
    }
    pub fn processes(&self) -> [u32; 2] {
        [self.worker.id(), self.scanner]
    }
    pub fn status(&mut self) -> io::Result<Status> {
        let mut line = self.control.take().ok_or_else(invalid)?;
        line.start();
        line.send(&Query::Status, 32)?;
        let answer = line.receive(512)?;
        self.control = Some(line);
        Ok(answer)
    }
    /// A fresh challenge is required for every independent observation.
    /// Verify the returned proof with the retained management pins.
    pub fn observe(&mut self, challenge: [u8; 32]) -> io::Result<Option<Proof>> {
        let mut line = self.control.take().ok_or_else(invalid)?;
        line.start();
        line.send(&Query::Observe(challenge), 256)?;
        let answer = line.receive(4096)?;
        self.control = Some(line);
        Ok(answer)
    }
    /// Read a bounded failure code and sequence number, never a payload.
    pub fn scan_failure(&self) -> Option<(&'static str, u64)> {
        crate::scanner::stopped(&self.alarms)
    }
    pub fn stop(&mut self) -> io::Result<()> {
        drop(self.control.take());
        if self.worker.wait()?.success() {
            Ok(())
        } else {
            Err(invalid())
        }
    }
}
impl Drop for Supervisor {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
