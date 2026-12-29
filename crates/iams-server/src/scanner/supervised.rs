//! Shared launch protocol for single-purpose Porters. A work line can
//! only be obtained from a worker that has started a confined scanner.
//! Only the trusted supervisor keeps the status and diagnostic channels.
use crate::operators::quorum::wire::{MAX, Wire, invalid};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    io,
    os::{
        fd::OwnedFd,
        unix::net::{UnixDatagram, UnixStream},
    },
    process::{Child, Command},
    time::Duration,
};

pub(crate) struct Worker {
    child: Child,
    scanner: u32,
    alarms: UnixDatagram,
    control: Option<Wire>,
}
impl Worker {
    pub(crate) fn launch(
        mut command: Command,
        bootstrap: &impl Serialize,
        ready: impl FnOnce(&mut Wire) -> io::Result<u32>,
    ) -> io::Result<(Self, UnixStream)> {
        let (control, boot) = UnixStream::pair()?;
        let mut line = Wire::new(control)?;
        let mut child = command.env_clear().stderr(OwnedFd::from(boot)).spawn()?;
        drop(command);
        let start = || -> io::Result<_> {
            line.send(bootstrap, MAX)?;
            let [app, reports] = line.take()?;
            let scanner = ready(&mut line)?;
            if scanner == 0 || scanner == child.id() {
                return Err(invalid());
            }
            let alarms = UnixDatagram::from(reports);
            alarms.set_nonblocking(true)?;
            let app = UnixStream::from(app);
            app.peer_addr()?;
            Ok((app, scanner, alarms, line))
        };
        let (app, scanner, alarms, line) = match start() {
            Ok(value) => value,
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        };
        Ok((
            Self {
                child,
                scanner,
                alarms,
                control: Some(line),
            },
            app,
        ))
    }
    pub(crate) fn processes(&self) -> [u32; 2] {
        [self.child.id(), self.scanner]
    }
    pub(crate) fn query<T: DeserializeOwned + Serialize>(
        &mut self,
        request: &impl Serialize,
        limit: usize,
    ) -> io::Result<T> {
        let mut line = self.control.take().ok_or_else(invalid)?;
        line.start();
        line.send(request, 256)?;
        let answer = line.receive(limit)?;
        self.control = Some(line);
        Ok(answer)
    }
    pub(crate) fn scan_failure(&self) -> Option<(&'static str, u64)> {
        super::stopped(&self.alarms)
    }
    pub(crate) fn stop(&mut self) -> io::Result<()> {
        drop(self.control.take());
        if self.child.wait()?.success() {
            Ok(())
        } else {
            Err(invalid())
        }
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

// On any return, including a launch failure, drop the private side before
// waiting. A supervised scanner observes closure even while the front is idle.
pub(crate) struct Scanner(pub(crate) Child);
impl Drop for Scanner {
    fn drop(&mut self) {
        let _ = self.0.wait();
    }
}
pub(crate) fn screen(line: &Wire) -> io::Result<(Scanner, UnixStream)> {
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
