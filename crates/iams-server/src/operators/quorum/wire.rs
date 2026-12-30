//! An inherited Unix stream, exactly one bounded exchange at a time.
//! The first byte starts the absolute deadline for the entire exchange.
//! Framing or timeout errors are fatal. Never resynchronize mid-stream.
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::Errno,
};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    io::{self, Read, Write},
    os::{fd::AsFd, unix::net::UnixStream},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const BUDGET: Duration = Duration::from_secs(4);
pub(crate) const MAX: usize = u16::MAX as usize;

pub(crate) fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

/// Take ownership of three connected channels before processing any
/// secrets. Do not let panic messages, diagnostics or library output
/// become protocol frames or reach a less privileged process.
pub(crate) fn channels() -> io::Result<(UnixStream, UnixStream, UnixStream)> {
    let input = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    let output = UnixStream::from(io::stdout().as_fd().try_clone_to_owned()?);
    let control = UnixStream::from(io::stderr().as_fd().try_clone_to_owned()?);
    reset_stdio()?;
    for socket in [&input, &output, &control] {
        socket.peer_addr()?;
    }
    Ok((input, output, control))
}

/// Single inherited channel for workers launched under supervision.
/// No application socket or diagnostics survive on standard streams.
pub(crate) fn supervision() -> io::Result<UnixStream> {
    let control = UnixStream::from(io::stderr().as_fd().try_clone_to_owned()?);
    reset_stdio()?;
    control.peer_addr()?;
    Ok(control)
}
fn reset_stdio() -> io::Result<()> {
    use rustix::stdio::{dup2_stderr, dup2_stdin, dup2_stdout};
    let null = std::fs::File::options()
        .read(true)
        .write(true)
        .open("/dev/null")?;
    dup2_stderr(&null)?;
    dup2_stdout(&null)?;
    dup2_stdin(&null)?;
    Ok(())
}

/// A message that is known to fit. Whoever makes it before touching a channel can't
/// lose the channel because of its length.
pub(crate) struct Frame(u16, Zeroizing<Vec<u8>>);

impl Frame {
    pub(crate) fn new(value: &impl Serialize, max: usize) -> io::Result<Self> {
        let bytes = Zeroizing::new(serde_json::to_vec(value).map_err(|_| invalid())?);
        if bytes.len() > max {
            return Err(invalid());
        }
        let size = u16::try_from(bytes.len()).map_err(|_| invalid())?;
        Ok(Self(size, bytes))
    }
}

pub(crate) struct Wire {
    socket: UnixStream,
    until: Instant,
}

impl Wire {
    pub(crate) fn new(socket: UnixStream) -> io::Result<Self> {
        socket.peer_addr()?;
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket,
            until: Instant::now() + BUDGET,
        })
    }
    /// A single startup handoff from a trusted supervisor. No descriptor
    /// passing after either party starts to process application traffic.
    pub(crate) fn pass(&self, lines: &[std::os::fd::OwnedFd]) -> io::Result<()> {
        self.ready(PollFlags::OUT, false)?;
        crate::keeper::pass_on(&self.socket, lines)
    }
    pub(crate) fn take<const N: usize>(&self) -> io::Result<[std::os::fd::OwnedFd; N]> {
        self.ready(PollFlags::IN, false)?;
        crate::keeper::take_over(&self.socket)?
            .try_into()
            .map_err(|_| invalid())
    }
    pub(crate) fn close(self) -> io::Result<()> {
        self.socket.shutdown(std::net::Shutdown::Both)
    }
    pub(crate) fn start(&mut self) {
        self.until = Instant::now() + BUDGET;
    }

    /// A voting channel also allows one second for the handoff to a
    /// four-second bounded network round.
    pub(crate) fn vote_round(&mut self) {
        self.until = Instant::now() + crate::link::votes::submission::ROUND;
    }
    // A factor result may need preparation, collection and final release,
    // each separately bounded. Stay below the HTTP request deadline.
    pub(crate) fn execution(&mut self) {
        self.until = Instant::now() + Duration::from_secs(15);
    }

    fn ready(&self, event: PollFlags, waiting: bool) -> io::Result<()> {
        let mut fds = [PollFd::new(&self.socket, event)];
        loop {
            let left = if waiting {
                None
            } else {
                let remaining = self
                    .until
                    .checked_duration_since(Instant::now())
                    .ok_or(io::ErrorKind::TimedOut)?;
                Some(Timespec::try_from(remaining).map_err(|_| invalid())?)
            };
            match poll(&mut fds, left.as_ref()) {
                Ok(0) => return Err(io::ErrorKind::TimedOut.into()),
                Ok(_) => return Ok(()),
                // Workers take no notice of signals. This is only the end of the waiting.
                Err(Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }

    fn read(&mut self, mut bytes: &mut [u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            self.ready(PollFlags::IN, false)?;
            let n = self.socket.read(bytes)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            bytes = &mut bytes[n..];
        }
        Ok(())
    }

    fn write(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            self.ready(PollFlags::OUT, false)?;
            let n = self.socket.write(bytes)?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            bytes = &bytes[n..];
        }
        Ok(())
    }

    pub(crate) fn send(&mut self, value: &impl Serialize, max: usize) -> io::Result<()> {
        self.pass_on(&Frame::new(value, max)?)
    }

    pub(crate) fn pass_on(&mut self, frame: &Frame) -> io::Result<()> {
        self.write(&frame.0.to_be_bytes())?;
        self.write(&frame.1)
    }

    fn body<T: DeserializeOwned + Serialize>(
        &mut self,
        head: [u8; 2],
        max: usize,
    ) -> io::Result<T> {
        let size = usize::from(u16::from_be_bytes(head));
        if !(1..=max).contains(&size) {
            return Err(invalid());
        }
        let mut bytes = Zeroizing::new(vec![0; size]);
        self.read(&mut bytes)?;
        let decoded: T = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        let canonical = Zeroizing::new(serde_json::to_vec(&decoded).map_err(|_| invalid())?);
        if bytes != canonical {
            return Err(invalid());
        }
        Ok(decoded)
    }

    pub(crate) fn receive<T: DeserializeOwned + Serialize>(&mut self, max: usize) -> io::Result<T> {
        let mut head = [0; 2];
        self.read(&mut head)?;
        self.body(head, max)
    }

    // No deadline while idle. This operation cannot run on a busy channel.
    pub(crate) fn accept<T: DeserializeOwned + Serialize>(
        &mut self,
        max: usize,
    ) -> io::Result<Option<T>> {
        let mut head = [0; 2];
        self.ready(PollFlags::IN, true)?;
        if self.socket.read(&mut head[..1])? == 0 {
            return Ok(None);
        }
        self.start();
        self.read(&mut head[1..])?;
        self.body(head, max).map(Some)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// The answer takes a while, and somebody stops the service meanwhile.
    #[test]
    fn a_signal_is_not_the_end_of_a_channel() {
        use rustix::process::{Signal, kill_process};
        // In a process of its own. The other tests have nothing to do with this.
        const HERE: &str = "IAMS_TEST_SIGNALS";
        if std::env::var_os(HERE).is_none() {
            let name = std::thread::current().name().unwrap().to_owned();
            let mut alone = std::process::Command::new(std::env::current_exe().unwrap());
            alone.args([&name, "--exact"]);
            alone.env(HERE, "1").stdout(std::process::Stdio::piped());
            let turn = crate::turns::programs_start();
            let alone = alone.spawn().unwrap();
            drop(turn);
            let alone = alone.wait_with_output().unwrap();
            let said = String::from_utf8_lossy(&alone.stdout);
            assert!(
                alone.status.success() && said.contains("1 passed"),
                "{said}"
            );
            return;
        }
        crate::keeper::ignore_signals().unwrap();
        let (other, line) = UnixStream::pair().unwrap();
        let (mut other, mut wire) = (Wire::new(other).unwrap(), Wire::new(line).unwrap());
        // Whoever is named gets it, if they can. That is this thread, which waits.
        let me = rustix::thread::gettid();
        std::thread::scope(|scope| {
            scope.spawn(move || {
                for n in [12, 13] {
                    for _ in 0..100 {
                        kill_process(me, Signal::HUP).unwrap();
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    other.start();
                    other.send(&n, 2).unwrap();
                }
            });
            assert_eq!(wire.accept::<u32>(2).unwrap(), Some(12));
            assert_eq!(wire.receive::<u32>(2).unwrap(), 13);
        });
    }

    #[test]
    fn finite_frames_with_a_single_deadline() {
        let (mut other, line) = UnixStream::pair().unwrap();
        let mut wire = Wire::new(line).unwrap();
        other.write_all(&[0, 2, b'1', b'2']).unwrap();
        assert_eq!(wire.accept::<u32>(2).unwrap(), Some(12));
        other.write_all(&[0, 2, b' ', b'2']).unwrap();
        assert!(wire.receive::<u32>(2).is_err());
        other.write_all(&[0, 3]).unwrap();
        assert!(wire.receive::<u32>(2).is_err());
        wire.until = Instant::now() - Duration::from_millis(1);
        assert_eq!(
            wire.send(&true, 4).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        wire.start();
        other.write_all(&[0]).unwrap();
        drop(other);
        assert!(wire.accept::<u32>(2).is_err());
    }
}
