//! The server's output, on its way to the system's log.
//!
//! The server and its key keeper are started with the same stdout and stderr,
//! and for a service both are one connection to the system's log. Whoever takes
//! over the server could shut it down for the keeper as well, or write lines
//! that look like the keeper's. So the server gets a pipe, and a thread of the
//! keeper passes on what comes out of it: line by line, marked, and not
//! without end.

#![cfg(target_os = "linux")]

use std::fs::File;
use std::io::{self, ErrorKind, PipeWriter, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rustix::stdio::{dup2_stderr, dup2_stdin, dup2_stdout};

/// In front of every line of the server,
pub const SERVER: &str = "[server] ";
/// and of the porter.
pub const PORTER: &str = "[porter] ";
/// The rest of a longer line is cut off.
const LONGEST_LINE: usize = 4096;
/// Much less than a system's log takes from one service before it begins to
/// leave out lines, which could be the keeper's: so many bytes ...
const MOST: usize = 512 * 1024;
/// ... in this time. That is 1000 lines at most,
const WINDOW: Duration = Duration::from_secs(10);
/// because each of them counts as this much at least.
const LEAST: usize = MOST / 1000;

/// How long the last lines may take on their way to the system's log.
pub const LAST_LINES_WITHIN: Duration = Duration::from_secs(5);

/// Closed by the keeper when it has passed on everything.
static PASSED_ON: Mutex<Option<UnixStream>> = Mutex::new(None);

/// From now on, everything that this process writes to stdout and stderr goes
/// into `pipe`. Whoever reads it closes the other end of `done` at the end.
pub fn redirect(pipe: &PipeWriter, done: UnixStream) -> io::Result<()> {
    done.set_read_timeout(Some(LAST_LINES_WITHIN))?;
    replace(pipe)?;
    *PASSED_ON.lock() = Some(done);
    Ok(())
}

/// The same, for a process that nobody waits for.
pub fn replace(pipe: &PipeWriter) -> io::Result<()> {
    let nothing = File::open("/dev/null")?;
    // On a terminal, this is the same one.
    dup2_stdin(&nothing)?;
    dup2_stdout(pipe)?;
    dup2_stderr(pipe)?;
    Ok(())
}

/// To be called last of all: wait until everything has been passed on. In a
/// container, the end of this process is the end of every other one.
pub fn finish() {
    let Some(mut done) = PASSED_ON.lock().take() else {
        return;
    };
    // Closes our end of the pipe.
    let closed = dup2_stdout(io::stdin()).and_then(|()| dup2_stderr(io::stdin()));
    if closed.is_ok() {
        let _ = done.read(&mut [0]);
    }
}

/// Pass on lines until there are no more, with a `mark` in front. `to` may be out of order, but whoever
/// writes them must not have to wait for that.
pub fn pass_on(mark: &str, mut from: impl Read, to: impl Write, now: impl Fn() -> Instant) {
    let mut lines = Lines {
        mark,
        to,
        line: Vec::new(),
        since: now(),
        passed: 0,
        left_out: 0,
    };
    let mut buffer = [0; 8192];
    loop {
        match from.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => buffer[..n].iter().for_each(|b| lines.push(*b, &now)),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    if !lines.line.is_empty() {
        lines.end_line(now());
    }
    lines.say_what_is_missing();
}

struct Lines<'a, W> {
    mark: &'a str,
    to: W,
    /// The one that has begun.
    line: Vec<u8>,
    since: Instant,
    passed: usize,
    left_out: usize,
}

impl<W: Write> Lines<'_, W> {
    fn push(&mut self, byte: u8, now: &impl Fn() -> Instant) {
        if byte == b'\n' {
            self.end_line(now());
        } else if self.line.len() < LONGEST_LINE {
            self.line.push(byte);
        }
    }

    fn end_line(&mut self, now: Instant) {
        if now.saturating_duration_since(self.since) >= WINDOW {
            self.say_what_is_missing();
            (self.since, self.passed) = (now, 0);
        }
        let line = std::mem::take(&mut self.line);
        self.passed = self.passed.saturating_add(line.len().max(LEAST));
        if self.passed <= MOST {
            self.write(&printable(&line));
            return;
        }
        if self.left_out == 0 {
            self.write("this is too much for the log; leaving out the rest for some seconds");
        }
        self.left_out += 1;
    }

    fn say_what_is_missing(&mut self) {
        let n = std::mem::take(&mut self.left_out);
        if n > 0 {
            self.write(&format!("{n} line(s) were left out"));
        }
    }

    /// In one piece, or the keeper's own lines could get in between.
    fn write(&mut self, text: &str) {
        let _ = self
            .to
            .write_all(format!("{}{text}\n", self.mark).as_bytes());
    }
}

/// Without colours and anything else that a terminal would act on.
fn printable(line: &[u8]) -> String {
    let line = String::from_utf8_lossy(line);
    let mut text = String::with_capacity(line.len());
    let mut rest = line.chars();
    while let Some(c) = rest.next() {
        if c == '\x1b' && rest.as_str().starts_with('[') {
            rest.next();
            rest.find(|c| ('@'..='~').contains(c));
        } else if !c.is_control() {
            text.push(c);
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn passed_on(text: &[u8]) -> String {
        let (mut to, now) = (Vec::new(), Instant::now());
        pass_on(SERVER, text, &mut to, || now);
        String::from_utf8(to).unwrap()
    }

    #[test]
    fn every_line_says_where_it_is_from() {
        let text = passed_on(b"one\ntwo\r2026 ERROR iams_keeper: no\nthe end");
        assert_eq!(
            text,
            "[server] one\n[server] two2026 ERROR iams_keeper: no\n[server] the end\n"
        );
        assert_eq!(passed_on(b""), "");
    }

    #[test]
    fn nothing_moves_the_cursor() {
        let text =
            passed_on(b"\x1b[2m2026\x1b[0m \x1b[32m INFO\x1b[0m ok\x1b]0;x\x07\x1b[2A\n\xff\n");
        assert_eq!(text, "[server] 2026  INFO ok]0;x\n[server] \u{fffd}\n");
        assert_eq!(passed_on(b"\x1b[\n\x1b\n"), "[server] \n[server] \n");
    }

    #[test]
    fn a_flood_is_counted_and_not_passed_on() {
        let start = Instant::now();
        let later = Cell::new(0);
        /// Time passes after the flood.
        struct Flood<'a>(usize, &'a Cell<u64>);
        impl Read for Flood<'_> {
            fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
                let line: &[u8] = match self.0 {
                    0 => return Ok(0),
                    1 => {
                        self.1.set(WINDOW.as_secs());
                        b"calm again\n"
                    }
                    _ => b"flood\n",
                };
                self.0 -= 1;
                into[..line.len()].copy_from_slice(line);
                Ok(line.len())
            }
        }
        let mut to = Vec::new();
        let now = || start + Duration::from_secs(later.get());
        pass_on(SERVER, Flood(5001, &later), &mut to, now);
        let text = String::from_utf8(to).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 1000 + 3);
        assert!(lines[999].ends_with("flood") && lines[1000].contains("too much"));
        assert_eq!(lines[1001], "[server] 4000 line(s) were left out");
        assert_eq!(lines[1002], "[server] calm again");

        let long = vec![b'x'; 100_000];
        assert_eq!(passed_on(&long).len(), SERVER.len() + LONGEST_LINE + 1);
    }

    /// Nobody reads the system's log any more.
    #[test]
    fn the_server_does_not_wait_for_a_broken_log() {
        struct Broken(usize);
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                self.0 += 1;
                Err(ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let (mut to, now) = (Broken(0), Instant::now());
        pass_on(SERVER, &b"one\ntwo\nthree\n"[..], &mut to, || now);
        assert_eq!(to.0, 3);
    }
}
