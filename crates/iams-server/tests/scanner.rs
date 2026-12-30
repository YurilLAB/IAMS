//! Exercise the actual filter executable with only inherited Unix sockets.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]
#[path = "common/worker.rs"]
mod worker;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::{
    fd::OwnedFd,
    unix::net::{UnixDatagram, UnixStream},
};
use std::process::{Child, Command};
use std::time::Duration;

struct Filter {
    client: UnixStream,
    porter: UnixStream,
    report: UnixDatagram,
    child: Child,
}

fn frame(number: u64, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(8 + body.len()).unwrap();
    [&len.to_le_bytes()[..], &number.to_le_bytes(), body].concat()
}

impl Filter {
    fn new() -> Self {
        Self::launch(false)
    }
    fn launch(supervised: bool) -> Self {
        let (client, input) = UnixStream::pair().unwrap();
        let (porter, output) = UnixStream::pair().unwrap();
        let (report, status) = UnixDatagram::pair().unwrap();
        let limit = Some(Duration::from_secs(8));
        client.set_read_timeout(limit).unwrap();
        porter.set_read_timeout(limit).unwrap();
        report.set_read_timeout(limit).unwrap();
        let child = Command::new(worker::IAMS)
            .arg("scanner")
            .args(supervised.then_some("--supervised"))
            .env_clear()
            .stdin(OwnedFd::from(input))
            .stdout(OwnedFd::from(output))
            .stderr(OwnedFd::from(status))
            .spawn()
            .unwrap();
        Self {
            client,
            porter,
            report,
            child,
        }
    }

    fn accept(&mut self, number: u64) {
        let valid = frame(number, b"\x04pingnull");
        self.client.write_all(&valid).unwrap();
        let mut received = vec![0; valid.len()];
        self.porter.read_exact(&mut received).unwrap();
        assert_eq!(received, valid);
    }

    fn stops(&mut self, number: u64, reason: u8) {
        // This impossible length is the existing alarm signal. No
        // application request before it, no fallback connection after it.
        let mut msg = [0; 16];
        assert_eq!(self.report.recv(&mut msg).unwrap(), 9);
        assert_eq!(msg[0], reason);
        assert_eq!(msg[1..9], number.to_le_bytes());
        let mut received = Vec::new();
        // Closing with an unread reply body can yield ECONNRESET after
        // the alarm signal. Check every byte received before the close.
        if let Err(e) = self.porter.read_to_end(&mut received) {
            assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset);
        }
        assert_eq!(received, [0; 4]);
        assert!(!self.child.wait().unwrap().success());
    }
}
impl Drop for Filter {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn no_application_work_on_malformed_input_and_no_payload_in_the_report() {
    for (bad, reason) in [
        (vec![255; 4], 1),
        (vec![0, 1], 2),
        (vec![100, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5], 2),
        (frame(1, b"\x04pingnull"), 1),
        (frame(0, b"\x04show[\"opaque-secret\"]"), 1),
        (frame(0, b"\x0ctell_keepers[\"opaque\",1]"), 1),
    ] {
        let mut filter = Filter::new();
        filter.client.write_all(&bad).unwrap();
        filter.client.shutdown(Shutdown::Write).unwrap();
        filter.stops(0, reason);
    }
}

#[test]
fn only_the_matching_reply_is_released_and_numbers_cannot_repeat() {
    for wrong_reply in [true, false] {
        let mut filter = Filter::new();
        filter.accept(0);
        let reply = frame(u64::from(wrong_reply), b"{\"Ok\":null}");
        filter.porter.write_all(&reply).unwrap();
        if wrong_reply {
            filter.stops(0, 1);
            assert_eq!(filter.client.read(&mut [0; 1]).unwrap(), 0);
        } else {
            let mut released = vec![0; reply.len()];
            filter.client.read_exact(&mut released).unwrap();
            assert_eq!(released, reply);
            filter.client.write_all(&frame(0, b"\x04pingnull")).unwrap();
            filter.stops(1, 1);
        }
    }
}

#[test]
fn supervised_filter_announces_confinement_and_stops_if_the_porter_leaves() {
    let mut filter = Filter::launch(true);
    let mut status = [0; 10];
    assert_eq!(filter.report.recv(&mut status).unwrap(), 1);
    assert_eq!(status[0], 1);
    filter.accept(0);
    let reply = frame(0, b"{\"Ok\":null}");
    filter.porter.write_all(&reply).unwrap();
    let mut released = vec![0; reply.len()];
    filter.client.read_exact(&mut released).unwrap();
    assert_eq!(released, reply);
    filter.porter.shutdown(Shutdown::Both).unwrap();
    assert_eq!(filter.client.read(&mut [0]).unwrap(), 0);
    assert!(filter.child.wait().unwrap().success());
    iams_core::conformance::observed("scanner-process");
    worker::observed_worker("release-scanner", "coverage-scanner");
}

#[test]
fn unsolicited_responses_never_enter_the_next_exchange() {
    let mut filter = Filter::launch(true);
    assert_eq!(filter.report.recv(&mut [0; 10]).unwrap(), 1);
    filter.porter.write_all(&frame(0, b"true")).unwrap();
    let mut status = [0; 10];
    assert_eq!(filter.report.recv(&mut status).unwrap(), 9);
    assert_eq!(status[0], 1);
    assert_eq!(filter.client.read(&mut [0]).unwrap(), 0);
    assert!(!filter.child.wait().unwrap().success());
}

/// With systemd's normal KillMode=control-group the scanner can be
/// signalled before the HTTP process finishes its last request.
#[test]
fn a_service_stop_allows_the_scanner_to_finish_until_the_front_closes() {
    use rustix::process::{Pid, Signal, kill_process};
    for supervised in [false, true] {
        let mut filter = Filter::launch(supervised);
        if supervised {
            assert_eq!(filter.report.recv(&mut [0; 10]).unwrap(), 1);
        }
        let pid = Pid::from_child(&filter.child);
        for (number, signal) in [(0, Signal::TERM), (1, Signal::INT), (2, Signal::HUP)] {
            // The worker has relayed this request and is waiting for its
            // reply. Its parent is still serving application traffic.
            filter.accept(number);
            kill_process(pid, signal).unwrap();
            let reply = frame(number, b"{\"Ok\":null}");
            filter.porter.write_all(&reply).unwrap();
            let mut received = vec![0; reply.len()];
            filter.client.read_exact(&mut received).unwrap();
            assert_eq!(received, reply);
            // Signals between frames must also leave the filter ready.
            kill_process(pid, signal).unwrap();
        }
        filter.client.shutdown(Shutdown::Write).unwrap();
        assert_eq!(filter.porter.read(&mut [0; 1]).unwrap(), 0);
        assert!(filter.child.wait().unwrap().success());
    }
    iams_core::conformance::observed("scanner-service-stop");
}

/// A server that ends doesn't wait for every answer. That is no reason to tell the Porter that
/// it makes no sense, which looks as if somebody had taken it over.
#[test]
fn a_server_that_ends_before_the_answer_is_no_intruder() {
    for supervised in [false, true] {
        let mut filter = Filter::launch(supervised);
        if supervised {
            assert_eq!(filter.report.recv(&mut [0; 10]).unwrap(), 1);
        }
        filter.accept(0);
        filter.client.shutdown(Shutdown::Both).unwrap();
        // It may have ended by then.
        let _ = filter.porter.write_all(&frame(0, &[b' '; 100_000]));
        filter.porter.shutdown(Shutdown::Write).unwrap();
        let mut received = Vec::new();
        if let Err(e) = filter.porter.read_to_end(&mut received) {
            assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset);
        }
        assert_eq!(received, [0; 0]);
        assert!(filter.child.wait().unwrap().success());
        filter.report.set_nonblocking(true).unwrap();
        assert!(filter.report.recv(&mut [0; 10]).is_err());
    }
}

/// Nobody has done anything wrong when all of IAMS ends, whichever of the two is seen first.
#[test]
fn the_end_of_everybody_blames_nobody() {
    use rustix::process::{Pid, Signal, kill_process};
    for _ in 0..25 {
        let mut filter = Filter::new();
        filter.accept(0);
        let reply = frame(0, b"{\"Ok\":null}");
        filter.porter.write_all(&reply).unwrap();
        filter.client.read_exact(&mut vec![0; reply.len()]).unwrap();
        let pid = Pid::from_child(&filter.child);
        kill_process(pid, Signal::STOP).unwrap();
        filter.porter.shutdown(Shutdown::Both).unwrap();
        filter.client.shutdown(Shutdown::Both).unwrap();
        kill_process(pid, Signal::CONT).unwrap();
        assert!(filter.child.wait().unwrap().success());
        filter.report.set_nonblocking(true).unwrap();
        assert!(filter.report.recv(&mut [0; 10]).is_err());
    }
}

/// It reads what somebody says who may have taken over the server.
#[test]
fn it_is_confined_before_it_reads_anything() {
    for supervised in [false, true] {
        let mut filter = Filter::launch(supervised);
        filter.accept(0);
        let all = format!("/proc/{}/task", filter.child.id());
        let mut threads = 0;
        for thread in std::fs::read_dir(all).unwrap() {
            let status = std::fs::read_to_string(thread.unwrap().path().join("status")).unwrap();
            let has = |key: &str| status.lines().find_map(|line| line.strip_prefix(key));
            assert_eq!(has("Seccomp:").unwrap().trim(), "2", "{status}");
            assert_eq!(has("NoNewPrivs:").unwrap().trim(), "1", "{status}");
            // All that root may keep is to lock memory, so that nothing is swapped out.
            let powers = u64::from_str_radix(has("CapPrm:").unwrap().trim(), 16).unwrap();
            assert_eq!(powers & !(1 << 14), 0, "{status}");
            threads += 1;
        }
        assert!(threads > 2, "{threads}");
    }
}

/// The server hears of it at once, and not only when it has its next question.
#[test]
fn the_end_of_the_porter_is_reported_at_once() {
    for is_asking in [false, true] {
        let mut filter = Filter::new();
        filter.accept(0);
        let reply = frame(0, b"{\"Ok\":null}");
        filter.porter.write_all(&reply).unwrap();
        filter.client.read_exact(&mut vec![0; reply.len()]).unwrap();
        if is_asking {
            filter.accept(1);
        }
        filter.porter.shutdown(Shutdown::Both).unwrap();
        let mut status = [0; 10];
        assert_eq!(filter.report.recv(&mut status).unwrap(), 9);
        assert_eq!(status[..9], [4, 1, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(filter.client.read(&mut [0]).unwrap(), 0);
        assert!(filter.child.wait().unwrap().success());
    }
}

/// Another instance hears of everything that was seen here during an attack in one message.
#[test]
fn the_longest_message_for_another_instance_passes() {
    let mut filter = Filter::new();
    let message = "x".repeat(iams_oidc::authority::LONGEST_MESSAGE);
    let question = frame(0, format!("\x0etell_instances[\"{message}\",1]").as_bytes());
    let sending = std::thread::spawn({
        let (mut client, question) = (filter.client.try_clone().unwrap(), question.clone());
        move || client.write_all(&question).unwrap()
    });
    let mut received = vec![0; question.len()];
    filter.porter.read_exact(&mut received).unwrap();
    sending.join().unwrap();
    assert!(received == question);
}

/// Somebody waits for a lock in the database, and everybody else goes on.
#[test]
fn whoever_waits_for_a_slow_answer_holds_up_nobody_else() {
    let mut filter = Filter::new();
    let reply = |number| frame(number, b"{\"Ok\":null}");
    let released = |filter: &mut Filter, expected: &[u8]| {
        let mut there = vec![0; expected.len()];
        filter.client.read_exact(&mut there).unwrap();
        assert!(there == expected);
    };
    // The first one gets no answer for now, and the longest comes in between.
    filter.accept(0);
    filter.accept(1);
    let long = frame(1, &vec![b'x'; 5_000_000]);
    let sending = std::thread::spawn({
        let (mut porter, long) = (filter.porter.try_clone().unwrap(), long.clone());
        move || porter.write_all(&long).unwrap()
    });
    filter.accept(2);
    filter.accept(3);
    released(&mut filter, &long);
    sending.join().unwrap();
    for number in [3, 0, 2] {
        filter.porter.write_all(&reply(number)).unwrap();
        released(&mut filter, &reply(number));
    }
    // Each of them only once, no matter what else is under way.
    filter.accept(4);
    filter.accept(5);
    filter.porter.write_all(&reply(3)).unwrap();
    filter.stops(4, 1);
    assert_eq!(filter.client.read(&mut [0; 1]).unwrap(), 0);
}

/// The approval services do one thing after the other, and nobody can have them do more.
#[test]
fn a_supervised_filter_waits_for_each_answer() {
    let mut filter = Filter::launch(true);
    assert_eq!(filter.report.recv(&mut [0; 10]).unwrap(), 1);
    filter.accept(0);
    let next = frame(1, b"\x04pingnull");
    filter.client.write_all(&next).unwrap();
    let short = Some(Duration::from_millis(300));
    filter.porter.set_read_timeout(short).unwrap();
    let nothing = filter.porter.read(&mut [0]).unwrap_err();
    assert_eq!(nothing.kind(), std::io::ErrorKind::WouldBlock);
    filter.porter.write_all(&frame(0, b"null")).unwrap();
    filter
        .porter
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    let mut received = vec![0; next.len()];
    filter.porter.read_exact(&mut received).unwrap();
    assert_eq!(received, next);
}
