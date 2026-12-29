//! A serial, fail-stop filter for the v1 local errand encoding.
//! The caller and Porter retain their own independent security checks.
pub(crate) mod supervised;
use crate::{
    confine,
    errands::{self, HEAD, LONGEST_QUESTION},
    mail::Sent,
    notices::UnusedAccounts,
};
use iams_core::{
    model::{AuthCode, OAuthClient, PendingAuthorization},
    validate,
};
use iams_oidc::{alert::Alert, discovery::ALERT_PATH};
use serde::{Serialize, de::DeserializeOwned};
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

/// Only what the typed local encoder could have emitted. This also rejects
/// ignored, missing defaulted, repeated and differently escaped fields.
pub(crate) fn canonical<T: DeserializeOwned + Serialize>(json: &[u8]) -> bool {
    check::<T>(json, |_| true)
}

fn check<T: DeserializeOwned + Serialize>(json: &[u8], allowed: impl FnOnce(&T) -> bool) -> bool {
    serde_json::from_slice::<T>(json)
        .ok()
        .filter(allowed)
        .and_then(|v| serde_json::to_vec(&v).ok())
        .is_some_and(|v| Zeroizing::new(v).as_slice() == json)
}

// Public syntax only. Account ownership, approved issuer and the authenticated
// client registration are checked independently by the Porter and keeper.
fn destination(alert: &Alert) -> bool {
    if !validate::email(&alert.to).is_ok_and(|mail| mail == alert.to) || alert.link.len() > 8192 {
        return false;
    }
    let Some((url, token)) = alert.link.split_once("?t=") else {
        return false;
    };
    url.ends_with(ALERT_PATH)
        && validate::redirect_uri(url).is_ok()
        && !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

fn client_destinations((client,): &(OAuthClient,)) -> bool {
    client
        .redirect_uris
        .iter()
        .all(|uri| validate::redirect_uri(uri).is_ok())
        && validate::post_logout_redirect_uris(&client.post_logout_redirect_uris).is_ok()
        && client
            .backchannel_logout_uri
            .as_ref()
            .is_none_or(|uri| validate::backchannel_logout_uri(uri, &client.redirect_uris).is_ok())
}

/// Two kinds of long strings are nothing unusual. Another instance hears of everything that
/// was seen here in one message, and strangers fill a whole form with one field, of which
/// every byte may take six in JSON.
const LONGEST_STRING: usize = {
    let from_strangers = 6 * crate::app::BODY_LIMIT + 1;
    let for_instances = iams_oidc::authority::LONGEST_MESSAGE + 1;
    if from_strangers > for_instances {
        from_strangers
    } else {
        for_instances
    }
};

fn bounded(bytes: &[u8]) -> bool {
    let (mut depth, mut tokens, mut string, mut escaped, mut length) = (0_i32, 0, false, false, 0);
    for &b in bytes {
        if string {
            length += 1;
            if length > LONGEST_STRING {
                return false;
            }
            if escaped {
                escaped = false
            } else if b == b'\\' {
                escaped = true
            } else if b == b'"' {
                string = false
            }
        } else {
            match b {
                b'"' => {
                    string = true;
                    length = 0
                }
                b'[' | b'{' => {
                    depth += 1;
                    tokens += 1
                }
                b']' | b'}' => depth -= 1,
                b',' | b':' => tokens += 1,
                _ => {}
            }
            if !(0..=24).contains(&depth) || tokens > 32768 {
                return false;
            }
        }
    }
    depth == 0 && !string
}

/// What is asked for, and with what.
fn parts(body: &[u8]) -> Option<(&str, &[u8])> {
    let (&n, rest) = body.split_first()?;
    let (name, args) = rest.split_at_checked(n.into())?;
    Some((str::from_utf8(name).ok()?, args))
}

/// Whether the scanner lets a question pass. It ends the service if not, so whoever is about
/// to ask can find out before that.
pub(crate) fn valid(body: &[u8]) -> bool {
    parts(body).is_some_and(|(name, args)| schema(name, args))
}

/// How long the Porter may take for the answer. At the start, it looks at everything in the
/// store, and old records are deleted all at once. Unscreened, these take as long as they take.
fn answers_within(body: &[u8]) -> Option<Duration> {
    match parts(body)? {
        ("ready" | "purge_expired", _) => None,
        ("drain", millis) => {
            let millis = serde_json::from_slice(millis).ok()?;
            Some(DEADLINE + Duration::from_millis(millis))
        }
        _ => Some(DEADLINE),
    }
}

/// The Porter repeats the same structural check before its semantic checks.
pub(crate) fn schema(name: &str, args: &[u8]) -> bool {
    if !bounded(args) {
        return false;
    }
    match name {
        "ready" | "open" | "edition" => args == b"null",
        "show" => args.len() <= 8192 && canonical::<String>(args),
        "near" => check::<u32>(args, |n| *n < iams_core::breached::PREFIXES),
        "unused" => check::<UnusedAccounts>(args, |a| {
            a.switched_off.0.len() <= crate::notices::MOST_LINES
                && a.warned.0.len() <= crate::notices::MOST_LINES
        }),
        "deliver" => check(args, destination),
        "swap_counts" => check::<(Vec<Sent>, usize)>(args, |(items, most)| {
            items.len() <= 4096 && *most <= crate::instances::MOST_MAILS
        }),
        "drain" => check::<u64>(args, |n| *n <= 60000),
        "create_client" | "update_client" => check(args, client_destinations),
        "create_pending" | "update_pending" => check::<(PendingAuthorization,)>(args, |(p,)| {
            validate::redirect_uri(&p.redirect_uri).is_ok()
        }),
        "put_code" => check::<(AuthCode,)>(args, |(code,)| {
            validate::redirect_uri(&code.redirect_uri).is_ok()
        }),
        "list_records" | "keep_audit_end" | "audit_ends" | "tell_keepers" | "told_keepers"
        | "show_keeper" | "keepers" => false,
        _ => errands::store_schema(name, args),
    }
}

fn reject() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn header(
    reader: &mut impl Read,
    first: u8,
    expected: u64,
    max: usize,
) -> io::Result<([u8; 12], usize)> {
    let mut h = [0; 12];
    h[0] = first;
    reader.read_exact(&mut h[1..4])?;
    let size = u32::from_le_bytes(h[..4].try_into().map_err(|_| reject())?) as usize;
    if !(HEAD..=max).contains(&size) {
        return Err(reject());
    }
    reader.read_exact(&mut h[4..])?;
    if h[4..] != expected.to_le_bytes() {
        return Err(reject());
    }
    Ok((h, size - HEAD))
}

/// Who has ended while the other side was still waiting for something. That can happen to
/// anybody, and has nothing to do with what they said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Gone {
    Front,
    Porter,
}

/// Says who it was, if one of the two has hung up.
fn unless_gone(done: io::Result<()>, who: Gone) -> io::Result<Option<Gone>> {
    use io::ErrorKind::{BrokenPipe, ConnectionReset, UnexpectedEof};
    match done {
        Ok(()) => Ok(None),
        Err(e) if [BrokenPipe, ConnectionReset, UnexpectedEof].contains(&e.kind()) => Ok(Some(who)),
        Err(e) => Err(e),
    }
}

/// One question and its answer. Nothing if both are there for the next one.
fn exchange(
    front: &mut (impl Read + Write),
    porter: &mut (impl Read + Write),
    first: u8,
    number: u64,
    asked: impl FnOnce(Option<Duration>) -> io::Result<()>,
    answered: impl FnOnce() -> io::Result<()>,
) -> io::Result<Option<Gone>> {
    let (h, len) = header(front, first, number, LONGEST_QUESTION)?;
    let mut body = Zeroizing::new(vec![0; len]);
    front.read_exact(&mut body)?;
    if !valid(&body) {
        return Err(reject());
    }
    asked(answers_within(&body))?;
    let mut first = [0];
    let mut ask = || {
        porter.write_all(&h)?;
        porter.write_all(&body)?;
        porter.read_exact(&mut first)
    };
    if let Some(gone) = unless_gone(ask(), Gone::Porter)? {
        return Ok(Some(gone));
    }
    answered()?;
    let (h, len) = header(porter, first[0], number, errands::LONGEST_ANSWER)?;
    if let Some(gone) = unless_gone(front.write_all(&h), Gone::Front)? {
        return Ok(Some(gone));
    }
    let mut block = Zeroizing::new([0u8; 8192]);
    let mut left = len;
    while left > 0 {
        let size = left.min(block.len());
        let read = porter.read_exact(&mut block[..size]);
        if let Some(gone) = unless_gone(read, Gone::Porter)? {
            return Ok(Some(gone));
        }
        // A server that ends doesn't wait for every answer.
        if let Some(gone) = unless_gone(front.write_all(&block[..size]), Gone::Front)? {
            return Ok(Some(gone));
        }
        left -= size;
    }
    Ok(None)
}

// A separate, write-only diagnostic path. Never forward stderr to a log.
// The receiver accepts exactly one bounded code and correlation number.
fn report(line: &UnixDatagram, code: u8, number: u64) {
    let mut msg = [0; 9];
    msg[0] = code;
    msg[1..].copy_from_slice(&number.to_le_bytes());
    let _ = line.send(&msg);
}

/// It isn't the scanner that something is wrong with.
pub(crate) const PORTER_GONE: &str = "the porter has ended";

pub(crate) fn stopped(line: &UnixDatagram) -> Option<(&'static str, u64)> {
    let mut msg = [0; 10];
    if line.recv(&mut msg).ok()? != 9 {
        return None;
    }
    let code = match msg[0] {
        1 => "invalid",
        2 => "transport",
        3 => "deadline",
        4 => PORTER_GONE,
        _ => return None,
    };
    Some((code, u64::from_le_bytes(msg[1..9].try_into().ok()?)))
}

/// For the question, from its first byte on, then for the first byte of the answer, and then
/// for the rest of it.
const DEADLINE: Duration = Duration::from_secs(30);

/// What the exchange that is under way has come to.
enum Step {
    /// The next part has to be over by then, if there is a limit.
    Next(u64, Option<Duration>),
    Over,
}

/// Keep an eye on each exchange, even if the other side sends one byte after the other.
/// `late` hears of the first one that takes too long.
fn watch(steps: &std::sync::mpsc::Receiver<Step>, late: impl FnOnce(u64)) {
    use std::sync::mpsc::RecvTimeoutError::Timeout;
    let mut step = Step::Over;
    loop {
        let next = match step {
            Step::Next(number, Some(within)) => match steps.recv_timeout(within) {
                Err(Timeout) => return late(number),
                next => next.ok(),
            },
            Step::Next(_, None) | Step::Over => steps.recv().ok(),
        };
        let Some(next) = next else { return };
        step = next;
    }
}

/// Connected Unix sockets only. No configuration is loaded.
pub fn run(supervised: bool) -> io::Result<()> {
    let mut front = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    let mut porter = UnixStream::from(io::stdout().as_fd().try_clone_to_owned()?);
    let status = Arc::new(UnixDatagram::from(
        io::stderr().as_fd().try_clone_to_owned()?,
    ));
    // Service managers signal the entire group. Like the keeper and Porter,
    // finish in-flight requests until the server closes its channel.
    crate::keeper::ignore_signals().map_err(|_| reject())?;
    let _ = rustix::thread::set_name(c"iams-scanner");
    let limits = confine::confine(&confine::Needs::of_keeper()).map_err(|_| reject())?;
    if !limits.gaps().is_empty() {
        return Err(reject());
    }
    let (timer, steps) = std::sync::mpsc::sync_channel(0);
    let late = status.clone();
    std::thread::Builder::new().spawn(move || {
        watch(&steps, |number| {
            report(&late, 3, number);
            std::process::exit(1)
        });
    })?;
    let step = |step| timer.send(step).map_err(|_| reject());
    if supervised {
        // A single byte, distinct from the nine-byte failure report. No
        // scanning until confinement and the deadline thread are ready.
        if status.send(&[1])? != 1 {
            return Err(reject());
        }
    }
    for number in 0..u64::MAX {
        {
            // The Porter might exit while the front still holds its
            // socket. Never wait forever or reconnect on EOF.
            use rustix::event::{PollFd, PollFlags, poll};
            let mut fds = [
                PollFd::new(&front, PollFlags::IN),
                PollFd::new(&porter, PollFlags::IN),
            ];
            rustix::io::retry_on_intr(|| poll(&mut fds, None))?;
            let back = fds[1].revents();
            if back.intersects(PollFlags::HUP | PollFlags::ERR) {
                // Both end at the same time when IAMS does.
                // A supervisor sees for itself what has become of its Porter.
                let front = fds[0].revents();
                if !supervised && !front.intersects(PollFlags::HUP | PollFlags::ERR) {
                    report(&status, 4, number);
                }
                return Ok(());
            }
            if !back.is_empty() {
                report(&status, 1, number);
                return Err(reject());
            }
        }
        let mut first = [0];
        if rustix::io::retry_on_intr(|| rustix::io::read(&front, &mut first[..]))? == 0 {
            return Ok(());
        }
        step(Step::Next(number, Some(DEADLINE)))?;
        let asked = |within| step(Step::Next(number, within));
        let answered = || step(Step::Next(number, Some(DEADLINE)));
        let done = exchange(&mut front, &mut porter, first[0], number, asked, answered);
        match done {
            Ok(None) => {}
            Ok(Some(Gone::Front)) => return Ok(()),
            Ok(Some(Gone::Porter)) if supervised => {
                report(&status, 2, number);
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            Ok(Some(Gone::Porter)) => {
                report(&status, 4, number);
                return Ok(());
            }
            Err(e) => {
                report(
                    &status,
                    if e.kind() == io::ErrorKind::InvalidData {
                        1
                    } else {
                        2
                    },
                    number,
                );
                // Impossible length triggers the existing Porter alarm, never dispatch.
                let _ = porter.write_all(&[0; 4]);
                return Err(e);
            }
        }
        step(Step::Over)?;
    }
    Err(reject())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    #[test]
    fn exact_schema() {
        for body in [
            b"\x04pingnull".as_slice(),
            b"\x05readynull",
            b"\x0dpurge_expired[1]",
        ] {
            assert!(valid(body));
        }
        for bad in [
            b"\x04ping[]".as_slice(),
            b"\x04pingnull ",
            b"\x04near-1",
            b"\x04near0.1",
            b"\x05drain60001",
            b"\x07keepersnull",
            b"\x04open{}",
            b"\x05ready",
            b"\xff",
        ] {
            assert!(!valid(bad));
        }
        assert!(!canonical::<std::collections::BTreeMap<String, u8>>(
            br#"{"x":1,"x":2}"#
        ));
        assert!(!bounded(&[b'['; 25]));
    }
    #[test]
    fn every_other_dispatch_and_nested_limits() {
        use iams_core::{TenantId, UserId};
        use iams_oidc::alert::AlertKind;
        let user = UserId::generate();
        let mut alert = Alert {
            to: "user@example.test".into(),
            tenant: TenantId::generate(),
            user,
            username: "user".into(),
            organisation: "example".into(),
            kind: AlertKind::NewSignIn,
            at: 1,
            ip: None,
            from_known_network: false,
            user_agent: None,
            link: format!("https://id.example{ALERT_PATH}?t=v1.abc"),
        };
        for name in ["ready", "open", "edition"] {
            assert!(schema(name, b"null"));
            assert!(!schema(name, b"[null]"));
        }
        assert!(schema("show", br#""opaque""#));
        assert!(schema("near", b"0"));
        assert!(!schema(
            "near",
            iams_core::breached::PREFIXES.to_string().as_bytes()
        ));
        assert!(schema("drain", b"60000"));
        assert!(schema("swap_counts", b"[[],500]"));
        assert!(!schema("swap_counts", b"[[],501]"));
        let mut report = UnusedAccounts::default();
        assert!(schema("unused", &serde_json::to_vec(&report).unwrap()));
        report.switched_off.0 = vec![user; crate::notices::MOST_LINES + 1];
        assert!(!schema("unused", &serde_json::to_vec(&report).unwrap()));
        let valid = serde_json::to_string(&alert).unwrap();
        assert!(schema("deliver", valid.as_bytes()));
        for bad in [
            valid.replacen('{', r#"{"to":"other@example.test","#, 1),
            valid.replacen('{', r#"{"version":2,"#, 1),
            valid.replace(r#""ip":null,"#, ""),
            valid.replace("https://id.example", "http://id.example"),
            valid.replace("?t=", "?redirect="),
        ] {
            assert!(!schema("deliver", bad.as_bytes()));
        }
        alert.to = "bad@example.test\n".into();
        assert!(!schema("deliver", &serde_json::to_vec(&alert).unwrap()));
        assert!(!bounded(&vec![b','; 32769]));
        let long = |n| format!("\"{}\"", "x".repeat(n));
        assert!(bounded(long(LONGEST_STRING - 1).as_bytes()));
        assert!(!bounded(long(LONGEST_STRING).as_bytes()));
    }

    #[test]
    fn diagnostics_have_no_free_text() {
        let (send, receiver) = UnixDatagram::pair().unwrap();
        let codes = [
            (1, "invalid"),
            (2, "transport"),
            (3, "deadline"),
            (4, PORTER_GONE),
        ];
        for (code, reason) in codes {
            report(&send, code, 123);
            assert_eq!(stopped(&receiver), Some((reason, 123)));
        }
        for msg in [b"payload".as_slice(), &[9; 9], &[1; 10]] {
            send.send(msg).unwrap();
            assert!(stopped(&receiver).is_none());
        }
    }

    #[test]
    fn the_start_may_take_as_long_as_it_takes() {
        let ask = |name: &str, json: &str| {
            let len = [u8::try_from(name.len()).unwrap()];
            let body = [&len, name.as_bytes(), json.as_bytes()].concat();
            assert!(valid(&body), "{name}");
            answers_within(&body)
        };
        assert_eq!(ask("ready", "null"), None);
        assert_eq!(ask("purge_expired", "[1]"), None);
        assert_eq!(ask("ping", "null"), Some(DEADLINE));
        // The server decides how long it waits for mail before it ends.
        assert_eq!(ask("drain", "60000"), Some(DEADLINE * 3));
    }

    #[test]
    fn only_an_exchange_that_is_over_in_time_goes_unnoticed() {
        use std::sync::mpsc::sync_channel;
        let (short, long) = (Duration::from_millis(100), Duration::from_secs(60));
        let run = |steps: Vec<(Step, Duration)>| {
            let (send, receive) = sync_channel(0);
            let mut late = None;
            std::thread::scope(|all| {
                all.spawn(move || {
                    for (step, then) in steps {
                        if send.send(step).is_err() {
                            return;
                        }
                        std::thread::sleep(then);
                    }
                });
                watch(&receive, |number| late = Some(number));
                drop(receive);
            });
            late
        };
        let now = Duration::ZERO;
        // No question for a long time, one that is over soon, and one without a limit.
        let fine = vec![
            (Step::Over, 2 * short),
            (Step::Next(1, Some(long)), now),
            (Step::Next(1, None), 2 * short),
            (Step::Next(1, Some(long)), now),
            (Step::Over, 2 * short),
        ];
        assert_eq!(run(fine), None);
        for before in [vec![], vec![(Step::Next(7, None), now)]] {
            let mut steps = before;
            steps.push((Step::Next(7, Some(short)), 5 * short));
            assert_eq!(run(steps), Some(7));
        }
    }

    /// Reads what it has, and can't be written to.
    struct HungUp(io::Cursor<Vec<u8>>);
    impl Read for HungUp {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }
    impl Write for HungUp {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn whoever_ends_in_the_middle_has_said_nothing_wrong() {
        let question = errands::frame(0, &[b"\x04pingnull"]).unwrap();
        let answer = errands::frame(0, &[b"{\"Ok\":null}"]).unwrap();
        let run = |porter: &mut dyn ReadWrite, front_is_there: bool| {
            let rest = io::Cursor::new(question[1..].to_vec());
            let (mut there, mut gone) = (Both(rest.clone(), Vec::new()), HungUp(rest));
            let front: &mut dyn ReadWrite = match front_is_there {
                true => &mut there,
                false => &mut gone,
            };
            exchange(
                &mut &mut *front,
                &mut &mut *porter,
                question[0],
                0,
                |_| Ok(()),
                || Ok(()),
            )
        };
        let porter = |answer: &[u8]| Both(io::Cursor::new(answer.to_vec()), Vec::new());
        assert_eq!(run(&mut porter(&answer), true).unwrap(), None);
        let done = run(&mut porter(&answer), false);
        assert_eq!(done.unwrap(), Some(Gone::Front));
        for some in [0, answer.len() - 1] {
            let done = run(&mut porter(&answer[..some]), true);
            assert_eq!(done.unwrap(), Some(Gone::Porter));
        }
        let done = run(&mut HungUp(io::Cursor::new(answer.to_vec())), true);
        assert_eq!(done.unwrap(), Some(Gone::Porter));
        // An answer to another question is not nothing, though.
        let other = errands::frame(1, &[b"null"]).unwrap();
        assert!(run(&mut porter(&other), true).is_err());
    }

    /// One side of a connection: what comes from there, and what has been sent.
    struct Both(io::Cursor<Vec<u8>>, Vec<u8>);
    impl Read for Both {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }
    impl Write for Both {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.1.write(bytes)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    trait ReadWrite: Read + Write {}
    impl<T: Read + Write> ReadWrite for T {}

    #[test]
    fn no_forward_on_invalid_input() {
        for bytes in [
            vec![255; 4],
            vec![20, 0, 0, 0],
            errands::frame(1, &[b"\x04pingnull"]).unwrap().to_vec(),
            errands::frame(0, &[b"\x04ping[]"]).unwrap().to_vec(),
        ] {
            let mut out = io::Cursor::new(Vec::new());
            assert!(
                exchange(
                    &mut io::Cursor::new(bytes[1..].to_vec()),
                    &mut out,
                    bytes[0],
                    0,
                    |_| panic!("asked the Porter"),
                    || Ok(())
                )
                .is_err()
            );
            assert!(out.into_inner().is_empty());
        }
    }
}
