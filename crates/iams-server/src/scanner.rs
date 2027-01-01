//! A fail-stop filter for the v1 local errand encoding.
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
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use iams_fault::{Condvar, Mutex};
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

/// What is asked for, and with what, whichever machine has asked.
fn parts(body: &[u8]) -> Option<(&str, &[u8])> {
    let (_, body) = crate::link::who_asks(body);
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
        | "show_keeper" | "keepers" | "give_order" | "orders" => false,
        _ => errands::store_schema(name, args),
    }
}

fn reject() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

/// Why it ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// The server has hung up, maybe while it was still waiting for something. That can happen
    /// to anybody, and has nothing to do with what they said.
    Front,
    /// The Porter has.
    Porter,
    /// The message with this number is not for the other side.
    Invalid(u64),
    /// It could not be passed on.
    Transport(u64),
    /// It took too long.
    Late(u64),
}

/// Whether somebody has hung up.
fn is_gone(e: &io::Error) -> bool {
    use io::ErrorKind::{BrokenPipe, ConnectionReset, UnexpectedEof};
    [BrokenPipe, ConnectionReset, UnexpectedEof].contains(&e.kind())
}

fn failed(e: &io::Error, number: u64) -> End {
    match e.kind() {
        io::ErrorKind::InvalidData => End::Invalid(number),
        _ => End::Transport(number),
    }
}

/// What comes before every message: how long the rest is, and its number.
const BEFORE: usize = 4 + HEAD;

/// The beginning of the next message, unless the other side has hung up. `begun` is told of its
/// first byte.
fn beginning(
    from: &mut impl Read,
    longest: usize,
    begun: impl FnOnce(),
) -> io::Result<Option<([u8; BEFORE], u64, usize)>> {
    let mut head = [0; BEFORE];
    // Nearly always, all of it is there.
    let there = loop {
        match from.read(&mut head) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if is_gone(&e) => return Ok(None),
            there => break there?,
        }
    };
    if there == 0 {
        return Ok(None);
    }
    begun();
    if there < 4 {
        from.read_exact(&mut head[there..4])?;
    }
    let len = u32::from_le_bytes(head[..4].try_into().map_err(|_| reject())?) as usize;
    if !(HEAD..=longest).contains(&len) {
        return Err(reject());
    }
    from.read_exact(&mut head[there.max(4)..])?;
    let number = u64::from_le_bytes(head[4..].try_into().map_err(|_| reject())?);
    Ok(Some((head, number, len - HEAD)))
}

/// What is going on between the two.
#[derive(Debug, Default)]
struct Now {
    /// Questions without an answer, and when it has to be there, if there is a limit.
    open: BTreeMap<u64, Option<Instant>>,
    /// The number of the next question.
    next: u64,
    /// By when the question that has begun to come has to be here.
    question: Option<Instant>,
    /// Which answer is on its way through, since when, and by when it has to be over.
    answer: Option<(u64, Instant, Instant)>,
    /// When [`UnderWay::late`] looks again.
    looks_at: Option<Instant>,
}

impl Now {
    /// The first question without an answer, or else the next one.
    fn oldest(&self) -> u64 {
        let first = self.open.first_key_value().map(|(number, _)| *number);
        self.answer.map(|a| a.0).or(first).unwrap_or(self.next)
    }

    /// What has to be over first, and when.
    fn due(&self) -> Option<(Instant, u64)> {
        let question = self.question.map(|due| (due, self.next));
        // The others can't get through meanwhile.
        let answers = match self.answer {
            Some((number, _, due)) => Some((due, number)),
            None => {
                let all = self.open.iter();
                all.filter_map(|(number, due)| Some(((*due)?, *number)))
                    .min()
            }
        };
        question.into_iter().chain(answers).min()
    }
}

/// Questions pass one after the other, and answers do. Whoever waits for a slow one holds up
/// nobody else.
#[derive(Debug)]
struct UnderWay {
    now: Mutex<Now>,
    /// At most so many at the same time.
    at_once: usize,
    /// For each part (see [`DEADLINE`]).
    within: Duration,
    has_room: Condvar,
    is_sooner: Condvar,
}

impl UnderWay {
    fn new(at_once: usize, within: Duration) -> Self {
        Self {
            now: Mutex::default(),
            at_once,
            within,
            has_room: Condvar::new(),
            is_sooner: Condvar::new(),
        }
    }

    /// Waits for a place, and says which number the next question has.
    fn next(&self) -> u64 {
        let mut now = self.now.lock();
        while now.open.len() + usize::from(now.answer.is_some()) >= self.at_once {
            self.has_room.wait(&mut now);
        }
        now.next
    }

    /// Have [`Self::late`] look in time.
    fn watch(&self, now: &Now) {
        if let Some((due, _)) = now.due()
            && now.looks_at.is_none_or(|at| due < at)
        {
            self.is_sooner.notify_one();
        }
    }

    /// The first byte of a question is there.
    fn is_coming(&self) {
        let mut now = self.now.lock();
        now.question = Some(Instant::now() + self.within);
        self.watch(&now);
    }

    /// All of it is, and it is about to be passed on.
    fn is_open(&self, number: u64, within: Option<Duration>) {
        let mut now = self.now.lock();
        now.question = None;
        now.next = number + 1;
        let due = within.map(|within| Instant::now() + within);
        now.open.insert(number, due);
        self.watch(&now);
    }

    /// The first byte of an answer is there.
    fn is_answered(&self) {
        let mut now = self.now.lock();
        let since = Instant::now();
        now.answer = Some((now.oldest(), since, since + self.within));
        self.watch(&now);
    }

    /// Whether anybody has asked for it.
    fn is_for(&self, number: u64) -> bool {
        let mut now = self.now.lock();
        if let Some(answer) = &mut now.answer {
            answer.0 = number;
        }
        now.open.remove(&number).is_some()
    }

    /// All of it has been passed on. The others were waiting for that as well.
    fn is_over(&self) {
        let mut now = self.now.lock();
        if let Some((_, since, _)) = now.answer.take() {
            let took = since.elapsed();
            now.open.values_mut().flatten().for_each(|due| *due += took);
        }
        self.has_room.notify_one();
    }

    /// Waits until something takes too long, even if one byte comes after the other.
    fn late(&self) -> End {
        let mut now = self.now.lock();
        loop {
            let due = now.due();
            now.looks_at = due.map(|(due, _)| due);
            match due {
                Some((due, number)) if due <= Instant::now() => return End::Late(number),
                Some((due, _)) => {
                    self.is_sooner.wait_until(&mut now, due);
                }
                None => self.is_sooner.wait(&mut now),
            }
        }
    }
}

/// Pass on one question after the other, if it is one.
fn questions(mut front: impl Read, mut porter: impl Write, under_way: &UnderWay) -> End {
    loop {
        let number = under_way.next();
        let begun = beginning(&mut front, LONGEST_QUESTION, || under_way.is_coming());
        let (head, its, len) = match begun {
            Ok(None) => return End::Front,
            Ok(Some(begun)) => begun,
            Err(e) => return failed(&e, number),
        };
        if its != number || number == u64::MAX {
            return End::Invalid(number);
        }
        let mut question = Zeroizing::new(vec![0; BEFORE + len]);
        question[..BEFORE].copy_from_slice(&head);
        if let Err(e) = front.read_exact(&mut question[BEFORE..]) {
            return failed(&e, number);
        }
        let body = &question[BEFORE..];
        if !valid(body) {
            return End::Invalid(number);
        }
        under_way.is_open(number, answers_within(body));
        match porter.write_all(&question) {
            Ok(()) => {}
            Err(e) if is_gone(&e) => return End::Porter,
            Err(e) => return failed(&e, number),
        }
    }
}

/// So much of an answer at a time.
const BLOCK: usize = 64 * 1024;

/// Pass on one answer after the other, if anybody has asked for it.
fn answers(mut porter: impl Read, mut front: impl Write, under_way: &UnderWay) -> End {
    loop {
        let begun = beginning(&mut porter, errands::LONGEST_ANSWER, || {
            under_way.is_answered();
        });
        let (head, number, mut left) = match begun {
            Ok(None) => return End::Porter,
            Ok(Some(begun)) => begun,
            Err(e) if is_gone(&e) => return End::Porter,
            Err(e) => return failed(&e, under_way.now.lock().oldest()),
        };
        let asked = under_way.now.lock().oldest();
        if !under_way.is_for(number) {
            return End::Invalid(asked);
        }
        let mut block = Zeroizing::new(vec![0; BLOCK.min(BEFORE + left)]);
        block[..BEFORE].copy_from_slice(&head);
        let mut begins = BEFORE;
        loop {
            let size = (block.len() - begins).min(left);
            let block = &mut block[..begins + size];
            match porter.read_exact(&mut block[begins..]) {
                Ok(()) => {}
                Err(e) if is_gone(&e) => return End::Porter,
                Err(e) => return failed(&e, number),
            }
            // A server that ends doesn't wait for every answer.
            match front.write_all(block) {
                Ok(()) => {}
                Err(e) if is_gone(&e) => return End::Front,
                Err(e) => return failed(&e, number),
            }
            left -= size;
            begins = 0;
            if left == 0 {
                break;
            }
        }
        under_way.is_over();
    }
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

/// For a question, from its first byte on, then for the first byte of the answer, and then for
/// the rest of it.
const DEADLINE: Duration = Duration::from_secs(30);

/// Connected Unix sockets only. No configuration is loaded.
pub fn run(supervised: bool) -> io::Result<()> {
    let front = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    let porter = UnixStream::from(io::stdout().as_fd().try_clone_to_owned()?);
    let status = UnixDatagram::from(io::stderr().as_fd().try_clone_to_owned()?);
    // Service managers signal the entire group. Like the keeper and Porter,
    // finish in-flight requests until the server closes its channel.
    crate::keeper::ignore_signals().map_err(|_| reject())?;
    let _ = rustix::thread::set_name(c"iams-scanner");
    let limits = confine::confine(&confine::Needs::of_keeper()).map_err(|_| reject())?;
    if !limits.gaps().is_empty() {
        return Err(reject());
    }
    // A supervised Porter takes one question after the other. The usual one takes so many.
    let at_once = if supervised { 1 } else { errands::AT_ONCE };
    let under_way = Arc::new(UnderWay::new(at_once, DEADLINE));
    let (ends, end) = std::sync::mpsc::sync_channel(3);
    let begin = |part: Box<dyn FnOnce(&UnderWay) -> End + Send>| {
        let (ends, under_way) = (ends.clone(), under_way.clone());
        std::thread::Builder::new().spawn(move || {
            // Only the first one counts.
            let _ = ends.try_send(part(&under_way));
        })
    };
    begin(Box::new(UnderWay::late))?;
    if supervised {
        // A single byte, distinct from the nine-byte failure report. No
        // scanning until confinement and the deadline thread are ready.
        if status.send(&[1])? != 1 {
            return Err(reject());
        }
    }
    let (from_porter, to_front) = (porter.try_clone()?, front.try_clone()?);
    begin(Box::new(move |all| answers(from_porter, to_front, all)))?;
    let (from_front, to_porter) = (front.try_clone()?, porter.try_clone()?);
    begin(Box::new(move |all| questions(from_front, to_porter, all)))?;
    let end = end.recv().map_err(|_| reject())?;
    let (is_idle, oldest) = {
        let now = under_way.now.lock();
        (now.open.is_empty() && now.answer.is_none(), now.oldest())
    };
    match end {
        End::Front => return Ok(()),
        // A supervisor sees for itself what has become of its Porter.
        End::Porter if supervised && is_idle => return Ok(()),
        End::Porter if supervised => {
            report(&status, 2, oldest);
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        End::Porter => {
            // Both end at the same time when IAMS does.
            use rustix::event::{PollFd, PollFlags, Timespec, poll};
            let mut front = [PollFd::new(&front, PollFlags::IN)];
            poll(&mut front, Some(&Timespec::default()))?;
            let gone = PollFlags::HUP | PollFlags::ERR;
            if !(is_idle && front[0].revents().intersects(gone)) {
                report(&status, 4, oldest);
            }
            return Ok(());
        }
        End::Late(number) => report(&status, 3, number),
        End::Invalid(number) | End::Transport(number) => {
            let code = if end == End::Invalid(number) { 1 } else { 2 };
            report(&status, code, number);
            // Impossible length triggers the existing Porter alarm, never dispatch.
            use rustix::net::{SendFlags, send};
            let _ = send(&porter, &[0; 4], SendFlags::DONTWAIT | SendFlags::NOSIGNAL);
        }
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
            // From a machine in front of this one.
            b"\x80\x05readynull",
            b"\x87\x05readynull",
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
            b"\x80\x80\x05readynull",
            b"\x80\x04ping[]",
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

    /// Everything that an account can have, as often and as long as it can be.
    #[test]
    fn the_largest_account_gets_through() {
        use iams_core::{RoleId, TenantId, model};
        let text = |n| "x".repeat(n);
        let mut user = model::User::new(TenantId::generate(), text(128), 1);
        user.password_hash = Some(text(1024));
        let of_browser = model::KnownDevice {
            fingerprint: text(128),
            last_seen: u64::MAX,
            since: u64::MAX,
            signature: text(256),
        };
        let browsers = vec![of_browser; model::MAX_KNOWN_DEVICES];
        user.known_devices = browsers.clone();
        user.confirmed_keys = browsers.clone();
        user.known_networks = browsers;
        // An ID may have 1023 bytes, and the longest keys are those of RSA.
        let passkey = model::Passkey {
            credential_id: text(1364),
            public_key: text(1024),
            name: text(256),
            sign_count: u32::MAX,
            synced: true,
            transports: vec![text(32); 8],
            created_at: u64::MAX,
            last_used_at: Some(u64::MAX),
            counts_from: u64::MAX,
        };
        user.mfa.passkeys = vec![passkey; model::MAX_PASSKEYS];
        user.mfa.recovery_hashes = vec![text(128); 32];
        let ended = model::EndedSession {
            id: text(64),
            at: u64::MAX,
            until: u64::MAX,
        };
        user.ended_sessions = vec![ended; model::MAX_ENDED_SESSIONS];
        // More than fit into one request to the admin API.
        let most = crate::app::BODY_LIMIT / 38;
        user.roles = (0..most).map(|_| RoleId::generate()).collect();
        user.role_ends = user.roles.iter().map(|&id| (id, u64::MAX)).collect();
        let user = serde_json::to_vec(&(user,)).unwrap();
        assert!(schema("update_user", &user));
        assert!(user.len() < errands::LONGEST_QUESTION / 2);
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
    fn only_what_is_over_in_time_goes_unnoticed() {
        let (short, long) = (Duration::from_millis(150), Duration::from_secs(60));
        // Some time for a slow machine, and then what is late, if anything is.
        let late = |what: &(dyn Fn(&UnderWay) + Sync)| {
            let under_way = Arc::new(UnderWay::new(9, short));
            let (send, late) = std::sync::mpsc::channel();
            let all = under_way.clone();
            std::thread::spawn(move || send.send(all.late()));
            what(&under_way);
            late.recv_timeout(4 * short).ok()
        };
        let pause = || std::thread::sleep(short / 3);
        // One that takes long, but may, and one that comes in time. Then nothing for a while.
        let fine = |all: &UnderWay| {
            all.is_coming();
            all.is_open(0, None);
            all.is_coming();
            pause();
            all.is_open(1, Some(short));
            pause();
            all.is_answered();
            assert!(all.is_for(1));
            pause();
            all.is_over();
        };
        assert_eq!(late(&fine), None);
        // The question doesn't end, there is no answer, or that doesn't end.
        assert_eq!(late(&|all| all.is_coming()), Some(End::Late(0)));
        let asked = |all: &UnderWay| {
            fine(all);
            all.is_open(2, Some(long));
            all.is_open(3, Some(short));
        };
        assert_eq!(late(&asked), Some(End::Late(3)));
        let answered = |all: &UnderWay| {
            all.is_open(0, Some(long));
            all.is_open(1, Some(long));
            all.is_answered();
            assert!(all.is_for(1));
        };
        assert_eq!(late(&answered), Some(End::Late(1)));
    }

    /// A long one is on its way to a slow reader. That says nothing about the Porter.
    #[test]
    fn the_time_that_another_answer_takes_does_not_count() {
        let all = UnderWay::new(9, Duration::from_secs(60));
        all.is_open(0, Some(Duration::from_secs(9)));
        all.is_open(1, Some(Duration::from_secs(30)));
        all.is_open(2, None);
        let before = all.now.lock().due().unwrap();
        assert_eq!(before.1, 0);
        all.is_answered();
        assert!(all.is_for(1));
        // Only this one counts now.
        assert_eq!(all.now.lock().due().unwrap().1, 1);
        let took = Duration::from_millis(50);
        std::thread::sleep(took);
        all.is_over();
        let after = all.now.lock().due().unwrap();
        assert!(after.1 == 0 && after.0 >= before.0 + took);
        assert_eq!(all.now.lock().open[&2], None);
    }

    /// What the front hears if the Porter says this after so many questions, and how it ends.
    fn answered(asked: u64, said: &[u8]) -> (Vec<u8>, End, UnderWay) {
        let under_way = UnderWay::new(9, DEADLINE);
        (0..asked).for_each(|number| under_way.is_open(number, None));
        let mut heard = Vec::new();
        let end = answers(io::Cursor::new(said), &mut heard, &under_way);
        (heard, end, under_way)
    }

    /// What the Porter hears if the front says this, and how it ends.
    fn asked(said: &[u8]) -> (Vec<u8>, End, UnderWay) {
        let under_way = UnderWay::new(9, DEADLINE);
        let mut heard = Vec::new();
        let end = questions(io::Cursor::new(said), &mut heard, &under_way);
        (heard, end, under_way)
    }

    fn message(number: u64, body: &[u8]) -> Vec<u8> {
        errands::frame(number, &[body]).unwrap().to_vec()
    }

    #[test]
    fn whoever_ends_in_the_middle_has_said_nothing_wrong() {
        let question = message(0, b"\x04pingnull");
        let answer = message(0, b"{\"Ok\":null}");
        let (heard, end, all) = asked(&question);
        assert_eq!((heard, end), (question.clone(), End::Front));
        assert_eq!(all.now.lock().oldest(), 0);
        let (heard, end, all) = answered(1, &answer);
        assert_eq!((heard, end), (answer.clone(), End::Porter));
        assert_eq!(all.now.lock().oldest(), 1);
        for some in 0..answer.len() {
            assert_eq!(answered(1, &answer[..some]).1, End::Porter);
        }
        // They can't be written to any more.
        let all = UnderWay::new(9, DEADLINE);
        let end = questions(io::Cursor::new(&question), HungUp, &all);
        assert_eq!(end, End::Porter);
        let end = answers(io::Cursor::new(&answer), HungUp, &all);
        assert_eq!(end, End::Front);
    }

    #[test]
    fn answers_come_in_any_order_but_once_and_only_if_asked_for() {
        let of = |number| message(number, b"{\"Ok\":null}");
        let (heard, end, _) = answered(3, &[of(2), of(0), of(1)].concat());
        assert_eq!((heard, end), ([of(2), of(0), of(1)].concat(), End::Porter));
        for (asked, second, first_open) in [(3, 2, 0), (3, 3, 0), (3, 7, 0), (1, 1, 1), (1, 2, 1)] {
            let first = asked - 1;
            let (heard, end, _) = answered(asked, &[of(first), of(second)].concat());
            assert_eq!((heard, end), (of(first), End::Invalid(first_open)));
        }
        let mut impossible = vec![7, 0, 0, 0];
        assert_eq!(answered(1, &impossible).1, End::Invalid(0));
        let too_long = errands::LONGEST_ANSWER as u32 + 1;
        impossible = too_long.to_le_bytes().to_vec();
        assert_eq!(answered(1, &impossible).1, End::Invalid(0));
    }

    /// It gets here in several pieces.
    #[test]
    fn long_answers_stay_what_they_are() {
        for len in [
            0,
            1,
            BLOCK - BEFORE - 1,
            BLOCK - BEFORE,
            BLOCK - BEFORE + 1,
            3 * BLOCK,
        ] {
            let body: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let both = [message(1, &body), message(0, b"null")].concat();
            let (heard, end, _) = answered(2, &both);
            assert!(heard == both && end == End::Porter, "{len}");
        }
    }

    /// Everything that is written to it is refused.
    struct HungUp;
    impl Write for HungUp {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn no_forward_on_invalid_input() {
        let first = message(0, b"\x04pingnull");
        for (bad, transport) in [
            (vec![255; 4], false),
            (vec![20, 0, 0, 0], true),
            (message(0, b"\x04pingnull"), false),
            (message(2, b"\x04pingnull"), false),
            (message(1, b"\x04ping[]"), false),
            (message(1, b"\x04pingnull")[..15].to_vec(), true),
        ] {
            let (heard, end, _) = asked(&[first.clone(), bad].concat());
            assert_eq!(heard, first);
            let expected = if transport {
                End::Transport(1)
            } else {
                End::Invalid(1)
            };
            assert_eq!(end, expected);
        }
    }
}
