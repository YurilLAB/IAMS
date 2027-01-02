//! The key keeper: a second process that holds what an intruder wants most.
//! There is a picture of all three in [`crate::porter`].
//!
//! The server never sees a private key. It asks questions over a pair of
//! connected sockets that nobody else can reach. The keeper has no network and
//! can't open files, and it doesn't take the server's word for anything,
//! because one day an intruder may be asking:
//!
//! * the [`iams_oidc::authority`] in it checks passwords, codes and passkeys
//!   itself, and issues tokens only to those who passed;
//! * it adds to the audit log, with the time it is, and changes nothing there.
//!   What the authority records itself, nobody else can;
//! * a question that the server never asks is an alarm, and so is a server
//!   that ends without saying so;
//! * what the security contacts should hear of, and the codes in e-mails, are
//!   for the porter only;
//! * what it has to say itself goes to the system's log, which the server can
//!   only reach through it (see [`crate::output`]). It is on record before
//!   that, so nothing is lost if nobody reads the log.

#![cfg(target_os = "linux")]

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, ErrorKind, IoSlice, IoSliceMut, PipeReader, Read, Write};
use std::mem::MaybeUninit;
use std::net::Shutdown;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use iams_audit::{AuditError, AuditLog, Bundle, Event, Outcome, Record, Recorder};
use iams_core::model::{OAuthClient, User};
use iams_core::store::RecordKind;
use iams_core::{Clock, Contents, SystemClock, UserId};
use iams_crypto::{KeyRing, SealKey, SigningKey, VerifyingKey};
use iams_fault::{Condvar, Critical, Mutex};
use iams_oidc::authority::appointed::Appointers;
use iams_oidc::authority::compared::{RECORDS_FOUND, STORE_ACCEPTED};
use iams_oidc::authority::orders::HeardOrders;
use iams_oidc::authority::{
    Ask, Authority, BACKUP_MADE, ForKeepers, HeardKeepers, KeptEnd, LocalAuthority, Refusal, Reply,
    Signed, StoreList, on_behalf_of,
};
use iams_oidc::defence::{
    ACCOUNT_ENABLED, ADMINISTRATOR_ADDED, ADMINISTRATOR_APPROVED, ADMINISTRATOR_LEFT,
    ALARM_ELSEWHERE, ALARM_OPEN, APPLICATION_ACCESS, APPROVED, AUDIT_LOG_BEGUN, AUDIT_LOG_CUT,
    AUDIT_LOG_DIFFERS, AUDIT_LOG_NOT_OUTSIDE, AUDIT_LOG_OUTSIDE_AGAIN, AUDIT_LOG_TOUCHED,
    BACKUP_OVERDUE, BACKUP_RESTORED, BROWSER_CONFIRMED, BROWSER_SWAPPED, COLLECTOR_CHANGED,
    FRONT_CONNECTED, FRONT_GONE, FRONT_REFUSED, INSTANCE_BEHIND, INSTANCE_CAUGHT_UP,
    INSTANCE_JOINED, INSTANCE_REFUSED, INSTANCE_TWICE, LET_IN, LONG_SILENCE, MASTER_KEY_REPLACED,
    MASTER_KEY_REVOKED, MESSAGES_MISSING, MISTAKE, NOT_APPROVED, NOT_AS_SHOWN, OPERATORS_DIFFER,
    OPERATORS_SET, ORDERS_MISSING, POLICY_REFUSED, RECORD_OUTDATED, RECORDS_FORGED, RECORDS_GONE,
    RECORDS_UNCLEAR, RESTARTED, RUN_BEGAN, RUN_ELSEWHERE, SENT, SESSION_OVERUSED, SETTINGS_CHANGED,
    SOURCE_ELSEWHERE, SOURCE_ENDS, STORE_OLDER, TAKEN_BACK, UNRECORDED,
};
use rustix::io::Errno;
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};
use rustix::process::{Pid, PidfdFlags, Signal, getppid, kill_process, pidfd_send_signal};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::confine::{self, Confinement, Needs};
use crate::link::{self, Peer};
use crate::logout::Signer;
use crate::mistakes::Mistakes;
use crate::others::AmongKeepers;
use crate::pulse::{BEAT_EVERY, Pulse};
use crate::runtime::{self, Held, KeySettings, StartupError};
use crate::sending::Parcels;
use crate::stock::TakesStock;
use crate::{checks, crashes, output, pulse};

/// More than any question or answer needs.
const MAX_MESSAGE: u32 = 1024 * 1024;
/// The same with a byte in front that says who has asked.
const MAX_RELAYED: u32 = MAX_MESSAGE + 1;
/// Longer than it takes for its last mail (see [`crate::porter`]).
const PORTER_ENDS_WITHIN: Duration = Duration::from_secs(7);
/// How long this process has when the server is gone. It is more than it waits for the others.
const ENDS_WITHIN: Duration = Duration::from_secs(20);
/// Writing to a busy disk can take a while, but not this long.
const PATIENCE: Duration = Duration::from_secs(30);
/// Lines for hard questions at most. The kernel passes on no more than 253, and
/// four more are for the output of the others, and for the porter.
const MOST_LINES: usize = 128;
/// How a server ends that has lost its keeper, or its porter. With the first, it
/// has lost the way to the system's log.
const LOST: i32 = 3;
/// Events that the authority records itself, when they are true.
const ITS_OWN: [&str; 10] = [
    ADMINISTRATOR_ADDED,
    APPLICATION_ACCESS,
    AUDIT_LOG_BEGUN,
    "auth.continued",
    "auth.login",
    "emergency.used",
    "oauth.token",
    "record.signed",
    "saml.statement",
    "system.keeper_alarm",
];

/// Events that only the process at the end of the line to other machines knows of.
const OF_THE_BACK: [&str; 3] = [FRONT_CONNECTED, FRONT_GONE, FRONT_REFUSED];

/// Events that only the authority or this process can know of, whatever became of
/// them.
const NOT_FOR_THE_SERVER: [&str; 57] = [
    ACCOUNT_ENABLED,
    ADMINISTRATOR_APPROVED,
    "system.stop",
    FRONT_CONNECTED,
    FRONT_GONE,
    FRONT_REFUSED,
    INSTANCE_BEHIND,
    INSTANCE_CAUGHT_UP,
    INSTANCE_JOINED,
    INSTANCE_REFUSED,
    INSTANCE_TWICE,
    ORDERS_MISSING,
    RUN_BEGAN,
    RUN_ELSEWHERE,
    ALARM_ELSEWHERE,
    ALARM_OPEN,
    BACKUP_MADE,
    BACKUP_OVERDUE,
    BACKUP_RESTORED,
    LET_IN,
    APPROVED,
    NOT_APPROVED,
    OPERATORS_DIFFER,
    OPERATORS_SET,
    SETTINGS_CHANGED,
    LONG_SILENCE,
    RESTARTED,
    UNRECORDED,
    MASTER_KEY_REPLACED,
    MASTER_KEY_REVOKED,
    RECORDS_FORGED,
    RECORDS_FOUND,
    RECORDS_GONE,
    RECORDS_UNCLEAR,
    STORE_ACCEPTED,
    STORE_OLDER,
    "decoy.used",
    "record.signed_elsewhere",
    "session.refused",
    SESSION_OVERUSED,
    "system.signing_agent_lost",
    AUDIT_LOG_CUT,
    AUDIT_LOG_DIFFERS,
    AUDIT_LOG_NOT_OUTSIDE,
    AUDIT_LOG_OUTSIDE_AGAIN,
    AUDIT_LOG_TOUCHED,
    BROWSER_CONFIRMED,
    BROWSER_SWAPPED,
    COLLECTOR_CHANGED,
    MESSAGES_MISSING,
    RECORD_OUTDATED,
    NOT_AS_SHOWN,
    POLICY_REFUSED,
    ADMINISTRATOR_LEFT,
    SOURCE_ELSEWHERE,
    SOURCE_ENDS,
    TAKEN_BACK,
];

#[derive(Debug, Serialize, Deserialize)]
enum Question {
    /// Asked once, before the server listens to anybody. Says who else there is.
    Start(Box<KeySettings>, Around),
    Ask(Box<Ask>),
    Record(Event),
    /// Only from the porter: the server wants something that it has no business
    /// wanting.
    /// Which machine has the server, if it is one in front of this one.
    Alarm(String, Option<u8>),
    /// Only from the process that machines in front of this one connect to: the one with this
    /// number has, and its server knows nothing yet.
    Arrives(u8),
    /// Only from the porter, and only once: what the codes in e-mails are sealed
    /// with.
    MailKey,
    /// Only from the porter: what the security contacts should hear of. The
    /// server could keep it from them.
    Notices,
    /// Only from the porter: where the audit log ends now. The server could tell
    /// others something else.
    AuditEnd,
    /// Only from the porter, and only once: where logs have ended, going by the
    /// store.
    AuditEnds(Vec<String>),
    /// Only from the porter: what is in the store.
    StoreList(StoreList),
    /// Only from the porter: records that the keeper wanted to have a look at.
    LookAt(Box<Contents>),
    /// Only from the porter: what the collector of the audit log should get next.
    Parcel,
    /// Only from the porter: what that has answered, or why it hasn't.
    ParcelAnswered(Result<String, String>),
    /// Only from the porter: whether the server has ended, and that is on record.
    IsOver,
    /// Only from the porter: whether there is a record that the collector should have at once.
    IsUrgent,
    /// Only from the porter: what there is for the keepers of other instances. The
    /// store has got this message, and these versions of accounts.
    TellKeepers(Option<u64>, Vec<(UserId, u64)>),
    /// Only from the porter: what those had to say.
    HearKeepers(Vec<String>, Option<Vec<String>>),
    /// The porter found these orders in the store.
    HearOrders(Vec<String>),
    /// Only from the porter: something by which this application knows that this
    /// person was signed out, and of which session if it isn't all of them.
    LogoutToken(Box<User>, Box<OAuthClient>, Option<String>),
    /// The server is still there. It may only be asked by whoever has started the keeper.
    Alive,
    /// The server is about to end, as it should.
    Goodbye,
}

/// Who else there is.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Around {
    /// A porter.
    porter: bool,
    /// The servers are on these other machines (see [`crate::link`]). They get the lines of the
    /// process that has started this one, as soon as that has nothing left to set up.
    fronts: Vec<Peer>,
}

#[derive(Debug, Serialize, Deserialize)]
enum Answer {
    Started(Started),
    Reply(Box<Result<Reply, Refusal>>),
    Recorded(Box<Record>),
    MailKey([u8; 32]),
    Notices(Vec<Bundle>),
    AuditEnd(Option<KeptEnd>),
    Parcel(Option<String>),
    /// Whether there are more.
    ParcelAnswered(bool),
    IsOver(bool),
    IsUrgent(bool),
    ForKeepers(ForKeepers),
    HeardKeepers(HeardKeepers),
    HeardOrders(HeardOrders),
    Strange(Vec<(RecordKind, String)>),
    LogoutToken(Result<String, Refusal>),
    Alive,
    Goodbye,
    /// It did not work.
    Failed(String),
    /// The server has no business asking that.
    Refused,
}

/// What a server has to know of the keeper.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Started {
    active: Value,
    /// And until when they are trusted.
    retired: Vec<(Value, u64)>,
    records: Value,
    signed: Signed,
    has_operators: bool,
    appointers: Option<Appointers>,
    gaps: Vec<String>,
}

impl Started {
    /// What to tell a server on another machine.
    pub(crate) fn of(held: &Held) -> Self {
        let jwk = |key: &VerifyingKey| key.jwk().clone();
        Self {
            active: jwk(held.keys.active().verifying_key()),
            retired: checks::pass_on(&held.keys),
            records: jwk(&held.records),
            signed: held.signed,
            has_operators: held.has_operators,
            appointers: held.appointers.clone(),
            gaps: Vec::new(),
        }
    }
}

pub(crate) fn send(stream: &mut UnixStream, message: &impl Serialize) -> io::Result<()> {
    let json = Zeroizing::new(serde_json::to_vec(message)?);
    send_bytes(stream, &json, MAX_MESSAGE)
}

/// The same, whatever is in it.
pub(crate) fn send_bytes(stream: &mut UnixStream, json: &[u8], longest: u32) -> io::Result<()> {
    send_parts(stream, &[json], longest)
}

fn send_parts(stream: &mut UnixStream, parts: &[&[u8]], longest: u32) -> io::Result<()> {
    let len = parts.iter().map(|part| part.len()).sum::<usize>();
    let mut frame = Zeroizing::new(Vec::with_capacity(len + 4));
    let len = u32::try_from(len).ok().filter(|n| *n <= longest);
    let len = len.ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "message too long"))?;
    // In one piece, or the other side wakes up twice.
    frame.extend_from_slice(&len.to_le_bytes());
    parts.iter().for_each(|part| frame.extend_from_slice(part));
    stream.write_all(&frame)
}

/// The next message, or nothing if the other side is gone.
pub(crate) fn receive<T: for<'a> Deserialize<'a>>(
    stream: &mut UnixStream,
) -> io::Result<Option<T>> {
    let json = receive_bytes(stream, MAX_MESSAGE)?;
    Ok(json.map(|json| serde_json::from_slice(&json)).transpose()?)
}

/// The same, whatever is in it.
pub(crate) fn receive_bytes(
    stream: &mut UnixStream,
    longest: u32,
) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut len = [0; 4];
    match stream.read_exact(&mut len) {
        Ok(()) => {}
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
            ) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len);
    if len > longest {
        return Err(io::Error::new(ErrorKind::InvalidData, "message too long"));
    }
    let mut json = Zeroizing::new(vec![0; len as usize]);
    stream.read_exact(&mut json)?;
    Ok(Some(json))
}

/// Give the other side these connections, too.
pub(crate) fn pass_on(stream: &UnixStream, lines: &[OwnedFd]) -> io::Result<()> {
    let lines: Vec<_> = lines.iter().map(AsFd::as_fd).collect();
    let message = SendAncillaryMessage::ScmRights(&lines);
    let mut space = vec![MaybeUninit::uninit(); message.size()];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !control.push(message) {
        return Err(io::Error::other("too many connections"));
    }
    // They have to come with something.
    sendmsg(
        stream,
        &[IoSlice::new(&[0])],
        &mut control,
        SendFlags::empty(),
    )?;
    Ok(())
}

/// Get what the other side passes on.
pub(crate) fn take_over(stream: &UnixStream) -> io::Result<Vec<OwnedFd>> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MOST_LINES + 4))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let mut byte = [0];
    let mut into = [IoSliceMut::new(&mut byte)];
    recvmsg(stream, &mut into, &mut control, RecvFlags::CMSG_CLOEXEC)?;
    let mut lines = Vec::new();
    for message in control.drain() {
        if let RecvAncillaryMessage::ScmRights(received) = message {
            lines.extend(received);
        }
    }
    Ok(lines)
}

// ---------------------------------------------------------------------------
// The server's side
// ---------------------------------------------------------------------------

fn ask(stream: &mut UnixStream, question: &Question) -> Answer {
    match send(stream, question).and_then(|()| receive(stream)) {
        Ok(Some(answer)) => answer,
        Ok(None) => lost(KEEPER, "it has ended"),
        // The question itself was impossible; the connection is fine.
        Err(e) if e.kind() == ErrorKind::InvalidInput => Answer::Failed(e.to_string()),
        Err(e) => lost(KEEPER, &e.to_string()),
    }
}

/// One connection to the keeper. Questions wait for each other.
#[derive(Debug)]
struct Line(Mutex<UnixStream>);

impl Line {
    fn ask(&self, question: &Question) -> Answer {
        ask(&mut self.0.lock(), question)
    }
}

/// Pass on a question that this `front` has asked, and get the answer for it.
fn pass_on_question(stream: &mut UnixStream, front: u8, question: &[u8]) -> Zeroizing<Vec<u8>> {
    let asked = send_parts(stream, &[&[link::asked_by(front)], question], MAX_RELAYED);
    match asked.and_then(|()| receive_bytes(stream, MAX_MESSAGE)) {
        Ok(Some(answer)) => answer,
        Ok(None) => lost(KEEPER, "it has ended"),
        Err(e) => lost(KEEPER, &e.to_string()),
    }
}

/// Connections for hard questions, one for each that the keeper works on at the
/// same time. The others wait.
#[derive(Debug)]
struct Lines {
    all: usize,
    free: Mutex<Vec<UnixStream>>,
    one_is_free: Condvar,
}

impl Lines {
    fn new(all: Vec<UnixStream>) -> Self {
        Self {
            all: all.len(),
            free: Mutex::new(all),
            one_is_free: Condvar::new(),
        }
    }

    fn ask(&self, question: &Question) -> Answer {
        self.with_one(|line| ask(line, question))
    }

    /// Use the next one that is free.
    fn with_one<T>(&self, work: impl FnOnce(&mut UnixStream) -> T) -> T {
        let mut line = {
            let mut free = self.free.lock();
            loop {
                match free.pop() {
                    Some(line) => break line,
                    None => self.one_is_free.wait(&mut free),
                }
            }
        };
        // There are only a few. If one got lost each time, nobody could sign in soon.
        let _until_it_is_back = Critical::new();
        let answer = work(&mut line);
        self.free.lock().push(line);
        self.one_is_free.notify_one();
        answer
    }
}

const KEEPER: &str = "the key keeper";

/// Without its keys and audit log, or without its store, the server can do nothing right, so it stops
/// and leaves starting afresh to the service manager.
pub(crate) fn lost(whom: &str, why: &str) -> ! {
    // Only if the keeper is still there to pass this on.
    tracing::error!("lost {whom} ({why}); stopping");
    output::finish();
    std::process::exit(LOST);
}

/// What to say when an answer doesn't fit the question.
fn no_answer(answer: Answer) -> String {
    match answer {
        Answer::Failed(why) => why,
        _ => "refused by the key keeper".into(),
    }
}

/// The server's connections to the keeper: one for keys, some for passwords,
/// which take long, and one for the log, so that nothing else waits for the
/// disk.
#[derive(Debug, Clone)]
pub struct Client {
    keys: Arc<Line>,
    passwords: Arc<Lines>,
    log: Arc<Line>,
    /// The RSA keys that the keeper has made by now.
    made: Arc<Mutex<HashSet<(String, u32)>>>,
    /// The others are for a server on another machine. This one isn't.
    own: Option<Reporter>,
    leaving: Arc<AtomicBool>,
}

/// Which of its lines to the keeper a server uses for a question.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Lane {
    /// The one for keys.
    Keys,
    /// One of those for passwords.
    Passwords,
    /// The one for the audit log.
    Log,
}

/// The process of a keeper.
#[derive(Debug)]
pub struct Process {
    child: Child,
    leaving: Arc<AtomicBool>,
}

/// A keeper that is ready.
#[derive(Debug)]
pub struct Hired {
    /// To say goodbye with.
    pub client: Client,
    /// What the server may have.
    pub held: Held,
    /// What the keeper could still do if it were taken over.
    pub gaps: Vec<String>,
    /// To be watched.
    pub process: Process,
}

/// Why there is no keeper.
#[derive(Debug, thiserror::Error)]
pub enum HireError {
    /// It can't be started here. The server can hold the keys itself.
    #[error("cannot start the key keeper: {0}")]
    Unavailable(#[from] io::Error),
    /// It found something wrong with the keys or the audit log.
    #[error("{0}")]
    Startup(String),
}

/// The keeper's ends of its connections to a porter.
#[derive(Debug)]
pub struct Porter {
    /// What it writes for the system's log.
    pub output: PipeReader,
    /// What it reports.
    pub line: UnixStream,
}

/// Start the keeper of this program, and have it open the keys and the log. If there are
/// machines in front of this one, the caller is only the server until it has set up
/// everything.
pub fn hire(
    settings: &KeySettings,
    porter: Option<Porter>,
    fronts: &[Peer],
) -> Result<Hired, HireError> {
    let has_front = !fronts.is_empty();
    let pair = || -> io::Result<(UnixStream, Stdio)> {
        let (ours, theirs) = UnixStream::pair()?;
        Ok((ours, OwnedFd::from(theirs).into()))
    };
    let (mut keys, stdin) = pair()?;
    let (log, stdout) = pair()?;
    // This very program, even if a newer one has been put in its place.
    let mut command = Command::new("/proc/self/exe");
    command
        .arg0("iams")
        .arg("keeper")
        // The database and mail passwords are none of its business.
        .env_clear()
        .envs(std::env::vars_os().filter(|(name, _)| name == "RUST_LOG"))
        // Ctrl-C is for the server, which then says goodbye.
        .process_group(0)
        .stdin(stdin)
        .stdout(stdout);
    let child = command.spawn()?;
    // Closes our copies of its ends, or we would not notice when it is gone.
    drop(command);

    let around = Around {
        porter: porter.is_some(),
        fronts: fronts.to_vec(),
    };
    let start = Question::Start(Box::new(settings.clone()), around);
    send(&mut keys, &start)?;
    let at_once = settings.hashing.at_once.get().min(MOST_LINES);
    let (passwords, theirs) = (0..at_once)
        .map(|_| UnixStream::pair())
        .collect::<io::Result<(Vec<_>, Vec<_>)>>()?;
    let (from_us, output) = io::pipe()?;
    let (passed_on, done) = UnixStream::pair()?;
    let own = has_front.then(UnixStream::pair).transpose()?;
    let (own, of_the_back) = own.unzip();
    let theirs = theirs.into_iter().map(OwnedFd::from);
    let of_porter = porter.map(|p| [p.output.into(), p.line.into()]);
    let theirs: Vec<_> = [from_us.into(), done.into()]
        .into_iter()
        .chain(of_porter.into_iter().flatten())
        .chain(of_the_back.map(OwnedFd::from))
        .chain(theirs)
        .collect();
    pass_on(&keys, &theirs)?;
    drop(theirs);
    // Checking a long audit log takes time, so there is no limit yet.
    let started = match receive(&mut keys)? {
        Some(Answer::Started(started)) => started,
        Some(Answer::Failed(why)) => return Err(HireError::Startup(why)),
        _ => return Err(io::Error::other("it ended early").into()),
    };
    output::redirect(&output, passed_on)?;
    for stream in passwords.iter().chain([&keys, &log]).chain(&own) {
        stream.set_read_timeout(Some(PATIENCE))?;
        stream.set_write_timeout(Some(PATIENCE))?;
    }
    let client = Client {
        keys: Arc::new(Line(Mutex::new(keys))),
        passwords: Arc::new(Lines::new(passwords)),
        log: Arc::new(Line(Mutex::new(log))),
        own: own.map(Reporter::new),
        made: Arc::default(),
        leaving: Arc::default(),
    };
    Ok(Hired {
        held: client.held(&started).map_err(HireError::Startup)?,
        process: Process {
            child,
            leaving: client.leaving.clone(),
        },
        client,
        gaps: started.gaps,
    })
}

impl Process {
    /// Stop the server if the keeper ends. This takes a thread, so confine the
    /// process first.
    pub fn watch(mut self) -> io::Result<()> {
        std::thread::Builder::new()
            .name("keeper-watch".into())
            .spawn(move || {
                let ended = self.child.wait();
                if !self.leaving.load(Ordering::SeqCst) {
                    lost(
                        KEEPER,
                        &ended.map_or_else(|e| e.to_string(), |status| status.to_string()),
                    );
                }
            })
            .map(drop)
    }
}

impl Client {
    /// Of a server that has got these lines to the keeper of another machine.
    pub(crate) fn from_afar(
        keys: UnixStream,
        log: UnixStream,
        passwords: Vec<UnixStream>,
    ) -> io::Result<Self> {
        for stream in passwords.iter().chain([&keys, &log]) {
            stream.set_read_timeout(Some(PATIENCE))?;
            stream.set_write_timeout(Some(PATIENCE))?;
        }
        Ok(Self {
            keys: Arc::new(Line(Mutex::new(keys))),
            passwords: Arc::new(Lines::new(passwords)),
            log: Arc::new(Line(Mutex::new(log))),
            own: None,
            made: Arc::default(),
            leaving: Arc::default(),
        })
    }

    /// What a server may have that asks here.
    pub(crate) fn held(&self, started: &Started) -> Result<Held, String> {
        let public =
            |jwk: &Value| VerifyingKey::from_jwk(jwk).map_err(|e| format!("signing key: {e}"));
        let active = SigningKey::held_elsewhere(public(&started.active)?);
        let keys = KeyRing::with_retired(active, checks::take_on(&started.retired)?);
        Ok(Held {
            keys: Arc::new(keys),
            records: public(&started.records)?,
            authority: Arc::new(self.clone()),
            audit: Arc::new(AuditLog::held_elsewhere(Box::new(self.clone()))),
            signed: started.signed,
            has_operators: started.has_operators,
            appointers: started.appointers.clone(),
        })
    }

    /// Tell the keeper that the server ends because it was asked to. Nothing
    /// can be signed or recorded afterwards.
    pub fn goodbye(&self) {
        self.leaving.store(true, Ordering::SeqCst);
        let line = self.own.as_ref().map_or(&self.log, |own| &own.0);
        line.ask(&Question::Goodbye);
    }

    /// Tell the keeper now and then that this process is alive, and end it if the keeper isn't.
    /// Call it on the async runtime: if that has come to a halt, the keeper hears nothing.
    pub fn keep_in_touch(&self) {
        let line = self.own.as_ref().map_or(&self.keys, |own| &own.0).clone();
        let leaving = self.leaving.clone();
        tokio::spawn(async move {
            while !leaving.load(Ordering::SeqCst) {
                let line = line.clone();
                // No answer within [`PATIENCE`] is the end.
                let asked = tokio::task::spawn_blocking(move || line.ask(&Question::Alive));
                if asked.await.is_err() {
                    return;
                }
                tokio::time::sleep(BEAT_EVERY).await;
            }
        });
    }

    /// What this process itself has to say, if the server is on another machine.
    pub(crate) fn own(&self) -> Option<&Reporter> {
        self.own.as_ref()
    }

    /// How many hard questions the keeper works on at the same time.
    pub(crate) fn hard_at_once(&self) -> usize {
        self.passwords.all
    }

    /// Ask what the server on this other machine wants to know. Nobody has looked at it, and
    /// this waits for the answer.
    pub(crate) fn pass_on(&self, front: u8, lane: Lane, question: &[u8]) -> Zeroizing<Vec<u8>> {
        let ask = |line: &mut UnixStream| pass_on_question(line, front, question);
        match lane {
            Lane::Keys => ask(&mut self.keys.0.lock()),
            Lane::Log => ask(&mut self.log.0.lock()),
            Lane::Passwords => self.passwords.with_one(ask),
        }
    }
}

/// Where the porter reports what has become of the mail, and what it was asked.
#[derive(Debug, Clone)]
pub struct Reporter(Arc<Line>);

impl Reporter {
    /// Use this connection.
    pub fn new(line: UnixStream) -> Self {
        Self(Arc::new(Line(Mutex::new(line))))
    }

    /// Say that somebody seems to have taken over the server: it `tried_to` do
    /// something.
    pub fn alarm(&self, tried_to: &str) {
        self.alarm_by(None, tried_to);
    }

    /// The same about the server on the machine with this number, if it is one of those in front.
    pub(crate) fn alarm_by(&self, front: Option<u8>, tried_to: &str) {
        self.0.ask(&Question::Alarm(tried_to.into(), front));
    }

    /// The machine with this number has connected. Its server has just started.
    pub(crate) fn arrives(&self, front: u8) {
        self.0.ask(&Question::Arrives(front));
    }

    /// What the codes in e-mails are sealed with. The keeper says so once.
    pub fn mail_key(&self) -> Result<SealKey, String> {
        match self.0.ask(&Question::MailKey) {
            Answer::MailKey(key) => Ok(SealKey::new(&key)),
            other => Err(no_answer(other)),
        }
    }

    /// What has happened since the last time that the security contacts should
    /// hear of.
    pub fn notices(&self) -> Result<Vec<Bundle>, String> {
        match self.0.ask(&Question::Notices) {
            Answer::Notices(new) => Ok(new),
            other => Err(no_answer(other)),
        }
    }
}

impl Reporter {
    /// Where the audit log ends now.
    pub fn audit_end(&self) -> Result<Option<KeptEnd>, String> {
        match self.0.ask(&Question::AuditEnd) {
            Answer::AuditEnd(end) => Ok(end),
            other => Err(no_answer(other)),
        }
    }

    /// These are the ends that the store has. The keeper says so if there was more
    /// in its log once.
    pub fn audit_ends(&self, kept: Vec<String>) -> Result<(), String> {
        match self.0.ask(&Question::AuditEnds(kept)) {
            Answer::Goodbye => Ok(()),
            other => Err(no_answer(other)),
        }
    }
}

impl TakesStock for Reporter {
    fn has(&self, part: StoreList) -> Result<Vec<(RecordKind, String)>, String> {
        match self.0.ask(&Question::StoreList(part)) {
            Answer::Strange(strange) => Ok(strange),
            other => Err(no_answer(other)),
        }
    }

    fn look_at(&self, shown: Contents) -> Result<(), String> {
        match self.0.ask(&Question::LookAt(shown.into())) {
            Answer::Goodbye => Ok(()),
            other => Err(no_answer(other)),
        }
    }
}

impl Parcels for Reporter {
    fn next(&self) -> Result<Option<String>, String> {
        match self.0.ask(&Question::Parcel) {
            Answer::Parcel(parcel) => Ok(parcel),
            other => Err(no_answer(other)),
        }
    }

    fn answered(&self, answer: Result<String, String>) -> Result<bool, String> {
        match self.0.ask(&Question::ParcelAnswered(answer)) {
            Answer::ParcelAnswered(has_more) => Ok(has_more),
            other => Err(no_answer(other)),
        }
    }

    fn is_over(&self) -> bool {
        matches!(self.0.ask(&Question::IsOver), Answer::IsOver(true))
    }

    fn is_urgent(&self) -> bool {
        matches!(self.0.ask(&Question::IsUrgent), Answer::IsUrgent(true))
    }
}

impl AmongKeepers for Reporter {
    fn tell(&self, got: Option<u64>, saved: Vec<(UserId, u64)>) -> Result<ForKeepers, String> {
        match self.0.ask(&Question::TellKeepers(got, saved)) {
            Answer::ForKeepers(news) => Ok(news),
            other => Err(no_answer(other)),
        }
    }

    fn hear(
        &self,
        messages: Vec<String>,
        signs: Option<Vec<String>>,
    ) -> Result<HeardKeepers, String> {
        match self.0.ask(&Question::HearKeepers(messages, signs)) {
            Answer::HeardKeepers(heard) => Ok(heard),
            other => Err(no_answer(other)),
        }
    }

    fn obey(&self, orders: Vec<String>) -> Result<HeardOrders, String> {
        match self.0.ask(&Question::HearOrders(orders)) {
            Answer::HeardOrders(heard) => Ok(heard),
            other => Err(no_answer(other)),
        }
    }
}

impl Signer for Reporter {
    fn logout_token(
        &self,
        user: &User,
        client: &OAuthClient,
        session: Option<&str>,
    ) -> Result<String, Refusal> {
        let (user, client) = (Box::new(user.clone()), Box::new(client.clone()));
        let session = session.map(str::to_string);
        match self.0.ask(&Question::LogoutToken(user, client, session)) {
            Answer::LogoutToken(token) => token,
            other => Err(Refusal::Failed(no_answer(other))),
        }
    }
}

impl Recorder for Reporter {
    fn record(&self, event: Event) -> Result<Record, AuditError> {
        recorded(self.0.ask(&Question::Record(event)))
    }
}

fn recorded(answer: Answer) -> Result<Record, AuditError> {
    match answer {
        Answer::Recorded(record) => Ok(*record),
        other => Err(io::Error::other(no_answer(other)).into()),
    }
}

impl Authority for Client {
    fn ask(&self, question: Ask) -> Result<Reply, Refusal> {
        let key = question.rsa_key().map(|(client, n)| (client.to_owned(), n));
        // Nobody who only wants a token has to wait until the keeper has made it.
        let key = key.filter(|key| !self.made.lock().contains(key));
        let hard = question.is_hard() || key.is_some();
        let question = Question::Ask(Box::new(question));
        let answer = if hard {
            self.passwords.ask(&question)
        } else {
            self.keys.ask(&question)
        };
        let reply = match answer {
            Answer::Reply(reply) => *reply,
            other => Err(Refusal::Failed(no_answer(other))),
        };
        if let Err(Refusal::Forbidden(why)) = &reply {
            tracing::error!(why, "the key keeper refused");
        }
        if reply.is_ok() {
            self.made.lock().extend(key);
        }
        reply
    }
}

impl Recorder for Client {
    fn record(&self, event: Event) -> Result<Record, AuditError> {
        recorded(self.log.ask(&Question::Record(event)))
    }
}

// ---------------------------------------------------------------------------
// The keeper's side
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct Keeper {
    held: Held,
    authority: Arc<LocalAuthority>,
    /// The server has recorded that it got through its start-up.
    in_use: AtomicBool,
    /// It has said goodbye. Whoever still asks for something is not the server.
    closed: AtomicBool,
    /// It has ended, and that is on record.
    over: AtomicBool,
    /// Who has the other ends of the lines.
    fronts: Fronts,
    /// There is one.
    has_porter: AtomicBool,
    /// For the porter, until that has it.
    mail_key: Mutex<Option<Zeroizing<[u8; 32]>>>,
    /// Everything that the server can ask through.
    lines: Mutex<Vec<UnixStream>>,
    /// Of the process that has started this one.
    server: Pulse,
    /// There was none any more.
    has_stopped: AtomicBool,
    mistakes: Mistakes,
}

/// The process that has started this one.
struct Server {
    /// None if it has ended already.
    number: Option<Pid>,
    /// To this one, and never to anybody who gets its number later. Older kernels have no such
    /// handles, and older service managers refuse to let anybody ask for them.
    handle: Option<OwnedFd>,
}

impl Server {
    /// Whoever has made this line, if it is still there. If not, this process belongs to
    /// the service manager by now, which must not be ended.
    fn at_the_other_end_of(line: &UnixStream) -> Self {
        let server = rustix::net::sockopt::socket_peercred(line).ok();
        let server = server.map(|s| s.pid);
        let open = |id| rustix::process::pidfd_open(id, PidfdFlags::empty()).ok();
        let handle = server.and_then(open);
        // Asked now, because then nobody else can have had its number when it was opened.
        let number = server.filter(|_| getppid() == server);
        let handle = handle.filter(|_| number.is_some());
        Self { number, handle }
    }

    /// What this process has to be allowed to end by its number.
    fn only_by_number(&self) -> Option<Pid> {
        self.number.filter(|_| self.handle.is_none())
    }

    /// Whoever has taken it over would go on answering people in its place. In a
    /// container where it is the first process, the system doesn't let anybody do this.
    fn end(&self) {
        let ended = match (&self.handle, self.number) {
            (Some(server), _) => pidfd_send_signal(server, Signal::KILL),
            // As long as it is the parent of this process, nobody else has its number.
            (None, Some(server)) if getppid() == self.number => kill_process(server, Signal::KILL),
            _ => return,
        };
        match ended {
            Ok(()) | Err(Errno::SRCH) => {}
            Err(e) => tracing::error!(error = %e, "cannot end the server"),
        }
    }
}

/// The machines that have a server each, if it isn't on this one, and whether they have been let
/// in.
#[derive(Debug, Default)]
struct Fronts {
    expected: Vec<String>,
    let_in: AtomicBool,
}

impl Fronts {
    fn are_in(&self) -> bool {
        !self.expected.is_empty() && self.let_in.load(Ordering::SeqCst)
    }

    /// What the one with this number is called.
    fn name(&self, number: u8) -> Option<&str> {
        self.expected.get(usize::from(number)).map(String::as_str)
    }
}

/// The life of a keeper process: `iams keeper`, which only `iams serve` starts.
pub fn run() -> Result<(), String> {
    // For `ps` and `top`, which would show "exe".
    let _ = rustix::thread::set_name(c"iams-keeper");
    let text = |e: io::Error| e.to_string();
    let line = |fd: io::Result<OwnedFd>| fd.map(UnixStream::from).map_err(text);
    let mut keys = line(io::stdin().as_fd().try_clone_to_owned())?;
    let mut log = line(io::stdout().as_fd().try_clone_to_owned())?;
    let server = Arc::new(Server::at_the_other_end_of(&keys));
    let (settings, around) = match receive(&mut keys) {
        Ok(Some(Question::Start(settings, around))) => (settings, around),
        _ => return Err("`iams serve` starts this by itself; there is no need to".into()),
    };
    let mut passed = take_over(&keys).map_err(text)?.into_iter();
    let (Some(from_server), Some(done)) = (passed.next(), passed.next()) else {
        return Err("the server has not passed on what it should".into());
    };
    // Not the one that the rest of this process uses, which would have to wait
    // while a line of the server is being written.
    let system_log = File::from(io::stderr().as_fd().try_clone_to_owned().map_err(text)?);
    let porter = if around.porter {
        let (Some(output), Some(line)) = (passed.next(), passed.next()) else {
            return Err("the server has not passed on its porter".into());
        };
        let system_log = system_log.try_clone().map_err(text)?;
        Some((PipeReader::from(output), UnixStream::from(line), system_log))
    } else {
        None
    };
    let has_front = !around.fronts.is_empty();
    let of_the_back = has_front.then(|| passed.next()).flatten();
    ignore_signals()?;

    let ready = Keeper::open(*settings).and_then(|mut keeper| {
        if around.porter {
            keeper.expect_porter();
        }
        keeper.expect_fronts(&around.fronts);
        let needs = Needs {
            ends: server.only_by_number(),
            ..Needs::of_keeper()
        };
        let limits = confine::confine(&needs).map_err(StartupError::Other)?;
        Ok((Arc::new(keeper), limits))
    });
    let (keeper, limits) = match ready {
        Ok(ready) => ready,
        Err(e) => {
            // The server reports it.
            let _ = send(&mut keys, &Answer::Failed(e.to_string()));
            return Ok(());
        }
    };
    keeper.hears_the_server(&server).map_err(text)?;
    send(&mut keys, &Answer::Started(keeper.introduce(&limits))).map_err(|e| e.to_string())?;

    let (finished, all_passed_on) = mpsc::channel::<()>();
    std::thread::Builder::new()
        .name("keeper-output".into())
        .spawn(move || {
            let from_server = PipeReader::from(from_server);
            output::pass_on(output::SERVER, from_server, system_log, Instant::now);
            drop((done, finished));
        })
        .map_err(text)?;
    for line in [&keys, &log] {
        let line = line.try_clone().map_err(text)?;
        keeper.lines.lock().push(line);
    }
    let for_log = keeper.clone();
    let log = std::thread::Builder::new()
        .name("keeper-log".into())
        .spawn(move || for_log.serve(&mut log))
        .map_err(text)?;
    let porter_ended = match porter {
        Some((output, line, log)) => {
            Some(listen_to_porter(&keeper, output, line, log).map_err(text)?)
        }
        None => None,
    };
    if let Some(mut line) = of_the_back.map(UnixStream::from) {
        keeper.lines.lock().push(line.try_clone().map_err(text)?);
        let keeper = keeper.clone();
        std::thread::Builder::new()
            .name("keeper-back".into())
            .spawn(move || {
                while let Ok(Some(question)) = receive(&mut line) {
                    let answer = keeper.contained(|| keeper.answer_back(question));
                    if keeper.hangs_up() || send(&mut line, &answer).is_err() {
                        break;
                    }
                }
            })
            .map_err(text)?;
    }
    for mut line in passed.map(UnixStream::from) {
        keeper.lines.lock().push(line.try_clone().map_err(text)?);
        let keeper = keeper.clone();
        std::thread::Builder::new()
            .name("keeper-password".into())
            .spawn(move || keeper.serve(&mut line))
            .map_err(text)?;
    }
    keeper.serve(&mut keys);
    pulse::ends_within(ENDS_WITHIN, KEEPER);
    let _ = log.join();
    // Nobody else is left to tell. This is what a crash looks like, and also
    // what is left of an intruder who ran into the limits of the server.
    let stopped = keeper.hangs_up();
    let crashed = !stopped && !keeper.closed.load(Ordering::SeqCst);
    let how = if keeper.authority.ends().is_some() {
        "stopped by the operators"
    } else if stopped {
        "stopped after an alarm"
    } else if keeper.has_stopped.load(Ordering::SeqCst) {
        crashes::HALTED
    } else {
        crashes::CRASHED
    };
    let recorded = if stopped || crashed {
        keeper.record_stop(Outcome::Failure, how, SystemClock.now())
    } else {
        Ok(())
    };
    if stopped {
        match keeper.authority.ends() {
            Some(why) => tracing::error!("IAMS ends: {why}"),
            None => tracing::error!(
                "IAMS ends because of this alarm, and doesn't start again until somebody has \
                 looked into it and set security.alarms_since"
            ),
        }
        // The real one would end by itself.
        server.end();
    }
    // It may have mail to send, and says what becomes of it.
    if let Some(porter) = porter_ended {
        let _ = porter.recv_timeout(PORTER_ENDS_WITHIN);
    }
    // Its last words, unless nobody takes them.
    let _ = all_passed_on.recv_timeout(output::LAST_LINES_WITHIN);
    if crashed && !keeper.has_stopped.load(Ordering::SeqCst) {
        tracing::error!("the server ended without saying so: it crashed or was killed");
    }
    recorded.map_err(|e| e.to_string())
}

/// Service managers often send these to every process of a service. The server
/// still has things to finish then, and ends the others by hanging up. Call it
/// before the process is confined.
pub(crate) fn ignore_signals() -> Result<(), String> {
    use tokio::signal::unix::{SignalKind, signal};
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let _on = runtime.enter();
    for kind in [
        SignalKind::terminate(),
        SignalKind::interrupt(),
        SignalKind::hangup(),
    ] {
        // It stays caught when nobody listens any more.
        drop(signal(kind).map_err(|e| e.to_string())?);
    }
    Ok(())
}

/// Pass on what the porter writes, and answer it. The result hears nothing, and
/// is cut off when the porter has ended.
fn listen_to_porter(
    keeper: &Arc<Keeper>,
    output: PipeReader,
    mut line: UnixStream,
    system_log: File,
) -> io::Result<mpsc::Receiver<()>> {
    let (running, ended) = mpsc::channel::<()>();
    std::thread::Builder::new()
        .name("porter-output".into())
        .spawn(move || {
            output::pass_on(output::PORTER, output, system_log, Instant::now);
            drop(running);
        })?;
    let keeper = keeper.clone();
    std::thread::Builder::new()
        .name("keeper-porter".into())
        .spawn(move || {
            while let Ok(Some(question)) = receive(&mut line) {
                let answer = keeper.contained(|| keeper.answer_porter(question));
                // It goes on: it still has mail to send, and others to tell.
                keeper.hangs_up();
                if send(&mut line, &answer).is_err() {
                    break;
                }
            }
        })?;
    Ok(ended)
}

impl Keeper {
    fn open(settings: KeySettings) -> Result<Self, StartupError> {
        let (held, authority) = runtime::open_keys(settings)?;
        Ok(Self {
            held,
            authority,
            in_use: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            over: AtomicBool::new(false),
            fronts: Fronts::default(),
            has_porter: AtomicBool::new(false),
            mail_key: Mutex::default(),
            lines: Mutex::default(),
            server: Pulse::default(),
            has_stopped: AtomicBool::new(false),
            mistakes: Mistakes::default(),
        })
    }

    /// After an alarm, the server gets no more answers, if the settings say so, and none if
    /// the operators have said that this instance has to end. Whether that is so.
    fn hangs_up(&self) -> bool {
        if self.authority.ends().is_none() && self.authority.must_stop().is_none() {
            return false;
        }
        self.hang_up();
        true
    }

    fn hang_up(&self) {
        for line in self.lines.lock().drain(..) {
            let _ = line.shutdown(Shutdown::Both);
        }
    }

    /// End the process that has started this one if it stops saying that it is alive.
    fn hears_the_server(self: &Arc<Self>, server: &Arc<Server>) -> io::Result<()> {
        let (keeper, server) = (Arc::downgrade(self), server.clone());
        self.server.watch(move || {
            let Some(keeper) = keeper.upgrade() else {
                return;
            };
            if keeper.over.load(Ordering::SeqCst) {
                return;
            }
            tracing::error!("the server doesn't do anything any more; ending it");
            keeper.has_stopped.store(true, Ordering::SeqCst);
            server.end();
            // Even if that was impossible, nobody gets anything any more.
            keeper.hang_up();
        })
    }

    /// Only the porter gets to read the codes in e-mails, and what the security
    /// contacts should hear of.
    fn expect_porter(&self) {
        self.has_porter.store(true, Ordering::SeqCst);
        let key = iams_crypto::random::bytes::<32>();
        self.authority.hide_codes(SealKey::new(&key));
        *self.mail_key.lock() = Some(key);
    }

    fn expect_fronts(&mut self, fronts: &[Peer]) {
        self.fronts.expected = fronts.iter().map(Peer::to_string).collect();
    }

    fn introduce(&self, limits: &Confinement) -> Started {
        Started {
            gaps: limits.gaps().into_iter().map(str::to_string).collect(),
            ..Started::of(&self.held)
        }
    }

    /// Answer until the server is gone.
    fn serve(&self, stream: &mut UnixStream) {
        while let Ok(Some(message)) = receive_bytes(stream, MAX_RELAYED) {
            let (front, json) = link::who_asks(&message);
            if front.is_some_and(|number| self.fronts.name(number).is_none()) {
                // There is no such machine.
                break;
            }
            let answer = match serde_json::from_slice(json) {
                Ok(question) if !self.closed.load(Ordering::SeqCst) => {
                    self.contained(|| self.on_behalf_of(front, || self.answer_to(front, question)))
                }
                // On another machine, this would do nothing to an intruder, and keep the
                // others out.
                Err(_) if self.fronts.are_in() => {
                    self.on_behalf_of(front, || self.authority.alarm("confuse the key keeper"));
                    Answer::Refused
                }
                // Anything unreadable ends the conversation, and with it the server.
                _ => break,
            };
            if self.hangs_up() {
                break;
            }
            if self.has_porter.load(Ordering::SeqCst) {
                // Whoever has caused an alarm shouldn't get any further before it is gone.
                self.authority.let_alarms_go_first();
            }
            if send(stream, &answer).is_err() {
                break;
            }
        }
    }

    /// An alarm says which machine it was, if there is one in front of this.
    fn on_behalf_of<T>(&self, front: Option<u8>, answer: impl FnOnce() -> T) -> T {
        let machine = front.and_then(|number| self.fronts.name(number));
        on_behalf_of(machine, answer)
    }

    /// A mistake in here costs one answer. If something may be half changed, it is the end of
    /// this process, and with it of all.
    fn contained(&self, answer: impl FnOnce() -> Answer) -> Answer {
        let answer = iams_fault::here(answer);
        for event in self.mistakes.new_ones(KEEPER) {
            self.record(event);
        }
        answer.unwrap_or_else(|fault| Answer::Failed(fault.to_string()))
    }

    /// The end of a server that got through its start-up.
    fn record_stop(&self, outcome: Outcome, how: &str, now: u64) -> Result<(), AuditError> {
        if self.in_use.load(Ordering::SeqCst) {
            let event = Event::new("system", "system.stop", outcome).detail("how", how);
            self.held.audit.record(now, event)?;
        }
        self.over.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// The process that a machine in front of this one connects to. It knows who that
    /// is, and that is all it has to say.
    fn answer_back(&self, question: Question) -> Answer {
        match question {
            Question::Record(event) if OF_THE_BACK.contains(&event.action.as_str()) => {
                self.record(event)
            }
            Question::Alarm(tried_to, front) => {
                self.on_behalf_of(front, || self.authority.alarm(&tried_to));
                Answer::Goodbye
            }
            Question::Arrives(front) => {
                self.authority.server_arrives(front);
                Answer::Goodbye
            }
            Question::Goodbye => self.farewell(),
            Question::Alive => self.is_alive(),
            _ => {
                self.authority.alarm("do more than pass on questions");
                Answer::Refused
            }
        }
    }

    fn is_alive(&self) -> Answer {
        self.server.beat();
        Answer::Alive
    }

    /// The server ends as it should.
    fn farewell(&self) -> Answer {
        self.closed.store(true, Ordering::SeqCst);
        let _ = self.authority.ask(Ask::SayGoodbye {});
        // Before answering: in a container, the end of the server is the end of every
        // other process.
        match self.record_stop(Outcome::Success, "as asked", SystemClock.now()) {
            Ok(()) => Answer::Goodbye,
            Err(e) => Answer::Failed(e.to_string()),
        }
    }

    /// The porter only talks to other machines, some of which may be up to
    /// something. So it can't have much, either.
    fn answer_porter(&self, question: Question) -> Answer {
        match question {
            Question::Record(event)
                if SENT.contains(&event.action.as_str()) || event.action == MISTAKE =>
            {
                self.record(event)
            }
            Question::Alarm(tried_to, front) => {
                self.on_behalf_of(front, || self.authority.alarm(&tried_to));
                Answer::Goodbye
            }
            Question::MailKey if self.mail_key.lock().is_some() => {
                let key = self.mail_key.lock().take();
                key.map_or(Answer::Refused, |key| Answer::MailKey(*key))
            }
            Question::Notices => match self.authority.ask(Ask::Notices {}) {
                Ok(Reply::Notices(new)) => Answer::Notices(new),
                _ => Answer::Failed("there are no notices".into()),
            },
            Question::AuditEnd => match self.authority.ask(Ask::AuditEnd {}) {
                Ok(Reply::AuditEnd(end)) => Answer::AuditEnd(end),
                _ => Answer::Failed("nobody knows where the audit log ends".into()),
            },
            Question::AuditEnds(kept) => match self.authority.ask(Ask::CheckAuditEnds { kept }) {
                Ok(_) => Answer::Goodbye,
                Err(e) => Answer::Failed(e.to_string()),
            },
            Question::StoreList(part) => match self.authority.ask(Ask::ListStore { part }) {
                Ok(Reply::ListStore(strange)) => Answer::Strange(strange),
                Ok(_) => Answer::Failed("the authority didn't answer the question".into()),
                Err(e) => Answer::Failed(e.to_string()),
            },
            Question::LookAt(shown) => match self.authority.ask(Ask::LookAt { shown: *shown }) {
                Ok(_) => Answer::Goodbye,
                Err(e) => Answer::Failed(e.to_string()),
            },
            Question::Parcel => match self.authority.ask(Ask::Parcel {}) {
                Ok(Reply::Parcel(parcel)) => Answer::Parcel(parcel),
                _ => Answer::Failed("there is nothing for a collector".into()),
            },
            Question::ParcelAnswered(answer) => {
                match self.authority.ask(Ask::ParcelAnswered { answer }) {
                    Ok(Reply::ParcelAnswered(has_more)) => Answer::ParcelAnswered(has_more),
                    Err(e) => Answer::Failed(e.to_string()),
                    Ok(_) => Answer::Refused,
                }
            }
            Question::IsOver => Answer::IsOver(self.over.load(Ordering::SeqCst)),
            Question::IsUrgent => Answer::IsUrgent(self.authority.has_urgent_records()),
            Question::TellKeepers(got, saved) => {
                match self.authority.ask(Ask::TellKeepers { got, saved }) {
                    Ok(Reply::TellKeepers(news)) => Answer::ForKeepers(news),
                    _ => Answer::Failed("there is nothing for other instances".into()),
                }
            }
            Question::HearKeepers(messages, signs) => {
                match self.authority.ask(Ask::HearKeepers { messages, signs }) {
                    Ok(Reply::HearKeepers(heard)) => Answer::HeardKeepers(heard),
                    Err(e) => Answer::Failed(e.to_string()),
                    Ok(_) => Answer::Refused,
                }
            }
            Question::HearOrders(given) => match self.authority.ask(Ask::HearOrders { given }) {
                Ok(Reply::HearOrders(heard)) => Answer::HeardOrders(heard),
                Err(e) => Answer::Failed(e.to_string()),
                Ok(_) => Answer::Refused,
            },
            Question::LogoutToken(user, client, session) => {
                let ask = Ask::LogoutToken {
                    user,
                    client,
                    session,
                };
                match self.authority.ask(ask) {
                    Ok(Reply::LogoutToken(token)) => Answer::LogoutToken(Ok(token)),
                    Err(why) => Answer::LogoutToken(Err(why)),
                    Ok(_) => Answer::Refused,
                }
            }
            _ => {
                self.authority.alarm("do more than a porter does");
                Answer::Refused
            }
        }
    }

    fn record(&self, event: Event) -> Answer {
        match self.held.audit.record(SystemClock.now(), event) {
            Ok(record) => Answer::Recorded(Box::new(record)),
            Err(e) => Answer::Failed(e.to_string()),
        }
    }

    #[cfg(test)]
    fn answer(&self, question: Question) -> Answer {
        self.answer_to(None, question)
    }

    /// The answer to the server, which may be on one of several other machines.
    fn answer_to(&self, front: Option<u8>, question: Question) -> Answer {
        match question {
            Question::Ask(ask) => {
                if let Some(tried_to) = only_for_a_porter(&ask)
                    && self.has_porter.load(Ordering::SeqCst)
                {
                    self.authority.alarm(tried_to);
                    return Answer::Refused;
                }
                // Whoever asks next may be on another machine.
                let opens = matches!(*ask, Ask::Open {});
                let reply = match (*ask, front) {
                    // Each of them has to hear the others.
                    (Ask::Exchange { say, heard }, Some(front)) => {
                        let told = self.authority.exchange_with(front, say, heard);
                        told.map(Reply::Exchange)
                    }
                    (ask, _) => self.authority.ask(ask),
                };
                if opens && reply.is_ok() {
                    self.fronts.let_in.store(true, Ordering::SeqCst);
                }
                Answer::Reply(Box::new(reply))
            }
            Question::Record(event) => {
                // Would accuse somebody, bury the real one, or be believed after the
                // next start.
                let its_own = NOT_FOR_THE_SERVER.contains(&event.action.as_str())
                    || event.outcome == Outcome::Success
                        && ITS_OWN.contains(&event.action.as_str());
                let of_the_porter =
                    self.has_porter.load(Ordering::SeqCst) && SENT.contains(&event.action.as_str());
                // The one start that there was is on record already.
                let is_start = event.action == "system.start";
                if its_own || of_the_porter || is_start && self.fronts.are_in() {
                    self.authority.alarm("record what did not happen");
                    return Answer::Refused;
                }
                if is_start {
                    self.in_use.store(true, Ordering::SeqCst);
                }
                self.record(event)
            }
            // It would be the end of everybody else, too.
            Question::Goodbye if self.fronts.are_in() => {
                self.authority.alarm("send the key keeper away");
                Answer::Refused
            }
            Question::Goodbye => self.farewell(),
            // It can't speak for the process that has started this one.
            Question::Alive if self.fronts.are_in() => Answer::Refused,
            Question::Alive => self.is_alive(),
            Question::Start(..) => {
                self.authority.alarm("start again");
                Answer::Refused
            }
            Question::Alarm(..)
            | Question::Arrives(_)
            | Question::MailKey
            | Question::Notices
            | Question::AuditEnd
            | Question::AuditEnds(_)
            | Question::StoreList(_)
            | Question::LookAt(_)
            | Question::Parcel
            | Question::ParcelAnswered(_)
            | Question::IsOver
            | Question::IsUrgent
            | Question::TellKeepers(..)
            | Question::HearKeepers(..)
            | Question::HearOrders(..)
            | Question::LogoutToken(..) => {
                self.authority.alarm("pretend to be the porter");
                Answer::Refused
            }
        }
    }
}

/// What the server asks itself if there is nobody else, and has no business
/// asking otherwise. Says what it would be up to.
fn only_for_a_porter(ask: &Ask) -> Option<&'static str> {
    match ask {
        Ask::Notices { .. } => Some("keep a notice from the security contacts"),
        Ask::AuditEnd { .. } | Ask::CheckAuditEnds { .. } => {
            Some("say where the audit log has ended")
        }
        Ask::ListStore { .. } | Ask::LookAt { .. } => Some("say what is in the store"),
        Ask::Parcel { .. } | Ask::ParcelAnswered { .. } | Ask::SayGoodbye { .. } => {
            Some("come between the audit log and its collector")
        }
        Ask::TellKeepers { .. } | Ask::HearKeepers { .. } => Some("come between the key keepers"),
        Ask::HearOrders { .. } => Some("come between the operators and the key keeper"),
        Ask::LogoutToken { .. } => Some("speak to an application in the name of IAMS"),
        _ => None,
    }
}

/// The lines to a keeper in the same process that expects servers on these other machines, and
/// what whoever starts that may have.
#[cfg(test)]
pub(crate) fn behind(fronts: &[Peer], settings: KeySettings) -> (Client, Held) {
    let mut keeper = Keeper::open(settings).unwrap();
    keeper.expect_fronts(fronts);
    let keeper = Arc::new(keeper);
    let held = keeper.introduce(&Confinement::NONE);
    let serve = |keeper: &Arc<Keeper>| {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let keeper = keeper.clone();
        std::thread::spawn(move || keeper.serve(&mut theirs));
        ours
    };
    let [keys, log, one, two] = [(); 4].map(|()| serve(&keeper));
    let mut client = Client::from_afar(keys, log, vec![one, two]).unwrap();
    let (own, mut theirs) = UnixStream::pair().unwrap();
    std::thread::spawn(move || {
        while let Ok(Some(question)) = receive(&mut theirs) {
            send(&mut theirs, &keeper.answer_back(question)).unwrap();
        }
    });
    client.own = Some(Reporter::new(own));
    let held = client.held(&held).unwrap();
    (client, held)
}

#[cfg(test)]
impl Client {
    /// The same with these lines for passwords.
    pub(crate) fn with_passwords(self, lines: Vec<UnixStream>) -> Self {
        Self {
            passwords: Arc::new(Lines::new(lines)),
            ..self
        }
    }
}

/// What a server says at its end.
#[cfg(test)]
pub(crate) const GOODBYE: &[u8] = b"\"Goodbye\"";

/// The only machine in front of the next one.
#[cfg(test)]
pub(crate) fn a_front() -> Peer {
    let key = format!("iams-link:{}", "A".repeat(43));
    Peer::try_from(key).unwrap()
}

/// A keeper that listens to a porter in the same process, and what it holds.
#[cfg(test)]
pub(crate) fn beside_a_porter(settings: KeySettings) -> (Reporter, Arc<LocalAuthority>, Held) {
    let mut keeper = Keeper::open(settings.clone()).unwrap();
    keeper.expect_porter();
    keeper.expect_fronts(&[a_front()]);
    let authority = keeper.authority.clone();
    let held = Held {
        keys: keeper.held.keys.clone(),
        records: keeper.held.records.clone(),
        signed: keeper.held.signed,
        has_operators: keeper.held.has_operators,
        appointers: keeper.held.appointers.clone(),
        audit: keeper.held.audit.clone(),
        authority: authority.clone(),
    };
    let (ours, mut theirs) = UnixStream::pair().unwrap();
    std::thread::spawn(move || {
        while let Ok(Some(question)) = receive(&mut theirs) {
            send(&mut theirs, &keeper.answer_porter(question)).unwrap();
        }
    });
    (Reporter::new(ours), authority, held)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::MasterKeyFrom;
    use crate::link::LinkKey;
    use iams_core::UserId;
    use iams_core::model::User;
    use iams_core::password::PasswordHasher;
    use iams_crypto::{Algorithm, jwt};
    use iams_oidc::ProviderConfig;
    use iams_oidc::authority::records::is_genuine;
    use iams_oidc::authority::{InstancesThere, Proof, Rules, Shown, Told, Which};
    use std::num::NonZeroUsize;

    const ISSUER: &str = "https://id.example.com";

    fn keeper() -> (Keeper, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let settings = settings(&dir);
        (Keeper::open(settings).unwrap(), dir)
    }

    fn settings(dir: &tempfile::TempDir) -> KeySettings {
        KeySettings {
            data_dir: dir.path().join("data"),
            master_key: MasterKeyFrom::Folder,
            signing_agent: None,
            may_make_keys: true,
            signing_alg: Algorithm::ES256,
            audit_fsync: false,
            backup_within: 0,
            is_alone: true,
            keeper_key: None,
            rules: Rules::new(&ProviderConfig::new(ISSUER), false, None),
            hashing: runtime::Hashing {
                cost: (64, 1, 1),
                at_once: NonZeroUsize::MIN,
            },
            collector: None,
            operators: None,
            fingerprint: String::new(),
        }
    }

    fn records(dir: &tempfile::TempDir) -> Vec<Record> {
        let path = runtime::audit_path(&dir.path().join("data"));
        iams_audit::read_jsonl(&path).unwrap().0
    }

    fn alarms(dir: &tempfile::TempDir) -> Vec<String> {
        records(dir)
            .into_iter()
            .filter(|r| r.action == "system.keeper_alarm")
            .map(|r| r.details["tried_to"].clone())
            .collect()
    }

    #[test]
    fn it_starts_only_once() {
        let (k, dir) = keeper();
        let again = k.answer(Question::Start(Box::new(settings(&dir)), Around::default()));
        assert!(matches!(again, Answer::Refused));
        assert_eq!(alarms(&dir), ["start again"]);
    }

    #[test]
    fn it_does_not_record_what_it_would_know_itself() {
        let to_stay = [
            "access.administrator_added",
            "access.application",
            "auth.continued",
            "auth.login",
            "emergency.used",
            "oauth.token",
            "saml.statement",
        ];
        for action in ITS_OWN.into_iter().chain(to_stay) {
            let (k, dir) = keeper();
            let event = |outcome| Event::new("somebody", action, outcome);
            let made_up = k.answer(Question::Record(event(Outcome::Success)));
            assert!(matches!(made_up, Answer::Refused), "{action}");
            assert_eq!(alarms(&dir), ["record what did not happen"]);
            // What went wrong is for the server to say.
            let failed = k.answer(Question::Record(event(Outcome::Failure)));
            assert!(matches!(failed, Answer::Recorded(_)), "{action}");
        }
        let nobody_elses = [
            "account.browser_confirmed",
            "account.browser_swapped",
            "decoy.used",
            "front.connected",
            "front.gone",
            "front.refused",
            "policy.refused",
            "provisioning.administrator_left",
            "provisioning.elsewhere",
            "provisioning.token_ends",
            "record.signed_elsewhere",
            "request.not_as_shown",
            "session.overused",
            "session.refused",
            "system.account_enabled",
            "system.administrator_approved",
            "system.approved",
            "system.audit_log_cut",
            "system.audit_log_differs",
            "system.audit_log_not_outside",
            "system.audit_log_outside_again",
            "system.audit_log_touched",
            "system.backup_made",
            "system.backup_overdue",
            "system.backup_restored",
            "system.collector_changed",
            "system.keeper_alarm_elsewhere",
            "system.keeper_alarm_open",
            "system.instance_behind",
            "system.instance_caught_up",
            "system.instance_joined",
            "system.instance_refused",
            "system.instance_twice",
            "system.let_in",
            "system.long_silence",
            "system.master_key_replaced",
            "system.master_key_revoked",
            "system.messages_missing",
            "system.not_approved",
            "system.operators_differ",
            "system.operators_set",
            "system.orders_missing",
            "system.record_outdated",
            "system.records_forged",
            "system.records_found",
            "system.records_gone",
            "system.records_unclear",
            "system.settings_changed",
            "system.restarted",
            "system.run_began",
            "system.run_elsewhere",
            "system.signing_agent_lost",
            "system.stop",
            "system.store_accepted",
            "system.store_older",
            "system.taken_back",
            "system.unrecorded",
        ];
        let is_tried = |action: &&str| nobody_elses.contains(action);
        assert!(NOT_FOR_THE_SERVER.iter().all(is_tried));
        for action in nobody_elses {
            for outcome in [Outcome::Success, Outcome::Denied, Outcome::Failure] {
                let (k, dir) = keeper();
                let made_up = Event::new("system", action, outcome);
                let answer = k.answer(Question::Record(made_up));
                assert!(matches!(answer, Answer::Refused), "{action} {outcome:?}");
                assert_eq!(alarms(&dir), ["record what did not happen"]);
            }
        }
    }

    /// Whoever has the machine with the server can ask whatever they like, from the
    /// first moment on.
    #[test]
    fn a_server_on_another_machine_starts_and_ends_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let fronts = [(); 2].map(|()| LinkKey::generate().public());
        let (client, held) = behind(&fronts, settings(&dir));
        let start = || Event::new("system", "system.start", Outcome::Success);
        // Until it is let in, that is this machine.
        held.audit.record(1, start()).unwrap();
        held.authority.open_for_business().unwrap();
        assert!(alarms(&dir).is_empty());

        let ask = |lane, question: &[u8]| {
            let answer = client.pass_on(1, lane, question);
            String::from_utf8(answer.to_vec()).unwrap()
        };
        let record = |event| serde_json::to_vec(&Question::Record(event)).unwrap();
        let refused = "\"Refused\"";
        assert_eq!(ask(Lane::Log, GOODBYE), refused);
        assert_eq!(ask(Lane::Log, &record(start())), refused);
        assert_eq!(ask(Lane::Keys, b"no question"), refused);
        assert_eq!(ask(Lane::Passwords, b""), refused);
        // That only the machine behind it may say, of this one and of the other one.
        for not_its_own in [Question::Arrives(0), Question::Alarm("x".into(), Some(0))] {
            let question = serde_json::to_vec(&not_its_own).unwrap();
            assert_eq!(ask(Lane::Keys, &question), refused);
        }
        let tried = [
            "send the key keeper away",
            "record what did not happen",
            "confuse the key keeper",
            "pretend to be the porter",
        ];
        assert_eq!(alarms(&dir), tried);
        // Each of them says which machine that was.
        let all = records(&dir);
        let named = all.iter().filter_map(|r| r.details.get("front"));
        let second = fronts[1].to_string();
        assert_eq!(named.collect::<Vec<_>>(), [&second; 4]);
        // The others are still served.
        let real = Event::new("alice", "auth.password", Outcome::Failure);
        for lane in [Lane::Log, Lane::Keys, Lane::Passwords, Lane::Passwords] {
            assert!(ask(lane, &record(real.clone())).starts_with("{\"Recorded\""));
        }
        // Who has asked comes on top of the longest that there may be.
        let mut longest = record(real);
        longest.resize(MAX_MESSAGE as usize, b' ');
        assert!(ask(Lane::Keys, &longest).starts_with("{\"Recorded\""));
        let starts = records(&dir);
        let starts = starts.iter().filter(|r| r.action == "system.start");
        assert_eq!(starts.count(), 1);

        client.goodbye();
        assert_eq!(records(&dir).pop().unwrap().action, "system.stop");
    }

    /// Nobody would know whom to blame.
    #[test]
    fn a_machine_that_there_is_not_gets_no_answer() {
        let (mut k, dir) = keeper();
        k.expect_fronts(&[a_front()]);
        let keeper = Arc::new(k);
        let event = Event::new("alice", "auth.password", Outcome::Failure);
        let question = serde_json::to_vec(&Question::Record(event)).unwrap();
        let asks = |number| {
            let (mut ours, mut theirs) = UnixStream::pair().unwrap();
            let keeper = keeper.clone();
            std::thread::spawn(move || keeper.serve(&mut theirs));
            let parts = [&[link::asked_by(number)], &question[..]];
            send_parts(&mut ours, &parts, MAX_RELAYED).unwrap();
            receive_bytes(&mut ours, MAX_MESSAGE).unwrap().is_some()
        };
        assert_eq!([0, 1, 127].map(asks), [true, false, false]);
        let all = records(&dir);
        assert_eq!(all.iter().filter(|r| r.actor == "alice").count(), 1);
    }

    /// One thread answers several of them, and does things of its own.
    #[test]
    fn an_alarm_names_a_machine_only_while_it_is_answered() {
        let (k, dir) = keeper();
        on_behalf_of(Some("one"), || {
            on_behalf_of(Some("two"), || k.authority.alarm("do this"));
            k.authority.alarm("do that");
        });
        k.authority.alarm("do something else");
        let all = records(&dir);
        let alarms = all.iter().filter(|r| r.action == "system.keeper_alarm");
        let named: Vec<_> = alarms.map(|r| r.details.get("front").cloned()).collect();
        assert_eq!(named, [Some("two".into()), Some("one".into()), None]);
    }

    /// Or each of them would report the same attack. What has been recorded, the key keeper hands
    /// out once, and not always to the one that had it recorded.
    #[test]
    fn all_servers_hear_what_one_of_them_has_reported() {
        let dir = tempfile::tempdir().unwrap();
        let fronts = [(); 2].map(|()| LinkKey::generate().public());
        let (client, held) = behind(&fronts, settings(&dir));
        held.authority.open_for_business().unwrap();
        let exchange = |front, heard: Vec<String>| {
            let ask = Ask::Exchange { say: None, heard };
            let question = serde_json::to_vec(&Question::Ask(Box::new(ask))).unwrap();
            let answer = client.pass_on(front, Lane::Keys, &question);
            match serde_json::from_slice(&answer).unwrap() {
                Answer::Reply(reply) => match *reply {
                    Ok(Reply::Exchange(exchanged)) => exchanged,
                    other => panic!("{other:?}"),
                },
                other => panic!("{other:?}"),
            }
        };
        let has_recorded = |front| {
            let started = Event::new("system", "attack.started", Outcome::Failure);
            let question = serde_json::to_vec(&Question::Record(started)).unwrap();
            client.pass_on(front, Lane::Log, &question);
        };
        // As long as there is only one, nobody else can have done it.
        has_recorded(0);
        assert!(exchange(0, Vec::new()).heard.is_empty());
        assert!(exchange(1, Vec::new()).heard.is_empty());
        has_recorded(1);
        let reported = |heard: &[Told]| {
            let all = heard.iter().flat_map(|told| &told.reported);
            all.map(|r| r.action.clone()).collect::<Vec<_>>()
        };
        let first = exchange(0, Vec::new());
        assert_eq!(reported(&first.heard), ["attack.started"]);
        let told = vec![first.to_tell.unwrap()];
        let second = exchange(1, told.clone());
        assert_eq!(reported(&second.heard), ["attack.started"]);
        assert!(exchange(0, told).heard.is_empty());
    }

    /// Strangers can reach it before anybody knows who they are.
    #[test]
    fn whoever_has_the_connection_to_a_front_gets_nothing_else() {
        let (k, dir) = keeper();
        for action in OF_THE_BACK {
            let event = Event::new("system", action, Outcome::Success);
            let recorded = k.answer_back(Question::Record(event));
            assert!(matches!(recorded, Answer::Recorded(_)), "{action}");
        }
        assert!(alarms(&dir).is_empty());
        let made_up = Event::new("system", "auth.password", Outcome::Failure);
        for question in [
            Question::Record(made_up),
            Question::Ask(Box::new(Ask::WatchKey {})),
            Question::MailKey,
            Question::Notices,
        ] {
            assert!(matches!(k.answer_back(question), Answer::Refused));
        }
        assert_eq!(alarms(&dir), ["do more than pass on questions"]);
    }

    /// Whoever has the server on that machine could keep a server here running that has
    /// come to a halt.
    #[test]
    fn a_front_does_not_speak_for_the_one_behind_it() {
        let (mut k, dir) = keeper();
        k.expect_fronts(&[LinkKey::generate().public()]);
        assert!(matches!(k.answer(Question::Alive), Answer::Alive));
        k.fronts.let_in.store(true, Ordering::SeqCst);
        assert!(matches!(k.answer(Question::Alive), Answer::Refused));
        assert!(matches!(k.answer_back(Question::Alive), Answer::Alive));
        assert!(alarms(&dir).is_empty());
    }

    #[test]
    fn a_mistake_in_the_keeper_costs_one_answer() {
        let (k, _dir) = keeper();
        let lost = k.contained(|| panic!("on purpose"));
        assert!(matches!(lost, Answer::Failed(why) if why.contains("mistake")));
        assert!(matches!(k.contained(|| k.is_alive()), Answer::Alive));
    }

    /// There are only a few of them.
    #[test]
    fn a_line_for_passwords_does_not_get_lost() {
        let lines = Lines::new(vec![UnixStream::pair().unwrap().0]);
        assert!(lines.with_one(|_| iams_fault::is_critical()));
        assert!(!iams_fault::is_critical());
        assert_eq!(lines.free.lock().len(), 1);
    }

    #[test]
    fn everybody_may_own_up_to_a_mistake() {
        let (k, dir) = keeper();
        let mistake = || Question::Record(Event::new("system", MISTAKE, Outcome::Failure));
        assert!(matches!(k.answer(mistake()), Answer::Recorded(_)));
        assert!(matches!(k.answer_porter(mistake()), Answer::Recorded(_)));
        assert!(alarms(&dir).is_empty());
    }

    /// This process has made the line, and has not started itself.
    #[test]
    fn it_ends_nobody_but_the_server() {
        let (line, _other) = UnixStream::pair().unwrap();
        let nobody = Server::at_the_other_end_of(&line);
        assert_eq!(nobody.only_by_number(), None);
        assert!(nobody.number.is_none() && nobody.handle.is_none());
    }

    /// If the settings say so, the server gets no answer after an alarm, whoever has raised
    /// it. The porter does: it has mail to send, and other instances to tell.
    #[test]
    fn after_an_alarm_only_the_porter_gets_answers() {
        for stops in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let mut config = ProviderConfig::new(ISSUER);
            config.stop_after_alarm = stops;
            let settings = KeySettings {
                rules: Rules::new(&config, false, None),
                ..settings(&dir)
            };
            let keeper = Arc::new(Keeper::open(settings).unwrap());
            keeper.expect_porter();
            let (mut server, line) = UnixStream::pair().unwrap();
            keeper.lines.lock().push(line.try_clone().unwrap());
            let for_server = keeper.clone();
            let served = std::thread::spawn(move || for_server.serve(&mut { line }));
            let (mut porter, line) = UnixStream::pair().unwrap();
            let (output, _open) = io::pipe().unwrap();
            let log = tempfile::tempfile().unwrap();
            let _ended = listen_to_porter(&keeper, output, line, log).unwrap();

            let ask = |line: &mut UnixStream, question: Question| {
                send(line, &question).ok()?;
                receive::<Answer>(line).ok()?
            };
            let note = || Question::Record(Event::new("system", "a.note", Outcome::Failure));
            assert!(ask(&mut server, note()).is_some());
            let (mut idle, line) = UnixStream::pair().unwrap();
            keeper.lines.lock().push(line.try_clone().unwrap());
            idle.set_read_timeout(Some(Duration::from_millis(200)))
                .unwrap();
            let alarm = Question::Alarm("do something else".into(), None);
            assert!(matches!(ask(&mut porter, alarm), Some(Answer::Goodbye)));
            assert_eq!(alarms(&dir), ["do something else"]);
            // Whoever waits in there without a question hears of it as well.
            assert_eq!(idle.read(&mut [0]).is_ok_and(|n| n == 0), stops);
            assert_eq!(ask(&mut server, note()).is_none(), stops);
            for _ in 0..2 {
                let notices = ask(&mut porter, Question::Notices);
                assert!(matches!(notices, Some(Answer::Notices(_))));
            }
            drop(server);
            served.join().unwrap();
        }
    }

    /// It could say something else, or use up the only comparison there is.
    #[test]
    fn where_the_log_ends_goes_past_the_server() {
        let (k, dir) = keeper();
        k.expect_porter();
        let events = |action: &str| records(&dir).iter().filter(|r| r.action == action).count();
        for ask in [Ask::AuditEnd {}, Ask::CheckAuditEnds { kept: vec![] }] {
            assert!(matches!(
                k.answer(Question::Ask(Box::new(ask))),
                Answer::Refused
            ));
        }
        for question in [Question::AuditEnd, Question::AuditEnds(vec![])] {
            assert!(matches!(k.answer(question), Answer::Refused));
        }
        // The same thing twice is one alarm.
        let tried = [
            "say where the audit log has ended",
            "pretend to be the porter",
        ];
        assert_eq!(alarms(&dir), tried);

        let Answer::AuditEnd(Some(end)) = k.answer_porter(Question::AuditEnd) else {
            panic!("no end");
        };
        // The start, and the two alarms.
        assert_eq!(end.end.records(), 3);
        let kept = || Question::AuditEnds(vec![end.sealed.clone()]);
        // This log was empty at the start, so what is known of it is about another.
        assert!(matches!(k.answer_porter(kept()), Answer::Goodbye));
        assert_eq!(events(AUDIT_LOG_BEGUN), 1);
        // There is only one start.
        assert!(matches!(k.answer_porter(kept()), Answer::Failed(_)));
        assert_eq!(events(AUDIT_LOG_BEGUN), 1);
    }

    /// It could say that nothing is missing, or that everything is.
    #[test]
    fn what_is_in_the_store_goes_past_the_server() {
        let (k, dir) = keeper();
        k.expect_porter();
        let everything = || StoreList {
            begins: true,
            records: vec![],
            ends: true,
        };
        let shown = Contents::default;
        for ask in [
            Ask::ListStore { part: everything() },
            Ask::LookAt { shown: shown() },
        ] {
            let answer = k.answer(Question::Ask(Box::new(ask)));
            assert!(matches!(answer, Answer::Refused));
        }
        let (list, show) = (
            || Question::StoreList(everything()),
            || Question::LookAt(Box::new(shown())),
        );
        for question in [list(), show()] {
            assert!(matches!(k.answer(question), Answer::Refused));
        }
        let tried = ["say what is in the store", "pretend to be the porter"];
        assert_eq!(alarms(&dir), tried);
        let answer = k.answer_porter(list());
        assert!(matches!(answer, Answer::Strange(s) if s.is_empty()));
        assert!(matches!(k.answer_porter(show()), Answer::Goodbye));
    }

    /// Whoever has taken it over would like to be the only one who knows that an
    /// account was disabled.
    #[test]
    fn what_keepers_tell_each_other_goes_past_the_server() {
        let (k, dir) = keeper();
        k.expect_porter();
        let (tell, hear, obey) = (
            Ask::TellKeepers {
                got: None,
                saved: vec![],
            },
            Ask::HearKeepers {
                messages: vec![],
                signs: None,
            },
            Ask::HearOrders { given: vec![] },
        );
        for ask in [tell, hear, obey] {
            assert!(matches!(
                k.answer(Question::Ask(Box::new(ask))),
                Answer::Refused
            ));
        }
        let tell = || Question::TellKeepers(None, vec![]);
        for question in [
            tell(),
            Question::HearKeepers(vec![], None),
            Question::HearOrders(vec![]),
        ] {
            assert!(matches!(k.answer(question), Answer::Refused));
        }
        let tried = [
            "come between the key keepers",
            "come between the operators and the key keeper",
            "pretend to be the porter",
        ];
        assert_eq!(alarms(&dir), tried);
        assert!(matches!(k.answer_porter(tell()), Answer::ForKeepers(_)));
        // How many there are is no secret.
        let count = k.answer(Question::Ask(Box::new(Ask::Instances {})));
        assert!(
            matches!(count, Answer::Reply(r) if matches!(*r, Ok(Reply::Instances(InstancesThere { there: 1, behind: 0 }))))
        );
    }

    fn keeper_with_collector() -> (Keeper, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let theirs = iams_crypto::SigningKey::generate(Algorithm::EdDSA);
        let collector = iams_audit::outside::CollectorKey::of("log.example.org", &theirs);
        let reader = iams_crypto::hpke::PrivateKey::derive(&[1; 32]);
        let to = crate::sending::Destination {
            key: collector.to_string(),
            reader_key: iams_crypto::b64::encode(reader.public()),
            instance: None,
            alarm_after_secs: 60,
            needed_for_new_powers: false,
        };
        let settings = KeySettings {
            collector: Some(to),
            ..settings(&dir)
        };
        (Keeper::open(settings).unwrap(), dir)
    }

    /// Whoever has taken it over would like to know when nobody is looking, or to say that
    /// everything has got there.
    #[test]
    fn what_goes_to_a_collector_goes_past_the_server() {
        let (k, dir) = keeper_with_collector();
        // Without a porter, the server carries them itself.
        let ask = |ask: Ask| k.answer(Question::Ask(Box::new(ask)));
        assert!(matches!(ask(Ask::Parcel {}), Answer::Reply(r) if r.is_ok()));
        k.expect_porter();
        let lie = || Err("nobody is there".into());
        for asked in [
            Ask::Parcel {},
            Ask::ParcelAnswered { answer: lie() },
            Ask::SayGoodbye {},
        ] {
            assert!(matches!(ask(asked), Answer::Refused));
        }
        for question in [
            Question::Parcel,
            Question::ParcelAnswered(lie()),
            Question::IsOver,
            Question::IsUrgent,
        ] {
            assert!(matches!(k.answer(question), Answer::Refused));
        }
        let tried = [
            "come between the audit log and its collector",
            "pretend to be the porter",
        ];
        assert_eq!(alarms(&dir), tried);
        // How much is waiting is no secret.
        let state = ask(Ask::OutsideLog {});
        let state = matches!(state, Answer::Reply(r)
            if matches!(*r, Ok(Reply::OutsideLog(Some(o))) if o.waiting == 3));
        assert!(state);

        let parcel = |k: &Keeper| match k.answer_porter(Question::Parcel) {
            Answer::Parcel(parcel) => parcel,
            other => panic!("{other:?}"),
        };
        // Three records, and all that anybody can see of them is that there are three.
        let sent = parcel(&k).unwrap();
        assert!(!sent.contains("goodbye") && !sent.contains("keeper_alarm"));
        let answered = k.answer_porter(Question::ParcelAnswered(lie()));
        assert!(matches!(answered, Answer::ParcelAnswered(false)));
        // The porter knows when it has carried the last one.
        let is_over =
            |k: &Keeper| matches!(k.answer_porter(Question::IsOver), Answer::IsOver(true));
        assert!(!is_over(&k));
        assert!(matches!(k.answer(Question::Goodbye), Answer::Goodbye));
        assert!(is_over(&k));
        assert!(parcel(&k).unwrap().contains("\"goodbye\":true"));
    }

    /// Whoever has taken over the server gets no answer before the alarm is on its way. But
    /// nobody waits for a collector that isn't there.
    #[test]
    fn an_alarm_is_gone_before_there_is_an_answer() {
        let (k, _dir) = keeper_with_collector();
        k.expect_porter();
        let k = Arc::new(k);
        let is_urgent = || matches!(k.answer_porter(Question::IsUrgent), Answer::IsUrgent(true));
        let fetched = || match k.answer_porter(Question::Parcel) {
            Answer::Parcel(parcel) => parcel.is_some_and(|p| p.contains("\"alarm\":true")),
            other => panic!("{other:?}"),
        };
        let (mut ours, mut theirs) = UnixStream::pair().unwrap();
        let serving = k.clone();
        let serving = std::thread::spawn(move || serving.serve(&mut theirs));
        let mut ask = |question| {
            let started = Instant::now();
            send(&mut ours, &question).unwrap();
            assert!(receive::<Answer>(&mut ours).unwrap().is_some());
            started.elapsed()
        };
        let most = Duration::from_millis(300);
        // Something else goes on as always.
        assert!(!is_urgent());
        assert!(ask(Question::Ask(Box::new(Ask::OutsideLog {}))) < most);
        ask(Question::Record(Event::new(
            "system",
            "test",
            Outcome::Success,
        )));
        assert!(!is_urgent());

        // The porter comes for it.
        let time = std::thread::scope(|s| {
            let porter = s.spawn(|| {
                while !is_urgent() {
                    std::thread::sleep(Duration::from_millis(20));
                }
                std::thread::sleep(most / 3);
                assert!(fetched() && !is_urgent());
            });
            let time = ask(Question::Notices);
            porter.join().unwrap();
            time
        });
        assert!(time >= most / 3, "{time:?}");

        // It has to wait for the collector, and doesn't come.
        let ask_parcel = |ask: Ask| Question::Ask(Box::new(ask));
        let in_time = most..8 * most;
        let time = ask(ask_parcel(Ask::SayGoodbye {}));
        assert!(in_time.contains(&time), "{time:?}");
        assert!(is_urgent());
        // An intruder would like to stop the keeper with one alarm after the other.
        let started = Instant::now();
        for question in [
            ask_parcel(Ask::Notices {}),
            ask_parcel(Ask::AuditEnd {}),
            Question::Record(Event::new("system", "decoy.used", Outcome::Denied)),
        ] {
            ask(question);
        }
        assert!(started.elapsed() < most, "{:?}", started.elapsed());
        // It couldn't reach the collector, and that is no reason to wait again.
        let answered = |answer: Result<&str, &str>| {
            let answer = answer.map(Into::into).map_err(Into::into);
            k.answer_porter(Question::ParcelAnswered(answer));
        };
        answered(Err("nobody is there"));
        assert!(ask(ask_parcel(Ask::Notices {})) < most);
        // Now it has.
        answered(Ok("{}"));
        let time = ask(ask_parcel(Ask::Notices {}));
        assert!(in_time.contains(&time), "{time:?}");
        drop(ours);
        serving.join().unwrap();
    }

    /// Then the server carries the parcels itself, and it would wait for itself.
    #[test]
    fn without_a_porter_no_alarm_goes_first() {
        let (k, _dir) = keeper_with_collector();
        let k = Arc::new(k);
        let (mut ours, mut theirs) = UnixStream::pair().unwrap();
        let serving = k.clone();
        let serving = std::thread::spawn(move || serving.serve(&mut theirs));
        k.authority.alarm("test");
        assert!(k.authority.has_urgent_records());
        let started = Instant::now();
        send(&mut ours, &Question::Ask(Box::new(Ask::AuditEnd {}))).unwrap();
        assert!(receive::<Answer>(&mut ours).unwrap().is_some());
        let waited = started.elapsed();
        assert!(waited < Duration::from_millis(300), "{waited:?}");
        drop(ours);
        serving.join().unwrap();
    }

    /// It was disabled, and then somebody pulled the plug.
    #[test]
    fn others_hear_what_was_signed_right_before_the_end() {
        let (k, dir) = keeper();
        for (account, changes) in [("one", "disabled"), ("two", "passkey added")] {
            let event = Event::new("system", "record.signed", Outcome::Success)
                .target(account)
                .detail("kind", "account")
                .detail("changes", changes)
                .detail("serial", 7);
            k.held.audit.record(SystemClock.now(), event).unwrap();
        }
        drop(k);
        let k = Keeper::open(settings(&dir)).unwrap();
        k.expect_porter();
        let told = |got| match k.answer_porter(Question::TellKeepers(got, vec![])) {
            Answer::ForKeepers(ForKeepers { message, .. }) => message.map(|(number, _)| number),
            other => panic!("{other:?}"),
        };
        assert_eq!((told(None), told(Some(1))), (Some(1), None));
    }

    /// Or somebody who restarts IAMS every day would never get the weekly mail,
    /// or one each time.
    #[test]
    fn a_restart_does_not_forget_when_there_was_mail() {
        let (k, dir) = keeper();
        k.expect_porter();
        let mailed_at = |k: &Keeper| match k.answer_porter(Question::AuditEnd) {
            Answer::AuditEnd(end) => end.and_then(|end| end.mailed_at),
            other => panic!("{other:?}"),
        };
        let mail = |alert: &str, outcome| {
            let mail = Event::new("system", "alert.email", outcome).detail("alert", alert);
            match k.answer_porter(Question::Record(mail)) {
                Answer::Recorded(record) => record.ts,
                other => panic!("{other:?}"),
            }
        };
        let at = mail("security_notice", Outcome::Success);
        assert_eq!(mailed_at(&k), None, "the porter knows of that one itself");
        std::thread::sleep(Duration::from_millis(1100));
        mail("security_notice", Outcome::Failure);
        mail("password_changed", Outcome::Success);
        drop(k);
        let k = Keeper::open(settings(&dir)).unwrap();
        k.expect_porter();
        assert_eq!(mailed_at(&k), Some(at));
    }

    #[test]
    fn what_contacts_should_hear_of_goes_past_the_server() {
        let (k, dir) = keeper();
        let ask = || k.answer(Question::Ask(Box::new(Ask::Notices {})));
        // It passes them on itself if there is nobody else.
        assert!(matches!(ask(), Answer::Reply(r) if r.is_ok()));
        k.expect_porter();
        assert!(matches!(ask(), Answer::Refused));
        assert!(matches!(k.answer(Question::Notices), Answer::Refused));
        let tried = [
            "keep a notice from the security contacts",
            "pretend to be the porter",
        ];
        assert_eq!(alarms(&dir), tried);
        let Answer::Notices(new) = k.answer_porter(Question::Notices) else {
            panic!("no notices");
        };
        // They hear of that, too.
        let told = format!("{new:?}");
        assert!(tried.iter().all(|t| told.contains(t)), "{told}");
        assert_eq!(alarms(&dir).len(), 2);
    }

    /// Applications sign out whoever IAMS says. Even for those who really were,
    /// it is not the server that says so.
    #[test]
    fn the_server_cannot_speak_to_applications() {
        let (k, dir) = keeper();
        let authority = &k.held.authority;
        let mut alice = User::new(iams_core::TenantId::generate(), "alice".into(), 1);
        alice.tokens_valid_after = SystemClock.now();
        let alice = authority.change_user(None, Box::new(alice), Proof::Setup);
        let alice = alice.unwrap();
        let app = OAuthClient {
            client_id: "shop".into(),
            tenant_id: alice.tenant_id,
            name: "Shop".into(),
            kind: iams_core::model::ClientKind::Public,
            redirect_uris: vec!["https://shop.example/cb".into()],
            allowed_scopes: ["openid".to_string()].into(),
            backchannel_logout_uri: Some("https://shop.example/out".into()),
            networks: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            own_sign_in: false,
            created_at: 1,
            card: Default::default(),
        };
        let app = authority.change_client(None, app, Proof::Setup).unwrap();
        let ask = || {
            let (user, client) = (alice.clone(), Box::new(app.clone()));
            k.answer(Question::Ask(Box::new(Ask::LogoutToken {
                user,
                client,
                session: None,
            })))
        };
        // Unless there is nobody else.
        assert!(matches!(ask(), Answer::Reply(r) if r.is_ok()));
        k.expect_porter();
        assert!(matches!(ask(), Answer::Refused));
        let question = || Question::LogoutToken(alice.clone(), Box::new(app.clone()), None);
        assert!(matches!(k.answer(question()), Answer::Refused));
        let tried = [
            "speak to an application in the name of IAMS",
            "pretend to be the porter",
        ];
        assert_eq!(alarms(&dir), tried);
        let said = k.answer_porter(question());
        assert!(matches!(said, Answer::LogoutToken(Ok(_))), "{said:?}");
        // What became of it is for the porter to say, too.
        for action in SENT {
            let event = || Event::new("system", action, Outcome::Failure);
            let said = k.answer(Question::Record(event()));
            assert!(matches!(said, Answer::Refused), "{action}");
            let said = k.answer_porter(Question::Record(event()));
            assert!(matches!(said, Answer::Recorded(_)), "{action}");
        }
        assert_eq!(alarms(&dir)[2], "record what did not happen");
    }

    #[test]
    fn it_believes_a_new_server_only_until_that_listens() {
        let (k, dir) = keeper();
        let new = || {
            let user = User::new(iams_core::TenantId::generate(), "eve".into(), 1);
            let ask = Ask::ChangeUser {
                before: None,
                after: Box::new(user),
                proof: Proof::Setup,
            };
            k.answer(Question::Ask(Box::new(ask)))
        };
        assert!(matches!(new(), Answer::Reply(r) if r.is_ok()));
        assert_eq!(k.held.signed, Signed::NewFolder);
        k.answer(Question::Ask(Box::new(Ask::Open {})));
        assert!(matches!(new(), Answer::Reply(r) if matches!(*r, Err(Refusal::Forbidden(_)))));
        assert_eq!(alarms(&dir), ["set itself up again"]);
        // Nor does the next one start over with what is in the store.
        drop(k);
        let next = Keeper::open(settings(&dir)).unwrap();
        assert_eq!(next.held.signed, Signed::Completely);
    }

    /// A keeper in a thread, and the server's end of the line.
    fn hired(k: Keeper) -> (Client, Vec<std::thread::JoinHandle<()>>) {
        let k = Arc::new(k);
        let mut threads = Vec::new();
        // As in real life: they go from one side to the other.
        let (ours, theirs) = UnixStream::pair().unwrap();
        let (mine, passed) = (0..4)
            .map(|_| UnixStream::pair().unwrap())
            .unzip::<_, _, Vec<_>, Vec<_>>();
        let passed: Vec<_> = passed.into_iter().map(OwnedFd::from).collect();
        pass_on(&ours, &passed).unwrap();
        drop(passed);
        let received = take_over(&theirs).unwrap();
        assert_eq!(received.len(), 4);
        for mut line in received.into_iter().map(UnixStream::from) {
            let k = k.clone();
            threads.push(std::thread::spawn(move || k.serve(&mut line)));
        }
        let mut mine = mine;
        let [keys, log] = [(); 2].map(|()| Arc::new(Line(Mutex::new(mine.pop().unwrap()))));
        let client = Client {
            keys,
            passwords: Arc::new(Lines::new(mine)),
            log,
            own: None,
            made: Arc::default(),
            leaving: Arc::default(),
        };
        (client, threads)
    }

    /// Making one takes up to a second. Tokens, sign-ins and everything else have one line.
    #[test]
    fn nobody_waits_for_the_key_of_an_application() {
        let (k, _dir) = keeper();
        let app = OAuthClient {
            client_id: "old".into(),
            tenant_id: iams_core::TenantId::generate(),
            name: "Old".into(),
            kind: iams_core::model::ClientKind::Saml(
                serde_json::from_value(serde_json::json!({ "entity_id": "old" })).unwrap(),
            ),
            redirect_uris: vec!["https://old.example/acs".into()],
            allowed_scopes: ["openid".to_string()].into(),
            backchannel_logout_uri: None,
            networks: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            own_sign_in: false,
            created_at: 1,
            card: Default::default(),
        };
        let app = (k.held.authority)
            .change_client(None, app, Proof::Setup)
            .unwrap();
        let (client, threads) = hired(k);
        let authority: &dyn Authority = &client;
        let certificate = |next: bool| authority.certificate(app.clone(), next);
        // Something that was refused made no key.
        let forged = OAuthClient {
            name: "Mine".into(),
            ..app.clone()
        };
        assert!(authority.certificate(forged, false).is_err());
        // While these lines are busy. None if no other one is used.
        let meanwhile = |next: bool, release: Box<dyn FnOnce() + '_>| {
            let (answered, answers) = std::sync::mpsc::channel();
            std::thread::scope(|s| {
                s.spawn(move || answered.send(certificate(next)));
                let answer = answers.recv_timeout(Duration::from_secs(60));
                release();
                answer.ok().map(Result::unwrap)
            })
        };
        for next in [false, true] {
            let busy = client.keys.0.lock();
            let first = meanwhile(next, Box::new(|| drop(busy)));
            assert!(first.is_some());
            // From then on, nobody who signs in waits for those who guess passwords.
            let busy = std::mem::take(&mut *client.passwords.free.lock());
            let give_back = || {
                client.passwords.free.lock().extend(busy);
                client.passwords.one_is_free.notify_one();
            };
            assert_eq!(meanwhile(next, Box::new(give_back)), first);
        }
        client.goodbye();
        drop(client);
        for t in threads {
            t.join().unwrap();
        }
    }

    #[test]
    fn the_server_can_work_with_it() {
        let (k, dir) = keeper();
        let public = VerifyingKey::from_jwk(k.held.records.jwk()).unwrap();
        let (client, threads) = hired(k);
        let now = SystemClock.now();
        let authority: &dyn Authority = &client;

        let hasher = PasswordHasher::insecure_fast_for_tests();
        let mut user = User::new(iams_core::TenantId::generate(), "alice".into(), now);
        let plain = hasher.hash("a password").unwrap();
        user.password_hash = Some(plain.clone());
        let user = authority.change_user(None, Box::new(user), Proof::Setup);
        let user = user.unwrap();
        assert!(is_genuine(&public, &*user));
        let stored = user.password_hash.clone().unwrap();
        // What Argon2id makes of it is nowhere to be seen.
        let result = plain.rsplit('$').next().unwrap();
        assert!(!stored.contains(result), "{stored}");
        let check = |password: &str| {
            let user = Some(user.clone());
            authority.check_password(
                user,
                Which::Current,
                password.into(),
                "f".into(),
                None,
                Shown::Nothing,
            )
        };
        assert!(check("a password").is_ok());
        let wrong = check("another").unwrap_err();
        assert_eq!(wrong, Refusal::Wrong("bad_password".into()));
        // More at the same time than there are lines for.
        std::thread::scope(|s| {
            for _ in 0..20 {
                s.spawn(|| check("a password").unwrap());
            }
        });

        // Neither kind of question waits for the other.
        let (answered, answers) = std::sync::mpsc::channel();
        std::thread::scope(|s| {
            let busy = client.keys.0.lock();
            s.spawn(|| answered.send(check("a password").is_ok()));
            let answer = answers.recv_timeout(Duration::from_secs(30));
            drop(busy);
            assert_eq!(answer, Ok(true));
        });
        let busy = std::mem::take(&mut *client.passwords.free.lock());
        assert!(authority.challenge().is_ok());
        *client.passwords.free.lock() = busy;

        // Records carry the time they were made, whatever the server says.
        let log = AuditLog::held_elsewhere(Box::new(client.clone()));
        let event = Event::new("system", "system.start", Outcome::Success);
        let record = log.record(0, event).unwrap();
        assert!(record.ts >= now);
        // An event that is too long is an error, not the end of the server.
        let endless = "x".repeat(MAX_MESSAGE as usize);
        let event = Event::new(&endless, "test", Outcome::Success);
        assert!(log.record(0, event).is_err());
        let too_long = authority.alert_link(UserId::generate(), endless);
        assert!(matches!(too_long, Err(Refusal::Failed(_))));

        client.goodbye();
        // Already on record, while the server is still there.
        let data = dir.path().join("data");
        let secrets = crate::keystore::load_secrets(&data, &MasterKeyFrom::Folder).unwrap();
        let path = runtime::audit_path(&data);
        let verified = runtime::verify_audit_log(&path, &secrets.audit_key).unwrap();
        // Between those of the server, what was signed for it at the start.
        assert_eq!(verified.count, 4);
        let first: Vec<_> = records(&dir)[..2]
            .iter()
            .map(|r| r.action.clone())
            .collect();
        assert_eq!(first, [RUN_BEGAN, "record.signed"]);
        let last = records(&dir).pop().unwrap();
        assert_eq!(last.action, "system.stop");
        assert_eq!(last.outcome, Outcome::Success);
        // Whoever asks for more after that gets no answer on either line.
        let mut others = std::mem::take(&mut *client.passwords.free.lock());
        let (mut keys, mut log) = (client.keys.0.lock(), client.log.0.lock());
        for line in others.iter_mut().chain([&mut *keys, &mut *log]) {
            let event = Event::new("a", "test", Outcome::Success);
            send(line, &Question::Record(event)).unwrap();
            assert!(receive::<Answer>(line).unwrap().is_none());
        }
        for t in threads {
            t.join().unwrap();
        }
        let after = runtime::verify_audit_log(&path, &secrets.audit_key).unwrap();
        assert_eq!(after.count, verified.count);
    }

    /// A page may come from one of several servers, and go back to another.
    #[test]
    fn servers_with_the_same_master_key_can_read_what_was_typed() {
        let (one, dir) = keeper();
        let master = dir.path().join("data/master.key");
        let folder = tempfile::tempdir().unwrap();
        let mut second = settings(&folder);
        second.master_key = MasterKeyFrom::File(master);
        let asks = |k: &Keeper| -> Arc<dyn Authority> { k.authority.clone() };
        let early = asks(&one).challenge().unwrap();
        let same = Keeper::open(second).unwrap();
        let (stranger, _dir) = keeper();
        std::thread::sleep(Duration::from_secs(1));
        let late = asks(&one).challenge().unwrap();
        let key = |k: &Keeper, challenge: &str| asks(k).typing_key(challenge.into());
        assert_eq!(key(&one, &late).unwrap(), key(&same, &late).unwrap());
        assert!(key(&stranger, &late).is_err());
        // For all it knows, somebody has used that one before it started.
        assert!(key(&one, &early).is_ok());
        assert_eq!(key(&same, &early).unwrap_err(), Refusal::Expired);
    }

    /// The keeper never signs a text that somebody hands to it, and its public
    /// key is no use for signing.
    #[test]
    fn the_server_cannot_sign_anything() {
        let (k, _dir) = keeper();
        let public = VerifyingKey::from_jwk(k.held.keys.active().verifying_key().jwk()).unwrap();
        let ring = KeyRing::new(SigningKey::held_elsewhere(public));
        let claims = serde_json::json!({ "iss": ISSUER, "aud": ISSUER, "exp": u64::MAX });
        let token = jwt::encode(ring.active(), jwt::TYP_ACCESS_TOKEN, &claims);
        let expected = jwt::Validation {
            issuer: ISSUER,
            audience: ISSUER,
            typ: jwt::TYP_ACCESS_TOKEN,
            now: SystemClock.now(),
            leeway: 0,
        };
        assert!(jwt::decode::<Value>(&k.held.keys, &token, &expected).is_err());
    }

    #[test]
    fn messages_that_claim_to_be_huge_are_not_believed() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        a.write_all(&u32::MAX.to_le_bytes()).unwrap();
        // Whoever believed it would wait for the rest.
        b.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let read = receive::<Question>(&mut b);
        assert_eq!(read.unwrap_err().kind(), ErrorKind::InvalidData);
        drop(a);
        assert!(receive::<Question>(&mut b).unwrap().is_none());
    }
}
