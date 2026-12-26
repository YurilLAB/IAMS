//! The key keeper: a second process that holds what an intruder wants most.
//!
//! ```text
//!              ┌───────────────────────┐ who is this?  ┌──────────────────────┐
//! internet ──► │ server                │ tokens, please│ keeper               │
//!              │ HTTP, sign-in, store, │ ────────────► │ authority, keys,     │
//!              │ database, mail        │ record event  │ audit log            │
//!              └───────────────────────┘               └──────────────────────┘
//! ```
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
//!   that ends without saying so.

#![cfg(target_os = "linux")]

use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use iams_audit::{AuditError, AuditLog, Event, Outcome, Record, Recorder};
use iams_core::{Clock, SystemClock};
use iams_crypto::{Algorithm, KeyRing, SigningKey, VerifyingKey};
use iams_oidc::authority::{Ask, Authority, LocalAuthority, Refusal, Reply, Rules, Signed};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::config::Config;
use crate::confine::{self, Confinement, Needs};
use crate::runtime::{self, Held, StartupError};

/// More than any question or answer needs.
const MAX_MESSAGE: u32 = 1024 * 1024;
/// Writing to a busy disk can take a while, but not this long.
const PATIENCE: Duration = Duration::from_secs(60);
/// Events that the authority records itself, when they are true.
const ITS_OWN: [&str; 4] = [
    "auth.login",
    "oauth.token",
    "record.signed",
    "system.keeper_alarm",
];

/// What the server tells the keeper once, before it listens to anybody.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Settings {
    data_dir: PathBuf,
    master_key: Option<PathBuf>,
    signing_alg: Algorithm,
    audit_fsync: bool,
    rules: Rules,
}

#[derive(Debug, Serialize, Deserialize)]
enum Question {
    Start(Box<Settings>),
    Ask(Box<Ask>),
    Record(Event),
    /// The server is about to end, as it should.
    Goodbye,
}

#[derive(Debug, Serialize, Deserialize)]
enum Answer {
    Started(Started),
    Reply(Box<Result<Reply, Refusal>>),
    Recorded(Box<Record>),
    Goodbye,
    /// It did not work.
    Failed(String),
    /// The server has no business asking that.
    Refused,
}

#[derive(Debug, Serialize, Deserialize)]
struct Started {
    active: Value,
    retired: Vec<Value>,
    records: Value,
    signed: Signed,
    gaps: Vec<String>,
}

fn send(stream: &mut UnixStream, message: &impl Serialize) -> io::Result<()> {
    let json = Zeroizing::new(serde_json::to_vec(message)?);
    let len = u32::try_from(json.len()).ok().filter(|n| *n <= MAX_MESSAGE);
    let len = len.ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "message too long"))?;
    // In one piece, or the other side wakes up twice.
    let mut frame = Zeroizing::new(Vec::with_capacity(json.len() + 4));
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(&json);
    stream.write_all(&frame)
}

/// The next message, or nothing if the other side is gone.
fn receive<T: for<'a> Deserialize<'a>>(stream: &mut UnixStream) -> io::Result<Option<T>> {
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
    if len > MAX_MESSAGE {
        return Err(io::Error::new(ErrorKind::InvalidData, "message too long"));
    }
    let mut json = Zeroizing::new(vec![0; len as usize]);
    stream.read_exact(&mut json)?;
    Ok(Some(serde_json::from_slice(&json)?))
}

// ---------------------------------------------------------------------------
// The server's side
// ---------------------------------------------------------------------------

/// One connection to the keeper. Questions wait for each other.
#[derive(Debug)]
struct Line(Mutex<UnixStream>);

impl Line {
    fn ask(&self, question: &Question) -> Answer {
        let mut stream = self.0.lock();
        let answer = send(&mut stream, question).and_then(|()| receive(&mut stream));
        match answer {
            Ok(Some(answer)) => answer,
            Ok(None) => lost("it has ended"),
            // The question itself was impossible; the connection is fine.
            Err(e) if e.kind() == ErrorKind::InvalidInput => Answer::Failed(e.to_string()),
            Err(e) => lost(&e.to_string()),
        }
    }
}

/// Without its keys and audit log the server can do nothing right, so it stops
/// and leaves starting afresh to the service manager.
fn lost(why: &str) -> ! {
    tracing::error!("lost the key keeper ({why}); stopping");
    std::process::exit(1);
}

/// What to say when an answer doesn't fit the question.
fn no_answer(answer: Answer) -> String {
    match answer {
        Answer::Failed(why) => why,
        _ => "refused by the key keeper".into(),
    }
}

/// The server's connections to the keeper: one for keys, one for the log, so
/// that checking a password doesn't wait for the disk.
#[derive(Debug, Clone)]
pub struct Client {
    keys: Arc<Line>,
    log: Arc<Line>,
    leaving: Arc<AtomicBool>,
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

/// Start the keeper of this program, and have it open the keys and the log.
/// `master_key` is the credential with that key, if there is one.
pub fn hire(cfg: &Config, master_key: Option<PathBuf>) -> Result<Hired, HireError> {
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

    let settings = Settings {
        data_dir: cfg.server.data_dir.clone(),
        master_key,
        signing_alg: cfg.server.signing_alg,
        audit_fsync: cfg.server.audit_fsync,
        rules: runtime::rules(cfg),
    };
    send(&mut keys, &Question::Start(Box::new(settings)))?;
    // Checking a long audit log takes time, so there is no limit yet.
    let started = match receive(&mut keys)? {
        Some(Answer::Started(started)) => started,
        Some(Answer::Failed(why)) => return Err(HireError::Startup(why)),
        _ => return Err(io::Error::other("it ended early").into()),
    };
    for stream in [&keys, &log] {
        stream.set_read_timeout(Some(PATIENCE))?;
        stream.set_write_timeout(Some(PATIENCE))?;
    }
    let client = Client {
        keys: Arc::new(Line(Mutex::new(keys))),
        log: Arc::new(Line(Mutex::new(log))),
        leaving: Arc::default(),
    };
    let public = |jwk: &Value| {
        VerifyingKey::from_jwk(jwk).map_err(|e| HireError::Startup(format!("signing key: {e}")))
    };
    let active = SigningKey::held_elsewhere(public(&started.active)?);
    let retired = started.retired.iter().map(public);
    let keys = KeyRing::with_retired(active, retired.collect::<Result<_, _>>()?);
    Ok(Hired {
        held: Held {
            keys: Arc::new(keys),
            records: public(&started.records)?,
            authority: Arc::new(client.clone()),
            audit: Arc::new(AuditLog::held_elsewhere(Box::new(client.clone()))),
            signed: started.signed,
        },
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
                    lost(&ended.map_or_else(|e| e.to_string(), |status| status.to_string()));
                }
            })
            .map(drop)
    }
}

impl Client {
    /// Tell the keeper that the server ends because it was asked to. Nothing
    /// can be signed or recorded afterwards.
    pub fn goodbye(&self) {
        self.leaving.store(true, Ordering::SeqCst);
        self.log.ask(&Question::Goodbye);
    }
}

impl Authority for Client {
    fn ask(&self, question: Ask) -> Result<Reply, Refusal> {
        let reply = match self.keys.ask(&Question::Ask(Box::new(question))) {
            Answer::Reply(reply) => *reply,
            other => Err(Refusal::Failed(no_answer(other))),
        };
        if let Err(Refusal::Forbidden(why)) = &reply {
            tracing::error!(why, "the key keeper refused");
        }
        reply
    }
}

impl Recorder for Client {
    fn record(&self, event: Event) -> Result<Record, AuditError> {
        match self.log.ask(&Question::Record(event)) {
            Answer::Recorded(record) => Ok(*record),
            other => Err(io::Error::other(no_answer(other)).into()),
        }
    }
}

// ---------------------------------------------------------------------------
// The keeper's side
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct Keeper {
    held: Held,
    authority: Arc<LocalAuthority>,
    /// The server has recorded something, so it got through its start-up.
    in_use: AtomicBool,
    /// It has said goodbye. Whoever still asks for something is not the server.
    closed: AtomicBool,
}

/// The life of a keeper process: `iams keeper`, which only `iams serve` starts.
pub fn run() -> Result<(), String> {
    // For `ps` and `top`, which would show "exe".
    let _ = rustix::thread::set_name(c"iams-keeper");
    let line = |fd: io::Result<OwnedFd>| fd.map(UnixStream::from).map_err(|e| e.to_string());
    let mut keys = line(io::stdin().as_fd().try_clone_to_owned())?;
    let mut log = line(io::stdout().as_fd().try_clone_to_owned())?;
    let settings = match receive(&mut keys) {
        Ok(Some(Question::Start(settings))) => settings,
        _ => return Err("`iams serve` starts this by itself; there is no need to".into()),
    };
    // Service managers often send this to every process of a service. The
    // server still has events to record then, and ends the keeper by hanging up.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let _ignored = {
        use tokio::signal::unix::{SignalKind, signal};
        let _on = runtime.enter();
        [
            SignalKind::terminate(),
            SignalKind::interrupt(),
            SignalKind::hangup(),
        ]
        .map(signal)
    };

    let ready = Keeper::open(*settings).and_then(|keeper| {
        let limits = confine::confine(&Needs::of_keeper()).map_err(StartupError::Other)?;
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
    send(&mut keys, &Answer::Started(keeper.introduce(&limits))).map_err(|e| e.to_string())?;

    let for_log = keeper.clone();
    let log = std::thread::Builder::new()
        .name("keeper-log".into())
        .spawn(move || for_log.serve(&mut log))
        .map_err(|e| e.to_string())?;
    keeper.serve(&mut keys);
    let _ = log.join();
    if keeper.closed.load(Ordering::SeqCst) {
        return Ok(());
    }
    // Nobody else is left to tell. This is what a crash looks like, and also
    // what is left of an intruder who ran into the limits of the server.
    tracing::error!("the server ended without saying so: it crashed or was killed");
    keeper
        .record_stop(Outcome::Failure, "crashed or was killed", SystemClock.now())
        .map_err(|e| e.to_string())
}

impl Keeper {
    fn open(settings: Settings) -> Result<Self, StartupError> {
        let (held, authority) = runtime::open_keys(
            &settings.data_dir,
            settings.master_key.as_deref(),
            settings.signing_alg,
            settings.audit_fsync,
            settings.rules,
        )?;
        Ok(Self {
            held,
            authority,
            in_use: AtomicBool::new(false),
            closed: AtomicBool::new(false),
        })
    }

    fn introduce(&self, limits: &Confinement) -> Started {
        let jwk = |key: &VerifyingKey| key.jwk().clone();
        let keys = &self.held.keys;
        Started {
            active: jwk(keys.active().verifying_key()),
            retired: keys.retired().iter().map(jwk).collect(),
            records: jwk(&self.held.records),
            signed: self.held.signed,
            gaps: limits.gaps().into_iter().map(str::to_string).collect(),
        }
    }

    /// Answer until the server is gone.
    fn serve(&self, stream: &mut UnixStream) {
        // Anything unreadable ends the conversation, and with it the server.
        while let Ok(Some(question)) = receive(stream) {
            if self.closed.load(Ordering::SeqCst) || send(stream, &self.answer(question)).is_err() {
                break;
            }
        }
    }

    /// The end of a server that got through its start-up.
    fn record_stop(&self, outcome: Outcome, how: &str, now: u64) -> Result<(), AuditError> {
        if self.in_use.load(Ordering::SeqCst) {
            let event = Event::new("system", "system.stop", outcome).detail("how", how);
            self.held.audit.record(now, event)?;
        }
        Ok(())
    }

    fn answer(&self, question: Question) -> Answer {
        let now = SystemClock.now();
        match question {
            Question::Ask(ask) => Answer::Reply(Box::new(self.authority.ask(*ask))),
            Question::Record(event) => {
                if event.outcome == Outcome::Success && ITS_OWN.contains(&event.action.as_str()) {
                    self.authority.alarm("record what did not happen");
                    return Answer::Refused;
                }
                self.in_use.store(true, Ordering::SeqCst);
                match self.held.audit.record(now, event) {
                    Ok(record) => Answer::Recorded(Box::new(record)),
                    Err(e) => Answer::Failed(e.to_string()),
                }
            }
            Question::Goodbye => {
                self.closed.store(true, Ordering::SeqCst);
                // Before answering: in a container, the end of the server is
                // the end of every other process.
                match self.record_stop(Outcome::Success, "as asked", now) {
                    Ok(()) => Answer::Goodbye,
                    Err(e) => Answer::Failed(e.to_string()),
                }
            }
            Question::Start(_) => {
                self.authority.alarm("start again");
                Answer::Refused
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iams_core::UserId;
    use iams_core::model::User;
    use iams_core::password::PasswordHasher;
    use iams_crypto::{b64, jwt};
    use iams_oidc::ProviderConfig;
    use iams_oidc::authority::records::is_genuine;
    use iams_oidc::authority::{Proof, Which};

    const ISSUER: &str = "https://id.example.com";

    fn keeper() -> (Keeper, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let settings = settings(&dir);
        (Keeper::open(settings).unwrap(), dir)
    }

    fn settings(dir: &tempfile::TempDir) -> Settings {
        Settings {
            data_dir: dir.path().join("data"),
            master_key: None,
            signing_alg: Algorithm::ES256,
            audit_fsync: false,
            rules: Rules::new(&ProviderConfig::new(ISSUER), false, None),
        }
    }

    fn records(dir: &tempfile::TempDir) -> Vec<Record> {
        iams_audit::read_jsonl(&runtime::audit_path(&dir.path().join("data"))).unwrap()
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
        let again = k.answer(Question::Start(Box::new(settings(&dir))));
        assert!(matches!(again, Answer::Refused));
        assert_eq!(alarms(&dir), ["start again"]);
    }

    #[test]
    fn it_does_not_record_what_it_would_know_itself() {
        for action in ITS_OWN {
            let (k, dir) = keeper();
            let event = |outcome| Event::new("somebody", action, outcome);
            let made_up = k.answer(Question::Record(event(Outcome::Success)));
            assert!(matches!(made_up, Answer::Refused), "{action}");
            assert_eq!(alarms(&dir), ["record what did not happen"]);
            // What went wrong is for the server to say.
            let failed = k.answer(Question::Record(event(Outcome::Failure)));
            assert!(matches!(failed, Answer::Recorded(_)), "{action}");
        }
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
        assert_eq!(k.held.signed, Signed::NotYet);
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
        let [keys, log] = [(); 2].map(|()| {
            let (ours, mut theirs) = UnixStream::pair().unwrap();
            let k = k.clone();
            threads.push(std::thread::spawn(move || k.serve(&mut theirs)));
            Arc::new(Line(Mutex::new(ours)))
        });
        let client = Client {
            keys,
            log,
            leaving: Arc::default(),
        };
        (client, threads)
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
            let derived = hasher.derive(password, &stored).unwrap();
            let derived = b64::encode(&*derived);
            authority.check_password(user.clone(), Which::Current, derived, "f".into())
        };
        assert!(check("a password").is_ok());
        assert_eq!(check("another"), Err(Refusal::Wrong("bad_password".into())));

        // Records carry the time they were made, whatever the server says.
        let log = AuditLog::held_elsewhere(Box::new(client.clone()));
        let event = Event::new("a", "test", Outcome::Success);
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
        let secrets = crate::keystore::load_secrets(&data, None).unwrap();
        let path = runtime::audit_path(&data);
        let verified = runtime::verify_audit_log(&path, &secrets.audit_key).unwrap();
        assert_eq!(verified.count, 2);
        let last = records(&dir).pop().unwrap();
        assert_eq!(last.action, "system.stop");
        assert_eq!(last.outcome, Outcome::Success);
        // Whoever asks for more after that gets no answer on either line.
        for line in [&client.keys, &client.log] {
            let mut line = line.0.lock();
            let event = Event::new("a", "test", Outcome::Success);
            send(&mut line, &Question::Record(event)).unwrap();
            assert!(receive::<Answer>(&mut line).unwrap().is_none());
        }
        for t in threads {
            t.join().unwrap();
        }
        let after = runtime::verify_audit_log(&path, &secrets.audit_key).unwrap();
        assert_eq!(after.count, 2);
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
