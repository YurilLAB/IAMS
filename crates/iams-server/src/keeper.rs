//! The key keeper: a second process that holds what an intruder wants most.
//!
//! ```text
//!              ┌───────────────────────┐  sign, seal,   ┌──────────────────────┐
//! internet ──► │ server                │  check a code  │ keeper               │
//!              │ HTTP, sign-in, store, │ ─────────────► │ master key, signing  │
//!              │ database, mail        │  record event  │ keys, audit log      │
//!              └───────────────────────┘                └──────────────────────┘
//! ```
//!
//! The server never sees a private key. It asks the keeper to use it, over a
//! pair of connected sockets that nobody else can reach. The keeper has no
//! network and can't open files; it answers a handful of questions, and
//! checks them, because one day an intruder may be asking:
//!
//! * it signs tokens of this issuer that expire soon, and nothing else;
//! * it checks authenticator-app codes, but doesn't give out the seeds;
//! * it adds to the audit log, with the time it is, and changes nothing there;
//! * a question that the server never asks is an alarm, and so is a server
//!   that ends without saying so.

#![cfg(target_os = "linux")]

use std::collections::{BTreeMap, BTreeSet};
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
use iams_core::{Clock, SystemClock, UserId};
use iams_crypto::jwt::{TYP_ACCESS_TOKEN, TYP_ID_TOKEN};
use iams_crypto::{Algorithm, KeyRing, RemoteSigner, SealError, SigningKey, VerifyingKey, b64};
use iams_mfa::TotpConfig;
use iams_oidc::Provider;
use iams_oidc::alert::{LINK_CONTEXT, link_date};
use iams_oidc::vault::Vault;
use parking_lot::Mutex;
use serde::de::{Error as _, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::config::Config;
use crate::confine::{self, Confinement, Needs};
use crate::runtime::{self, StartupError};

/// More than any question or answer needs.
const MAX_MESSAGE: u32 = 1024 * 1024;
/// Writing to a busy disk can take a while, but not this long.
const PATIENCE: Duration = Duration::from_secs(60);
/// The clock may be set between question and answer.
const LEEWAY_SECS: u64 = 60;
/// Refused questions are recorded this often at most, so that nobody can fill
/// the disk with them.
const ALARM_EVERY_SECS: u64 = 60;

/// What the server tells the keeper once, before it listens to anybody.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Settings {
    data_dir: PathBuf,
    signing_alg: Algorithm,
    audit_fsync: bool,
    issuer: String,
    max_token_ttl: u64,
}

#[derive(Debug, Serialize, Deserialize)]
enum Question {
    Start(Settings),
    /// Sign a token: `header.payload`, ready for signing.
    Sign(String),
    /// Encrypt a secret. Both in base64url.
    Seal {
        context: String,
        plaintext: String,
    },
    Open {
        context: String,
        sealed: String,
    },
    CheckTotp {
        user: UserId,
        sealed_seed: String,
        code: String,
        last_used_step: Option<u64>,
        cfg: TotpConfig,
    },
    Record(Event),
    /// The server is about to end, as it should.
    Goodbye,
}

#[derive(Debug, Serialize, Deserialize)]
enum Answer {
    Started(Started),
    /// A signature or an opened secret, in base64url.
    Bytes(String),
    Sealed(String),
    Step(Option<u64>),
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
            Ok(Some(Answer::Refused)) => {
                tracing::error!("the key keeper refused to answer");
                Answer::Refused
            }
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
/// that signing doesn't wait for the disk.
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
    /// For everything that needs a key.
    pub client: Client,
    /// Public keys, with a private one that the keeper uses.
    pub keys: KeyRing,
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
pub fn hire(cfg: &Config) -> Result<Hired, HireError> {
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

    let sec = &cfg.security;
    let settings = Settings {
        data_dir: cfg.server.data_dir.clone(),
        signing_alg: cfg.server.signing_alg,
        audit_fsync: cfg.server.audit_fsync,
        issuer: cfg.server.issuer.clone(),
        max_token_ttl: sec.access_token_ttl_secs.max(sec.id_token_ttl_secs),
    };
    send(&mut keys, &Question::Start(settings))?;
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
    let active = SigningKey::held_elsewhere(public(&started.active)?, Arc::new(client.clone()));
    let retired = started.retired.iter().map(public);
    Ok(Hired {
        keys: KeyRing::with_retired(active, retired.collect::<Result<_, _>>()?),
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

    fn bytes(answer: Answer) -> Option<Vec<u8>> {
        match answer {
            Answer::Bytes(b) => b64::decode(&b),
            _ => None,
        }
    }
}

impl RemoteSigner for Client {
    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let token = String::from_utf8_lossy(msg).into_owned();
        Self::bytes(self.keys.ask(&Question::Sign(token))).unwrap_or_default()
    }
}

impl Vault for Client {
    fn seal(&self, context: &[u8], plaintext: &[u8]) -> String {
        let answer = self.keys.ask(&Question::Seal {
            context: b64::encode(context),
            plaintext: b64::encode(plaintext),
        });
        match answer {
            Answer::Sealed(sealed) => sealed,
            // Opens as nothing at all.
            _ => String::new(),
        }
    }

    fn open(&self, context: &[u8], sealed: &str) -> Result<Zeroizing<Vec<u8>>, SealError> {
        let answer = self.keys.ask(&Question::Open {
            context: b64::encode(context),
            sealed: sealed.to_string(),
        });
        Self::bytes(answer)
            .map(Zeroizing::new)
            .ok_or(SealError::Invalid)
    }

    fn check_totp(
        &self,
        user: UserId,
        sealed_seed: &str,
        code: &str,
        last_used_step: Option<u64>,
        // The keeper goes by its own clock. Otherwise an intruder could find
        // out today which codes will be right next week.
        _now: u64,
        cfg: &TotpConfig,
    ) -> Result<Option<u64>, SealError> {
        let answer = self.keys.ask(&Question::CheckTotp {
            user,
            sealed_seed: sealed_seed.to_string(),
            code: code.to_string(),
            last_used_step,
            cfg: *cfg,
        });
        match answer {
            Answer::Step(step) => Ok(step),
            _ => Err(SealError::Invalid),
        }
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
    settings: Settings,
    keys: KeyRing,
    vault: Arc<dyn Vault>,
    log: AuditLog,
    /// The server has recorded something, so it got through its start-up.
    in_use: AtomicBool,
    /// It has said goodbye. Whoever still asks for something is not the server.
    closed: AtomicBool,
    last_alarm: Mutex<Option<u64>>,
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

    let ready = Keeper::open(settings).and_then(|keeper| {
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

/// The fields of a JSON object that means the same to everybody. Programs
/// disagree about names that occur twice, and some ignore case, so a token with
/// two dates could end soon for the keeper and never for somebody else.
struct Fields(BTreeMap<String, Value>);

impl<'de> Deserialize<'de> for Fields {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        struct Object;
        impl<'de> Visitor<'de> for Object {
            type Value = Fields;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Fields, A::Error> {
                let (mut fields, mut names) = (BTreeMap::new(), BTreeSet::new());
                while let Some((name, value)) = map.next_entry::<String, Value>()? {
                    if !name.is_ascii() || !names.insert(name.to_ascii_lowercase()) {
                        return Err(A::Error::custom("ambiguous name"));
                    }
                    fields.insert(name, value);
                }
                Ok(Fields(fields))
            }
        }
        from.deserialize_map(Object)
    }
}

impl Keeper {
    fn open(settings: Settings) -> Result<Self, StartupError> {
        let held = runtime::open_keys(
            &settings.data_dir,
            settings.signing_alg,
            settings.audit_fsync,
        )?;
        Ok(Self {
            settings,
            keys: held.keys,
            vault: held.vault,
            log: held.audit,
            in_use: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            last_alarm: Mutex::default(),
        })
    }

    fn introduce(&self, limits: &Confinement) -> Started {
        let jwk = |key: &VerifyingKey| key.jwk().clone();
        Started {
            active: jwk(self.keys.active().verifying_key()),
            retired: self.keys.retired().iter().map(jwk).collect(),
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
            self.log.record(now, event)?;
        }
        Ok(())
    }

    fn answer(&self, question: Question) -> Answer {
        let now = SystemClock.now();
        let context = |c: &str| b64::decode(c).unwrap_or_default();
        match question {
            Question::Sign(token) => match self.may_sign(&token, now) {
                Ok(()) => Answer::Bytes(b64::encode(self.keys.active().sign(token.as_bytes()))),
                Err(why) => self.alarm(why, now),
            },
            Question::Seal {
                context: c,
                plaintext,
            } => {
                let context = context(&c);
                // Not the one for signing keys: whoever could seal a key of
                // their own could plant it.
                if context != LINK_CONTEXT && !Provider::is_totp_context(&context) {
                    return self.alarm("seal something unknown", now);
                }
                let Some(plaintext) = b64::decode(&plaintext).map(Zeroizing::new) else {
                    return Answer::Failed("not base64url".into());
                };
                // A link counts for a week from its date. One with a date to
                // come would outlast the intruder who made it.
                if context == LINK_CONTEXT
                    && link_date(&plaintext).is_none_or(|t| t > now + LEEWAY_SECS)
                {
                    return self.alarm("seal a link for later", now);
                }
                Answer::Sealed(self.vault.seal(&context, &plaintext))
            }
            Question::Open { context: c, sealed } => {
                if context(&c) != LINK_CONTEXT {
                    return self.alarm("open a sealed secret", now);
                }
                match self.vault.open(LINK_CONTEXT, &sealed) {
                    Ok(plaintext) => Answer::Bytes(b64::encode(&*plaintext)),
                    Err(e) => Answer::Failed(e.to_string()),
                }
            }
            Question::CheckTotp {
                user,
                sealed_seed,
                code,
                last_used_step,
                cfg,
            } => {
                if !cfg.is_valid() {
                    return self.alarm("accept a wrong code", now);
                }
                let step =
                    self.vault
                        .check_totp(user, &sealed_seed, &code, last_used_step, now, &cfg);
                step.map_or_else(|e| Answer::Failed(e.to_string()), Answer::Step)
            }
            Question::Record(event) => {
                self.in_use.store(true, Ordering::SeqCst);
                match self.log.record(now, event) {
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
            Question::Start(_) => self.alarm("start again", now),
        }
    }

    /// Only what the server signs in its ordinary work: access and ID tokens
    /// of this issuer that expire on time. Even an intruder gets nothing that
    /// is worth much for long after being thrown out.
    fn may_sign(&self, token: &str, now: u64) -> Result<(), &'static str> {
        let (header, claims) = token.split_once('.').ok_or("sign something else")?;
        let json = |part: &str| -> Option<Fields> {
            b64::decode(part).and_then(|bytes| serde_json::from_slice(&bytes).ok())
        };
        let (Some(Fields(header)), Some(Fields(claims))) = (json(header), json(claims)) else {
            return Err("sign something else");
        };
        let kinds = [TYP_ACCESS_TOKEN, TYP_ID_TOKEN];
        let kind = header.get("typ").and_then(Value::as_str);
        if !kind.is_some_and(|k| kinds.contains(&k)) {
            return Err("sign something else");
        }
        let issuer = claims.get("iss").and_then(Value::as_str);
        if issuer != Some(self.settings.issuer.as_str()) {
            return Err("sign for another issuer");
        }
        let latest = now + self.settings.max_token_ttl + LEEWAY_SECS;
        let exp = claims.get("exp").and_then(Value::as_u64);
        if exp.is_none_or(|exp| exp > latest) {
            return Err("sign a token that lasts too long");
        }
        Ok(())
    }

    /// Someone other than the server's own code is asking.
    fn alarm(&self, attempt: &'static str, now: u64) -> Answer {
        tracing::error!(
            attempt,
            "the server asked its key keeper for something it never needs; it may have been \
             taken over"
        );
        let mut last = self.last_alarm.lock();
        if last.is_none_or(|t| now >= t + ALARM_EVERY_SECS) {
            *last = Some(now);
            let event = Event::new("system", "system.keeper_alarm", Outcome::Denied)
                .detail("tried_to", attempt);
            if let Err(e) = self.log.record(now, event) {
                tracing::error!(error = %e, "cannot record it");
            }
        }
        Answer::Refused
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iams_crypto::jwt;
    use iams_mfa::totp;
    use serde_json::json;

    const ISSUER: &str = "https://id.example.com";

    fn keeper() -> (Keeper, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let settings = Settings {
            data_dir: dir.path().join("data"),
            signing_alg: Algorithm::ES256,
            audit_fsync: false,
            issuer: ISSUER.into(),
            max_token_ttl: 600,
        };
        (Keeper::open(settings).unwrap(), dir)
    }

    fn alarms(k: &Keeper) -> Vec<String> {
        let path = runtime::audit_path(&k.settings.data_dir);
        let records = iams_audit::read_jsonl(&path).unwrap().into_iter();
        records
            .filter(|r| r.action == "system.keeper_alarm")
            .map(|r| r.details["tried_to"].clone())
            .collect()
    }

    /// Ask, and expect nothing but an alarm.
    fn refused(k: &Keeper, question: Question) -> String {
        *k.last_alarm.lock() = None;
        let before = alarms(k).len();
        assert!(matches!(k.answer(question), Answer::Refused));
        let mut now = alarms(k);
        assert_eq!(now.len(), before + 1);
        now.pop().unwrap()
    }

    #[test]
    fn it_signs_nothing_that_others_could_read_differently() {
        let (k, _dir) = keeper();
        let now = SystemClock.now();
        let (soon, late) = (now + 60, now + 1_000_000);
        let ask = |header: &str, claims: &str| {
            Question::Sign(format!("{}.{}", b64::encode(header), b64::encode(claims)))
        };
        let header = r#"{"alg":"ES256","typ":"JWT"}"#;
        let claims = |rest: &str| format!(r#"{{"iss":"{ISSUER}",{rest}}}"#);
        let good = claims(&format!(r#""exp":{soon}"#));
        assert!(matches!(k.answer(ask(header, &good)), Answer::Bytes(_)));
        for rest in [
            // Some take the first one, some the last.
            format!(r#""exp":{late},"exp":{soon}"#),
            format!(r#""exp":{late},"\u0065xp":{soon}"#),
            format!(r#""iss":"{ISSUER}","exp":{soon}"#),
            // Some don't mind capitals, or letters that count as the same.
            format!(r#""exp":{soon},"EXP":{late}"#),
            format!(r#""exp":{soon},"i\u017f\u017f":"https://bank.example""#),
        ] {
            let question = ask(header, &claims(&rest));
            assert_eq!(refused(&k, question), "sign something else", "{rest}");
        }
        let two_types = r#"{"typ":"logout+jwt","typ":"JWT"}"#;
        assert_eq!(refused(&k, ask(two_types, &good)), "sign something else");
        let capitals = ask(header, &claims(&format!(r#""EXP":{soon}"#)));
        assert_eq!(refused(&k, capitals), "sign a token that lasts too long");
    }

    /// What there is to sign for a token.
    fn unsigned(typ: &str, claims: &Value) -> String {
        let header = json!({ "alg": "ES256", "typ": typ, "kid": "k" });
        let part = |v: &Value| b64::encode(v.to_string());
        format!("{}.{}", part(&header), part(claims))
    }

    #[test]
    fn it_signs_tokens_of_this_issuer_that_expire_soon() {
        let (k, _dir) = keeper();
        let now = SystemClock.now();
        let good = json!({ "iss": ISSUER, "sub": "u", "iat": now, "exp": now + 600 });
        for typ in [TYP_ACCESS_TOKEN, TYP_ID_TOKEN] {
            let token = unsigned(typ, &good);
            let Answer::Bytes(signature) = k.answer(Question::Sign(token.clone())) else {
                panic!("{typ}")
            };
            let signature = b64::decode(&signature).unwrap();
            let public = k.keys.active().verifying_key();
            assert!(public.verify(token.as_bytes(), &signature));
        }
        let with = |name: &str, value: Value| {
            let mut claims = good.clone();
            claims[name] = value;
            unsigned(TYP_ACCESS_TOKEN, &claims)
        };
        let too_long = "sign a token that lasts too long";
        for (token, attempt) in [
            (with("exp", json!(now + 3600)), too_long),
            (with("exp", json!(u64::MAX)), too_long),
            (with("exp", json!("tomorrow")), too_long),
            (with("exp", Value::Null), too_long),
            (
                with("iss", json!("https://bank.example")),
                "sign for another issuer",
            ),
            (with("iss", Value::Null), "sign for another issuer"),
            (unsigned("logout+jwt", &good), "sign something else"),
            ("anything at all".into(), "sign something else"),
            ("e30.e30".into(), "sign something else"),
            ("a.b.c".into(), "sign something else"),
        ] {
            assert_eq!(refused(&k, Question::Sign(token)), attempt);
        }
    }

    #[test]
    fn it_does_not_give_out_what_it_protects() {
        let (k, dir) = keeper();
        let user = UserId::generate();
        let seed = totp::generate_secret();
        let context = b64::encode(Provider::totp_context(user));
        let Answer::Sealed(sealed) = k.answer(Question::Seal {
            context: context.clone(),
            plaintext: b64::encode(&seed),
        }) else {
            panic!("seeds can be sealed")
        };
        // A seed never leaves again...
        let open = |context: &str, sealed: &str| Question::Open {
            context: context.into(),
            sealed: sealed.into(),
        };
        assert_eq!(refused(&k, open(&context, &sealed)), "open a sealed secret");
        // ...but codes can be checked, once each, and at the present time.
        let cfg = TotpConfig::default();
        let check = |user, code: String, last_used_step, cfg| Question::CheckTotp {
            user,
            sealed_seed: sealed.clone(),
            code,
            last_used_step,
            cfg,
        };
        let now = SystemClock.now();
        let code = totp::code_at(&seed, now, &cfg);
        let Answer::Step(Some(step)) = k.answer(check(user, code.clone(), None, cfg)) else {
            panic!("the right code")
        };
        for question in [
            check(user, code.clone(), Some(step), cfg),
            check(user, totp::code_at(&seed, now + 3600, &cfg), None, cfg),
        ] {
            assert!(matches!(k.answer(question), Answer::Step(None)));
        }
        let someone_else = check(UserId::generate(), code.clone(), None, cfg);
        assert!(matches!(k.answer(someone_else), Answer::Failed(_)));
        let generous = TotpConfig {
            skew_steps: 1_000_000,
            ..cfg
        };
        assert_eq!(
            refused(&k, check(user, code, None, generous)),
            "accept a wrong code"
        );

        // Signing keys, which are sealed with the same key.
        let signing = b64::encode("iams/signing-key/v1");
        let mut files = std::fs::read_dir(dir.path().join("data/signing")).unwrap();
        let file = std::fs::read(files.next().unwrap().unwrap().path()).unwrap();
        let file: Value = serde_json::from_slice(&file).unwrap();
        let sealed = file["sealed_secret"].as_str().unwrap();
        assert_eq!(refused(&k, open(&signing, sealed)), "open a sealed secret");
        let planted = Question::Seal {
            context: signing,
            plaintext: b64::encode([7; 32]),
        };
        assert_eq!(refused(&k, planted), "seal something unknown");
        assert_eq!(
            refused(&k, Question::Start(k.settings.clone())),
            "start again"
        );
    }

    /// What is in the link of an alert mail.
    fn link(date: u64) -> Vec<u8> {
        let claims = json!({ "u": UserId::generate(), "k": "new_device", "t": date });
        claims.to_string().into_bytes()
    }

    #[test]
    fn links_cannot_be_made_for_later() {
        let (k, _dir) = keeper();
        let now = SystemClock.now();
        let seal = |claims: &[u8]| Question::Seal {
            context: b64::encode(LINK_CONTEXT),
            plaintext: b64::encode(claims),
        };
        for date in [now, now - 3600] {
            assert!(matches!(k.answer(seal(&link(date))), Answer::Sealed(_)));
        }
        let week = 7 * 24 * 3600;
        for claims in [&link(now + week)[..], &link(u64::MAX), b"{}", b"a link"] {
            assert_eq!(refused(&k, seal(claims)), "seal a link for later");
        }
    }

    #[test]
    fn alarms_do_not_fill_the_disk() {
        let (k, _dir) = keeper();
        for _ in 0..100 {
            let answer = k.answer(Question::Sign("nonsense".into()));
            assert!(matches!(answer, Answer::Refused));
        }
        assert_eq!(alarms(&k).len(), 1);
    }

    /// A keeper in a thread, and the server's end of the line.
    fn hired(k: Keeper) -> (Client, KeyRing, Vec<std::thread::JoinHandle<()>>) {
        let k = Arc::new(k);
        let public = |key: &VerifyingKey| VerifyingKey::from_jwk(key.jwk()).unwrap();
        let active = public(k.keys.active().verifying_key());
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
        let ring = KeyRing::new(SigningKey::held_elsewhere(active, Arc::new(client.clone())));
        (client, ring, threads)
    }

    #[test]
    fn the_server_can_work_with_it() {
        let (k, dir) = keeper();
        let (client, ring, threads) = hired(k);
        let now = SystemClock.now();
        let claims = json!({ "iss": ISSUER, "aud": "a", "iat": now, "exp": now + 60 });
        let token = jwt::encode(ring.active(), TYP_ID_TOKEN, &claims);
        let expected = jwt::Validation {
            issuer: ISSUER,
            audience: "a",
            typ: TYP_ID_TOKEN,
            now,
            leeway: 0,
        };
        assert_eq!(jwt::decode::<Value>(&ring, &token, &expected), Ok(claims));

        let claims = link(now);
        let sealed = client.seal(LINK_CONTEXT, &claims);
        assert_eq!(*client.open(LINK_CONTEXT, &sealed).unwrap(), claims);
        assert!(client.open(LINK_CONTEXT, "v1.made-up").is_err());
        let user = UserId::generate();
        let seed = totp::generate_secret();
        let sealed = client.seal(&Provider::totp_context(user), &seed);
        let cfg = TotpConfig::default();
        let code = totp::code_at(&seed, now, &cfg);
        // The time in the question makes no difference.
        let step = client.check_totp(user, &sealed, &code, None, 0, &cfg);
        assert!(step.unwrap().is_some());

        // Records carry the time they were made, whatever the server says.
        let log = AuditLog::held_elsewhere(Box::new(client.clone()));
        let event = Event::new("a", "test", Outcome::Success);
        let record = log.record(0, event).unwrap();
        assert!(record.ts >= now);
        // An event that is too long is an error, not the end of the server.
        let endless = "x".repeat(MAX_MESSAGE as usize);
        let event = Event::new(endless, "test", Outcome::Success);
        assert!(log.record(0, event).is_err());

        client.goodbye();
        // Already on record, while the server is still there.
        let data = dir.path().join("data");
        let secrets = crate::keystore::load_secrets(&data).unwrap();
        let path = runtime::audit_path(&data);
        let verified = runtime::verify_audit_log(&path, &secrets.audit_key).unwrap();
        assert_eq!(verified.count, 2);
        let last = iams_audit::read_jsonl(&path).unwrap().pop().unwrap();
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
