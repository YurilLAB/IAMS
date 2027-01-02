//! Turn a [`Config`] into a running provider: keys, audit log, store, bootstrap.

use std::collections::BTreeSet;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use iams_audit::{AuditLog, Event, JsonlFileSink, MemorySink, Outcome, Record, Sink};
use iams_core::breached::{BreachedPasswords, PasswordScreen};
use iams_core::password::PasswordHasher;
use iams_core::policy::{LockoutPolicy, PasswordPolicy};
use iams_core::{Clock, MemoryStore, Store, StoreError, SystemClock, TenantId};
use iams_crypto::keeper::KeeperSecret;
use iams_crypto::{Algorithm, KeyRing, SealKey, Shielded, SigningKey, VerifyingKey, random};
use iams_oidc::authority::appointed::Appointers;
use iams_oidc::authority::compared::RECORDS_SIGNED;
use iams_oidc::authority::orders::Orders;
use iams_oidc::authority::{
    Authority, GuardedStore, Keys, LocalAuthority, Refusal, Rules, Signed, Source,
};
use iams_oidc::defence::{
    ACCOUNT_ENABLED, AUDIT_LOG_CUT, BACKUP_RESTORED, LET_IN, MASTER_KEY_REPLACED, NOTABLE,
    NewBrowserCode, OPERATORS_SET, SHARED, TAKEN_BACK, Watch, kind_of,
};
use iams_oidc::logout::SignOuts;
use iams_oidc::pages::Pages;
use iams_oidc::queue::Queues;
use iams_oidc::{PasskeyPolicy, Provider, ProviderConfig, SameNetwork};
use iams_store_postgres::{PostgresOptions, PostgresStore};
use jiff::tz::TimeZone;
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use crate::app::AppState;
use crate::config::{Backend, BreachedPasswordsMode, Config, Isolation, RoleSeed};
use crate::confine::store_dir;
use crate::hibp::PwnedPasswords;
use crate::isolation::Outside;
use crate::keystore::{MasterKeyFrom, Signs};
use crate::lanes::{Lanes, Places};
use crate::logout::{Here, Messenger};
use crate::mail::{Mailer, Post};
use crate::operators::{self, Operators, OrderId, Pass, Standing};
use crate::orders::{Following, Left, Site};
use crate::others::Teller;
use crate::patience::Patient;
use crate::policies::{self, ManagedHeader, PolicySeed};
use crate::records::{self, Unsigned};
use crate::sending::Destination;
use crate::signing::SigningAgent;
use crate::{administrators, bootstrap, crashes, keystore, orders, put_away, signing, when};

/// In the data folder while a backup is being restored into it.
pub const RESTORING: &str = "restoring";

/// Records of commands that administrators should hear of. A command tells nobody
/// itself, so the next start does.
const BY_COMMANDS: [&str; 7] = [
    ACCOUNT_ENABLED,
    BACKUP_RESTORED,
    LET_IN,
    MASTER_KEY_REPLACED,
    OPERATORS_SET,
    RECORDS_SIGNED,
    TAKEN_BACK,
];

/// For the database, see [`PostgresOptions::patience`]. No question of ours waits longer for
/// an answer.
const PATIENCE: Duration = Duration::from_secs(10);
/// So many ask the file store at once. It has all answers in memory.
const AT_THE_FILE: usize = 8;
/// A database that isn't there at the start is looked for at least this often.
const LONGEST_PAUSE: Duration = Duration::from_secs(5);

/// Startup failure.
#[derive(Debug, thiserror::Error)]
pub enum StartupError {
    /// Key material problem.
    #[error(transparent)]
    Keys(#[from] keystore::KeystoreError),
    /// The existing audit log failed verification.
    #[error(
        "audit log {path} failed verification: {source}. Refusing to start: investigate, then move the file aside to begin a new chain"
    )]
    AuditTampered {
        /// Path.
        path: PathBuf,
        /// Details.
        source: iams_audit::AuditError,
    },
    /// Audit log could not be opened.
    #[error("cannot open audit log {path}: {source}")]
    AuditOpen {
        /// Path.
        path: PathBuf,
        /// Cause.
        source: std::io::Error,
    },
    /// Store snapshot problem.
    #[error("store: {0}")]
    Store(#[from] iams_core::StoreError),
    /// Bootstrap problem.
    #[error(transparent)]
    Bootstrap(#[from] bootstrap::BootstrapError),
    /// Breached-password list problem.
    #[error("breached-password list {path}: {source}")]
    Breached {
        /// Path.
        path: PathBuf,
        /// Cause.
        source: std::io::Error,
    },
    /// Bad Argon2 parameters, or the audit log rejected a write.
    #[error("{0}")]
    Other(String),
}

/// Path of the audit log inside `data_dir`.
pub fn audit_path(data_dir: &Path) -> PathBuf {
    data_dir.join("audit.jsonl")
}

/// Verify the audit log at `path` with the deployment's audit key.
pub fn verify_audit_log(
    path: &Path,
    audit_key: &Shielded,
) -> Result<iams_audit::Verified, iams_audit::AuditError> {
    Ok(audit_key.with(|key| iams_audit::verify_jsonl(key, path))?.1)
}

/// What to tell the administrator if some records are there only in part.
pub fn unfinished_records(verified: &iams_audit::Verified) -> Option<String> {
    let n = verified.unfinished;
    (n > 0).then(|| {
        format!(
            "{n} record(s) could not be written completely, because the disk was full or the \
             machine stopped, and do not count; what they were about has not happened"
        )
    })
}

/// Where passwords are looked up: the local list if there is one, otherwise
/// the online service, unless that is switched off.
pub fn password_screen(cfg: &Config) -> Result<Option<Arc<dyn PasswordScreen>>, StartupError> {
    let sec = &cfg.security;
    if let Some(path) = &sec.breached_passwords_file {
        let list = BreachedPasswords::open(path).map_err(|source| StartupError::Breached {
            path: path.clone(),
            source,
        })?;
        return Ok(Some(Arc::new(list)));
    }
    Ok(match sec.breached_passwords {
        BreachedPasswordsMode::Off => None,
        BreachedPasswordsMode::Online => {
            Some(Arc::new(PwnedPasswords::new(&sec.breached_passwords_url)))
        }
    })
}

/// Whether there is something to look passwords up in.
fn screens_passwords(cfg: &Config) -> bool {
    let sec = &cfg.security;
    sec.breached_passwords_file.is_some() || sec.breached_passwords != BreachedPasswordsMode::Off
}

/// How long a server that was told to stop can take to finish.
const OTHER_IAMS_ENDS_WITHIN: Duration = Duration::from_secs(15);

/// Checking passwords again and again is of little use against an old list.
const LIST_IS_OLD_AFTER: Duration = Duration::from_secs(90 * 24 * 3600);

/// What to tell the administrator if the local list needs replacing.
pub fn outdated_list(cfg: &Config, now: SystemTime) -> Option<String> {
    let path = cfg.security.breached_passwords_file.as_ref()?;
    let made = std::fs::metadata(path).and_then(|m| m.modified()).ok()?;
    let age = now.duration_since(made).ok()?;
    (age > LIST_IS_OLD_AFTER).then(|| {
        format!(
            "the list of leaked passwords is {} days old and misses newer leaks; download it \
             again to another name and move it to {}",
            age.as_secs() / (24 * 3600),
            path.display()
        )
    })
}

/// A running configuration.
#[derive(Debug)]
pub struct Running {
    /// For the routers.
    pub state: AppState,
    /// Alert e-mail, if configured; drain it before exiting.
    pub mailer: Option<Post>,
    /// Tells applications who was signed out, unless a porter does.
    pub messenger: Option<Messenger>,
}

/// Everything that takes keys, or the connection to somebody who has them.
#[derive(Debug)]
pub struct Held {
    /// To verify tokens with.
    pub keys: Arc<KeyRing>,
    /// To verify records with.
    pub records: VerifyingKey,
    /// Decides who somebody is.
    pub authority: Arc<dyn Authority>,
    /// Records what happens.
    pub audit: Arc<AuditLog>,
    /// How many records in the store had been signed when this began.
    pub signed: Signed,
    /// Whether there were operators then, who approve whatever gives power away.
    pub has_operators: bool,
    /// Whose approval it takes to be an administrator, if it takes anybody's.
    pub appointers: Option<Appointers>,
}

/// How passwords are hashed.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Hashing {
    /// Argon2id: memory in KiB, iterations, lanes.
    pub cost: (u32, u32, u32),
    /// See [`crate::hardware::Machine::hashes_at_once`].
    pub at_once: NonZeroUsize,
}

impl Hashing {
    /// As configured.
    pub fn new(cfg: &Config, at_once: NonZeroUsize) -> Self {
        let sec = &cfg.security;
        Self {
            cost: (
                sec.argon2_memory_kib,
                sec.argon2_iterations,
                sec.argon2_parallelism,
            ),
            at_once,
        }
    }

    /// To do that.
    pub fn hasher(self) -> Result<PasswordHasher, StartupError> {
        let (memory, iterations, lanes) = self.cost;
        let hasher = PasswordHasher::new(memory, iterations, lanes);
        let hasher = hasher.map_err(|e| StartupError::Other(e.to_string()))?;
        Ok(hasher.at_once(self.at_once))
    }
}

/// What whoever holds the keys has to know.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeySettings {
    /// Where they are.
    pub data_dir: PathBuf,
    /// The key that all others are derived from.
    pub master_key: MasterKeyFrom,
    /// Who signs tokens, if IAMS doesn't have the key for that.
    pub signing_agent: Option<SigningAgent>,
    /// Whether this may be the first start, which makes the keys. For a command,
    /// it can only be the wrong folder.
    pub may_make_keys: bool,
    /// For new signing keys.
    pub signing_alg: Algorithm,
    /// Whether each record waits for the disk.
    pub audit_fsync: bool,
    /// Seconds in which there should be a backup, or 0.
    pub backup_within: u64,
    /// Whether no other instance uses the store.
    pub is_alone: bool,
    /// Local file only. IPC carries no secret identity material.
    pub keeper_key: Option<PathBuf>,
    /// What the authority goes by.
    pub rules: Rules,
    /// How it checks passwords.
    pub hashing: Hashing,
    /// Who gets the audit log as well.
    pub collector: Option<Destination>,
    /// Who approves the commands that give power away, going by the configuration file.
    pub operators: Option<Operators>,
    /// Of the configuration file.
    pub fingerprint: String,
}

impl KeySettings {
    /// As configured.
    pub fn new(cfg: &Config, master_key: MasterKeyFrom, at_once: NonZeroUsize) -> Self {
        Self {
            data_dir: cfg.server.data_dir.clone(),
            master_key,
            signing_agent: cfg.server.signing_agent(),
            may_make_keys: true,
            signing_alg: cfg.server.signing_alg,
            audit_fsync: cfg.server.audit_fsync,
            backup_within: cfg
                .backup
                .as_ref()
                .map_or(0, |b| u64::from(b.remind_after_days) * 24 * 60 * 60),
            is_alone: cfg.storage.is_alone(),
            keeper_key: keystore::keeper_key(&cfg.server),
            rules: rules(cfg),
            hashing: Hashing::new(cfg, at_once),
            collector: cfg.audit_collector.as_ref().map(Destination::of),
            operators: cfg.operators(),
            fingerprint: cfg.fingerprint.clone(),
        }
    }

    /// For a command that works with the data of a server.
    pub fn of_a_command(cfg: &Config, master_key: MasterKeyFrom) -> Self {
        Self {
            may_make_keys: false,
            ..Self::new(cfg, master_key, NonZeroUsize::MIN)
        }
    }
}

/// Load the keys, creating them on first run, and check and open the audit log.
pub fn open_keys(settings: KeySettings) -> Result<(Held, Arc<LocalAuthority>), StartupError> {
    open_for(settings, true)
}

/// Opening just the local audit log for an operator change must work even
/// when the proposed roster differs from the previous one.
pub(crate) fn open_for_change(settings: KeySettings) -> Result<Held, StartupError> {
    open_for(settings, false).map(|(held, _)| held)
}

fn open_for(
    settings: KeySettings,
    enforce_roster: bool,
) -> Result<(Held, Arc<LocalAuthority>), StartupError> {
    let half = settings.data_dir.join(RESTORING);
    if half.exists() {
        return Err(StartupError::Other(format!(
            "a backup is only half restored here: run `iams backup restore` again, with the same \
             file ({} says so)",
            half.display()
        )));
    }
    let is_start = settings.may_make_keys;
    if is_start && put_away::is_half_done(&settings.data_dir) {
        return Err(StartupError::Other(
            "the master key is being replaced here: run the same `iams replace-master-key` again, \
             which goes on where it has stopped"
                .into(),
        ));
    }
    let (held, authority) = open_authority(settings, enforce_roster)?;
    if is_start {
        let begun = authority.has_begun();
        begun.map_err(|e| StartupError::Other(e.to_string()))?;
    }
    Ok((held, authority))
}

/// Whether an instance with these settings goes by what the operators say, once there are
/// any. With a list in the file, that is the one that counts.
pub fn hears_orders(cfg: &Config) -> bool {
    let approves = cfg
        .operators
        .as_ref()
        .is_some_and(Operators::approve_instances);
    !cfg.storage.is_alone() && (approves || keystore::keeper_key(&cfg.server).is_none())
}

/// The same while a backup is being restored.
pub fn open_restored_keys(
    settings: KeySettings,
) -> Result<(Held, Arc<LocalAuthority>), StartupError> {
    // Offline restore checks operator changes separately and never joins peers.
    open_authority(settings, false)
}

fn open_authority(
    settings: KeySettings,
    enforce_roster: bool,
) -> Result<(Held, Arc<LocalAuthority>), StartupError> {
    let KeySettings {
        data_dir: data,
        audit_fsync,
        ..
    } = &settings;
    // Whether the operators approve each instance, and the list of them is on record.
    let approves = settings
        .operators
        .as_ref()
        .is_some_and(Operators::approve_instances);
    // Validate the local identity before the first start records a roster.
    let identity = match &settings.keeper_key {
        _ if !enforce_roster => None,
        Some(path) if approves => Some(keystore::keeper_identity(path)?),
        Some(path) => Some(keystore::keeper_secret(path, settings.operators.as_ref())?),
        None if approves => keystore::own_identity(data, settings.may_make_keys)?,
        None => None,
    };
    let me = identity.as_ref().map(KeeperSecret::public);
    let load = if settings.may_make_keys {
        keystore::load_secrets
    } else {
        keystore::load_existing_secrets
    };
    let secrets = load(data, &settings.master_key)?;
    let mut agent = None;
    let signs = match &settings.signing_agent {
        _ if !settings.may_make_keys => Signs::Nobody,
        None => Signs::Ours,
        Some(at) => {
            let (key, held) = signing::connect(at)?;
            agent = Some(held);
            Signs::Agents(Box::new(key))
        }
    };
    let (alg, now) = (settings.signing_alg, SystemClock.now());
    let keys = keystore::load_key_ring(data, &secrets, alg, now, signs)?;

    let path = audit_path(data);
    // First of all make sure that nobody else is writing to it.
    let sink = JsonlFileSink::open(&path, *audit_fsync)
        .and_then(|sink| sink.reserve(OTHER_IAMS_ENDS_WITHIN).map(|()| sink))
        .map_err(|source| StartupError::AuditOpen {
            path: path.clone(),
            source,
        })?;
    let (mut log, verified) = secrets
        .audit_key
        .with(|key| iams_audit::verify_jsonl(key, &path))
        .map_err(|source| StartupError::AuditTampered { path, source })?;
    tracing::info!(records = verified.count, "audit log verified");
    if settings.may_make_keys && orders::is_revoked(&log) {
        return Err(StartupError::Other(
            "the master key of this data folder was replaced, and nobody trusts it any more: see \
             \"A stolen master key\" in docs/RECOVERY.md"
                .into(),
        ));
    }
    if let Some(note) = unfinished_records(&verified) {
        tracing::warn!("audit log: {note}");
    }
    let mut sink: Box<dyn Sink> = Box::new(sink);
    let mut to_collector = None;
    if let Some(collector) = &settings.collector {
        let next = verified.last.as_ref().map_or(0, |r| r.seq + 1);
        let (both, ready) = collector.open(data, &secrets, sink, next)?;
        (sink, to_collector) = (both, Some((ready, collector.needed_for_new_powers)));
    }
    let audit = AuditLog::new(secrets.audit_key.again(), sink, verified.last.as_ref())
        .begun_with(log.first())
        .watching(NOTABLE)
        .sharing(SHARED)
        .sorted_by(kind_of);
    // Whoever has done that may not want anybody to know.
    let run = |r: &Record| ["system.start", "system.stop"].contains(&&*r.action);
    let since = log.iter().rposition(run).map_or(0, |at| at + 1);
    let by_commands = log[since..].iter();
    let by_commands = by_commands.filter(|r| BY_COMMANDS.contains(&&*r.action));
    audit.catch_up(&by_commands.cloned().collect::<Vec<_>>());
    if settings.may_make_keys
        && let Some(event) = crashes::since_the_last_start(&log, SystemClock.now())
    {
        tracing::warn!("IAMS ended without being asked to the last time");
        let recorded = audit.record(SystemClock.now(), event);
        recorded.map_err(|e| StartupError::Other(e.to_string()))?;
    }
    // See `enroll::enter`.
    let left = match approves && enforce_roster && settings.may_make_keys {
        true => Left::read(data)?,
        false => None,
    };
    let site = Site {
        issuer: settings.rules.issuer().into(),
        installation: secrets.installation(),
    };
    let has_operators = match settings.may_make_keys {
        true => {
            let there = Standing::of(&log).operators;
            let wanted = settings.operators.clone().map(|o| o.beside(there.as_ref()));
            // The very first instance is the first on the list, and needs nobody for that. It
            // is as if the settings said so, which count as long as there are no operators.
            let is_first = there.is_none() && left == Some(Left::First);
            let wanted = match (&me, wanted) {
                (Some(me), Some(wanted)) if is_first => {
                    Some(wanted.with_instances(BTreeSet::from([me.clone()]), OrderId::default()))
                }
                (_, wanted) => wanted,
            };
            let wanted = (wanted.as_ref(), &*settings.fingerprint);
            let now = SystemClock.now();
            let before = operators::at_start(&audit, &mut log, wanted, now);
            before.map_err(|e| StartupError::Other(e.to_string()))?
        }
        // Commands ask when they need somebody.
        false => Standing::of(&log).operators,
    }
    .is_some();
    if let Some(Left::Order(order)) = left
        && let Some(there) = Standing::of(&log).operators
    {
        let following = Following::new(site.clone(), there, me.clone()).at_start();
        let now = SystemClock.now();
        let obeyed = following.obey(&[order], now, &mut |event| {
            let recorded = audit.record(now, event);
            log.push(recorded.map_err(|e| Refusal::Failed(e.to_string()))?);
            Ok(())
        });
        obeyed.map_err(|e| StartupError::Other(e.to_string()))?;
    }

    let (keys, audit) = (Arc::new(keys), Arc::new(audit));
    if let Some(agent) = agent {
        let audit = audit.clone();
        // This process has no way to reach another one.
        agent.when_lost(move |why| {
            let event = Event::new("system", "system.signing_agent_lost", Outcome::Failure);
            let _ = audit.record(SystemClock.now(), event.detail("why", why));
            tracing::error!("{why}; IAMS ends, to be started anew");
            std::process::exit(1);
        });
    }
    let mut mark = keystore::open_mark(data)?;
    if log.is_empty() && settings.may_make_keys && mark.signed() > Signed::NotYet {
        tracing::error!(
            "the audit log is gone, or empty, but this data folder has been in use: somebody has \
             removed it"
        );
        let gone = Event::new("system", AUDIT_LOG_CUT, Outcome::Failure).detail("how", "gone");
        let recorded = audit.record(SystemClock.now(), gone);
        recorded.map_err(|e| StartupError::Other(e.to_string()))?;
    }
    // Every earlier version has recorded at least its start.
    if !log.iter().any(|r| r.action == "system.start") {
        mark = mark.in_new_folder();
    } else if mark.signed() < Signed::Completely && was_signed(&log, mark.signed()) {
        tracing::error!(
            "the file that says that everything in the store is signed is gone, or somebody has \
             changed it, but the audit log says so as well; whatever isn't signed stays ignored"
        );
        mark = mark
            .was_there()
            .map_err(|e| StartupError::Other(e.to_string()))?;
    }
    let configured = keystore::open_configured(data)?;
    // The end of the audit log is the last sign of life.
    let (awake, now) = (verified.last.map(|r| r.ts), SystemClock.now());
    let counting = keystore::open_counting(data, settings.rules.unused_after(), awake, now)?;
    let journal = keystore::open_journal(data)?;
    let noted = keystore::open_noted(data)?.expected_within(settings.backup_within);
    let signed = mark.signed();
    let records = secrets.records.verifying_key().clone();
    let standing = Standing::of(&log).operators;
    let appointers = standing
        .as_ref()
        .and_then(|operators| operators.appointers(settings.rules.issuer()));
    let allowed = standing
        .as_ref()
        .map(Operators::keepers)
        .filter(|k| !k.is_empty());
    let requested = settings
        .operators
        .clone()
        .map(|wanted| wanted.beside(standing.as_ref()));
    let requested = requested
        .as_ref()
        .map(Operators::keepers)
        .filter(|k| !k.is_empty());
    if enforce_roster && allowed != requested {
        return Err(StartupError::Other(
            "the operators have approved other instances than operators.keepers has. If they \
             approve each one on its own, set instances = true under [operators] instead (see `iams \
             instance --help`). Otherwise, put back what was there, or run `iams operator change`"
                .into(),
        ));
    }
    let authority = LocalAuthority::new(
        Keys {
            tokens: keys.clone(),
            records: secrets.records,
            seal: secrets.seal,
            typing: secrets.typing,
            decoys: secrets.decoys,
            saml: secrets.saml,
        },
        settings.hashing.hasher()?,
        settings.rules,
        Arc::new(SystemClock),
        audit.clone(),
    )
    .with_operators(standing.is_some());
    let authority = authority.with_appointers(appointers.clone());
    let authority = if enforce_roster && let Some(allowed) = allowed {
        let key = identity.ok_or_else(|| {
            StartupError::Other(
                "only the instances count here that the operators have approved: set instances = \
                 true under [operators] in the configuration file"
                    .into(),
            )
        })?;
        if approves && !allowed.contains(&key.public()) {
            return Err(StartupError::Other(format!(
                "the operators haven't approved this instance. At one that they have, run `iams \
                 instance add {}`",
                key.public()
            )));
        }
        authority
            .with_membership(key, allowed)
            .map_err(StartupError::Other)?
    } else {
        authority
    };
    // With a list in the file, that is the one that counts.
    let is_in_file = settings.keeper_key.is_some() && !approves;
    let authority = match standing
        .clone()
        .filter(|_| !settings.is_alone && !is_in_file)
    {
        Some(operators) => authority.with_orders(Arc::new(Following::new(site, operators, me))),
        None => authority,
    };
    let authority = authority
        .with_mark(mark)
        .with_configured(configured)
        .with_counting(counting)
        .with_noted(noted)
        .with_history(&log)
        .with_journal(journal);
    let mut authority = authority.map_err(|e| StartupError::Other(format!("guesses: {e}")))?;
    if let Some((ready, needed)) = to_collector {
        let sender = ready.begin(audit.end(), SystemClock.now())?;
        authority = authority.with_collector(sender, needed);
    }
    let authority = Arc::new(authority.alone(settings.is_alone));
    // Commands have to work: that is how somebody looks into it.
    if settings.may_make_keys
        && let Some((at, tried_to)) = authority.must_stop()
    {
        return Err(StartupError::Other(format!(
            "there was an alarm on {}: somebody tried to {tried_to}. IAMS doesn't start until you \
             have looked into it and set security.alarms_since to a later time (see \"After a \
             break-in\" in docs/RECOVERY.md)",
            when::describe(at, &TimeZone::UTC)
        )));
    }
    let held = Held {
        keys,
        records,
        authority: authority.clone(),
        audit,
        signed,
        has_operators,
        appointers,
    };
    Ok((held, authority))
}

/// In the record of a start: that everything in the store was signed by then.
const SIGNED: &str = "signed";

/// Whether everything in the store was signed at an earlier start, going by the log. The
/// file with the mark says something else, and whoever can write to the folder can change
/// that, but not the log.
fn was_signed(log: &[Record], mark: Signed) -> bool {
    let is_start = |r: &Record| r.action == "system.start";
    let Some(last) = log.iter().rposition(is_start) else {
        return false;
    };
    // Up to some version, a start didn't say so. It came after all signatures.
    let has_signed = |r: &Record| [RECORDS_SIGNED, "record.signed"].contains(&&*r.action);
    log[last].details.contains_key(SIGNED)
        || mark < Signed::ButBrowsers && log[..last].iter().any(has_signed)
}

/// The file store, if that is what the settings ask for.
pub fn file_store(cfg: &Config) -> Result<Option<MemoryStore>, StartupError> {
    let is_file = cfg.storage.backend == Backend::File;
    is_file
        .then(|| open_file_store(&cfg.server.data_dir))
        .transpose()
}

/// Open the file store. It has a folder of its own, because a process that may
/// replace one file in a folder may replace all of them.
pub fn open_file_store(data: &Path) -> Result<MemoryStore, StartupError> {
    let dir = store_dir(data);
    keystore::ensure_private_dir(&dir)?;
    let (before, now) = (data.join("store.json"), dir.join("store.json"));
    if before.exists() {
        // Up to v0.2 it was next to the keys.
        if now.exists() {
            return Err(StartupError::Other(format!(
                "there are two stores, {} (where IAMS v0.2 keeps it) and {}: move the one that \
                 is out of date somewhere else",
                before.display(),
                now.display()
            )));
        }
        let moved = std::fs::rename(&before, &now);
        moved.map_err(|e| StartupError::Other(format!("cannot move {}: {e}", before.display())))?;
        tracing::info!(to = %now.display(), "moved the store to a folder of its own");
    }
    Ok(MemoryStore::open(&now)?)
}

/// Connect to the database, bringing its tables up to date if necessary.
/// `patience` is for those that serve others, see there.
pub async fn open_database(
    cfg: &Config,
    patience: Option<Duration>,
) -> Result<PostgresStore, StartupError> {
    open_database_for(cfg, patience, false).await
}

async fn open_database_for(
    cfg: &Config,
    patience: Option<Duration>,
    only_waits: bool,
) -> Result<PostgresStore, StartupError> {
    let var = &cfg.storage.database_url_env;
    let url = std::env::var(var).map_err(|_| {
        StartupError::Other(format!("storage.backend is postgres but ${var} is not set"))
    })?;
    let options = PostgresOptions {
        max_connections: cfg.storage.max_connections,
        schema: cfg.storage.schema.clone(),
        patience,
        only_waits,
        ..PostgresOptions::default()
    };
    Ok(PostgresStore::connect(&url, options).await?)
}

/// What an intruder could do to the database server with our password.
async fn check_database_role(pg: &PostgresStore, isolation: Isolation) -> Result<(), StartupError> {
    let advice = "give IAMS a role of its own (see `iams prepare-database --help`)";
    let powers = pg.powers().await?;
    if !powers.is_empty() {
        let problem = format!(
            "the database role of IAMS has power over the whole database server: whoever takes \
             over IAMS could {}; {advice}",
            powers.join(", ")
        );
        if isolation == Isolation::Require {
            return Err(StartupError::Other(problem));
        }
        tracing::warn!("{problem}");
    } else if pg.owns_tables().await? {
        tracing::info!("the database role of IAMS can drop its tables; to rule that out, {advice}");
    }
    Ok(())
}

/// Passwords from new browsers in one IPv6 network of the usual size, in a
/// minute. There may be a whole site behind it, so it is twice as many as one
/// address may send.
pub fn network_tries(rate_limit_per_minute: u32) -> u32 {
    rate_limit_per_minute.saturating_mul(2)
}

/// The settings of the provider.
fn provider_config(cfg: &Config) -> ProviderConfig {
    let sec = &cfg.security;
    let mut pc = ProviderConfig::new(&cfg.server.issuer);
    pc.access_token_ttl = sec.access_token_ttl_secs;
    pc.id_token_ttl = sec.id_token_ttl_secs;
    pc.refresh_token_ttl = sec.refresh_token_ttl_secs;
    pc.password_recheck = sec.password_recheck_secs;
    pc.code_ttl = sec.code_ttl_secs;
    pc.login_ttl = sec.login_ttl_secs;
    pc.password_policy = PasswordPolicy {
        min_len: sec.password_min_length,
        ..PasswordPolicy::default()
    };
    pc.step_up_max_age = sec.step_up_max_age_secs;
    pc.login_min_response = Duration::from_millis(sec.login_min_response_ms);
    pc.max_attempts_per_login = sec.max_attempts_per_login;
    pc.passkeys = sec.passkeys;
    pc.admin_requires_mfa = sec.admin_require_mfa;
    pc.admin_session_max_age = sec.admin_session_max_age_secs;
    pc.admin_requires_passkey = sec.admin_require_passkey;
    pc.admin_requires_dpop = sec.admin_require_dpop;
    pc.admin_requires_approval = sec.admin_require_approval;
    pc.admin_role_max = u64::from(sec.admin_role_max_hours) * 3600;
    pc.admin_idle_max = sec.admin_idle_max_secs;
    pc.session_max = sec.session_max_secs;
    pc.session_idle = sec.session_idle_secs;
    pc.session_same_network = sec.session_same_network;
    pc.admin_url.clone_from(&cfg.server.admin_url);
    pc.app_ports.clone_from(&cfg.server.app_ports);
    pc.admin_same_network = match (sec.admin_same_network, cfg.server.admin_bind) {
        (false, _) => SameNetwork::Off,
        (true, Some(_)) => SameNetwork::ToRefresh,
        (true, None) => SameNetwork::Always,
    };
    pc.lockout = LockoutPolicy {
        max_failures: sec.lockout_max_failures,
        lock_secs: sec.lockout_secs,
    };
    pc.new_browser_code = sec.new_browser_code;
    pc.localhost_codes = sec.localhost_codes;
    pc.new_method_wait = sec.new_sign_in_method_wait_secs;
    pc.alarm_hold = sec.alarm_hold_secs;
    pc.alarms_since = sec.alarms_since;
    pc.stop_after_alarm = sec.stop_after_alarm;
    pc.attack_accounts = sec.attack_accounts;
    pc.network_tries_per_minute = network_tries(sec.rate_limit_per_minute);
    pc.sign_ins_since = sec.sign_ins_since;
    pc.unused_after = u64::from(sec.unused_accounts_days) * 24 * 60 * 60;
    if let Some(email) = &cfg.email {
        pc.sign_in_alerts = email.sign_in_alerts;
    }
    pc
}

/// What the authority goes by.
pub fn rules(cfg: &Config) -> Rules {
    let sec = &cfg.security;
    let recheck = screens_passwords(cfg);
    let changes = (sec.admin_changes_per_hour > 0).then_some(sec.admin_changes_per_hour);
    let always = sec.new_browser_code == NewBrowserCode::Always;
    Rules::new(&provider_config(cfg), recheck, changes)
        .with_codes_by_mail(always && cfg.email.is_some())
}

/// Whether somebody uses the store already. If the organisations are gone,
/// there may still be accounts.
pub(crate) async fn is_in_use(raw: &dyn Store) -> Result<bool, StoreError> {
    let accounts = raw.idle_users(u64::MAX, None, 1).await?;
    Ok(accounts.last.is_some() || !raw.list_tenants().await?.is_empty())
}

/// A folder that knows nothing about the store: another instance, a new
/// machine, or the first start of all. The store can't say which, because
/// somebody may have prepared it for this moment. So nothing in it is signed,
/// and what is missing in it is not created.
async fn enter_new_folder(
    raw: &dyn Store,
    authority: &dyn Authority,
    cfg: &Config,
) -> Result<(), StartupError> {
    let failed = |e: Refusal| StartupError::Other(e.to_string());
    if is_in_use(raw).await? {
        for (entry, _) in bootstrap::entries(raw, cfg).await? {
            authority.note_created(entry).map_err(failed)?;
        }
    }
    // Before anything else is on record, or the next start would take this for
    // the folder of an earlier version.
    authority.nothing_to_sign().map_err(failed)
}

/// What to do about that.
pub const OF_ANOTHER_KEY: &str = "nothing in the store is signed with the master key that this instance has. If the key was \
     replaced (iams backup restore --new-master-key), set this instance up anew with the new one: a \
     new data folder with master.key and the folder signing. If the key was lost, and this is a new \
     one, `iams sign-records` shows what is there, and signs it with --accept";

/// Sign what an older version has left in the store, unless that has been done.
/// Whether that is the way to go, or what isn't signed is somebody else's.
async fn sign_existing(raw: &dyn Store, held: &Held, now: u64) -> Result<bool, StartupError> {
    if held.signed >= Signed::ButBrowsers {
        return Ok(held.signed < Signed::Completely);
    }
    // What was signed with a copy of the keys is no work of an earlier version either, but
    // nobody signs that without having seen it.
    let (unsigned, genuine) = Unsigned::find(raw, &held.records, None).await?;
    let is_new = held.signed == Signed::NewFolder;
    if unsigned.is_empty() {
        return Ok(!is_new);
    }
    if is_new {
        tracing::error!(
            "{unsigned} in the store are not signed with the master key in this folder, and are \
             ignored. If they come from an earlier version of IAMS, whose audit log is not here, \
             or from a backup: look through them with `iams sign-records`, and sign them with \
             `iams sign-records --accept`"
        );
        return Ok(false);
    }
    if held.has_operators {
        tracing::error!(
            "{unsigned} in the store were not written by IAMS, and the operators haven't approved \
             them, so they are ignored; `iams sign-records` shows them"
        );
        let settled = held.authority.nothing_to_sign();
        settled.map_err(|e| StartupError::Other(e.to_string()))?;
        return Ok(false);
    }
    // Someone has signed records with this key, but this folder knows nothing
    // about it: another instance has done the update, or this is a restored
    // backup. What is left over then is not from an older version.
    if genuine > 0 && held.signed == Signed::NotYet {
        tracing::error!(
            "{unsigned} in the store were not written by IAMS and are ignored; \
             `iams sign-records` shows them"
        );
        let settled = held.authority.nothing_to_sign();
        settled.map_err(|e| StartupError::Other(e.to_string()))?;
        return Ok(false);
    }
    tracing::warn!(
        "signing {unsigned} as they are, because no earlier version did; from now on, anything \
         in the store that IAMS has not written is ignored"
    );
    // The others hear of it as soon as this one has started.
    let mut nobody = Teller::nobody();
    sign_records(raw, held, unsigned, (None, &mut nobody), now).await?;
    Ok(true)
}

/// Sign which browsers the accounts know. Before, the store alone said so, and
/// otherwise everybody would be asked for a code once more.
async fn sign_browsers(raw: &dyn Store, held: &Held, now: u64) -> Result<(), StartupError> {
    let failed = |e: &dyn std::fmt::Display| StartupError::Other(e.to_string());
    let interrupted = held.signed == Signed::Browsers;
    let signed = records::sign_browsers(raw, &held.records, &*held.authority, interrupted).await;
    let signed = signed.map_err(|e| failed(&e))?;
    if signed > 0 {
        tracing::info!(
            "signed {signed} browser(s) that accounts know, because no earlier version did; from \
             now on, only those count that somebody has signed in with"
        );
        let event = Event::new("system", "system.browsers_signed", Outcome::Success)
            .detail("browsers", signed);
        held.audit.record(now, event).map_err(|e| failed(&e))?;
    }
    Ok(())
}

/// Sign all of them, and record that, and who has approved it.
pub async fn sign_records(
    raw: &dyn Store,
    held: &Held,
    unsigned: Unsigned,
    (pass, teller): (Option<&Pass>, &mut Teller<'_>),
    now: u64,
) -> Result<(), StartupError> {
    let failed = |e: &dyn std::fmt::Display| StartupError::Other(e.to_string());
    let event = Event::new("system", RECORDS_SIGNED, Outcome::Success)
        .detail("users", unsigned.users.len())
        .detail("roles", unsigned.roles.len())
        .detail("clients", unsigned.clients.len());
    let event = match pass {
        Some(pass) => pass.mark(event),
        None => event,
    };
    let authority = held.authority.as_ref();
    let signed = unsigned.sign(raw, authority, teller, now).await;
    signed.map_err(|e| failed(&e))?;
    held.audit.record(now, event).map_err(|e| failed(&e))?;
    Ok(())
}

/// Fails if another instance uses the same store. Whatever somebody undoes here, an
/// intruder could do again there.
pub async fn nobody_else_runs(raw: &dyn Store) -> Result<(), String> {
    let others = raw.others_here().await.map_err(|e| e.to_string())?;
    if others.is_empty() {
        return Ok(());
    }
    Err(format!(
        "nothing was changed: another instance of IAMS is still using the same database, from {}. \
         Stop all of them first. If that one has to go on, say --while-others-run",
        others.join(", ")
    ))
}

/// Open the configured store. `file_store` is only used if that is one.
pub async fn open_store(
    cfg: &Config,
    file_store: Option<MemoryStore>,
) -> Result<Arc<dyn Store>, StartupError> {
    Ok(match cfg.storage.backend {
        Backend::File => match file_store {
            Some(store) => Arc::new(store),
            None => Arc::new(open_file_store(&cfg.server.data_dir)?),
        },
        Backend::Postgres => {
            let pg = open_database(cfg, None).await?;
            tracing::info!("connected to PostgreSQL");
            check_database_role(&pg, cfg.server.isolation).await?;
            Arc::new(pg)
        }
    })
}

/// The store of an instance that is to be there for others: it waits for the database, and
/// nobody has to wait for it later. The [`Notify`] hears about it when that was gone.
pub async fn open_to_serve(
    cfg: &Config,
    file_store: Option<MemoryStore>,
) -> Result<(Arc<dyn Store>, Arc<Notify>), StartupError> {
    if cfg.storage.backend == Backend::File {
        let store = open_store(cfg, file_store).await?;
        return Ok((store, Arc::default()));
    }
    open_patiently(cfg, false).await
}

/// The same for an instance that waits until it may start. Whoever asks the database who uses
/// it doesn't mean this one.
pub async fn open_to_wait(cfg: &Config) -> Result<Arc<dyn Store>, StartupError> {
    Ok(open_patiently(cfg, true).await?.0)
}

async fn open_patiently(
    cfg: &Config,
    only_waits: bool,
) -> Result<(Arc<dyn Store>, Arc<Notify>), StartupError> {
    let (mut pause, mut said) = (Duration::from_millis(500), None::<Instant>);
    let pg = loop {
        let opened = async {
            let pg = open_database_for(cfg, Some(PATIENCE), only_waits).await?;
            check_database_role(&pg, cfg.server.isolation).await?;
            Ok::<_, StartupError>(pg)
        };
        match opened.await {
            Ok(pg) => break pg,
            Err(StartupError::Store(e)) if e.is_passing() => {
                if said.is_none_or(|at| at.elapsed() >= Duration::from_secs(60)) {
                    tracing::warn!(error = %e, "waiting for the database");
                    said = Some(Instant::now());
                }
            }
            Err(e) => return Err(e),
        }
        tokio::time::sleep(pause).await;
        pause = (pause * 2).min(LONGEST_PAUSE);
    };
    tracing::info!("connected to PostgreSQL");
    let back = pg.moved();
    Ok((Arc::new(Patient::new(Arc::new(pg), back.clone())), back))
}

/// What the server needs from outside.
struct Supplies {
    #[cfg(target_os = "linux")]
    porter: Option<crate::errands::Client>,
    store: Arc<dyn Store>,
    screen: Option<Arc<dyn PasswordScreen>>,
    mailer: Option<Post>,
}

impl Outside {
    async fn open(
        self,
        cfg: &Config,
        audit: &Arc<AuditLog>,
        clock: &Arc<dyn Clock>,
    ) -> Result<Supplies, StartupError> {
        Ok(match self {
            Self::Here(file_store) => {
                let mailer = cfg.email.as_ref().map(|email| {
                    let issuer = &cfg.server.issuer;
                    Mailer::new(email, issuer, audit.clone(), clock.clone())
                });
                Supplies {
                    #[cfg(target_os = "linux")]
                    porter: None,
                    store: open_to_serve(cfg, *file_store).await?.0,
                    screen: password_screen(cfg)?,
                    mailer: mailer
                        .transpose()
                        .map_err(|e| StartupError::Other(e.to_string()))?
                        .map(Post::Here),
                }
            }
            #[cfg(target_os = "linux")]
            Self::Porter(porter) => {
                let porter = porter.begin().await.map_err(StartupError::Other)?;
                let screens = screens_passwords(cfg);
                Supplies {
                    porter: Some(porter.clone()),
                    store: Arc::new(porter.clone()),
                    screen: screens.then(|| Arc::new(porter.clone()) as Arc<dyn PasswordScreen>),
                    mailer: cfg.email.as_ref().map(|_| Post::Porter(porter)),
                }
            }
        })
    }
}

/// What a start finds out, and a server goes by.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Found {
    sources: Vec<Source>,
    policies: Vec<(TenantId, PolicySeed)>,
    /// Other machines have a server for the same store.
    has_others: bool,
}

impl Found {
    /// For so many servers, each on a machine of its own.
    #[must_use]
    pub fn for_servers(self, count: usize) -> Self {
        Self {
            has_others: count > 1,
            ..self
        }
    }
}

/// Do everything that only a server does which nobody can have reached yet: sign what
/// an older version has left, and create what the configuration file has. From then on,
/// key keeper and porter take nobody's word any more.
async fn set_up(
    cfg: &Config,
    held: &Held,
    raw: &dyn Store,
    store: &dyn Store,
    #[cfg(target_os = "linux")] porter: Option<&crate::errands::Client>,
) -> Result<Found, StartupError> {
    let now = SystemClock.now();
    let failed = |e: &dyn std::fmt::Display| StartupError::Other(e.to_string());
    let authority = held.authority.as_ref();
    if held.signed == Signed::NewFolder {
        enter_new_folder(raw, authority, cfg).await?;
    } else if records::is_of_another_key(raw, &held.records).await? {
        // It could only confuse those who have the right one.
        return Err(StartupError::Other(OF_ANOTHER_KEY.into()));
    }
    if sign_existing(raw, held, now).await? {
        sign_browsers(raw, held, now).await?;
    }
    let target = bootstrap::Target {
        raw,
        store,
        authority,
        audit: held.audit.as_ref(),
        again: false,
        has_operators: held.has_operators,
    };
    bootstrap::apply(target, cfg, now).await?;
    let found = Found {
        sources: bootstrap::sources(target, cfg, now).await?,
        policies: policies::apply(store, authority, cfg, false).await?,
        has_others: false,
    };
    if let Some(approvers) = &held.appointers {
        administrators::say_who_waits(raw, approvers, now).await?;
    }
    let start = Event::new("system", "system.start", Outcome::Success)
        .detail("version", env!("CARGO_PKG_VERSION"))
        .detail("kid", held.keys.active().kid())
        .detail(SIGNED, "everything");
    let recorded = held.audit.record(SystemClock.now(), start);
    recorded.map_err(|e| failed(&e))?;
    // Nobody can reach the server yet. This is the last moment for anything
    // that needs no other reason.
    authority.open_for_business().map_err(|e| failed(&e))?;
    #[cfg(target_os = "linux")]
    if let Some(porter) = porter {
        let opened = porter.open_for_business().await;
        opened.map_err(StartupError::Other)?;
    }
    Ok(found)
}

/// Create in memory what the configuration file has, as a first start would. That finds what is
/// wrong with it without touching anything, and before a start has created only what comes
/// first.
///
/// Returns the roles that accounts have and the file doesn't: they have to be there already.
pub async fn try_out(cfg: &Config) -> Result<Vec<String>, StartupError> {
    let (mut cfg, mut elsewhere) = (cfg.clone(), Vec::new());
    for tenant in &mut cfg.tenants {
        let wanted: BTreeSet<_> = tenant.users.iter().flat_map(|u| &u.roles).collect();
        for name in wanted.into_iter().cloned() {
            if tenant.roles.iter().all(|r| r.name != name) {
                elsewhere.push(format!("{}/{name}", tenant.slug));
                tenant.roles.push(RoleSeed {
                    name,
                    description: None,
                    permissions: Vec::new(),
                });
            }
        }
    }
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let new = || SigningKey::generate(Algorithm::EdDSA);
    let (tokens, records) = (Arc::new(KeyRing::new(new())), new());
    let audit = AuditLog::new(random::bytes::<32>(), Box::<MemorySink>::default(), None);
    let audit = Arc::new(audit);
    let raw: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let known = records.verifying_key().clone();
    let store = GuardedStore::new(raw.clone(), known, audit.clone(), clock.clone());
    let authority = LocalAuthority::new(
        Keys {
            tokens,
            records,
            seal: SealKey::new(&random::bytes()),
            typing: random::bytes::<32>().into(),
            decoys: random::bytes::<32>().into(),
            saml: random::bytes::<32>().into(),
        },
        Hashing::new(&cfg, NonZeroUsize::MIN).hasher()?,
        rules(&cfg),
        clock.clone(),
        audit.clone(),
    );
    let target = bootstrap::Target {
        raw: raw.as_ref(),
        store: &store,
        authority: &authority,
        audit: &audit,
        again: false,
        has_operators: false,
    };
    bootstrap::apply(target, &cfg, clock.now()).await?;
    bootstrap::sources(target, &cfg, clock.now()).await?;
    Ok(elsewhere)
}

/// The same for a server on another machine, which can't be trusted with it.
#[cfg(target_os = "linux")]
pub async fn set_up_for_another(
    cfg: &Config,
    held: &Held,
    outside: Outside,
) -> Result<(Found, crate::errands::Client), StartupError> {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let supplies = outside.open(cfg, &held.audit, &clock).await?;
    let porter = supplies.porter;
    let porter = porter.ok_or_else(|| StartupError::Other("there is no porter".into()))?;
    let (raw, records) = (supplies.store, held.records.clone());
    let store = GuardedStore::new(raw.clone(), records, held.audit.clone(), clock);
    let found = set_up(cfg, held, raw.as_ref(), &store, Some(&porter)).await?;
    Ok((found, porter))
}

/// Build the application state from configuration, and from what another machine has
/// `found`, if that has done the rest. For `passwords_at_once`, see
/// [`crate::hardware::Machine::hashes_at_once`].
pub async fn build(
    cfg: &Config,
    held: Held,
    outside: Outside,
    found: Option<Found>,
    passwords_at_once: NonZeroUsize,
) -> Result<Running, StartupError> {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let Supplies {
        #[cfg(target_os = "linux")]
        porter,
        store: raw,
        screen,
        mailer,
    } = outside.open(cfg, &held.audit, &clock).await?;
    let places = Places::new(match cfg.storage.backend {
        Backend::Postgres => usize::try_from(cfg.storage.max_connections).unwrap_or(1),
        Backend::File => AT_THE_FILE,
    });
    let raw: Arc<dyn Store> = Arc::new(Lanes::new(raw, places.clone()));
    #[cfg(target_os = "linux")]
    let is_told_here = porter.is_none();
    #[cfg(not(target_os = "linux"))]
    let is_told_here = true;
    let messenger = (is_told_here && !cfg.server.app_ports.is_empty()).then(|| {
        Messenger::new(
            raw.clone(),
            held.records.clone(),
            Box::new(Here(held.authority.clone())),
            held.audit.clone(),
            clock.clone(),
        )
    });
    let sign_outs = messenger.clone().map(|m| Arc::new(m) as Arc<dyn SignOuts>);
    let (records, log) = (held.records.clone(), held.audit.clone());
    let guarded = GuardedStore::new(raw.clone(), records, log, clock.clone());
    let store: Arc<dyn Store> = Arc::new(guarded.telling(sign_outs));
    let Found {
        sources,
        policies,
        has_others,
    } = match found {
        Some(found) => found,
        None => {
            set_up(
                cfg,
                &held,
                raw.as_ref(),
                store.as_ref(),
                #[cfg(target_os = "linux")]
                porter.as_ref(),
            )
            .await?
        }
    };
    let Held {
        keys,
        authority,
        audit,
        appointers,
        ..
    } = held;

    let sec = &cfg.security;
    // Secrets of applications take no more than a part of the machine, whoever
    // sends them.
    let secrets_at_once = NonZeroUsize::new(passwords_at_once.get() / 4);
    let secrets_at_once = secrets_at_once.unwrap_or(NonZeroUsize::MIN);
    let hasher = Hashing::new(cfg, secrets_at_once).hasher()?;

    let mut pc = provider_config(cfg);
    pc.appointers = appointers;
    if sec.passkeys != PasskeyPolicy::Off && !cfg.supports_passkeys() {
        tracing::warn!(
            "passkeys are unavailable: the issuer needs a domain name, not an IP address"
        );
    }

    if cfg.email.is_none() {
        tracing::warn!(
            "no [email] section: users are not told about suspicious sign-ins, and a password is \
             enough in new browsers"
        );
    }
    // Several instances can have the same database.
    let has_others = has_others || cfg.storage.backend == Backend::Postgres;
    let shared = authority.watch_key();
    let shared = shared.map_err(|e| StartupError::Other(e.to_string()))?;
    let watch = if has_others {
        Watch::among_others(shared)
    } else {
        Watch::default()
    };
    let provider = Provider {
        watch: Arc::new(watch),
        pages: Some(Arc::new(Pages::new(&shared))),
        breached: screen,
        screened: Arc::default(),
        key_keepers: Arc::default(),
        alerts: mailer
            .clone()
            .map(|m| Arc::new(m) as Arc<dyn iams_oidc::alert::AlertSink>),
        store,
        authority,
        keys,
        clock,
        hasher,
        queues: Arc::new(Queues::new(passwords_at_once, secrets_at_once)),
        audit,
        config: pc,
    };
    let mut state = AppState::new(provider).with_trusted_proxies(
        cfg.trusted_proxies()
            .map_err(|e| StartupError::Other(e.to_string()))?,
    );
    if sec.rate_limit_per_minute > 0 {
        state = state.with_rate_limit(sec.rate_limit_per_minute, sec.rate_limit_burst);
    }
    if has_others {
        state = state.among_others();
    }
    state.places = Some(places);
    state.admin_budget = (sec.admin_changes_per_hour > 0).then_some(sec.admin_changes_per_hour);
    state.separate_admin = cfg.server.admin_bind.is_some();
    state.console = cfg.console.as_ref().map(|c| c.url.clone());
    state.bait = sec.bait;
    state.time_zone = time_zone(cfg);
    state.sources = sources;
    state.policies = policies;
    let header = cfg.server.managed_device_header.as_deref();
    state.managed_header = header.and_then(ManagedHeader::parse);
    #[cfg(target_os = "linux")]
    state.porter.clone_from(&porter);
    Ok(Running {
        state,
        mailer,
        messenger,
    })
}

/// For times that people read.
pub fn time_zone(cfg: &Config) -> TimeZone {
    let email = cfg.email.as_ref();
    let named = email.and_then(|e| when::time_zone(&e.time_zone));
    named.unwrap_or(TimeZone::UTC)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(dir: &Path, security: &str) -> Config {
        Config::parse(&format!(
            "[server]\nissuer = \"http://localhost:1\"\ndata_dir = {dir:?}\n[security]\n{security}"
        ))
        .unwrap()
    }

    /// Whoever takes away the file that says so must not get everything signed again.
    #[test]
    fn the_log_knows_whether_the_store_was_signed() {
        let log = |actions: &[&str]| {
            let audit = AuditLog::new([1; 32], Box::new(iams_audit::MemorySink::default()), None);
            let record = |action: &&str| {
                let (action, is_signed) = match action.strip_suffix('!') {
                    Some(action) => (action, true),
                    None => (*action, false),
                };
                let event = Event::new("system", action, Outcome::Success);
                let event = match is_signed {
                    true => event.detail(SIGNED, true),
                    false => event,
                };
                audit.record(1, event).unwrap()
            };
            actions.iter().map(record).collect::<Vec<_>>()
        };
        let (start, signed, one) = ("system.start", RECORDS_SIGNED, "record.signed");
        for (actions, mark, was) in [
            (&[][..], Signed::NotYet, false),
            (&[start], Signed::NotYet, false),
            (&["system.start!"], Signed::NotYet, true),
            (&["system.start!"], Signed::Browsers, true),
            // Earlier versions, which didn't say so when they started.
            (&[signed, start], Signed::NotYet, true),
            (&[one, start], Signed::Partly, true),
            // It was interrupted, and nothing has started since.
            (&[signed], Signed::NotYet, false),
            (&[start, signed], Signed::Partly, false),
            // An earlier version has signed all but the browsers.
            (&[signed, start], Signed::ButBrowsers, false),
        ] {
            assert_eq!(was_signed(&log(actions), mark), was, "{actions:?} {mark:?}");
        }
    }

    #[test]
    fn an_old_list_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("pwned.list");
        let cfg = config(dir.path(), &format!("breached_passwords_file = {list:?}"));
        let now = SystemTime::now();
        assert_eq!(outdated_list(&cfg, now), None, "reported elsewhere");
        std::fs::write(&list, "x").unwrap();
        let day = Duration::from_secs(24 * 3600);
        assert_eq!(outdated_list(&cfg, now + 89 * day), None);
        let advice = outdated_list(&cfg, now + 100 * day).unwrap();
        assert!(advice.contains(" 99 days") || advice.contains(" 100 days"));
        assert!(advice.contains("pwned.list"));
        let online = config(dir.path(), "");
        assert_eq!(outdated_list(&online, now + 100 * day), None);
    }

    #[tokio::test]
    async fn password_checks_follow_the_configuration() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = config(dir.path(), "password_recheck_secs = 7200");
        let one = NonZeroUsize::MIN;
        let (held, _) = open_keys(KeySettings::new(&cfg, MasterKeyFrom::Folder, one)).unwrap();
        let running = build(&cfg, held, Outside::Here(Box::default()), None, one).await;
        let p = running.unwrap().state.provider;
        assert_eq!(p.config.password_recheck, 7200);
        assert!(p.breached.is_some(), "online unless switched off");
        let p = ProviderConfig::new("https://id.acme.example");
        let default = config(dir.path(), "").security;
        assert_eq!(p.password_recheck, default.password_recheck_secs);
    }
}
