//! Turn a [`Config`] into a running provider: keys, audit log, store, bootstrap.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use iams_audit::{AuditLog, Event, JsonlFileSink, Outcome};
use iams_core::breached::{BreachedPasswords, PasswordScreen};
use iams_core::password::PasswordHasher;
use iams_core::policy::{LockoutPolicy, PasswordPolicy};
use iams_core::{Clock, MemoryStore, Store, SystemClock};
use iams_crypto::{Algorithm, KeyRing};
use iams_oidc::vault::Vault;
use iams_oidc::{PasskeyPolicy, Provider, ProviderConfig};
use iams_store_postgres::{PostgresOptions, PostgresStore};

use crate::app::AppState;
use crate::config::{Backend, BreachedPasswordsMode, Config, Isolation};
use crate::confine::store_dir;
use crate::hibp::PwnedPasswords;
use crate::limits::ChangeBudget;
use crate::mail::Mailer;
use crate::{bootstrap, keystore};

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
    audit_key: &[u8; 32],
) -> Result<iams_audit::Verified, iams_audit::AuditError> {
    iams_audit::verify(audit_key, &iams_audit::read_jsonl(path)?)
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
    pub mailer: Option<Mailer>,
}

/// The keys and the audit log, or somebody who has them.
#[derive(Debug)]
pub struct Held {
    /// Signs tokens.
    pub keys: KeyRing,
    /// Seals secrets.
    pub vault: Arc<dyn Vault>,
    /// Records what happens.
    pub audit: AuditLog,
}

/// Load the keys in `data`, creating them on first run, and check and open the
/// audit log.
pub fn open_keys(data: &Path, alg: Algorithm, audit_fsync: bool) -> Result<Held, StartupError> {
    let secrets = keystore::load_secrets(data)?;
    let keys = keystore::load_key_ring(data, &secrets, alg, SystemClock.now())?;

    let path = audit_path(data);
    // First of all make sure that nobody else is writing to it.
    let sink = JsonlFileSink::open(&path, audit_fsync)
        .and_then(|sink| sink.reserve(OTHER_IAMS_ENDS_WITHIN).map(|()| sink))
        .map_err(|source| StartupError::AuditOpen {
            path: path.clone(),
            source,
        })?;
    let verified = verify_audit_log(&path, &secrets.audit_key)
        .map_err(|source| StartupError::AuditTampered { path, source })?;
    tracing::info!(records = verified.count, "audit log verified");
    let audit = AuditLog::new(secrets.audit_key, Box::new(sink), verified.last.as_ref());
    Ok(Held {
        keys,
        vault: Arc::new(secrets.seal),
        audit,
    })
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
pub async fn open_database(cfg: &Config) -> Result<PostgresStore, StartupError> {
    let var = &cfg.storage.database_url_env;
    let url = std::env::var(var).map_err(|_| {
        StartupError::Other(format!("storage.backend is postgres but ${var} is not set"))
    })?;
    let options = PostgresOptions {
        max_connections: cfg.storage.max_connections,
        schema: cfg.storage.schema.clone(),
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

/// Build the application state from configuration. `file_store` is only used
/// if the configuration asks for one.
pub async fn build(
    cfg: &Config,
    held: Held,
    file_store: Option<MemoryStore>,
) -> Result<Running, StartupError> {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let now = clock.now();
    let Held { keys, vault, audit } = held;
    let audit = Arc::new(audit);

    let store: Arc<dyn Store> = match cfg.storage.backend {
        Backend::File => match file_store {
            Some(store) => Arc::new(store),
            None => Arc::new(open_file_store(&cfg.server.data_dir)?),
        },
        Backend::Postgres => {
            let pg = open_database(cfg).await?;
            tracing::info!("connected to PostgreSQL");
            check_database_role(&pg, cfg.server.isolation).await?;
            Arc::new(pg)
        }
    };
    bootstrap::apply(store.as_ref(), cfg, now).await?;

    let sec = &cfg.security;
    let hasher = PasswordHasher::new(
        sec.argon2_memory_kib,
        sec.argon2_iterations,
        sec.argon2_parallelism,
    )
    .map_err(|e| StartupError::Other(e.to_string()))?;

    let mut pc = ProviderConfig::new(&cfg.server.issuer);
    pc.access_token_ttl = sec.access_token_ttl_secs;
    pc.id_token_ttl = sec.id_token_ttl_secs;
    pc.refresh_token_ttl = sec.refresh_token_ttl_secs;
    pc.password_recheck = sec.password_recheck_secs;
    pc.code_ttl = sec.code_ttl_secs;
    pc.login_ttl = sec.login_ttl_secs;
    pc.step_up_max_age = sec.step_up_max_age_secs;
    pc.login_min_response = Duration::from_millis(sec.login_min_response_ms);
    pc.max_attempts_per_login = sec.max_attempts_per_login;
    pc.passkeys = sec.passkeys;
    pc.admin_requires_mfa = sec.admin_require_mfa;
    pc.admin_session_max_age = sec.admin_session_max_age_secs;
    if sec.passkeys != PasskeyPolicy::Off && !cfg.supports_passkeys() {
        tracing::warn!(
            "passkeys are unavailable: the issuer needs a domain name, not an IP address"
        );
    }
    pc.lockout = LockoutPolicy {
        max_failures: sec.lockout_max_failures,
        lock_secs: sec.lockout_secs,
    };

    let mailer = match &cfg.email {
        Some(email) => {
            pc.sign_in_alerts = email.sign_in_alerts;
            Some(
                Mailer::new(email, &pc.issuer, audit.clone(), clock.clone())
                    .map_err(|e| StartupError::Other(e.to_string()))?,
            )
        }
        None => {
            tracing::warn!("no [email] section: users are not told about suspicious sign-ins");
            None
        }
    };
    let provider = Provider {
        breached: password_screen(cfg)?,
        screened: Arc::default(),
        alerts: mailer
            .clone()
            .map(|m| Arc::new(m) as Arc<dyn iams_oidc::alert::AlertSink>),
        store,
        keys: Arc::new(keys),
        clock,
        hasher,
        seal: vault,
        audit,
        config: pc,
    };
    provider
        .record(
            Event::new("system", "system.start", Outcome::Success)
                .detail("version", env!("CARGO_PKG_VERSION"))
                .detail("kid", provider.keys.active().kid()),
        )
        .map_err(|e| StartupError::Other(e.to_string()))?;

    let policy = PasswordPolicy {
        min_len: sec.password_min_length,
        ..PasswordPolicy::default()
    };
    let mut state = AppState::new(provider, policy).with_trusted_proxies(
        cfg.trusted_proxies()
            .map_err(|e| StartupError::Other(e.to_string()))?,
    );
    if sec.rate_limit_per_minute > 0 {
        state = state.with_rate_limit(sec.rate_limit_per_minute, sec.rate_limit_burst);
    }
    if sec.admin_changes_per_hour > 0 {
        state.admin_budget = Some(ChangeBudget::new(sec.admin_changes_per_hour));
    }
    state.separate_admin = cfg.server.admin_bind.is_some();
    if let Some(zone) = cfg
        .email
        .as_ref()
        .and_then(|e| crate::when::time_zone(&e.time_zone))
    {
        state.time_zone = zone;
    }
    Ok(Running { state, mailer })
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
        let server = &cfg.server;
        let held = open_keys(&server.data_dir, server.signing_alg, server.audit_fsync).unwrap();
        let p = build(&cfg, held, None).await.unwrap().state.provider;
        assert_eq!(p.config.password_recheck, 7200);
        assert!(p.breached.is_some(), "online unless switched off");
        let p = ProviderConfig::new("https://id.acme.example");
        let default = config(dir.path(), "").security;
        assert_eq!(p.password_recheck, default.password_recheck_secs);
    }
}
