//! TOML configuration. Unknown keys are rejected so a typo in a security
//! setting fails loudly instead of silently falling back to a default.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use iams_core::password::{is_strong_enough, is_weak};
use iams_core::permission::builtin;
use iams_core::saml::Saml;
use iams_core::{Clock, Permission, SystemClock, validate};
use iams_crypto::Algorithm;
use iams_crypto::agent::is_fingerprint;
use iams_crypto::client_key::ClientKey;
use iams_crypto::hash::sha256;
use iams_crypto::locked::{MOST_KEYS, PublicHalf};
use iams_oidc::authority::LONGEST_HOLD_SECS;
use iams_oidc::defence::NewBrowserCode;
use iams_oidc::{LocalhostCodes, PasskeyPolicy, SignInAlerts};
use serde::{Deserialize, Deserializer};
use serde_json::Value;

use crate::backup::hex;
use crate::link::{MOST_FRONTS, Peer};
use crate::logout::at_known_port;
use crate::operators::{self, Operators};
use crate::policies::{self, ManagedHeader, PolicySeed};
use crate::signing::SigningAgent;

/// Whole configuration file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Network and storage.
    pub server: ServerConfig,
    /// Security tunables.
    #[serde(default)]
    pub security: SecurityConfig,
    /// Where identities and tokens are stored.
    #[serde(default)]
    pub storage: StorageConfig,
    /// Security alerts by e-mail. Without this section none are sent.
    #[serde(default)]
    pub email: Option<EmailConfig>,
    /// Numbers for a monitoring system. Without this section there are none.
    #[serde(default)]
    pub metrics: Option<MetricsConfig>,
    /// The administrator console. Without this section there is none.
    #[serde(default)]
    pub console: Option<ConsoleConfig>,
    /// Backups. Without this section there are none.
    #[serde(default)]
    pub backup: Option<BackupConfig>,
    /// Whose approval it takes to use commands that give power away. Without this section,
    /// whoever is at the machine can use them.
    #[serde(default, deserialize_with = "operators::from_settings")]
    pub operators: Option<Operators>,
    /// Somebody who keeps a copy of the audit log on another machine. Without this section
    /// there is only the one here.
    #[serde(default)]
    pub audit_collector: Option<AuditCollectorConfig>,
    /// Another machine answers the internet. Without this section, this one does.
    #[serde(default)]
    pub back: Option<BackConfig>,
    /// Tenants (and their roles, users, clients) created on first start.
    #[serde(default)]
    pub tenants: Vec<TenantSeed>,
    /// What to tell the administrator about where the data is.
    #[serde(skip)]
    pub advice: Option<String>,
    /// Of the whole file, as `sha256sum` prints it, to see whether it has changed.
    #[serde(skip)]
    pub fingerprint: String,
}

/// How to talk to the mail server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SmtpSecurity {
    /// Connect in the clear, then refuse to go on without TLS (port 587).
    #[default]
    StartTls,
    /// TLS from the start (port 465).
    Tls,
    /// No encryption. Only for a relay on this machine.
    None,
}

/// `[email]`
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailConfig {
    /// Mail server.
    pub smtp_host: String,
    /// Port; the default depends on `security`.
    pub smtp_port: Option<u16>,
    /// Encryption.
    #[serde(default)]
    pub security: SmtpSecurity,
    /// Log in as this user.
    pub username: Option<String>,
    /// Environment variable holding the password, which is never read from
    /// the config file.
    #[serde(default = "default_password_env")]
    pub password_env: String,
    /// Sender, e.g. `Acme Security <security@acme.example>`.
    pub from: String,
    /// Which sign-ins to report.
    #[serde(default)]
    pub sign_in_alerts: SignInAlerts,
    /// Who is told when IAMS is attacked, e.g. `["it@acme.example"]`.
    #[serde(default)]
    pub security_contacts: Vec<String>,
    /// The security contacts get mail with the end of the audit log after this many
    /// days without any (0: never).
    #[serde(default = "default_audit_log_mail_days")]
    pub audit_log_mail_days: u32,
    /// Time zone for the times in messages, e.g. `Australia/Sydney`.
    #[serde(default = "default_time_zone")]
    pub time_zone: String,
}

impl EmailConfig {
    /// Port to connect to.
    pub fn port(&self) -> u16 {
        self.smtp_port.unwrap_or(match self.security {
            SmtpSecurity::StartTls => 587,
            SmtpSecurity::Tls => 465,
            SmtpSecurity::None => 25,
        })
    }
}

/// `[backup]`
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupConfig {
    /// The public halves of the recovery keys. Each of them opens every backup alone,
    /// and nothing on this machine does.
    #[serde(deserialize_with = "public_halves")]
    pub recovery_keys: Vec<PublicHalf>,
    /// If there was no backup for this many days, IAMS says so. 0 means never.
    #[serde(default = "BackupConfig::remind_after_days")]
    pub remind_after_days: u32,
}

impl BackupConfig {
    /// One that is made every week can be a day late.
    fn remind_after_days() -> u32 {
        8
    }
}

fn public_halves<'de, D: Deserializer<'de>>(from: D) -> Result<Vec<PublicHalf>, D::Error> {
    let all: Vec<String> = Vec::deserialize(from)?;
    if all.is_empty() || all.len() > MOST_KEYS {
        let wrong = format!("recovery_keys takes 1 to {MOST_KEYS} keys");
        return Err(serde::de::Error::custom(wrong));
    }
    let all = all.iter().map(|key| key.parse());
    all.collect::<Result<_, String>>()
        .map_err(serde::de::Error::custom)
}

/// `[back]`: this machine has the keys, the audit log, the store and the mail, and those in
/// front of it have none of that (see [`crate::link`]).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackConfig {
    /// Wait for them here. Nobody else has to reach this.
    pub listen: SocketAddr,
    /// The public key of the only one. Nobody else gets an answer.
    pub front: Option<Peer>,
    /// Or those of several, each with a server of its own.
    #[serde(default)]
    pub fronts: Vec<Peer>,
}

impl BackConfig {
    /// The public keys of all of them.
    pub fn all(&self) -> Vec<Peer> {
        self.front.iter().chain(&self.fronts).copied().collect()
    }

    /// What is wrong with it.
    fn problem(&self, cfg: &Config) -> Option<String> {
        if !cfg!(target_os = "linux") {
            return Some("[back] is only available on Linux".into());
        }
        let all = self.all();
        let has_twins = (1..all.len()).any(|n| all[..n].contains(&all[n]));
        if all.is_empty() {
            return Some(
                "[back] needs the public key of the machine in front of this one: front, or \
                 fronts for several"
                    .into(),
            );
        }
        if self.front.is_some() && !self.fronts.is_empty() {
            return Some("[back] has front or fronts, and not both".into());
        }
        if has_twins {
            return Some(
                "back.fronts has one key twice. Each machine needs its own, which `iams link-key` \
                 makes there"
                    .into(),
            );
        }
        if all.len() > MOST_FRONTS {
            return Some(format!("back.fronts can have {MOST_FRONTS} keys at most"));
        }
        (cfg.server.isolation == Isolation::Off).then(|| {
            "with [back], server.isolation can't be \"off\": the keys and the store have to be in \
             processes of their own"
                .into()
        })
    }
}

/// `[metrics]`
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsConfig {
    /// Serve `/metrics` here, and nothing else.
    pub bind: SocketAddr,
    /// Environment variable holding the token that has to be sent along. It can
    /// only be left out if no other machine can reach `bind`.
    #[serde(default = "default_metrics_token_env")]
    pub token_env: String,
}

/// `[console]`
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleConfig {
    /// Serve it here.
    pub bind: SocketAddr,
    /// How administrators reach that, e.g. `https://console.example.com`. An
    /// address that nothing else has.
    pub url: String,
}

/// `[audit_collector]`
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditCollectorConfig {
    /// Where it is, e.g. `https://audit.example.net:8447`.
    pub url: String,
    /// What it signs with, as `iams collector key` shows it.
    pub key: String,
    /// The public key of whoever reads the records there, as `iams collector
    /// new-reader-key` shows it.
    pub reader_key: String,
    /// What this instance is called there. By default, it is named after its key.
    pub instance: Option<String>,
    /// A file with the certificate of the collector, or of whoever has issued it. Without
    /// one, it has to be one that this machine knows.
    pub certificate: Option<PathBuf>,
    /// It is on record, and the security contacts hear of it, if nothing got there for so
    /// many seconds.
    #[serde(default = "default_collector_alarm_after")]
    pub alarm_after_secs: u64,
    /// Nobody becomes an administrator, and no application gets access, while the audit log
    /// doesn't get there.
    #[serde(default)]
    pub needed_for_new_powers: bool,
}

impl ConsoleConfig {
    /// What is wrong with it.
    fn problem(&self, cfg: &Config) -> Option<String> {
        let server = &cfg.server;
        let metrics = cfg.metrics.as_ref().map(|m| m.bind);
        if [Some(server.bind), server.admin_bind, metrics].contains(&Some(self.bind)) {
            return Some("console.bind must differ from the other addresses".into());
        }
        let origin = |url: &str| url::Url::parse(url).ok().map(|u| u.origin());
        let own = origin(&self.url).filter(|o| o.ascii_serialization() == self.url);
        // Browsers have what it takes only with TLS, or on the machine itself.
        let is_safe = validate::redirect_uri(&format!("{}/", self.url)).is_ok();
        let Some(own) = own.filter(|_| is_safe) else {
            return Some(format!(
                "console.url {:?} must be an https:// URL with a name and perhaps a port, such as \
                 https://console.example.com",
                self.url
            ));
        };
        let api = server.admin_url.as_deref();
        if [Some(server.issuer.as_str()), api]
            .into_iter()
            .flatten()
            .any(|other| origin(other).as_ref() == Some(&own))
        {
            return Some(
                "console.url must be an address of its own, or a hole in one of the pages there \
                 would be one in the console"
                    .into(),
            );
        }
        if server.admin_bind.is_some() && api.is_none() {
            return Some(
                "the console has to know how browsers reach the admin API: set server.admin_url"
                    .into(),
            );
        }
        if cfg.tenants.is_empty() {
            return Some("the console needs at least one of the [[tenants]]".into());
        }
        let taken = |t: &TenantSeed| {
            let id = crate::console::client_id(&t.slug);
            let mut all = cfg.tenants.iter().flat_map(|t| &t.clients);
            all.any(|c| c.client_id == id).then_some(id)
        };
        let taken = cfg.tenants.iter().find_map(taken)?;
        Some(format!(
            "client {taken} is the console, which registers itself"
        ))
    }
}

/// Nobody is stopped from guessing it.
const SHORTEST_TOKEN: usize = 24;

impl MetricsConfig {
    /// The token to ask for, if `is_set` finds one.
    pub fn token(
        &self,
        is_set: impl FnOnce(&str) -> Option<String>,
    ) -> Result<Option<String>, ConfigError> {
        let env = &self.token_env;
        let bad = |why: String| Err(ConfigError::Invalid(why));
        match is_set(env) {
            Some(token) if token.len() < SHORTEST_TOKEN => bad(format!(
                "metrics: the token in ${env} needs at least {SHORTEST_TOKEN} characters"
            )),
            None if !self.bind.ip().is_loopback() => bad(format!(
                "metrics: other machines can reach {}, so ${env} must have a token of at least \
                 {SHORTEST_TOKEN} characters: the numbers tell attackers whether they have been \
                 noticed",
                self.bind
            )),
            token => Ok(token),
        }
    }
}

/// Where to look passwords up when there is no local list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BreachedPasswordsMode {
    /// Have I Been Pwned's range API, which never learns the password.
    #[default]
    Online,
    /// Nowhere: nothing about any password leaves the server.
    Off,
}

/// How far the running server is cut off from the rest of the machine, and its
/// keys from the part that faces the internet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Isolation {
    /// As far as this system allows, with a warning about what is missing.
    #[default]
    On,
    /// Completely, or IAMS does not start.
    Require,
    /// Not at all. For finding out whether isolation causes a problem.
    Off,
}

/// Where the key comes from that all others are derived from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MasterKey {
    /// From the service manager if it passes one on, otherwise from
    /// `master.key` in `data_dir`.
    #[default]
    Auto,
    /// Only from the service manager (see [`crate::keystore::CREDENTIAL`]).
    Credential,
}

impl ServerConfig {
    /// Who signs tokens, if IAMS doesn't have the key for that.
    pub fn signing_agent(&self) -> Option<SigningAgent> {
        Some(SigningAgent {
            socket: self.signing_agent.clone()?,
            key: self.signing_key.clone()?,
        })
    }

    fn keys_problem(&self) -> Option<String> {
        if let Some(command) = &self.master_key_command {
            if self.master_key == MasterKey::Credential {
                return Some(
                    "server.master_key is \"credential\", and there is a master_key_command: the \
                     key can only come from one of them"
                        .into(),
                );
            }
            if !command.first().is_some_and(|c| Path::new(c).is_absolute()) {
                return Some(
                    "server.master_key_command must be a list that begins with the whole path of \
                     a program, such as [\"/usr/bin/aws\", \"kms\", \"decrypt\"]"
                        .into(),
                );
            }
        }
        match (&self.signing_agent, &self.signing_key) {
            (None, None) => None,
            (Some(socket), Some(key)) => {
                if !socket.is_absolute() {
                    return Some("server.signing_agent must be the whole path of a socket".into());
                }
                (!is_fingerprint(key)).then(|| {
                    "server.signing_key must be a fingerprint as `ssh-add -l` shows it: SHA256:..."
                        .into()
                })
            }
            _ => Some("server.signing_agent and server.signing_key only work together".into()),
        }
    }
}

/// `[server]`
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Experimental Linux screening of Porter requests.
    #[serde(default)]
    pub scan_errands: bool,
    /// Reserved until all final executors enforce quorum.
    #[serde(default)]
    pub keeper_quorum: bool,
    /// Public issuer URL, e.g. `https://id.example.com`.
    pub issuer: String,
    /// Listen address.
    #[serde(default = "default_bind")]
    pub bind: SocketAddr,
    /// Serve the admin API here, and only here, so that a firewall can keep
    /// everyone but administrators away from it. By default it shares `bind`.
    pub admin_bind: Option<SocketAddr>,
    /// How administrators reach `admin_bind`, e.g. `https://admin.example.com`,
    /// if that is not the issuer's address. For applications that use DPoP.
    pub admin_url: Option<String>,
    /// Where keys, the store snapshot and the audit log live.
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    /// Where the master key comes from.
    #[serde(default)]
    pub master_key: MasterKey,
    /// A program and its arguments that print it, e.g. after asking a KMS.
    #[serde(default)]
    pub master_key_command: Option<Vec<String>>,
    /// This backend's independent identity for operator-approved membership: a file, or
    /// [`crate::keystore::FROM_MANAGER`].
    pub keeper_key: Option<PathBuf>,
    /// The socket file of an agent (RFC 9987) that signs tokens, e.g. with an HSM.
    #[serde(default)]
    pub signing_agent: Option<PathBuf>,
    /// The fingerprint of its key for that, `SHA256:...`.
    #[serde(default)]
    pub signing_key: Option<String>,
    /// Algorithm for newly generated signing keys.
    #[serde(default = "default_alg")]
    pub signing_alg: Algorithm,
    /// fsync the audit log after every record.
    #[serde(default = "yes")]
    pub audit_fsync: bool,
    /// Reverse proxies (CIDR) whose `X-Forwarded-For` is trusted.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// How these proxies say that they have checked the certificate of a computer, such
    /// as `X-Client-Verify: SUCCESS`.
    #[serde(default)]
    pub managed_device_header: Option<String>,
    /// Isolation of the running server.
    #[serde(default)]
    pub isolation: Isolation,
    /// Further files or folders it may read while isolated, for example
    /// certificates kept in an unusual place.
    #[serde(default)]
    pub isolation_read: Vec<PathBuf>,
    /// The TCP ports at which applications can be told that somebody was signed
    /// out. An empty list means that nobody is.
    #[serde(default = "default_app_ports")]
    pub app_ports: Vec<u16>,
    /// When asked to stop, go on for so long, and say at `/readyz` that nobody else should
    /// come. A load balancer has to notice within this time.
    #[serde(default)]
    pub leave_secs: u64,
}

/// `[security]`
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SecurityConfig {
    /// Access token lifetime.
    pub access_token_ttl_secs: u64,
    /// ID token lifetime.
    pub id_token_ttl_secs: u64,
    /// Absolute refresh token lifetime.
    pub refresh_token_ttl_secs: u64,
    /// How long someone who signed in with a password can stay signed in before
    /// having to type it again, so that it is compared with newly leaked ones.
    /// No effect without a breached-password list.
    pub password_recheck_secs: u64,
    /// Authorization code lifetime.
    pub code_ttl_secs: u64,
    /// Time allowed to complete sign-in.
    pub login_ttl_secs: u64,
    /// How recent a sign-in must be for MFA changes and changes through the
    /// admin API.
    pub step_up_max_age_secs: u64,
    /// The admin API only accepts sign-ins with a second factor.
    pub admin_require_mfa: bool,
    /// How recent a sign-in must be to use the admin API at all.
    pub admin_session_max_age_secs: u64,
    /// The admin API only accepts sign-ins with a passkey.
    pub admin_require_passkey: bool,
    /// Tokens for the admin API only go to applications that use DPoP, and are
    /// no good without the application's key.
    pub admin_require_dpop: bool,
    /// Resetting somebody's second factor, changing their e-mail address, giving
    /// them a role and enabling a disabled account take two administrators: one
    /// who asks and another one who approves.
    pub admin_require_approval: bool,
    /// For how many hours administrators can make somebody an administrator
    /// through the API (0 allows it for good).
    pub admin_role_max_hours: u32,
    /// Tokens for the admin API only work in the network where the
    /// administrator got them. With `admin_bind`, which is reached another way,
    /// they are only *renewed* there.
    pub admin_same_network: bool,
    /// What happens if the code for a program on somebody's own computer
    /// (`localhost`) is used in another network than their browser is in.
    pub localhost_codes: LocalhostCodes,
    /// An administrator whose application asks for no new token for this long
    /// has to sign in again.
    pub admin_idle_max_secs: u64,
    /// For this long, whoever has signed in to one application doesn't have to do so
    /// for the next one (0: never, every application asks).
    pub session_max_secs: u64,
    /// Less if they haven't opened any application for so long.
    pub session_idle_secs: u64,
    /// Only in the network where they signed in, unless their browser can prove
    /// that it is still on the same computer.
    pub session_same_network: bool,
    /// Changes one administrator can make per hour (0 disables the limit).
    pub admin_changes_per_hour: u32,
    /// Minimum duration of every sign-in form submission (timing-attack floor).
    pub login_min_response_ms: u64,
    /// Sustained requests per minute per client to sign-in/token endpoints (0 disables).
    pub rate_limit_per_minute: u32,
    /// Burst size for the rate limit.
    pub rate_limit_burst: u32,
    /// Failed attempts per sign-in flow.
    pub max_attempts_per_login: u32,
    /// Failures before an account locks.
    pub lockout_max_failures: u32,
    /// Lock duration.
    pub lockout_secs: u64,
    /// When a password alone is not enough in a browser that is new to an
    /// account without a second factor.
    pub new_browser_code: NewBrowserCode,
    /// How long a passkey, authenticator app or recovery codes don't count after
    /// somebody has added them in a browser that is new to the account (0
    /// disables this).
    pub new_sign_in_method_wait_secs: u64,
    /// Wrong passwords for this many accounts within about 15 minutes are an
    /// attack (0: never).
    pub attack_accounts: u32,
    /// Hand decoys to whoever looks for forgotten configuration files.
    pub bait: bool,
    /// Sign-ins from before this moment (RFC 3339) don't count any more. For
    /// signing everybody out after a break-in.
    #[serde(deserialize_with = "moment")]
    pub sign_ins_since: u64,
    /// For so long after an alarm of the key keeper, no administrator can let
    /// anybody in or create anything (0 disables this).
    pub alarm_hold_secs: u64,
    /// Alarms from before this moment (RFC 3339) don't count any more. For whoever
    /// has looked into them.
    #[serde(deserialize_with = "moment")]
    pub alarms_since: u64,
    /// After an alarm of the key keeper, this instance ends, and doesn't start again
    /// until `alarms_since` is later. For those with several instances, or who would
    /// rather have none than one that belongs to somebody else.
    pub stop_after_alarm: bool,
    /// Accounts that nobody has used for this many days are switched off (0:
    /// never), except for those kept for emergencies.
    pub unused_accounts_days: u32,
    /// Whether users are offered, or must have, a passkey.
    pub passkeys: PasskeyPolicy,
    /// Minimum password length.
    pub password_min_length: usize,
    /// Where to look passwords up when there is no local list.
    pub breached_passwords: BreachedPasswordsMode,
    /// Have I Been Pwned's range API, or a mirror of it.
    pub breached_passwords_url: String,
    /// Local breached-password list: from `iams download-breached-passwords`,
    /// Have I Been Pwned's own downloader, or `iams
    /// import-breached-passwords`. Used instead of the online service.
    pub breached_passwords_file: Option<PathBuf>,
    /// Argon2id memory in KiB.
    pub argon2_memory_kib: u32,
    /// Argon2id iterations.
    pub argon2_iterations: u32,
    /// Argon2id lanes.
    pub argon2_parallelism: u32,
}

/// `2026-12-26T14:30:00+11:00` as Unix time.
fn moment<'de, D: Deserializer<'de>>(text: D) -> Result<u64, D::Error> {
    parse_moment(&String::deserialize(text)?).map_err(serde::de::Error::custom)
}

/// The same for the command line.
pub fn parse_moment(text: &str) -> Result<u64, String> {
    let moment = text.parse::<jiff::Timestamp>().ok();
    let unix = moment.and_then(|t| u64::try_from(t.as_second()).ok());
    unix.ok_or_else(|| "not a time with a time zone, like 2026-12-26T14:30:00+11:00".into())
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            access_token_ttl_secs: 600,
            id_token_ttl_secs: 600,
            refresh_token_ttl_secs: 30 * 24 * 3600,
            password_recheck_secs: 14 * 24 * 3600,
            code_ttl_secs: 60,
            login_ttl_secs: 600,
            step_up_max_age_secs: 600,
            admin_require_mfa: true,
            admin_session_max_age_secs: 8 * 3600,
            admin_require_passkey: false,
            admin_require_dpop: false,
            admin_require_approval: false,
            admin_role_max_hours: 0,
            admin_same_network: true,
            localhost_codes: LocalhostCodes::Notice,
            admin_idle_max_secs: 15 * 60,
            session_max_secs: 0,
            session_idle_secs: 3600,
            session_same_network: true,
            admin_changes_per_hour: 60,
            login_min_response_ms: 400,
            rate_limit_per_minute: 60,
            rate_limit_burst: 20,
            max_attempts_per_login: 5,
            lockout_max_failures: 5,
            lockout_secs: 900,
            new_browser_code: NewBrowserCode::Always,
            new_sign_in_method_wait_secs: 24 * 3600,
            attack_accounts: 30,
            bait: false,
            sign_ins_since: 0,
            alarm_hold_secs: 4 * 3600,
            alarms_since: 0,
            stop_after_alarm: false,
            unused_accounts_days: 45,
            passkeys: PasskeyPolicy::Offer,
            password_min_length: 12,
            breached_passwords: BreachedPasswordsMode::Online,
            breached_passwords_url: crate::hibp::DEFAULT_URL.into(),
            breached_passwords_file: None,
            argon2_memory_kib: 19 * 1024,
            argon2_iterations: 2,
            argon2_parallelism: 1,
        }
    }
}

/// Storage backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Backend {
    /// In-memory with an all-or-nothing JSON snapshot in `data_dir`. Single node.
    File,
    /// PostgreSQL. Required for more than one IAMS instance.
    Postgres,
}

/// `[storage]`
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct StorageConfig {
    /// Which backend.
    pub backend: Backend,
    /// Environment variable holding the PostgreSQL URL. The URL itself is
    /// never read from the config file, so credentials stay out of it.
    pub database_url_env: String,
    /// Connection pool size.
    pub max_connections: u32,
    /// Optional PostgreSQL schema (default `public`).
    pub schema: Option<String>,
    /// No other instance uses this store, and none ever will without this one having
    /// been told. So whatever another one has signed is forged.
    pub only_instance: bool,
}

impl StorageConfig {
    /// Whether nobody else uses this store. Only one instance can open a file.
    pub fn is_alone(&self) -> bool {
        self.only_instance || self.backend == Backend::File
    }
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            backend: Backend::File,
            database_url_env: "IAMS_DATABASE_URL".into(),
            max_connections: 10,
            schema: None,
            only_instance: false,
        }
    }
}

/// `[[tenants]]`
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantSeed {
    /// Unique slug.
    pub slug: String,
    /// Display name.
    pub name: String,
    /// Roles.
    #[serde(default)]
    pub roles: Vec<RoleSeed>,
    /// Users.
    #[serde(default)]
    pub users: Vec<UserSeed>,
    /// OAuth clients.
    #[serde(default)]
    pub clients: Vec<ClientSeed>,
    /// Systems that say who works there.
    #[serde(default)]
    pub provisioning: Vec<ProvisioningSeed>,
    /// Rules about who gets into what, and when, from where and how.
    #[serde(default)]
    pub policies: Vec<PolicySeed>,
}

/// `[[tenants.provisioning]]`: a system that says through SCIM who works there.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvisioningSeed {
    /// What to call it. Accounts keep this name, so it stays the same when it gets
    /// another token.
    pub name: String,
    /// Of its token, from `iams new-provisioning-token`.
    pub token_hash: String,
    /// The first day that the token is no good any more, such as `2027-06-30`
    /// (UTC). At most a year ahead.
    pub expires: String,
    /// New accounts have an e-mail address at one of these, e.g.
    /// `["acme.example"]`, or `["*"]` for any.
    pub email_domains: Vec<String>,
    /// The only networks that the token is good in, e.g. `["203.0.113.0/24"]`.
    /// Everywhere, if there are none.
    #[serde(default)]
    pub networks: Vec<String>,
    /// So many accounts it can switch off in an hour.
    #[serde(default = "default_most_disabled")]
    pub most_disabled_per_hour: u32,
    /// Whether it changes the e-mail address of accounts that are in use.
    #[serde(default)]
    pub change_addresses: bool,
}

impl ProvisioningSeed {
    /// When the token ends, in Unix time.
    pub fn expires_at(&self) -> Option<u64> {
        let day: jiff::civil::Date = self.expires.parse().ok()?;
        let start = day.to_zoned_datetime(jiff::tz::TimeZone::UTC).ok()?;
        u64::try_from(start.timestamp().as_second()).ok()
    }

    /// Allowed, but something to think about.
    fn weaknesses(&self, now: u64) -> Vec<String> {
        const MONTH: u64 = 30 * 24 * 60 * 60;
        let ends = self.expires_at().unwrap_or_default();
        let everywhere = self.networks.is_empty() && self.email_domains.iter().any(|d| d == "*");
        [
            (
                ends <= now + MONTH,
                format!(
                    "the token of {} is only good until {}; after that, those who leave keep \
                     their accounts",
                    self.name, self.expires
                ),
            ),
            (
                everywhere,
                format!(
                    "the token of {} is good everywhere, and new accounts can have any address; \
                     whoever steals it makes themselves one",
                    self.name
                ),
            ),
            (
                self.most_disabled_per_hour > 1000,
                format!(
                    "most_disabled_per_hour = {}; whoever steals the token of {} can lock out \
                     everybody",
                    self.most_disabled_per_hour, self.name
                ),
            ),
        ]
        .into_iter()
        .filter_map(|(is_weak, what)| is_weak.then_some(what))
        .collect()
    }

    fn problem(&self, now: u64) -> Option<String> {
        const YEAR: u64 = 366 * 24 * 60 * 60;
        if validate::slug(&self.name).as_ref() != Ok(&self.name) {
            return Some("name must be 1-63 characters of a-z, 0-9 and '-'".into());
        }
        // A fingerprint: 256 bits in base64url.
        let is_hash = |h: &str| {
            let letters = h
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b));
            letters && h.len() == 43
        };
        if !is_hash(&self.token_hash) {
            return Some("token_hash must come from `iams new-provisioning-token`".into());
        }
        match self.expires_at() {
            None => return Some("expires must be a day such as \"2027-06-30\"".into()),
            Some(at) if at > now + YEAR => {
                return Some("expires must be at most a year ahead".into());
            }
            Some(_) => {}
        }
        let is_domain = |d: &String| d == "*" || validate::email(&format!("a@{d}")).is_ok();
        if self.email_domains.is_empty() || !self.email_domains.iter().all(is_domain) {
            return Some(
                "email_domains must say where new accounts may have their address, e.g. \
                 [\"acme.example\"]; whoever steals the token could make themselves one otherwise"
                    .into(),
            );
        }
        if self.most_disabled_per_hour == 0 {
            return Some(
                "most_disabled_per_hour must be at least 1, or those who leave keep their accounts"
                    .into(),
            );
        }
        validate::networks(&self.networks)
            .err()
            .map(|e| e.to_string())
    }
}

/// `[[tenants.roles]]`
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleSeed {
    /// Name.
    pub name: String,
    /// Description.
    pub description: Option<String>,
    /// Permissions.
    pub permissions: Vec<String>,
}

/// `[[tenants.users]]`
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserSeed {
    /// Username.
    pub username: String,
    /// E-mail.
    pub email: Option<String>,
    /// Display name.
    pub display_name: Option<String>,
    /// Argon2id PHC string from `iams hash-password`. Never a plaintext password.
    pub password_hash: Option<String>,
    /// Role names.
    #[serde(default)]
    pub roles: Vec<String>,
    /// Kept for emergencies: it stays on however long nobody uses it.
    #[serde(default)]
    pub for_emergencies: bool,
}

/// `[[tenants.clients]]`
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientSeed {
    /// Client ID.
    pub client_id: String,
    /// Display name.
    pub name: String,
    /// Argon2id PHC string from `iams new-client-secret`; omit for public clients
    /// and for those with a key.
    pub secret_hash: Option<String>,
    /// Public keys that it signs in with instead of a secret, as JWKs.
    #[serde(default)]
    pub keys: Vec<Value>,
    /// Exact redirect URIs.
    pub redirect_uris: Vec<String>,
    /// Allowed scopes. There may be none, for one that only checks tokens, but it has to
    /// say so.
    pub scopes: Option<Vec<String>>,
    /// It only knows SAML. Then it has no scopes, and only `redirect_uris` and
    /// `own_sign_in` of all the others.
    pub saml: Option<Saml>,
    /// Where it wants to hear that somebody was signed out.
    pub backchannel_logout_uri: Option<String>,
    /// Where a browser may go after signing out.
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
    /// People have to sign in for this one, whatever others they have open.
    #[serde(default)]
    pub own_sign_in: bool,
    /// The only networks that its secret or keys are good in, e.g.
    /// `["203.0.113.0/24"]`. Everywhere, if there are none.
    #[serde(default)]
    pub networks: Vec<String>,
}

impl ClientSeed {
    fn problem_with_saml(&self) -> Option<String> {
        let Some(saml) = &self.saml else {
            let why = "it needs scopes, or saml if it knows nothing of OpenID Connect";
            return self.scopes.is_none().then(|| why.into());
        };
        let has_more = self.secret_hash.is_some()
            || !self.keys.is_empty()
            || self.scopes.as_ref().is_some_and(|s| !s.is_empty())
            || self.backchannel_logout_uri.is_some()
            || !self.post_logout_redirect_uris.is_empty()
            || !self.networks.is_empty();
        if has_more {
            let why = "an application with saml has redirect_uris, where it wants its answers, \
                       and own_sign_in, but nothing else";
            return Some(why.into());
        }
        saml.check().err().map(|e| format!("saml: {e}"))
    }

    /// Allowed, but something to think about.
    fn weaknesses(&self) -> Vec<String> {
        let Some(saml) = &self.saml else {
            return Vec::new();
        };
        [
            (
                saml.starts_here,
                "starts_here = true; any page can send people into an account that isn't theirs, \
                 and wait for what they leave there",
            ),
            (
                !saml.has_lasting_names(),
                "it knows people by something that can change, or go to somebody else, who then \
                 has what is theirs over there; name = \"id\" can't",
            ),
        ]
        .into_iter()
        .filter(|(is_weak, _)| *is_weak)
        .map(|(_, why)| format!("client {}: {why}", self.client_id))
        .collect()
    }
}

fn default_bind() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8080))
}
/// Whoever wants IAMS to end doesn't wait for ever.
const LONGEST_LEAVE: u64 = 60;

fn default_app_ports() -> Vec<u16> {
    vec![443]
}
fn default_metrics_token_env() -> String {
    "IAMS_METRICS_TOKEN".into()
}

fn default_collector_alarm_after() -> u64 {
    60
}
fn default_most_disabled() -> u32 {
    25
}

fn default_audit_log_mail_days() -> u32 {
    7
}

fn default_password_env() -> String {
    "IAMS_SMTP_PASSWORD".into()
}
fn default_time_zone() -> String {
    "UTC".into()
}
fn default_data_dir() -> PathBuf {
    PathBuf::from("./data")
}
fn default_alg() -> Algorithm {
    Algorithm::EdDSA
}
fn yes() -> bool {
    true
}

/// Configuration problems.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// File could not be read.
    #[error("cannot read config {path}: {source}")]
    Read {
        /// Path.
        path: PathBuf,
        /// Cause.
        source: std::io::Error,
    },
    /// File is not valid TOML for this schema.
    #[error("invalid config: {0}")]
    Parse(#[from] toml::de::Error),
    /// A value is unsafe or inconsistent.
    #[error("invalid config: {0}")]
    Invalid(String),
}

impl Config {
    /// Load and validate.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let failed = |source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        };
        let text = std::fs::read_to_string(path).map_err(failed)?;
        let mut cfg = Self::parse(&text)?;
        cfg.fingerprint = hex(&sha256(&text));
        cfg.find_data(path).map_err(failed)?;
        Ok(cfg)
    }

    /// A relative `data_dir` belongs to the folder of the configuration file.
    /// Otherwise a command would find other data, or none, depending on where
    /// somebody types it. Up to v0.2 it did, so there may be data in the current
    /// folder. That is where IAMS goes on then.
    fn find_data(&mut self, config: &Path) -> std::io::Result<()> {
        let config = std::path::absolute(config)?;
        let folder = config.parent().unwrap_or(&config);
        let here = std::path::absolute(&self.server.data_dir)?;
        let there = std::path::absolute(folder.join(&self.server.data_dir))?;
        // Every version has recorded at least its start. Without that, somebody
        // may have used a command in the wrong place.
        let is_used = |dir: &Path| {
            let log = std::fs::metadata(dir.join("audit.jsonl"));
            let keys = ["master.key", "signing"].map(|name| dir.join(name).exists());
            match log.is_ok_and(|log| log.len() > 0) {
                true => 2,
                false => u8::from(keys.contains(&true)),
            }
        };
        let is_same = here == there
            || matches!((here.canonicalize(), there.canonicalize()), (Ok(a), Ok(b)) if a == b);
        if is_same || is_used(&here) == 0 || is_used(&here) < is_used(&there) {
            self.server.data_dir = there;
            return Ok(());
        }
        self.advice = Some(format!(
            "data_dir is relative, which now means {}, next to the configuration file. IAMS goes \
             on with the data in the current folder. To have every command find it from \
             everywhere, write data_dir = {here:?} in {}",
            there.display(),
            config.display(),
        ));
        self.server.data_dir = here;
        Ok(())
    }

    /// Parse and validate TOML text.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        toml::from_str::<Self>(text)?.checked()
    }

    /// What a front machine got from the one with the configuration file (see
    /// [`crate::link::view`]).
    pub fn from_view(view: serde_json::Value) -> Result<Self, ConfigError> {
        let view = serde_json::from_value::<Self>(view);
        let view = view.map_err(|e| ConfigError::Invalid(format!("from the back machine: {e}")))?;
        view.checked()
    }

    fn checked(self) -> Result<Self, ConfigError> {
        let mut cfg = self;
        cfg.server.issuer = cfg.server.issuer.trim_end_matches('/').to_string();
        if let Some(url) = &mut cfg.server.admin_url {
            *url = url.trim_end_matches('/').to_string();
        }
        if let Some(console) = &mut cfg.console {
            console.url = console.url.trim_end_matches('/').to_string();
        }
        cfg.validate()?;
        if let Some(console) = &cfg.console {
            for tenant in &mut cfg.tenants {
                let client = crate::console::client(console, &tenant.slug);
                tenant.clients.push(client);
            }
        }
        Ok(cfg)
    }

    /// Who approves commands, and whose recovery keys open the backups.
    pub fn operators(&self) -> Option<Operators> {
        let keys = self.backup.iter().flat_map(|b| &b.recovery_keys);
        self.operators.clone().map(|all| all.with_recovery(keys))
    }

    /// Parsed `server.trusted_proxies`.
    pub fn trusted_proxies(&self) -> Result<Vec<crate::limits::Cidr>, ConfigError> {
        self.server
            .trusted_proxies
            .iter()
            .map(|c| {
                let network = c.parse::<crate::limits::Cidr>().and_then(|network| {
                    let why = "covers everybody, who could then pretend to have any address";
                    (!network.is_everybody())
                        .then_some(network)
                        .ok_or_else(|| format!("{c:?} {why}; list the proxies themselves"))
                });
                network.map_err(|e| ConfigError::Invalid(format!("server.trusted_proxies: {e}")))
            })
            .collect()
    }

    /// Settings that switch a defence off, or as good as, and what that means.
    pub fn weaknesses(&self) -> Vec<String> {
        const DAY: u64 = 24 * 60 * 60;
        let (server, s) = (&self.server, &self.security);
        let tries = u64::from(s.lockout_max_failures) * DAY / s.lockout_secs.max(1);
        let alerts = self.email.as_ref().map(|e| e.sign_in_alerts);
        let mut found: Vec<String> = [
            (
                server.isolation == Isolation::Off,
                "isolation = \"off\"; whoever finds a hole in IAMS gets its keys and its audit log"
                    .into(),
            ),
            (
                !server.audit_fsync,
                "audit_fsync = false; a power failure can take the last records of the audit log \
                 with it"
                    .into(),
            ),
            (
                s.rate_limit_per_minute == 0 || s.rate_limit_per_minute > 1000,
                format!(
                    "rate_limit_per_minute = {}; one address can send as many requests as it likes",
                    s.rate_limit_per_minute
                ),
            ),
            (
                // Ten times as many as with the settings IAMS comes with.
                tries > 5000 || s.lockout_max_failures > 100,
                format!(
                    "lockout_max_failures = {} and lockout_secs = {}; strangers can try about \
                     {tries} passwords a day for each account",
                    s.lockout_max_failures, s.lockout_secs
                ),
            ),
            (
                s.max_attempts_per_login > 100,
                format!(
                    "max_attempts_per_login = {}; one sign-in page takes that many passwords or \
                     codes",
                    s.max_attempts_per_login
                ),
            ),
            (
                s.attack_accounts > 1000,
                format!(
                    "attack_accounts = {}; attacks on fewer accounts than that go unnoticed",
                    s.attack_accounts
                ),
            ),
            (
                s.login_min_response_ms < 100,
                format!(
                    "login_min_response_ms = {}; how long an answer takes can tell strangers \
                     which accounts exist",
                    s.login_min_response_ms
                ),
            ),
            (
                s.passkeys == PasskeyPolicy::Off,
                "passkeys = \"off\"; everything else that people sign in with can be typed into a \
                 fake page"
                    .into(),
            ),
            (
                alerts == Some(SignInAlerts::Off),
                "sign_in_alerts = \"off\"; nobody hears of a sign-in that wasn't theirs".into(),
            ),
            (
                s.admin_changes_per_hour == 0 || s.admin_changes_per_hour > 1000,
                format!(
                    "admin_changes_per_hour = {}; whoever takes over an administrator can change \
                     everything before somebody notices",
                    s.admin_changes_per_hour
                ),
            ),
            (
                !s.admin_same_network && !s.admin_require_dpop,
                "admin_same_network = false; an administrator's token works for whoever steals it"
                    .into(),
            ),
            (
                s.admin_session_max_age_secs > DAY,
                format!(
                    "admin_session_max_age_secs = {}; administrators should sign in every day",
                    s.admin_session_max_age_secs
                ),
            ),
            (
                s.admin_idle_max_secs > 4 * 60 * 60,
                format!(
                    "admin_idle_max_secs = {}; administrators stay signed in for that long after \
                     they have left",
                    s.admin_idle_max_secs
                ),
            ),
            (
                s.session_max_secs > DAY,
                format!(
                    "session_max_secs = {}; whoever sits down at a computer gets into every \
                     application for that long after somebody has signed in there",
                    s.session_max_secs
                ),
            ),
            (
                s.session_max_secs > 0 && !s.session_same_network,
                "session_same_network = false; in browsers that can't prove which computer they \
                 are on, a stolen cookie works for whoever has it"
                    .into(),
            ),
        ]
        .into_iter()
        .filter_map(|(is_weak, what)| is_weak.then_some(what))
        .collect();
        if let Some(operators) = &self.operators
            && !self.storage.is_alone()
            && operators.keepers().is_empty()
            && !operators.approve_instances()
        {
            found.push(
                "[operators] without instances = true; whoever has copied the master key and the \
                 password of the database can add an instance of their own"
                    .into(),
            );
        }
        for t in &self.tenants {
            let users = t.users.iter().map(|u| (&u.username, &u.password_hash));
            let clients = t.clients.iter().map(|c| (&c.client_id, &c.secret_hash));
            for (name, hash) in users.chain(clients) {
                if hash.as_deref().is_some_and(is_weak) {
                    found.push(format!(
                        "the hash of {}/{name} is a weak one, which makes trying passwords \
                         easier for whoever finds this file; make a new one with `iams \
                         hash-password` or `iams new-client-secret`",
                        t.slug
                    ));
                }
            }
            found.extend(t.policies.iter().filter_map(PolicySeed::weakness));
            found.extend(t.clients.iter().flat_map(ClientSeed::weaknesses));
            for source in &t.provisioning {
                found.extend(source.weaknesses(SystemClock.now()));
            }
            if !t.provisioning.is_empty() && !t.users.iter().any(|u| u.for_emergencies) {
                found.push(format!(
                    "{} has no account with for_emergencies = true in this file; if another \
                     system says that all administrators have left, nobody can sign in to put it \
                     right",
                    t.slug
                ));
            }
        }
        found
    }

    /// Whether the issuer is served over HTTPS.
    pub fn is_https(&self) -> bool {
        self.server.issuer.starts_with("https://")
    }

    /// Whether browsers can use passkeys with this issuer URL.
    pub fn supports_passkeys(&self) -> bool {
        iams_webauthn::RelyingParty::from_issuer(&self.server.issuer).is_some()
    }

    /// Roles in this file that reach into every area of the admin API, with
    /// how many users in this file have them. Losing one such account means
    /// losing the lot.
    pub fn all_powerful_roles(&self) -> Vec<(String, usize)> {
        let areas = [
            builtin::USERS_WRITE,
            builtin::USERS_MFA_RESET,
            builtin::ROLES_ASSIGN,
            builtin::CLIENTS_WRITE,
        ];
        let mut out = Vec::new();
        for t in &self.tenants {
            for r in &t.roles {
                let held: Vec<Permission> = r
                    .permissions
                    .iter()
                    .filter_map(|p| Permission::parse(p).ok())
                    .collect();
                let reaches = |area: &str| {
                    Permission::parse(area).is_ok_and(|a| held.iter().any(|h| h.grants(&a)))
                };
                if areas.iter().all(|a| reaches(a)) {
                    let users = t.users.iter().filter(|u| u.roles.contains(&r.name)).count();
                    out.push((format!("{}/{}", t.slug, r.name), users));
                }
            }
        }
        out
    }

    /// See [`EmailConfig::audit_log_mail_days`].
    pub fn audit_log_mail_secs(&self) -> u64 {
        let days = self.email.as_ref().map_or(0, |e| e.audit_log_mail_days);
        u64::from(days) * 24 * 60 * 60
    }

    fn validate(&self) -> Result<(), ConfigError> {
        let bad = |m: &str| Err(ConfigError::Invalid(m.to_string()));
        if self.server.keeper_quorum {
            return bad(
                "keeper quorum unavailable: missing independent ordering, evidence and signing enforcement",
            );
        }
        if self.server.scan_errands
            && (!cfg!(target_os = "linux") || self.server.isolation == Isolation::Off)
        {
            return bad("scan_errands needs Linux and process isolation");
        }
        let iss = &self.server.issuer;
        if iss.contains(['?', '#']) || iss.chars().any(char::is_whitespace) {
            return bad("server.issuer must not contain a query, fragment or whitespace");
        }
        let host = iss
            .split_once("://")
            .map(|(_, rest)| rest.split(['/', ':']).next().unwrap_or_default());
        match (iss.split_once("://").map(|(s, _)| s), host) {
            (Some("https"), Some(h)) if !h.is_empty() => {}
            (Some("http"), Some("localhost" | "127.0.0.1")) => {}
            _ => {
                return bad(
                    "server.issuer must be an https:// URL (http:// is allowed only for localhost)",
                );
            }
        }
        self.trusted_proxies()?;
        if let Some(problem) = self.server.keys_problem() {
            return bad(&problem);
        }
        let roster = self
            .operators
            .as_ref()
            .is_some_and(|o| !o.keepers().is_empty());
        let approves = self
            .operators
            .as_ref()
            .is_some_and(Operators::approve_instances);
        if self.server.keeper_key.is_some() != roster && !approves {
            return bad(
                "server.keeper_key goes with operators.keepers or operators.instances = true, and \
                 operators.keepers with server.keeper_key",
            );
        }
        if approves && self.storage.is_alone() {
            return bad(
                "operators.instances = true is for several instances that share a PostgreSQL \
                 database, without only_instance",
            );
        }
        if let Some(path) = &self.server.keeper_key {
            if !path.is_absolute() && path != Path::new(crate::keystore::FROM_MANAGER) {
                return bad("server.keeper_key must be an absolute path, or \"credential\"");
            }
            if self.storage.is_alone() {
                return bad(
                    "operators.keepers requires shared PostgreSQL storage without only_instance",
                );
            }
        }
        if self.server.admin_bind == Some(self.server.bind) {
            return bad("server.admin_bind must differ from server.bind");
        }
        if let Some(MetricsConfig { bind, .. }) = &self.metrics
            && [Some(self.server.bind), self.server.admin_bind].contains(&Some(*bind))
        {
            return bad("metrics.bind must differ from server.bind and server.admin_bind");
        }
        if let Some(problem) = self.console.as_ref().and_then(|c| c.problem(self)) {
            return bad(&problem);
        }
        let collector = self.audit_collector.as_ref();
        if let Some(problem) = collector.and_then(crate::sending::problem) {
            return bad(&problem);
        }
        if let Some(problem) = self.back.as_ref().and_then(|b| b.problem(self)) {
            return bad(&problem);
        }
        if let Some(url) = &self.server.admin_url {
            let local =
                url.starts_with("http://localhost:") || url.starts_with("http://127.0.0.1:");
            if !(url.starts_with("https://") || local)
                || url.contains(['?', '#'])
                || url.chars().any(char::is_whitespace)
            {
                return bad("server.admin_url must be an https:// URL");
            }
        }
        if self.server.app_ports.contains(&0) {
            return bad("server.app_ports must be numbers from 1 to 65535");
        }
        for client in self.tenants.iter().flat_map(|t| &t.clients) {
            if let Some(problem) = client.problem_with_saml() {
                return bad(&format!("client {}: {problem}", client.client_id));
            }
            if let Some(uri) = &client.backchannel_logout_uri {
                validate::backchannel_logout_uri(uri, &client.redirect_uris)
                    .map_err(|e| e.to_string())
                    .and_then(|uri| at_known_port(uri, &self.server.app_ports))
                    .map_err(|e| {
                        ConfigError::Invalid(format!("client {}: {e}", client.client_id))
                    })?;
            }
            validate::post_logout_redirect_uris(&client.post_logout_redirect_uris)
                .map_err(|e| ConfigError::Invalid(format!("client {}: {e}", client.client_id)))?;
            let is_public = client.secret_hash.is_none() && client.keys.is_empty();
            let problem = match validate::networks(&client.networks) {
                Err(e) => e.to_string(),
                Ok(networks) if is_public && !networks.is_empty() => {
                    "networks need a secret_hash or keys: without them, it is the people who sign \
                     in that ask for tokens, from wherever they are"
                        .into()
                }
                Ok(_) => continue,
            };
            return bad(&format!("client {}: {problem}", client.client_id));
        }
        if self.server.leave_secs > LONGEST_LEAVE {
            return bad(&format!(
                "server.leave_secs must be {LONGEST_LEAVE} at most"
            ));
        }
        if let Some(header) = &self.server.managed_device_header {
            if ManagedHeader::parse(header).is_none() {
                return bad(
                    "server.managed_device_header must be like \"X-Client-Verify: SUCCESS\", with \
                     a name of your own that begins with X-",
                );
            }
            if self.server.trusted_proxies.is_empty() {
                return bad(
                    "server.managed_device_header needs server.trusted_proxies, or anybody could \
                     say that",
                );
            }
        }
        let setting = policies::Setting {
            has_passkeys: self.security.passkeys != PasskeyPolicy::Off && self.supports_passkeys(),
            knows_managed: self.server.managed_device_header.is_some(),
            can_confirm: self.console.is_some() && self.email.is_some(),
        };
        for tenant in &self.tenants {
            for (n, policy) in tenant.policies.iter().enumerate() {
                if let Some(problem) = policy.problem(setting) {
                    return bad(&format!("policy {:?}: {problem}", policy.name));
                }
                if tenant.policies[..n].iter().any(|p| p.name == policy.name) {
                    return bad(&format!("policy {:?}: there are two of them", policy.name));
                }
            }
        }
        let sources = || self.tenants.iter().flat_map(|t| &t.provisioning);
        for source in sources() {
            if let Some(problem) = source.problem(SystemClock.now()) {
                return bad(&format!("provisioning {:?}: {problem}", source.name));
            }
            // Whose account it is has to be clear, even if it is another
            // organisation.
            let same =
                |s: &&ProvisioningSeed| s.name == source.name || s.token_hash == source.token_hash;
            if sources().filter(same).count() > 1 {
                return bad(&format!(
                    "provisioning {:?}: there is another one with the same name or token",
                    source.name
                ));
            }
        }
        if let Some(e) = &self.email {
            let loopback = matches!(e.smtp_host.as_str(), "localhost" | "127.0.0.1" | "::1");
            if e.smtp_host.is_empty() {
                return bad("email.smtp_host is required");
            }
            if e.security == SmtpSecurity::None && !loopback {
                return bad(
                    "email.security = \"none\" is only allowed for a mail server on this machine: \
                     alerts contain links that must not be read on the way",
                );
            }
            if e.from.parse::<lettre::message::Mailbox>().is_err() {
                return bad("email.from must look like: Acme Security <security@acme.example>");
            }
            let is_address = |a: &String| a.parse::<lettre::Address>().is_ok();
            if !e.security_contacts.iter().all(is_address) {
                return bad("email.security_contacts must be addresses like it@acme.example");
            }
            if crate::when::time_zone(&e.time_zone).is_none() {
                return bad("email.time_zone must be a name like Australia/Sydney or UTC");
            }
        }
        if self.storage.backend == Backend::Postgres
            && (self.storage.database_url_env.is_empty() || self.storage.max_connections == 0)
        {
            return bad("storage: database_url_env and max_connections are required for postgres");
        }
        let s = &self.security;
        if s.rate_limit_per_minute > 0 && s.rate_limit_burst == 0 {
            return bad("security.rate_limit_burst must be at least 1");
        }
        if s.passkeys == PasskeyPolicy::Require && !self.supports_passkeys() {
            return bad(
                "security.passkeys = \"require\" needs an issuer with a domain name, not an IP address",
            );
        }
        if s.admin_require_passkey && !self.supports_passkeys() {
            return bad(
                "security.admin_require_passkey needs an issuer with a domain name, not an IP address",
            );
        }
        if s.admin_require_passkey && s.passkeys == PasskeyPolicy::Off {
            return bad("security.admin_require_passkey needs passkeys = \"offer\" or \"require\"");
        }
        if (1..5).contains(&s.attack_accounts) {
            return bad("security.attack_accounts must be at least 5, or 0 for never");
        }
        if s.sign_ins_since > SystemClock.now() {
            // Nobody could sign in until then.
            return bad("security.sign_ins_since must not be in the future");
        }
        if s.alarms_since > SystemClock.now() {
            // Those that are still to come count.
            return bad("security.alarms_since must not be in the future");
        }
        if s.alarm_hold_secs > LONGEST_HOLD_SECS {
            return bad("security.alarm_hold_secs must be at most 7 days");
        }
        if s.stop_after_alarm && self.server.isolation == Isolation::Off {
            // The keeper would have to stop itself.
            return bad("security.stop_after_alarm doesn't work with server.isolation = \"off\"");
        }
        if s.unused_accounts_days != 0 && !(14..=3650).contains(&s.unused_accounts_days) {
            // People are warned a week before.
            return bad(
                "security.unused_accounts_days must be between 14 and 3650, or 0 for never",
            );
        }
        if s.password_min_length < 8 {
            return bad("security.password_min_length must be at least 8");
        }
        if !is_strong_enough(s.argon2_memory_kib, s.argon2_iterations) {
            return bad(
                "security.argon2_memory_kib and argon2_iterations must be at least one of 47104 \
                 and 1, 19456 and 2, 12288 and 3, 9216 and 4, or 7168 and 5 (OWASP); `iams \
                 check-hardware` shows which suits this machine",
            );
        }
        if !(1..=iams_oidc::LONGEST_TOKEN_SECS).contains(&s.access_token_ttl_secs) {
            return bad("security.access_token_ttl_secs must be between 1 and 3600");
        }
        if s.code_ttl_secs == 0 || s.code_ttl_secs > 600 {
            return bad("security.code_ttl_secs must be between 1 and 600");
        }
        if !(3600..=365 * 24 * 3600).contains(&s.password_recheck_secs) {
            return bad("security.password_recheck_secs must be between an hour and a year");
        }
        if s.new_sign_in_method_wait_secs > 30 * 24 * 3600 {
            return bad("security.new_sign_in_method_wait_secs must be at most 30 days");
        }
        if s.login_min_response_ms > 5000 {
            return bad("security.login_min_response_ms must be at most 5000");
        }
        if s.step_up_max_age_secs == 0 || s.step_up_max_age_secs > 3600 {
            return bad("security.step_up_max_age_secs must be between 1 and 3600");
        }
        if s.admin_session_max_age_secs < s.step_up_max_age_secs {
            return bad(
                "security.admin_session_max_age_secs must be at least step_up_max_age_secs",
            );
        }
        if s.session_max_secs != 0 && !(300..=30 * 24 * 3600).contains(&s.session_max_secs) {
            return bad("security.session_max_secs must be 0, or between 5 minutes and 30 days");
        }
        if s.session_idle_secs < 60 {
            return bad("security.session_idle_secs must be at least a minute");
        }
        let url = &s.breached_passwords_url;
        if !(url.starts_with("https://")
            || url.starts_with("http://127.0.0.1:")
            || url.starts_with("http://localhost:"))
        {
            return bad("security.breached_passwords_url must be an https:// URL");
        }
        if s.lockout_max_failures == 0 || s.max_attempts_per_login == 0 {
            return bad("lockout and attempt limits must be at least 1");
        }
        for t in &self.tenants {
            for u in &t.users {
                if u.password_hash
                    .as_ref()
                    .is_some_and(|h| !h.starts_with("$argon2id$"))
                {
                    return bad(
                        "tenants.users.password_hash must be an Argon2id hash from `iams hash-password`",
                    );
                }
            }
            for c in &t.clients {
                if c.secret_hash
                    .as_ref()
                    .is_some_and(|h| !h.starts_with("$argon2id$"))
                {
                    return bad(
                        "tenants.clients.secret_hash must be an Argon2id hash from `iams new-client-secret`",
                    );
                }
                if c.keys.is_empty() {
                    continue;
                }
                let problem = match (&c.secret_hash, ClientKey::all(&c.keys)) {
                    (Some(_), _) => "it can have a secret_hash or keys, not both".to_string(),
                    (None, Err(e)) => e.to_string(),
                    (None, Ok(_)) => continue,
                };
                return bad(&format!(
                    "tenants.clients.keys of {}: {problem}",
                    c.client_id
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    const MIN: &str = r#"
        [server]
        issuer = "https://id.example.com/"
    "#;

    #[test]
    fn the_console_has_an_address_of_its_own() {
        let with = |server: &str, console: &str, more: &str| {
            let text = format!(
                "[server]\nissuer = \"https://id.acme.example\"\n{server}\n\
                 [console]\nbind = \"127.0.0.1:8484\"\n{console}\n{more}"
            );
            Config::parse(&text).map_err(|e| e.to_string())
        };
        let acme = "[[tenants]]\nslug = \"acme\"\nname = \"Acme\"\n";
        let url = "url = \"https://console.acme.example/\"";
        let cfg = with("", url, acme).unwrap();
        assert_eq!(cfg.console.unwrap().url, "https://console.acme.example");
        let client = &cfg.tenants[0].clients[0];
        assert_eq!(client.client_id, "iams-console.acme");
        let to = ["https://console.acme.example/acme"];
        assert_eq!(client.redirect_uris, to);
        assert!(client.own_sign_in && client.secret_hash.is_none());
        let scopes = client.scopes.as_deref().unwrap();
        assert!(!scopes.iter().any(|s| s == "offline_access"));
        for (at, port) in [("https://localhost", ""), ("http://localhost", ":8484")] {
            with("", &format!("url = \"{at}{port}\""), acme).unwrap();
        }

        let own = |at: &str| format!("url = \"{at}\"");
        for (at, why) in [
            // Whatever has a hole there would have one in the console.
            ("https://id.acme.example", "an address of its own"),
            ("https://id.acme.example:443", "https:// URL"),
            ("http://console.acme.example", "https:// URL"),
            ("https://console.acme.example/admin", "https:// URL"),
            ("https://console.acme.example/?a=b", "https:// URL"),
            ("https://CONSOLE.acme.example", "https:// URL"),
            ("https://203.0.113.7:x", "https:// URL"),
            ("javascript:alert(1)", "https:// URL"),
            ("console.acme.example", "https:// URL"),
        ] {
            let error = with("", &own(at), acme).unwrap_err();
            assert!(error.contains(why), "{at}: {error}");
        }
        let inside = "admin_bind = \"127.0.0.1:8181\"";
        let error = with(inside, url, acme).unwrap_err();
        assert!(error.contains("set server.admin_url"), "{error}");
        let api = format!("{inside}\nadmin_url = \"https://admin.acme.example\"");
        with(&api, url, acme).unwrap();
        let error = with(&api, &own("https://admin.acme.example"), acme).unwrap_err();
        assert!(error.contains("an address of its own"), "{error}");
        for taken in ["bind", "admin_bind"] {
            let api = api.replace(inside, "");
            let taken = format!("{taken} = \"127.0.0.1:8484\"\n{api}");
            let error = with(&taken, url, acme).unwrap_err();
            assert!(error.contains("must differ"), "{error}");
        }
        assert!(with("", url, "").unwrap_err().contains("[[tenants]]"));
        let taken = "[[tenants.clients]]\nclient_id = \"iams-console.acme\"\n\
                     name = \"Mine\"\nredirect_uris = [\"https://evil.example/\"]\n\
                     scopes = [\"openid\"]";
        let error = with("", url, &format!("{acme}{taken}")).unwrap_err();
        assert!(error.contains("registers itself"), "{error}");
    }

    #[test]
    fn a_proxy_is_not_everybody() {
        let with = |list: &str| {
            let text =
                format!("[server]\nissuer = \"https://a.example\"\ntrusted_proxies = {list}");
            Config::parse(&text).map(drop).map_err(|e| e.to_string())
        };
        for list in [
            "[\"0.0.0.0/0\"]",
            "[\"::/0\"]",
            "[\"10.0.0.1\", \"0.0.0.0/0\"]",
            // Two halves are a whole.
            "[\"0.0.0.0/1\", \"128.0.0.0/1\"]",
        ] {
            assert!(
                with(list).unwrap_err().contains("covers everybody"),
                "{list}"
            );
        }
        with("[\"10.0.0.0/8\", \"fc00::/7\", \"192.0.2.1\", \"::1\", \"104.16.0.0/13\"]").unwrap();
    }

    #[test]
    fn a_system_that_says_who_works_there_needs_limits() {
        let hash = "a".repeat(43);
        let in_days = |days| {
            let now = jiff::Timestamp::now().to_zoned_datetime(jiff::tz::TimeZone::UTC);
            let day = now.date().checked_add(jiff::Span::new().days(days));
            day.unwrap().to_string()
        };
        let source = |change: &dyn Fn(&mut BTreeMap<&str, String>)| {
            let mut all = BTreeMap::from([
                ("name", "\"hr\"".to_string()),
                ("token_hash", format!("{hash:?}")),
                ("expires", format!("{:?}", in_days(300))),
                ("email_domains", "[\"acme.example\"]".into()),
            ]);
            change(&mut all);
            let lines: Vec<_> = all.iter().map(|(k, v)| format!("{k} = {v}\n")).collect();
            format!("[[tenants.provisioning]]\n{}", lines.concat())
        };
        let parse = |sources: &[String]| {
            let tenant = "[[tenants]]\nslug = \"acme\"\nname = \"Acme\"\n";
            Config::parse(&format!("{MIN}\n{tenant}{}", sources.concat()))
        };
        let good = parse(&[source(&|_| {})]).unwrap();
        let hr = &good.tenants[0].provisioning[0];
        assert_eq!(
            (hr.most_disabled_per_hour, hr.change_addresses),
            (25, false)
        );
        let weak = good.weaknesses();
        assert!(
            weak.iter().any(|w| w.contains("for_emergencies")),
            "{weak:?}"
        );
        assert!(!weak.iter().any(|w| w.contains("token of hr")), "{weak:?}");

        for (field, value, says) in [
            ("name", "\"H R\"".to_string(), "name must be"),
            ("name", "\"\"".into(), "name must be"),
            ("token_hash", "\"iams_pt_secret\"".into(), "token_hash"),
            ("token_hash", format!("{:?}", "+".repeat(43)), "token_hash"),
            ("expires", "\"soon\"".into(), "expires must be a day"),
            ("expires", "\"2027-02-30\"".into(), "expires must be a day"),
            ("expires", format!("{:?}", in_days(400)), "at most a year"),
            ("email_domains", "[]".into(), "email_domains"),
            ("email_domains", "[\"acme\"]".into(), "email_domains"),
            (
                "email_domains",
                "[\"@acme.example\"]".into(),
                "email_domains",
            ),
            ("networks", "[\"the office\"]".into(), "networks"),
            (
                "most_disabled_per_hour",
                "0".into(),
                "most_disabled_per_hour",
            ),
        ] {
            let error = parse(&[source(&|s| {
                s.insert(field, value.clone());
            })]);
            let error = error.unwrap_err().to_string();
            assert!(
                error.contains(says) && error.contains("provisioning"),
                "{error}"
            );
        }
        for missing in ["name", "token_hash", "expires", "email_domains"] {
            let without = source(&|s| {
                s.remove(missing);
            });
            let error = parse(&[without]).unwrap_err().to_string();
            assert!(error.contains(missing), "{error}");
        }
        // One that is over is no reason not to start.
        for (days, field, value, says) in [
            (-5, "networks", "[]", "is only good until"),
            (20, "networks", "[]", "is only good until"),
            (300, "email_domains", "[\"*\"]", "is good everywhere"),
            (300, "most_disabled_per_hour", "5000", "lock out everybody"),
        ] {
            let odd = parse(&[source(&|s| {
                s.insert("expires", format!("{:?}", in_days(days)));
                s.insert(field, value.into());
            })]);
            let weak = odd.unwrap().weaknesses();
            assert!(weak.iter().any(|w| w.contains(says)), "{says}: {weak:?}");
        }
        // Each has a name and a token of its own.
        let other = |field: &'static str, value: String| {
            source(&move |s| {
                s.insert(field, value.clone());
            })
        };
        let same_token = other("name", "\"payroll\"".into());
        let same_name = other("token_hash", format!("{:?}", "b".repeat(43)));
        for same in [same_token, same_name] {
            let error = parse(&[source(&|_| {}), same]).unwrap_err().to_string();
            assert!(error.contains("another one with the same"), "{error}");
        }
    }

    #[test]
    fn applications_can_know_only_saml() {
        let parse = |client: &str| {
            Config::parse(&format!(
                "{MIN}\n[[tenants]]\nslug = \"acme\"\nname = \"Acme\"\n[[tenants.clients]]\n\
                 client_id = \"old\"\nname = \"Old\"\n\
                 redirect_uris = [\"https://old.example/acs\"]\n{client}\n"
            ))
        };
        // One that only checks tokens.
        assert!(parse("scopes = []").is_ok());
        let good = parse("saml = { entity_id = \"old\" }\nown_sign_in = true").unwrap();
        assert_eq!(good.weaknesses(), Vec::<String>::new());
        let saml = good.tenants[0].clients[0].saml.as_ref().unwrap();
        assert_eq!((saml.entity_id.as_str(), saml.certificate), ("old", 1));

        for (setting, says) in [
            ("", "needs scopes, or saml"),
            ("scopes = [\"openid\"]", "nothing else"),
            ("secret_hash = \"x\"", "nothing else"),
            ("networks = [\"203.0.113.0/24\"]", "nothing else"),
            (
                "backchannel_logout_uri = \"https://old.example/out\"",
                "nothing else",
            ),
            (
                "post_logout_redirect_uris = [\"https://old.example/\"]",
                "nothing else",
            ),
            ("saml.entity_id = \"a b\"", "saml: "),
            ("saml.certificate = 0", "saml: "),
            ("saml.attributes = { a = \"phone\" }", "phone"),
            ("saml.logout = true", "logout"),
        ] {
            let saml = match setting {
                "" => "",
                s if s.contains("entity_id") => "",
                _ => "saml.entity_id = \"old\"\n",
            };
            let error = parse(&format!("{saml}{setting}")).unwrap_err().to_string();
            assert!(error.contains(says), "{setting}: {error}");
        }
        for (setting, says) in [
            ("starts_here = true", "any page can send people"),
            ("name = \"username\"", "can change"),
            ("name = \"email\"", "can change"),
        ] {
            let weak = parse(&format!("saml = {{ entity_id = \"old\", {setting} }}"));
            let weak = weak.unwrap().weaknesses();
            assert!(weak.len() == 1 && weak[0].contains(says), "{weak:?}");
            assert!(weak[0].contains("client old"), "{weak:?}");
        }
    }

    #[test]
    fn a_defence_that_is_switched_off_is_pointed_out() {
        let found = |server: &str, security: &str, rest: &str| {
            let text = format!("{MIN}\n{server}\n[security]\n{security}\n{rest}");
            Config::parse(&text).unwrap().weaknesses()
        };
        assert_eq!(found("", "", ""), Vec::<String>::new());
        let harmless = "lockout_max_failures = 10\nlockout_secs = 600\nrate_limit_per_minute = 300";
        assert_eq!(found("", harmless, ""), Vec::<String>::new());
        for setting in ["isolation = \"off\"", "audit_fsync = false"] {
            let found = found(setting, "", "");
            assert!(
                found.len() == 1 && found[0].starts_with(setting),
                "{found:?}"
            );
        }
        for setting in [
            "rate_limit_per_minute = 0",
            "rate_limit_per_minute = 1000000",
            "lockout_max_failures = 1000000",
            "lockout_max_failures = 1000\nlockout_secs = 86400",
            "max_attempts_per_login = 1000000",
            "attack_accounts = 1000000",
            "login_min_response_ms = 0",
            "passkeys = \"off\"",
            "admin_changes_per_hour = 0",
            "admin_same_network = false",
            "admin_session_max_age_secs = 10000000",
            "admin_idle_max_secs = 10000000",
            "session_max_secs = 86401",
            "session_same_network = false\nsession_max_secs = 86400",
        ] {
            let found = found("", setting, "");
            assert!(
                found.len() == 1 && found[0].starts_with(setting.lines().next().unwrap()),
                "{found:?}"
            );
        }
        for secs in [0, 1, 60] {
            let found = found("", &format!("lockout_secs = {secs}"), "");
            assert!(
                found.len() == 1 && found[0].contains("passwords a day"),
                "{found:?}"
            );
        }
        let mail =
            "[email]\nsmtp_host = \"a.example\"\nfrom = \"a@b.example\"\nsign_in_alerts = \"off\"";
        assert!(found("", "", mail)[0].starts_with("sign_in_alerts"));
        // There are none.
        let sessions = "session_same_network = false";
        assert_eq!(found("", sessions, ""), Vec::<String>::new());
        // The token is of no use without the application's key.
        let bound = "admin_same_network = false\nadmin_require_dpop = true";
        assert_eq!(found("", bound, ""), Vec::<String>::new());

        let hash = |hasher: iams_core::password::PasswordHasher| {
            let hash = hasher.hash("a password").unwrap();
            let user = format!("[[tenants.users]]\nusername = \"a\"\npassword_hash = {hash:?}");
            found(
                "",
                "",
                &format!("[[tenants]]\nslug = \"acme\"\nname = \"A\"\n{user}"),
            )
        };
        use iams_core::password::PasswordHasher;
        assert_eq!(hash(PasswordHasher::recommended()), Vec::<String>::new());
        let weak = hash(PasswordHasher::insecure_fast_for_tests());
        assert!(weak.len() == 1 && weak[0].contains("acme/a "), "{weak:?}");
    }

    #[test]
    fn quorum_cannot_silently_fall_back() {
        assert!(!Config::parse(MIN).unwrap().server.keeper_quorum);
        assert!(Config::parse(&format!("{MIN}\nkeeper_quorum = true")).is_err());
        assert!(
            Config::parse(&format!("{MIN}\nisolation = \"off\"\nscan_errands = true")).is_err()
        );
    }

    /// Whoever mistypes this could let in somebody else, or nobody.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_back_machine_knows_all_that_are_in_front_of_it() {
        let key = |n: u8| format!("\"iams-link:{}\"", iams_crypto::b64::encode([n; 32]));
        let back = |fronts: &str| {
            let text = format!("{MIN}\n[back]\nlisten = \"10.0.0.5:7443\"\n{fronts}");
            Config::parse(&text).map(|cfg| cfg.back.unwrap().all().len())
        };
        let many = |n| (1..=n).map(key).collect::<Vec<_>>().join(", ");
        assert_eq!(back(&format!("front = {}", key(1))).unwrap(), 1);
        for n in [1, 2, 8] {
            assert_eq!(
                back(&format!("fronts = [{}]", many(n))).unwrap(),
                n as usize
            );
        }
        for (fronts, why) in [
            (String::new(), "needs the public key"),
            ("fronts = []".into(), "needs the public key"),
            (
                format!("front = {}\nfronts = [{}]", key(1), key(2)),
                "not both",
            ),
            (format!("fronts = [{}, {}]", many(2), key(1)), "twice"),
            (format!("fronts = [{}]", many(9)), "8 keys at most"),
            ("fronts = [\"abc\"]".into(), "iams link-key"),
        ] {
            let refused = back(&fronts).unwrap_err().to_string();
            assert!(refused.contains(why), "{fronts}: {refused}");
        }
    }

    #[test]
    fn minimal_config_gets_safe_defaults() {
        let c = Config::parse(MIN).unwrap();
        assert_eq!(c.server.issuer, "https://id.example.com");
        assert_eq!(c.server.signing_alg, Algorithm::EdDSA);
        assert!(c.server.audit_fsync);
        assert_eq!(c.security.argon2_memory_kib, 19456);
        assert!(c.is_https());
    }

    #[test]
    fn rejects_unsafe_or_mistyped_settings() {
        for bad in [
            "[server]\nissuer = \"http://id.example.com\"",
            "[server]\nissuer = \"https://id.example.com?x=1\"",
            "[server]\nissuer = \"ftp://id\"",
            "[server]\nissuer = \"https://id.example.com\"\n[security]\npassword_min_length = 4",
            "[server]\nissuer = \"https://id.example.com\"\n[security]\nargon2_memory_kib = 1024",
            "[server]\nissuer = \"https://id.example.com\"\n[security]\naccess_token_tll_secs = 60",
            "[server]\nissuer = \"https://id.example.com\"\ntrusted_proxies = [\"10.0.0.0/40\"]",
            "[server]\nissuer = \"https://id.example.com\"\n[[tenants]]\nslug=\"a\"\nname=\"A\"\n[[tenants.users]]\nusername=\"x\"\npassword_hash=\"hunter2\"",
        ] {
            assert!(Config::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn password_hashes_are_as_strong_as_owasp_asks() {
        let with = |memory: u32, iterations: u32| {
            Config::parse(&format!(
                "{MIN}\n[security]\nargon2_memory_kib = {memory}\nargon2_iterations = {iterations}"
            ))
        };
        for (memory, iterations) in iams_core::password::EQUIVALENT {
            assert!(with(memory, iterations).is_ok());
            assert!(with(memory - 1, iterations).is_err());
        }
        // A lot of memory doesn't make up for a missing pass over it.
        assert!(with(20 * 1024, 1).is_err());
    }

    #[test]
    fn the_master_key_can_be_left_to_the_service_manager() {
        let with = |line: &str| Config::parse(&format!("{MIN}\n{line}"));
        assert_eq!(with("").unwrap().server.master_key, MasterKey::Auto);
        let c = with("master_key = \"credential\"").unwrap();
        assert_eq!(c.server.master_key, MasterKey::Credential);
        assert!(with("master_key = \"credentials\"").is_err());
    }

    #[test]
    fn keys_can_come_from_elsewhere() {
        let with = |lines: &str| Config::parse(&format!("{MIN}\n{lines}"));
        let agent = "signing_agent = \"/run/agent/agent.sock\"";
        let print = format!("SHA256:{}", "A".repeat(43));
        let key = format!("signing_key = \"{print}\"");
        let c = with(&format!("{agent}\n{key}")).unwrap();
        let found = c.server.signing_agent().unwrap();
        assert_eq!(found.socket, Path::new("/run/agent/agent.sock"));
        assert_eq!(found.key, print);
        assert_eq!(with("").unwrap().server.signing_agent(), None);
        let command = "master_key_command = [\"/usr/bin/aws\", \"kms\"]";
        assert!(with(command).unwrap().server.master_key_command.is_some());
        for (lines, says) in [
            (agent.to_string(), "only work together"),
            (key.clone(), "only work together"),
            (
                format!("signing_agent = \"agent.sock\"\n{key}"),
                "whole path",
            ),
            (format!("{agent}\nsigning_key = \"MD5:00\""), "fingerprint"),
            ("master_key_command = []".into(), "whole path"),
            ("master_key_command = [\"aws\"]".into(), "whole path"),
            (
                format!("{command}\nmaster_key = \"credential\""),
                "only come from one",
            ),
        ] {
            let e = with(&lines).unwrap_err().to_string();
            assert!(e.contains(says), "{lines}: {e}");
        }
    }

    #[test]
    fn isolation_is_on_unless_told_otherwise() {
        let with = |line: &str| Config::parse(&format!("{MIN}\n{line}"));
        assert_eq!(with("").unwrap().server.isolation, Isolation::On);
        let c = with("isolation = \"require\"\nisolation_read = [\"/srv/ca\"]").unwrap();
        assert_eq!(c.server.isolation, Isolation::Require);
        assert_eq!(c.server.isolation_read, [PathBuf::from("/srv/ca")]);
        assert!(with("isolation = \"of\"").is_err());
        assert!(with("isolation = false").is_err());
    }

    #[test]
    fn one_sign_in_for_all_applications_has_an_end() {
        let s = Config::parse(MIN).unwrap().security;
        assert_eq!((s.session_max_secs, s.session_idle_secs), (0, 3600));
        assert!(s.session_same_network);
        let with = |security: &str| Config::parse(&format!("{MIN}\n[security]\n{security}"));
        for (secs, is_good) in [(0, true), (299, false), (300, true)] {
            let max = with(&format!("session_max_secs = {secs}"));
            assert_eq!(max.is_ok(), is_good, "{secs}");
        }
        assert!(with("session_max_secs = 2592000").is_ok());
        assert!(with("session_max_secs = 2592001").is_err());
        assert!(with("session_idle_secs = 60").is_ok());
        assert!(with("session_idle_secs = 59").is_err());

        let goes_to = |after: &str| {
            let client = "client_id = \"a\"\nname = \"A\"\n\
                          redirect_uris = [\"https://a.example/cb\"]\nscopes = [\"openid\"]";
            let tenant = "[[tenants]]\nslug = \"acme\"\nname = \"A\"\n[[tenants.clients]]";
            Config::parse(&format!(
                "{MIN}\n{tenant}\n{client}\npost_logout_redirect_uris = [\"{after}\"]"
            ))
        };
        assert!(goes_to("https://a.example/bye").is_ok());
        assert!(goes_to("http://a.example/bye").is_err());
    }

    #[test]
    fn segmentation_defaults_and_limits() {
        let c = Config::parse(MIN).unwrap();
        assert!(c.security.admin_require_mfa);
        assert_eq!(c.security.admin_changes_per_hour, 60);
        assert_eq!(c.server.admin_bind, None);
        let with = |server: &str, security: &str| {
            Config::parse(&format!("{MIN}\n{server}\n[security]\n{security}"))
        };
        assert!(with("admin_bind = \"127.0.0.1:8081\"", "").is_ok());
        assert!(with("admin_bind = \"127.0.0.1:8080\"", "").is_err());
        assert!(with("", "admin_session_max_age_secs = 60").is_err());
        assert!(with("", "password_recheck_secs = 0").is_err());
        assert!(with("", "access_token_ttl_secs = 0").is_err());
        assert!(with("", "access_token_ttl_secs = 3600").is_ok());
        // The key keeper takes no token that is good for longer.
        assert!(with("", "access_token_ttl_secs = 3601").is_err());
        assert!(with("", "password_recheck_secs = 99999999").is_err());
        assert!(with("", "password_recheck_secs = 86400").is_ok());
        assert!(with("", "new_sign_in_method_wait_secs = 0").is_ok());
        assert!(with("", "new_sign_in_method_wait_secs = 2592000").is_ok());
        assert!(with("", "new_sign_in_method_wait_secs = 2592001").is_err());
        assert!(with("", "breached_passwords = \"off\"").is_ok());
        assert!(with("", "breached_passwords_url = \"http://example.com/range/\"").is_err());
    }

    #[test]
    fn numbers_are_not_for_everybody() {
        let with = |bind: &str| {
            let toml = format!(
                "[server]\nissuer = \"https://id.example.com\"\nadmin_bind = \"127.0.0.1:8081\"\n[metrics]\nbind = \"{bind}\""
            );
            Config::parse(&toml).map(|c| c.metrics.unwrap())
        };
        // One of the others is there.
        assert!(with("127.0.0.1:8080").is_err() && with("127.0.0.1:8081").is_err());
        let here = with("127.0.0.1:9464").unwrap();
        let outside = with("10.0.0.5:9464").unwrap();
        assert_eq!(here.token(|_| None).unwrap(), None);
        assert!(outside.token(|_| None).is_err());
        assert!(with("[::]:9464").unwrap().token(|_| None).is_err());
        for metrics in [here, outside] {
            let token =
                |is: String| metrics.token(|env| (env == "IAMS_METRICS_TOKEN").then_some(is));
            assert!(token("x".repeat(23)).is_err());
            assert_eq!(token("x".repeat(24)).unwrap(), Some("x".repeat(24)));
        }
    }

    #[test]
    fn roles_that_can_do_everything_are_pointed_out() {
        let c = Config::parse(&format!(
            "{MIN}\n[[tenants]]\nslug = \"a\"\nname = \"A\"\n\
             [[tenants.roles]]\nname = \"boss\"\npermissions = [\"iams:*\"]\n\
             [[tenants.roles]]\nname = \"people\"\npermissions = [\"iams:users:*\", \"iams:roles:read\"]\n\
             [[tenants.users]]\nusername = \"x\"\nroles = [\"boss\"]"
        ))
        .unwrap();
        assert_eq!(c.all_powerful_roles(), [("a/boss".to_string(), 1)]);
    }

    #[test]
    fn email_settings() {
        let parse = |lines: &str| Config::parse(&format!("{MIN}\n[email]\n{lines}"));
        let ok = "smtp_host = \"smtp.example.com\"\nfrom = \"Acme <security@acme.example>\"";
        let e = parse(ok).unwrap().email.unwrap();
        assert_eq!((e.security, e.port()), (SmtpSecurity::StartTls, 587));
        assert_eq!(e.sign_in_alerts, SignInAlerts::NewDevice);
        assert_eq!(e.password_env, "IAMS_SMTP_PASSWORD");
        assert!(e.security_contacts.is_empty());
        assert!(parse(&format!("{ok}\nsecurity_contacts = [\"it@acme.example\"]")).is_ok());
        let e = parse(&format!("{ok}\nsecurity = \"tls\"")).unwrap().email;
        assert_eq!(e.unwrap().port(), 465);
        for bad in [
            // Alerts carry links that must not be readable on the way.
            format!("{ok}\nsecurity = \"none\""),
            format!("{ok}\npassword = \"hunter2\""),
            format!("{ok}\ntime_zone = \"Sydney\""),
            format!("{ok}\nsign_in_alerts = \"sometimes\""),
            format!("{ok}\nsecurity_contacts = [\"it\"]"),
            format!("{ok}\nsecurity_contacts = [\"IT <it@acme.example>\\r\\nBcc: x@y.example\"]"),
            "smtp_host = \"smtp.example.com\"\nfrom = \"nobody\"".into(),
            "from = \"a@b.example\"".into(),
        ] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
        let local = "smtp_host = \"localhost\"\nfrom = \"a@b.example\"\nsecurity = \"none\"";
        assert!(parse(local).is_ok());
    }

    #[test]
    fn passkey_policy() {
        let parse = |issuer: &str, policy: &str| {
            Config::parse(&format!(
                "[server]\nissuer = \"{issuer}\"\n[security]\npasskeys = \"{policy}\""
            ))
        };
        assert_eq!(
            Config::parse(MIN).unwrap().security.passkeys,
            PasskeyPolicy::Offer
        );
        let c = parse("https://id.example.com", "require").unwrap();
        assert_eq!(c.security.passkeys, PasskeyPolicy::Require);
        assert!(parse("https://id.example.com", "required").is_err());
        // Nobody could ever sign in.
        assert!(parse("https://192.0.2.1", "require").is_err());
        assert!(
            !parse("https://192.0.2.1", "offer")
                .unwrap()
                .supports_passkeys()
        );
    }

    #[test]
    fn answers_to_attacks() {
        let with = |line: &str| Config::parse(&format!("{MIN}\n[security]\n{line}"));
        let s = with("").unwrap().security;
        assert_eq!(
            (s.new_browser_code, s.attack_accounts),
            (NewBrowserCode::Always, 30)
        );
        assert!(!s.bait && s.sign_ins_since == 0);
        let s = with("new_browser_code = \"during-attacks\"")
            .unwrap()
            .security;
        assert_eq!(s.new_browser_code, NewBrowserCode::DuringAttacks);
        assert!(with("new_browser_code = \"sometimes\"").is_err());
        assert_eq!(s.localhost_codes, LocalhostCodes::Notice);
        let s = with("localhost_codes = \"same-network\"").unwrap().security;
        assert_eq!(s.localhost_codes, LocalhostCodes::SameNetwork);
        assert!(with("localhost_codes = \"off\"").is_err());
        assert!(with("attack_accounts = 0").is_ok());
        assert!(with("attack_accounts = 1").is_err());

        assert_eq!(s.unused_accounts_days, 45);
        for (days, ok) in [
            (0, true),
            (1, false),
            (13, false),
            (14, true),
            (4000, false),
        ] {
            let parsed = with(&format!("unused_accounts_days = {days}"));
            assert_eq!(parsed.is_ok(), ok, "{days}");
        }

        let since = |t: &str| with(&format!("sign_ins_since = \"{t}\""));
        let s = since("2026-01-01T11:00:00+11:00").unwrap().security;
        assert_eq!(s.sign_ins_since, 1_767_225_600);
        // Which midnight?
        assert!(since("2026-01-01T00:00:00").is_err());
        assert!(since("yesterday").is_err());
        let e = since("2999-01-01T00:00:00Z").unwrap_err().to_string();
        assert!(e.contains("future"), "{e}");

        assert_eq!((s.alarm_hold_secs, s.alarms_since), (4 * 3600, 0));
        let s = with("alarm_hold_secs = 0\nalarms_since = \"2026-01-01T00:00:00Z\"");
        let s = s.unwrap().security;
        assert_eq!((s.alarm_hold_secs, s.alarms_since), (0, 1_767_225_600));
        assert!(with("alarm_hold_secs = 604800").is_ok());
        assert!(with("alarm_hold_secs = 604801").is_err());
        let e = with("alarms_since = \"2999-01-01T00:00:00Z\"").unwrap_err();
        assert!(e.to_string().contains("future"), "{e}");
        assert!(with("alarms_since = \"now\"").is_err());
        let s = with("stop_after_alarm = true").unwrap().security;
        assert!(s.stop_after_alarm && !SecurityConfig::default().stop_after_alarm);
        // Nobody else would be there to end it.
        let alone = MIN.replacen("[server]", "[server]\nisolation = \"off\"", 1);
        for (line, ok) in [("", true), ("stop_after_alarm = true", false)] {
            let parsed = Config::parse(&format!("{alone}\n[security]\n{line}"));
            assert_eq!(parsed.is_ok(), ok, "{line}");
        }
    }

    #[test]
    fn storage_defaults_and_postgres() {
        assert_eq!(Config::parse(MIN).unwrap().storage.backend, Backend::File);
        let pg = Config::parse(&format!(
            "{MIN}\n[storage]\nbackend = \"postgres\"\nmax_connections = 4"
        ))
        .unwrap();
        assert_eq!(pg.storage.backend, Backend::Postgres);
        assert_eq!(pg.storage.database_url_env, "IAMS_DATABASE_URL");
        // A URL (and its password) must never be put in the file itself.
        assert!(
            Config::parse(&format!(
                "{MIN}\n[storage]\nbackend = \"postgres\"\nurl = \"postgres://u:pw@db/iams\""
            ))
            .is_err()
        );
    }

    #[test]
    fn localhost_http_is_allowed_for_development() {
        let c = Config::parse("[server]\nissuer = \"http://localhost:8080\"").unwrap();
        assert!(!c.is_https());
    }
}
