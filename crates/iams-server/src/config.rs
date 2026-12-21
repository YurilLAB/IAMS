//! TOML configuration. Unknown keys are rejected so a typo in a security
//! setting fails loudly instead of silently falling back to a default.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use iams_crypto::Algorithm;
use serde::Deserialize;

/// Whole configuration file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Network and storage.
    pub server: ServerConfig,
    /// Security tunables.
    #[serde(default)]
    pub security: SecurityConfig,
    /// Tenants (and their roles, users, clients) created on first start.
    #[serde(default)]
    pub tenants: Vec<TenantSeed>,
}

/// `[server]`
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Public issuer URL, e.g. `https://id.example.com`.
    pub issuer: String,
    /// Listen address.
    #[serde(default = "default_bind")]
    pub bind: SocketAddr,
    /// Where keys, the store snapshot and the audit log live.
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    /// Algorithm for newly generated signing keys.
    #[serde(default = "default_alg")]
    pub signing_alg: Algorithm,
    /// fsync the audit log after every record.
    #[serde(default = "yes")]
    pub audit_fsync: bool,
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
    /// Authorization code lifetime.
    pub code_ttl_secs: u64,
    /// Time allowed to complete sign-in.
    pub login_ttl_secs: u64,
    /// How recent a sign-in must be for MFA changes.
    pub step_up_max_age_secs: u64,
    /// Minimum duration of every sign-in form submission (timing-attack floor).
    pub login_min_response_ms: u64,
    /// Failed attempts per sign-in flow.
    pub max_attempts_per_login: u32,
    /// Failures before an account locks.
    pub lockout_max_failures: u32,
    /// Lock duration.
    pub lockout_secs: u64,
    /// Minimum password length.
    pub password_min_length: usize,
    /// Argon2id memory in KiB.
    pub argon2_memory_kib: u32,
    /// Argon2id iterations.
    pub argon2_iterations: u32,
    /// Argon2id lanes.
    pub argon2_parallelism: u32,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            access_token_ttl_secs: 600,
            id_token_ttl_secs: 600,
            refresh_token_ttl_secs: 30 * 24 * 3600,
            code_ttl_secs: 60,
            login_ttl_secs: 600,
            step_up_max_age_secs: 600,
            login_min_response_ms: 400,
            max_attempts_per_login: 5,
            lockout_max_failures: 5,
            lockout_secs: 900,
            password_min_length: 12,
            argon2_memory_kib: 19 * 1024,
            argon2_iterations: 2,
            argon2_parallelism: 1,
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
}

/// `[[tenants.clients]]`
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientSeed {
    /// Client ID.
    pub client_id: String,
    /// Display name.
    pub name: String,
    /// Argon2id PHC string from `iams new-client-secret`; omit for public clients.
    pub secret_hash: Option<String>,
    /// Exact redirect URIs.
    pub redirect_uris: Vec<String>,
    /// Allowed scopes.
    pub scopes: Vec<String>,
}

fn default_bind() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8080))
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
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse(&text)
    }

    /// Parse and validate TOML text.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let mut cfg: Config = toml::from_str(text)?;
        cfg.server.issuer = cfg.server.issuer.trim_end_matches('/').to_string();
        cfg.validate()?;
        Ok(cfg)
    }

    /// Whether the issuer is served over HTTPS.
    pub fn is_https(&self) -> bool {
        self.server.issuer.starts_with("https://")
    }

    fn validate(&self) -> Result<(), ConfigError> {
        let bad = |m: &str| Err(ConfigError::Invalid(m.to_string()));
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
        let s = &self.security;
        if s.password_min_length < 8 {
            return bad("security.password_min_length must be at least 8");
        }
        if s.argon2_memory_kib < 15 * 1024 || s.argon2_iterations < 1 {
            return bad("security.argon2_memory_kib must be at least 15360 (OWASP minimum)");
        }
        if s.access_token_ttl_secs == 0 || s.access_token_ttl_secs > 3600 {
            return bad("security.access_token_ttl_secs must be between 1 and 3600");
        }
        if s.code_ttl_secs == 0 || s.code_ttl_secs > 600 {
            return bad("security.code_ttl_secs must be between 1 and 600");
        }
        if s.login_min_response_ms > 5000 {
            return bad("security.login_min_response_ms must be at most 5000");
        }
        if s.step_up_max_age_secs == 0 || s.step_up_max_age_secs > 3600 {
            return bad("security.step_up_max_age_secs must be between 1 and 3600");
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
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: &str = r#"
        [server]
        issuer = "https://id.example.com/"
    "#;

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
            "[server]\nissuer = \"https://id.example.com\"\n[[tenants]]\nslug=\"a\"\nname=\"A\"\n[[tenants.users]]\nusername=\"x\"\npassword_hash=\"hunter2\"",
        ] {
            assert!(Config::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn localhost_http_is_allowed_for_development() {
        let c = Config::parse("[server]\nissuer = \"http://localhost:8080\"").unwrap();
        assert!(!c.is_https());
    }
}
