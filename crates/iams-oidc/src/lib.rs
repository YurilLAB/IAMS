//! OAuth 2.0 / OpenID Connect provider logic, independent of any HTTP
//! framework. `iams-server` adapts it to HTTP; other front-ends can too.
//!
//! Supported (deliberately narrow, in the spirit of OAuth 2.1):
//!
//! * authorization code flow only, with **mandatory PKCE S256**;
//! * exact-match redirect URIs, `iss` in the authorization response (RFC 9207);
//! * single-use codes, with replay revoking everything issued from the code;
//! * rotating refresh tokens with reuse detection (family revocation);
//! * JWT access tokens (RFC 9068) and ID tokens, signed EdDSA or ES256;
//! * password + TOTP / recovery-code sign-in with lockout;
//! * passkeys (WebAuthn), alone or after a password, resistant to phishing;
//! * token revocation (RFC 7009) and UserInfo.
//!
//! Not supported on purpose: implicit and password grants, `plain` PKCE,
//! wildcard redirect URIs, `alg` negotiation.

use std::sync::Arc;

use iams_audit::{AuditError, AuditLog, Event};
use iams_core::breached::BreachedPasswords;
use iams_core::password::PasswordHasher;
use iams_core::policy::LockoutPolicy;
use iams_core::{Clock, Store, StoreError};
use iams_crypto::{KeyRing, SealKey};
use iams_mfa::TotpConfig;

pub mod authorize;
pub mod bearer;
pub mod claims;
pub mod discovery;
pub mod introspect;
pub mod login;
pub mod passkey;
pub mod token;

/// Standard OIDC scope.
pub const SCOPE_OPENID: &str = "openid";
/// Profile claims.
pub const SCOPE_PROFILE: &str = "profile";
/// E-mail claim.
pub const SCOPE_EMAIL: &str = "email";
/// Request a refresh token.
pub const SCOPE_OFFLINE_ACCESS: &str = "offline_access";
/// Required to call the IAMS admin API.
pub const SCOPE_ADMIN: &str = "iams:admin";
/// Required to call the IAMS self-service account API.
pub const SCOPE_ACCOUNT: &str = "iams:account";

/// Whether users are asked to register a passkey.
///
/// Whatever the setting, an account that *has* a passkey cannot be signed in
/// to with only a password: switching passkeys off must not quietly weaken
/// accounts that already rely on them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PasskeyPolicy {
    /// Never ask, and don't show passwordless sign-in.
    Off,
    /// Suggest one after signing in; the user can decline.
    #[default]
    Offer,
    /// Nobody finishes signing in without having one.
    Require,
}

/// Tunables. Defaults are conservative.
#[derive(Debug, Clone)]
pub struct ProviderConfig {
    /// Issuer identifier (`iss`), e.g. `https://id.example.com`. No trailing slash.
    pub issuer: String,
    /// Access token lifetime in seconds.
    pub access_token_ttl: u64,
    /// ID token lifetime in seconds.
    pub id_token_ttl: u64,
    /// Absolute refresh token family lifetime in seconds.
    pub refresh_token_ttl: u64,
    /// Authorization code lifetime in seconds.
    pub code_ttl: u64,
    /// How long a user has to finish signing in.
    pub login_ttl: u64,
    /// Failed attempts allowed within one sign-in flow.
    pub max_attempts_per_login: u32,
    /// Clock skew tolerance when verifying tokens.
    pub leeway: u64,
    /// Sensitive self-service actions (enrolling or removing MFA) require the
    /// user to have signed in within this many seconds. A token refreshed
    /// long after sign-in is not enough.
    pub step_up_max_age: u64,
    /// Every password and second-factor submission takes at least this long.
    /// Masks timing differences between unknown, locked and real accounts
    /// (store writes, hash parameters); set it above your p99 sign-in time.
    pub login_min_response: std::time::Duration,
    /// Account lockout.
    pub lockout: LockoutPolicy,
    /// TOTP parameters.
    pub totp: TotpConfig,
    /// Passkey enrolment.
    pub passkeys: PasskeyPolicy,
}

impl ProviderConfig {
    /// Defaults for `issuer`.
    pub fn new(issuer: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into().trim_end_matches('/').to_string(),
            access_token_ttl: 10 * 60,
            id_token_ttl: 10 * 60,
            refresh_token_ttl: 30 * 24 * 60 * 60,
            code_ttl: 60,
            login_ttl: 10 * 60,
            max_attempts_per_login: 5,
            leeway: 30,
            step_up_max_age: 10 * 60,
            login_min_response: std::time::Duration::from_millis(400),
            lockout: LockoutPolicy::default(),
            totp: TotpConfig::default(),
            passkeys: PasskeyPolicy::default(),
        }
    }
}

/// Internal failures (storage, audit, crypto). Never shown to end users in detail.
#[derive(Debug, thiserror::Error)]
pub enum ProviderError {
    /// Storage failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The audit log could not be written; the action is refused (fail closed).
    #[error(transparent)]
    Audit(#[from] AuditError),
    /// A sealed secret could not be opened (wrong master key or corruption).
    #[error("sealed secret could not be opened")]
    Seal,
    /// Hashing failed or a background task panicked.
    #[error("internal error: {0}")]
    Internal(String),
}

/// The identity provider.
#[derive(Debug)]
pub struct Provider {
    /// Storage backend.
    pub store: Arc<dyn Store>,
    /// Token signing keys.
    pub keys: Arc<KeyRing>,
    /// Time source.
    pub clock: Arc<dyn Clock>,
    /// Password / client secret hasher.
    pub hasher: PasswordHasher,
    /// Encrypts secrets at rest.
    pub seal: Arc<SealKey>,
    /// Tamper-evident audit log.
    pub audit: Arc<AuditLog>,
    /// Passwords known to attackers, if a list is configured.
    pub breached: Option<BreachedPasswords>,
    /// Settings.
    pub config: ProviderConfig,
}

impl Provider {
    /// Current Unix time.
    pub fn now(&self) -> u64 {
        self.clock.now()
    }

    /// Record an audit event. Failure is an error: no audit, no action.
    pub fn record(&self, event: Event) -> Result<(), ProviderError> {
        self.audit.record(self.now(), event)?;
        Ok(())
    }

    /// Associated data binding a sealed TOTP seed to its user.
    pub fn totp_context(user: iams_core::UserId) -> Vec<u8> {
        format!("iams/totp/{user}").into_bytes()
    }

    /// Verify a secret against an Argon2id hash off the async runtime.
    /// `None` burns equivalent time and returns `false`.
    pub async fn verify_secret(&self, secret: &str, phc: Option<&str>) -> bool {
        let hasher = self.hasher.clone();
        let secret = secret.to_string();
        let phc = phc.map(str::to_string);
        tokio::task::spawn_blocking(move || match phc {
            Some(h) => hasher.verify(&secret, &h),
            None => hasher.verify_dummy(&secret),
        })
        .await
        .unwrap_or(false)
    }

    /// Whether a password is on the configured breach list (`false` without
    /// one). Failing to read the list is an error, never "not breached".
    pub async fn is_breached(&self, password: &str) -> Result<bool, ProviderError> {
        let Some(list) = self.breached.clone() else {
            return Ok(false);
        };
        let password = password.to_string();
        tokio::task::spawn_blocking(move || list.contains(&password))
            .await
            .map_err(|e| ProviderError::Internal(e.to_string()))?
            .map_err(|e| ProviderError::Internal(format!("breached-password list: {e}")))
    }

    /// Hash a secret off the async runtime.
    pub async fn hash_secret(&self, secret: &str) -> Result<String, ProviderError> {
        let hasher = self.hasher.clone();
        let secret = secret.to_string();
        tokio::task::spawn_blocking(move || hasher.hash(&secret))
            .await
            .map_err(|e| ProviderError::Internal(e.to_string()))?
            .map_err(|e| ProviderError::Internal(e.to_string()))
    }
}

/// Split a space-delimited scope string, dropping empties and duplicates.
pub fn parse_scopes(scope: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for s in scope.split(' ').filter(|s| !s.is_empty()) {
        if !out.iter().any(|o| o == s) {
            out.push(s.to_string());
        }
    }
    out
}

/// Append query parameters to a (pre-validated) redirect URI.
pub(crate) fn redirect_with(redirect_uri: &str, params: &[(&str, &str)]) -> String {
    match url::Url::parse(redirect_uri) {
        Ok(mut url) => {
            {
                let mut q = url.query_pairs_mut();
                for (k, v) in params {
                    q.append_pair(k, v);
                }
            }
            url.to_string()
        }
        // Unreachable for registered URIs, which are validated on creation.
        Err(_) => redirect_uri.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scopes_are_deduplicated() {
        assert_eq!(
            parse_scopes("openid  profile openid email"),
            vec!["openid", "profile", "email"]
        );
        assert!(parse_scopes("   ").is_empty());
    }

    #[test]
    fn redirects_keep_existing_query_and_encode_values() {
        let url = redirect_with(
            "https://app.example/cb?tenant=a",
            &[("code", "abc"), ("state", "x y&z")],
        );
        assert_eq!(
            url,
            "https://app.example/cb?tenant=a&code=abc&state=x+y%26z"
        );
    }
}
