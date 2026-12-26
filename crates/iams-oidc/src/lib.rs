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
//! * token revocation (RFC 7009) and UserInfo;
//! * security alerts with a "this wasn't me" link.
//!
//! Not supported on purpose: implicit and password grants, `plain` PKCE,
//! wildcard redirect URIs, `alg` negotiation.

use std::sync::Arc;

use iams_audit::{AuditError, AuditLog, Event};
use iams_core::breached::{PasswordScreen, Screening};
use iams_core::password::PasswordHasher;
use iams_core::policy::LockoutPolicy;
use iams_core::{Clock, Store, StoreError};
use iams_crypto::{KeyRing, SealError, Secret};
use iams_mfa::TotpConfig;

pub mod alert;
pub mod authorize;
pub mod bearer;
pub mod claims;
pub mod discovery;
pub mod introspect;
pub mod login;
pub mod passkey;
pub mod screened;
pub mod token;
pub mod vault;

/// Standard OIDC scope.
pub const SCOPE_OPENID: &str = "openid";
/// Profile claims.
pub const SCOPE_PROFILE: &str = "profile";
/// E-mail claim.
pub const SCOPE_EMAIL: &str = "email";
/// Request a refresh token.
pub const SCOPE_OFFLINE_ACCESS: &str = "offline_access";
/// On a client's list of allowed scopes: it may ask for any one of
/// [`ADMIN_SCOPES`]. It opens nothing itself and cannot be requested.
pub const SCOPE_ADMIN: &str = "iams:admin";
/// Admin API, user area: create, disable, unlock.
pub const SCOPE_ADMIN_USERS: &str = "iams:admin:users";
/// Admin API, recovery area: reset someone's second factors.
pub const SCOPE_ADMIN_RECOVERY: &str = "iams:admin:recovery";
/// Admin API, role area: define and assign roles.
pub const SCOPE_ADMIN_ROLES: &str = "iams:admin:roles";
/// Admin API, client area: register applications.
pub const SCOPE_ADMIN_CLIENTS: &str = "iams:admin:clients";
/// The admin API is split into areas. A token opens exactly one.
pub const ADMIN_SCOPES: [&str; 4] = [
    SCOPE_ADMIN_USERS,
    SCOPE_ADMIN_RECOVERY,
    SCOPE_ADMIN_ROLES,
    SCOPE_ADMIN_CLIENTS,
];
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

/// Which completed sign-ins raise an alert. Recovery codes and changes to the
/// account always do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignInAlerts {
    /// None.
    Off,
    /// Sign-ins from a browser the user has not signed in with before.
    #[default]
    NewDevice,
    /// All of them.
    Every,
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
    /// Someone who signed in with a password has to type it again after this
    /// many seconds, however long the refresh token would last, so that it is
    /// compared with newly leaked ones. Only if there is a list to do so.
    pub password_recheck: u64,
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
    /// Which sign-ins raise an alert (if alerts can be delivered at all).
    pub sign_in_alerts: SignInAlerts,
    /// The admin API only accepts sign-ins with a second factor.
    pub admin_requires_mfa: bool,
    /// The admin API stops accepting a sign-in after this many seconds, even
    /// if its tokens are refreshed. Changes need `step_up_max_age`.
    pub admin_session_max_age: u64,
}

impl ProviderConfig {
    /// Defaults for `issuer`.
    pub fn new(issuer: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into().trim_end_matches('/').to_string(),
            access_token_ttl: 10 * 60,
            id_token_ttl: 10 * 60,
            refresh_token_ttl: 30 * 24 * 60 * 60,
            password_recheck: 14 * 24 * 60 * 60,
            code_ttl: 60,
            login_ttl: 10 * 60,
            max_attempts_per_login: 5,
            leeway: 30,
            step_up_max_age: 10 * 60,
            login_min_response: std::time::Duration::from_millis(400),
            lockout: LockoutPolicy::default(),
            totp: TotpConfig::default(),
            passkeys: PasskeyPolicy::default(),
            sign_in_alerts: SignInAlerts::default(),
            admin_requires_mfa: true,
            admin_session_max_age: 8 * 60 * 60,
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

const TOTP_CONTEXT: &str = "iams/totp/";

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
    pub seal: Arc<dyn vault::Vault>,
    /// Tamper-evident audit log.
    pub audit: Arc<AuditLog>,
    /// Passwords known to attackers, if a list is configured.
    pub breached: Option<Arc<dyn PasswordScreen>>,
    /// Answers from `breached` that are still good.
    pub screened: Arc<screened::Screened>,
    /// Where security alerts go, if anywhere.
    pub alerts: Option<Arc<dyn alert::AlertSink>>,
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
        format!("{TOTP_CONTEXT}{user}").into_bytes()
    }

    /// Whether `context` belongs to somebody's TOTP seed.
    pub fn is_totp_context(context: &[u8]) -> bool {
        context.starts_with(TOTP_CONTEXT.as_bytes())
    }

    /// Check a code from the user's authenticator app. Returns the time step
    /// to remember, so that no code works twice.
    pub fn check_totp(
        &self,
        user: iams_core::UserId,
        sealed_seed: &str,
        code: &str,
        last_used_step: Option<u64>,
    ) -> Result<Option<u64>, SealError> {
        let cfg = &self.config.totp;
        self.seal
            .check_totp(user, sealed_seed, code, last_used_step, self.now(), cfg)
    }

    /// Verify a secret against an Argon2id hash off the async runtime.
    /// `None` burns equivalent time and returns `false`.
    pub async fn verify_secret(&self, secret: &str, phc: Option<&str>) -> bool {
        let hasher = self.hasher.clone();
        let secret = Secret::from(secret);
        let phc = phc.map(str::to_string);
        tokio::task::spawn_blocking(move || match phc {
            Some(h) => hasher.verify(&secret, &h),
            None => hasher.verify_dummy(&secret),
        })
        .await
        .unwrap_or(false)
    }

    /// Look a password up in the configured breach list ([`Screening::NotFound`]
    /// without one). Failing to read a local list is an error, never "not
    /// breached".
    pub async fn screen_password(&self, password: &str) -> Result<Screening, ProviderError> {
        let Some(list) = self.breached.clone() else {
            return Ok(Screening::NotFound);
        };
        let password = Secret::from(password);
        tokio::task::spawn_blocking(move || list.screen(&password))
            .await
            .map_err(|e| ProviderError::Internal(e.to_string()))?
            .map_err(|e| ProviderError::Internal(format!("breached-password list: {e}")))
    }

    /// [`Self::screen_password`] for the password `user` has just signed in
    /// with, which usually has been looked up before.
    pub(crate) async fn screen_current_password(
        &self,
        user: &iams_core::model::User,
        password: &str,
    ) -> Result<Screening, ProviderError> {
        let (Some(list), Some(hash)) = (self.breached.clone(), user.password_hash.clone()) else {
            return Ok(Screening::NotFound);
        };
        let (known, id, now) = (self.screened.clone(), user.id, self.now());
        let password = Secret::from(password);
        tokio::task::spawn_blocking(move || {
            // Asked first: if the list is replaced during the lookup, the
            // answer is filed under the old one and never used.
            let Some(edition) = list.edition()? else {
                return list.screen(&password);
            };
            if let Some(answer) = known.get(id, &hash, &edition, now) {
                return Ok(answer);
            }
            let answer = list.screen(&password)?;
            known.put(id, &hash, &edition, answer, now);
            Ok(answer)
        })
        .await
        .map_err(|e| ProviderError::Internal(e.to_string()))?
        .map_err(|e: std::io::Error| {
            ProviderError::Internal(format!("breached-password list: {e}"))
        })
    }

    /// Forget whatever has expired. Returns how many stored records that was.
    pub async fn purge_expired(&self) -> Result<usize, ProviderError> {
        let now = self.now();
        self.screened.forget_expired(now);
        Ok(self.store.purge_expired(now).await?)
    }

    /// Hash a secret off the async runtime.
    pub async fn hash_secret(&self, secret: &str) -> Result<String, ProviderError> {
        let hasher = self.hasher.clone();
        let secret = Secret::from(secret);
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
