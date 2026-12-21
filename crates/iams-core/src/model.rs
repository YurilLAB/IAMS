//! Persistent records.
//!
//! Secrets never appear here in the clear: passwords and client secrets are
//! Argon2id PHC strings, TOTP seeds are sealed (encrypted) by the caller, and
//! codes, tokens and recovery codes are stored as SHA-256 fingerprints.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::ids::{RoleId, TenantId, UserId};
use crate::permission::Permission;
use crate::policy::LockoutPolicy;

/// An organisation. Users, roles and clients always belong to exactly one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tenant {
    /// ID.
    pub id: TenantId,
    /// URL-safe unique name.
    pub slug: String,
    /// Display name.
    pub name: String,
    /// Unix time.
    pub created_at: u64,
}

/// Account state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UserStatus {
    /// May sign in and use tokens.
    Active,
    /// Blocked by an administrator. Existing refresh tokens are revoked.
    Disabled,
}

/// A confirmed TOTP enrolment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpEnrollment {
    /// Seed sealed with the deployment's seal key, bound to the user ID.
    pub sealed_secret: String,
    /// Last accepted time step, for replay protection.
    pub last_used_step: Option<u64>,
    /// Unix time.
    pub enrolled_at: u64,
}

/// Multi-factor state for a user.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MfaState {
    /// Active TOTP factor.
    pub totp: Option<TotpEnrollment>,
    /// Sealed seed waiting for the user to prove they scanned it.
    pub pending_totp: Option<String>,
    /// Hashes of unused recovery codes.
    pub recovery_hashes: Vec<String>,
}

impl MfaState {
    /// Whether a second factor is required at sign-in.
    pub fn enabled(&self) -> bool {
        self.totp.is_some()
    }
}

/// A person (or service account) within a tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    /// ID, used as the OIDC `sub`.
    pub id: UserId,
    /// Owning tenant.
    pub tenant_id: TenantId,
    /// Normalised username, unique within the tenant.
    pub username: String,
    /// E-mail address.
    pub email: Option<String>,
    /// Display name.
    pub display_name: Option<String>,
    /// Argon2id PHC string; `None` means password sign-in is disabled.
    pub password_hash: Option<String>,
    /// Account state.
    pub status: UserStatus,
    /// Assigned roles (must belong to the same tenant).
    pub roles: BTreeSet<RoleId>,
    /// Second factors.
    pub mfa: MfaState,
    /// Consecutive failed sign-in attempts.
    pub failed_logins: u32,
    /// Locked out until this Unix time.
    pub locked_until: Option<u64>,
    /// Unix time.
    pub created_at: u64,
    /// Unix time.
    pub updated_at: u64,
    /// Optimistic-concurrency version, bumped by the store on every write.
    /// Updates carrying a stale version are rejected, so a slow request can
    /// never overwrite a newer change (e.g. silently re-enable a disabled user).
    #[serde(default)]
    pub version: u64,
}

impl User {
    /// A new active user with no roles or factors.
    pub fn new(tenant_id: TenantId, username: String, now: u64) -> Self {
        Self {
            id: UserId::generate(),
            tenant_id,
            username,
            email: None,
            display_name: None,
            password_hash: None,
            status: UserStatus::Active,
            roles: BTreeSet::new(),
            mfa: MfaState::default(),
            failed_logins: 0,
            locked_until: None,
            created_at: now,
            updated_at: now,
            version: 0,
        }
    }

    /// Whether the account is enabled.
    pub fn is_active(&self) -> bool {
        self.status == UserStatus::Active
    }

    /// Whether sign-in is currently blocked by the lockout policy.
    pub fn is_locked(&self, now: u64) -> bool {
        self.locked_until.is_some_and(|until| now < until)
    }

    /// Count a failed sign-in, locking the account when the policy says so.
    pub fn record_failed_login(&mut self, now: u64, policy: &LockoutPolicy) {
        if self.locked_until.is_some_and(|until| now >= until) {
            self.locked_until = None;
        }
        self.failed_logins = self.failed_logins.saturating_add(1);
        if self.failed_logins >= policy.max_failures {
            self.locked_until = Some(now.saturating_add(policy.lock_secs));
            self.failed_logins = 0;
        }
        self.updated_at = now;
    }

    /// Reset lockout counters after a successful sign-in.
    pub fn record_successful_login(&mut self, now: u64) {
        self.failed_logins = 0;
        self.locked_until = None;
        self.updated_at = now;
    }
}

/// A named set of permissions within a tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Role {
    /// ID.
    pub id: RoleId,
    /// Owning tenant.
    pub tenant_id: TenantId,
    /// Unique (per tenant) name.
    pub name: String,
    /// Description.
    pub description: Option<String>,
    /// Granted permissions.
    pub permissions: BTreeSet<Permission>,
    /// Unix time.
    pub created_at: u64,
}

/// How an OAuth client authenticates at the token endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientKind {
    /// Server-side app holding a secret (`client_secret_basic` / `_post`).
    Confidential {
        /// Argon2id PHC string of the client secret.
        secret_hash: String,
    },
    /// Browser, mobile or CLI app; PKCE is its only proof.
    Public,
}

/// A registered OAuth 2.0 / OIDC relying party.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthClient {
    /// Public identifier.
    pub client_id: String,
    /// Tenant whose users sign in to this client.
    pub tenant_id: TenantId,
    /// Shown on the sign-in page.
    pub name: String,
    /// Authentication method.
    pub kind: ClientKind,
    /// Exact-match allow-list of redirect URIs.
    pub redirect_uris: Vec<String>,
    /// Scopes this client may request.
    pub allowed_scopes: BTreeSet<String>,
    /// Unix time.
    pub created_at: u64,
}

impl OAuthClient {
    /// Whether the client is a public client.
    pub fn is_public(&self) -> bool {
        matches!(self.kind, ClientKind::Public)
    }
}

/// Where a browser sign-in currently stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "stage", rename_all = "snake_case")]
pub enum LoginStage {
    /// Waiting for username and password.
    Password,
    /// Password accepted; waiting for a second factor.
    SecondFactor {
        /// The authenticated user.
        user_id: UserId,
    },
}

/// A validated `/authorize` request waiting for the user to sign in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingAuthorization {
    /// Opaque handle embedded in the sign-in form.
    pub id: String,
    /// Fingerprint of the flow cookie that binds this sign-in to one browser.
    pub flow_fingerprint: String,
    /// Client.
    pub client_id: String,
    /// Tenant (from the client).
    pub tenant_id: TenantId,
    /// Validated redirect URI.
    pub redirect_uri: String,
    /// Granted scopes.
    pub scopes: Vec<String>,
    /// Client `state`, echoed back.
    pub state: Option<String>,
    /// OIDC `nonce`, copied into the ID token.
    pub nonce: Option<String>,
    /// PKCE S256 challenge.
    pub code_challenge: String,
    /// Current stage.
    pub stage: LoginStage,
    /// Failed attempts in this flow.
    pub attempts: u32,
    /// Unix time.
    pub expires_at: u64,
}

/// An issued authorization code. Stored by fingerprint, single use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthCode {
    /// Fingerprint of the code.
    pub code_hash: String,
    /// Client the code was issued to.
    pub client_id: String,
    /// Tenant.
    pub tenant_id: TenantId,
    /// Authenticated user.
    pub user_id: UserId,
    /// Must be repeated exactly at the token endpoint.
    pub redirect_uri: String,
    /// Granted scopes.
    pub scopes: Vec<String>,
    /// OIDC nonce.
    pub nonce: Option<String>,
    /// PKCE S256 challenge.
    pub code_challenge: String,
    /// When the user authenticated.
    pub auth_time: u64,
    /// Authentication methods (RFC 8176).
    pub amr: Vec<String>,
    /// Unix time.
    pub expires_at: u64,
    /// Set once redeemed; a second redemption is a replay.
    pub used: bool,
}

/// A refresh token. Stored by fingerprint and rotated on every use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshToken {
    /// Fingerprint of the token.
    pub token_hash: String,
    /// All tokens descending from one authorization share a family, so
    /// detected reuse can revoke the lot.
    pub family_id: String,
    /// Client.
    pub client_id: String,
    /// Tenant.
    pub tenant_id: TenantId,
    /// User.
    pub user_id: UserId,
    /// Granted scopes.
    pub scopes: Vec<String>,
    /// Original authentication time.
    pub auth_time: u64,
    /// Original authentication methods.
    pub amr: Vec<String>,
    /// Unix time.
    pub issued_at: u64,
    /// Absolute expiry, inherited across rotations.
    pub expires_at: u64,
    /// Already exchanged for a newer token.
    pub consumed: bool,
    /// Revoked (logout, reuse detection, user disabled).
    pub revoked: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lockout_cycle() {
        let policy = LockoutPolicy {
            max_failures: 3,
            lock_secs: 100,
        };
        let mut u = User::new(TenantId::generate(), "alice".into(), 0);
        u.record_failed_login(10, &policy);
        u.record_failed_login(11, &policy);
        assert!(!u.is_locked(11));
        u.record_failed_login(12, &policy);
        assert!(u.is_locked(12));
        assert!(u.is_locked(111));
        assert!(!u.is_locked(112));
        u.record_failed_login(200, &policy);
        assert_eq!(u.locked_until, None);
        assert_eq!(u.failed_logins, 1);
        u.record_successful_login(201);
        assert_eq!(u.failed_logins, 0);
    }
}
