//! Storage abstraction.
//!
//! Backends must make [`Store::redeem_code`] and [`Store::consume_refresh`]
//! atomic: two concurrent redemptions of the same code must never both see
//! [`Redemption::Fresh`]. That property is what makes code-replay and
//! refresh-token-reuse detection work.

use async_trait::async_trait;

use crate::ids::{TenantId, UserId};
use crate::model::{AuthCode, OAuthClient, PendingAuthorization, RefreshToken, Role, Tenant, User};
use crate::policy::LockoutPolicy;

/// Storage errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// A unique constraint was violated.
    #[error("already exists: {0}")]
    Conflict(String),
    /// The record to update does not exist.
    #[error("not found")]
    NotFound,
    /// The record failed validation.
    #[error("invalid: {0}")]
    Invalid(String),
    /// The backend failed.
    #[error("storage backend error: {0}")]
    Backend(String),
}

/// Result of a single-use redemption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Redemption<T> {
    /// First use. The record is now marked used.
    Fresh(T),
    /// Already used (or revoked): treat as an attack.
    Replayed(T),
    /// Unknown.
    Missing,
}

/// Persistence for everything IAMS needs.
#[async_trait]
pub trait Store: Send + Sync + std::fmt::Debug + 'static {
    // ---- tenants -------------------------------------------------------
    /// Insert a tenant. Slugs are unique.
    async fn create_tenant(&self, tenant: Tenant) -> Result<(), StoreError>;
    /// Fetch by ID.
    async fn tenant(&self, id: TenantId) -> Result<Option<Tenant>, StoreError>;
    /// Fetch by slug.
    async fn tenant_by_slug(&self, slug: &str) -> Result<Option<Tenant>, StoreError>;

    // ---- users ---------------------------------------------------------
    /// Insert a user. Usernames are unique per tenant.
    async fn create_user(&self, user: User) -> Result<(), StoreError>;
    /// Fetch by ID.
    async fn user(&self, id: UserId) -> Result<Option<User>, StoreError>;
    /// Fetch by normalised username within a tenant.
    async fn user_by_username(
        &self,
        tenant: TenantId,
        username: &str,
    ) -> Result<Option<User>, StoreError>;
    /// Replace an existing user. Fails with [`StoreError::Conflict`] if
    /// `user.version` is not the stored version (someone else wrote first).
    /// On success the stored version is incremented.
    async fn update_user(&self, user: User) -> Result<(), StoreError>;
    /// Atomically count a failed sign-in (and lock if the policy says so).
    /// Returns the updated user.
    async fn record_login_failure(
        &self,
        user: UserId,
        now: u64,
        policy: &LockoutPolicy,
    ) -> Result<Option<User>, StoreError>;
    /// Atomically reset sign-in failure counters.
    async fn record_login_success(&self, user: UserId, now: u64) -> Result<(), StoreError>;
    /// All users of a tenant.
    async fn list_users(&self, tenant: TenantId) -> Result<Vec<User>, StoreError>;

    // ---- roles ---------------------------------------------------------
    /// Insert a role. Names are unique per tenant.
    async fn create_role(&self, role: Role) -> Result<(), StoreError>;
    /// Fetch by name within a tenant.
    async fn role_by_name(&self, tenant: TenantId, name: &str) -> Result<Option<Role>, StoreError>;
    /// All roles of a tenant.
    async fn list_roles(&self, tenant: TenantId) -> Result<Vec<Role>, StoreError>;

    // ---- OAuth clients -------------------------------------------------
    /// Insert a client. Client IDs are globally unique.
    async fn create_client(&self, client: OAuthClient) -> Result<(), StoreError>;
    /// Fetch by client ID.
    async fn client(&self, client_id: &str) -> Result<Option<OAuthClient>, StoreError>;

    // ---- browser sign-in flows ----------------------------------------
    /// Insert or replace a pending authorization.
    async fn put_pending(&self, pending: PendingAuthorization) -> Result<(), StoreError>;
    /// Fetch a pending authorization.
    async fn pending(&self, id: &str) -> Result<Option<PendingAuthorization>, StoreError>;
    /// Remove a pending authorization.
    async fn delete_pending(&self, id: &str) -> Result<(), StoreError>;

    // ---- authorization codes ------------------------------------------
    /// Insert a code.
    async fn put_code(&self, code: AuthCode) -> Result<(), StoreError>;
    /// Atomically mark a code used and return it.
    async fn redeem_code(&self, code_hash: &str) -> Result<Redemption<AuthCode>, StoreError>;

    // ---- refresh tokens -----------------------------------------------
    /// Insert a refresh token.
    async fn put_refresh(&self, token: RefreshToken) -> Result<(), StoreError>;
    /// Look up without consuming (for revocation).
    async fn refresh(&self, token_hash: &str) -> Result<Option<RefreshToken>, StoreError>;
    /// Atomically mark a refresh token consumed and return it.
    async fn consume_refresh(
        &self,
        token_hash: &str,
    ) -> Result<Redemption<RefreshToken>, StoreError>;
    /// Revoke every token in a family. Returns how many were active.
    async fn revoke_family(&self, family_id: &str) -> Result<usize, StoreError>;
    /// Revoke every refresh token of a user. Returns how many were active.
    async fn revoke_user_tokens(&self, user: UserId) -> Result<usize, StoreError>;

    // ---- housekeeping --------------------------------------------------
    /// Drop expired flows, codes and tokens. Returns how many were removed.
    async fn purge_expired(&self, now: u64) -> Result<usize, StoreError>;
}
