//! Storage abstraction.
//!
//! Backends must make [`Store::redeem_code`] and [`Store::consume_refresh`]
//! atomic: two concurrent redemptions of the same code must never both see
//! [`Redemption::Fresh`]. That property is what makes code-replay and
//! refresh-token-reuse detection work.

use std::fmt;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::ids::{TenantId, UserId};
use crate::model::{
    AuthCode, Browser, ChangeRequest, OAuthClient, PendingAuthorization, RefreshToken, Role,
    Tenant, User, Wrong,
};
use crate::policy::LockoutPolicy;

/// Storage errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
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
    /// The sign-in that a refresh token belongs to has been ended.
    #[error("the sign-in has ended")]
    Ended,
    /// The backend failed.
    #[error("storage backend error: {0}")]
    Backend(String),
    /// Nobody can use it at the moment, whoever asks and for whatever. Nothing is wrong with
    /// the question.
    #[error("the store can't be reached: {0}")]
    Unavailable(String),
    /// It can be read and takes no changes. That is what a database looks like which has
    /// become the copy of another one.
    #[error("the store takes no changes at the moment")]
    ReadOnly,
    /// Too many others are asking for something of the same kind.
    #[error("too many others are using the store")]
    Busy,
}

impl StoreError {
    /// Whether the same question may well be answered in a moment.
    pub fn is_passing(&self) -> bool {
        matches!(self, Self::Unavailable(_) | Self::ReadOnly | Self::Busy)
    }
}

/// Result of reserving a sign-in attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LoginGate {
    /// An attempt was reserved; the credential may be checked.
    Reserved,
    /// Locked out (or every remaining attempt is in flight): do not check.
    Locked,
    /// The user does not exist.
    NoSuchUser,
}

/// Result of a single-use redemption.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Redemption<T> {
    /// First use. The record is now marked used.
    Fresh(T),
    /// Already used (or revoked): treat as an attack.
    Replayed(T),
    /// Unknown.
    Missing,
}

/// The sorts of records that the authority signs. Nothing in IAMS deletes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RecordKind {
    /// An account.
    Account,
    /// A role.
    Role,
    /// An application.
    Application,
}

impl RecordKind {
    /// All of them.
    pub const ALL: [Self; 3] = [Self::Account, Self::Role, Self::Application];

    /// As it is written.
    pub fn parse(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.to_string() == word)
    }
}

impl fmt::Display for RecordKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Account => "account",
            Self::Role => "role",
            Self::Application => "application",
        })
    }
}

/// A record that is in the store, genuine or not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listed {
    /// Its ID.
    pub id: String,
    /// The how-manyth version it says it is, see
    /// [`Card::serial`](crate::model::Card::serial).
    pub serial: u64,
    /// The signature that it has, good or not.
    pub signature: String,
}

/// Some of the accounts that somebody has looked for.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FoundUsers {
    /// By name.
    pub users: Vec<User>,
    /// The name to go on after, if there may be more: also when nothing of what
    /// there was is good for `users`.
    pub more_after: Option<String>,
}

/// Some of the accounts that nobody uses.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdleUsers {
    /// Each with the ID that the store has it under. Somebody who changes the
    /// store may have put a copy of one in the place of another.
    pub users: Vec<(UserId, User)>,
    /// To go on after, if there was anything: also when nothing of it was good
    /// for `users`.
    pub last: Option<UserId>,
}

/// Audit logs that a store has to say something about, at least. There is one for
/// every instance that has ever been.
pub const MOST_AUDIT_ENDS: u32 = 1_000;

/// What one instance has told the others.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstanceMessage {
    /// Larger for later ones.
    pub id: i64,
    /// The time at the instance that it is from.
    pub at: u64,
    /// The store can't make anything of it.
    pub body: String,
}

/// Key keepers that a store has something to say about, at most.
pub const MOST_KEEPERS: u32 = 10_000;

/// Messages between instances are kept for this long, for those that start.
pub const MESSAGES_KEPT_SECS: u64 = 12 * 60 * 60;
/// Messages between key keepers are kept longer: an instance that was off should
/// still hear whose account was disabled.
pub const KEEPER_MESSAGES_KEPT_SECS: u64 = 30 * 24 * 60 * 60;
/// How long a key keeper that has shown itself is remembered.
pub const KEEPERS_KEPT_SECS: u64 = 24 * 60 * 60;
/// And letters to instances that have no keys yet, for this long.
pub const LETTERS_KEPT_SECS: u64 = 7 * 24 * 60 * 60;

/// How many used refresh tokens of a family are kept. Older ones are recognised
/// by their [mark](RefreshToken::mark).
pub const USED_TOKENS_KEPT: u64 = 100;

/// A family that has ended is remembered for this long at least. A request that
/// began before must be over by then.
pub const ENDED_FAMILY_SECS: u64 = 24 * 60 * 60;

/// Unfinished sign-ins kept at most. [`PendingAuthorization::progress`] says who
/// goes if there are more. They are 4 KB each at worst, so 200 MB in memory.
pub const MOST_PENDING: usize = 50_000;

/// What one of a budget costs, what it holds, and the time, all in milliseconds:
/// a budget is nothing but the time when it is full again. Whoever takes one puts
/// that off, and it is empty if it would take longer than the whole.
pub fn budget_in_ms(most: u32, secs: u64, now: u64) -> (u64, u64, u64) {
    let whole = secs.saturating_mul(1000);
    let each = (whole / u64::from(most.max(1))).max(1);
    (
        each,
        each * u64::from(most.max(1)),
        now.saturating_mul(1000),
    )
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
    /// All of them.
    async fn list_tenants(&self) -> Result<Vec<Tenant>, StoreError>;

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
    /// Atomically reserve one attempt from the user's lockout budget
    /// (see [`User::reserve_attempt`]). Call **before** checking a credential.
    async fn reserve_login_attempt(
        &self,
        user: UserId,
        from: Browser,
        now: u64,
        policy: &LockoutPolicy,
    ) -> Result<LoginGate, StoreError>;
    /// Atomically mark a reserved attempt as failed, locking the account when
    /// the budget is spent. Returns the updated user.
    async fn fail_login_attempt(
        &self,
        user: UserId,
        from: Browser,
        wrong: Wrong,
        now: u64,
        policy: &LockoutPolicy,
    ) -> Result<Option<User>, StoreError>;
    /// Atomically give a reserved attempt back (credential was right, but
    /// sign-in continues with a second factor).
    async fn release_login_attempt(&self, user: UserId, from: Browser) -> Result<(), StoreError>;
    /// Change nothing, and take as long as [`Store::reserve_login_attempt`] or
    /// [`Store::fail_login_attempt`]. For a name that nobody has: otherwise, an answer
    /// that takes longer than another would say whose accounts there are.
    async fn count_for_nobody(&self, now: u64) -> Result<(), StoreError>;
    /// Atomically give back an attempt from a new browser in which the password
    /// was right, and keep it from being of any use there (see
    /// [`User::held_back`]). Returns whether that is new.
    async fn hold_back(&self, user: UserId, now: u64) -> Result<bool, StoreError>;
    /// Atomically reset sign-in failure counters after a complete sign-in.
    async fn record_login_success(
        &self,
        user: UserId,
        from: Browser,
        now: u64,
    ) -> Result<(), StoreError>;
    /// All users of a tenant.
    async fn list_users(&self, tenant: TenantId) -> Result<Vec<User>, StoreError>;
    /// Up to `most` users of a tenant with this `text` in their name, their e-mail
    /// address or what people read, in capitals or not. By name, starting after
    /// `after`.
    async fn find_users(
        &self,
        tenant: TenantId,
        text: &str,
        after: Option<&str>,
        most: usize,
    ) -> Result<FoundUsers, StoreError>;
    /// Up to `most` users of all tenants that are [idle](User::is_idle_since)
    /// since `then`, by ID, starting after `after`.
    async fn idle_users(
        &self,
        then: u64,
        after: Option<UserId>,
        most: usize,
    ) -> Result<IdleUsers, StoreError>;

    // ---- roles ---------------------------------------------------------
    /// Insert a role. Names are unique per tenant.
    async fn create_role(&self, role: Role) -> Result<(), StoreError>;
    /// Fetch by name within a tenant.
    async fn role_by_name(&self, tenant: TenantId, name: &str) -> Result<Option<Role>, StoreError>;
    /// Replace an existing role (same ID, tenant and name).
    async fn update_role(&self, role: Role) -> Result<(), StoreError>;
    /// All roles of a tenant.
    async fn list_roles(&self, tenant: TenantId) -> Result<Vec<Role>, StoreError>;

    // ---- OAuth clients -------------------------------------------------
    /// Insert a client. Client IDs are globally unique.
    async fn create_client(&self, client: OAuthClient) -> Result<(), StoreError>;
    /// Fetch by client ID.
    async fn client(&self, client_id: &str) -> Result<Option<OAuthClient>, StoreError>;
    /// Replace an existing client (same ID and tenant).
    async fn update_client(&self, client: OAuthClient) -> Result<(), StoreError>;
    /// All clients of a tenant.
    async fn list_clients(&self, tenant: TenantId) -> Result<Vec<OAuthClient>, StoreError>;

    // ---- browser sign-in flows ----------------------------------------
    /// Insert a new pending authorization. If there are too many, some of the
    /// others go: see [`MOST_PENDING`].
    async fn create_pending(&self, pending: PendingAuthorization) -> Result<(), StoreError>;
    /// Fetch a pending authorization.
    async fn pending(&self, id: &str) -> Result<Option<PendingAuthorization>, StoreError>;
    /// Replace a pending authorization. Fails with [`StoreError::Conflict`]
    /// if `pending.version` is stale and [`StoreError::NotFound`] if it was
    /// already taken, so a slow request can never resurrect or rewind a flow.
    async fn update_pending(&self, pending: PendingAuthorization) -> Result<(), StoreError>;
    /// Atomically remove and return a pending authorization. Only the caller
    /// that receives `Some` may complete the flow.
    async fn take_pending(&self, id: &str) -> Result<Option<PendingAuthorization>, StoreError>;

    // ---- authorization codes ------------------------------------------
    /// Insert a code.
    async fn put_code(&self, code: AuthCode) -> Result<(), StoreError>;
    /// Atomically mark a code used and return it.
    async fn redeem_code(&self, code_hash: &str) -> Result<Redemption<AuthCode>, StoreError>;

    // ---- refresh tokens -----------------------------------------------
    /// Insert a refresh token. Fails with [`StoreError::Ended`] if its family
    /// was revoked, however short the time in between: whoever is about to
    /// renew a stolen token must not end up with one that works. Forgets used
    /// ones of the same family beyond [`USED_TOKENS_KEPT`].
    async fn put_refresh(&self, token: RefreshToken) -> Result<(), StoreError>;
    /// Look up without consuming (for revocation).
    async fn refresh(&self, token_hash: &str) -> Result<Option<RefreshToken>, StoreError>;
    /// Some token of the family with this [mark](RefreshToken::mark), whatever
    /// has become of it. Only for families that have been renewed.
    async fn family_marked(&self, mark: &str) -> Result<Option<RefreshToken>, StoreError>;
    /// Atomically mark a refresh token consumed and return it. Of one that was
    /// used before, only who it belongs to may be left.
    async fn consume_refresh(
        &self,
        token_hash: &str,
    ) -> Result<Redemption<RefreshToken>, StoreError>;
    /// Revoke every token in a family, and all that somebody is about to insert.
    /// Returns how many were active.
    async fn revoke_family(&self, family_id: &str, now: u64) -> Result<usize, StoreError>;
    /// Revoke every refresh token of a user. Returns how many were active.
    async fn revoke_user_tokens(&self, user: UserId) -> Result<usize, StoreError>;

    // ---- changes that wait for approval --------------------------------
    /// Insert a request.
    async fn create_change_request(&self, request: ChangeRequest) -> Result<(), StoreError>;
    /// Fetch by ID.
    async fn change_request(&self, id: &str) -> Result<Option<ChangeRequest>, StoreError>;
    /// All requests of a tenant, the oldest first.
    async fn list_change_requests(
        &self,
        tenant: TenantId,
    ) -> Result<Vec<ChangeRequest>, StoreError>;
    /// Remove a request. Only the caller that gets `true` has removed it.
    async fn delete_change_request(&self, id: &str) -> Result<bool, StoreError>;

    // ---- what all instances have to know -------------------------------
    /// Remember something until then that may happen only once, whichever
    /// instance it happens at. Whether nobody had before. If somebody had, for the
    /// same purpose, it may take more than one attempt; an empty purpose is never
    /// the same.
    async fn first_time(
        &self,
        what: &str,
        purpose: &str,
        until: u64,
        now: u64,
    ) -> Result<bool, StoreError>;
    /// Take one from a budget. There are `most` at once, and as many more come in
    /// evenly within `secs`. If there is none, the answer is in how many seconds
    /// there will be.
    async fn spend(
        &self,
        budget: &str,
        most: u32,
        secs: u64,
        now: u64,
    ) -> Result<Option<u64>, StoreError>;
    /// Leave a message for the other instances.
    async fn tell_instances(&self, body: &str, now: u64) -> Result<(), StoreError>;
    /// Messages of all instances after the one with this ID and since that time,
    /// the oldest first. If there are more than `most`, the latest of them. One
    /// with a smaller ID may turn up a moment later.
    async fn told_instances(
        &self,
        after: i64,
        since: u64,
        most: u32,
    ) -> Result<Vec<InstanceMessage>, StoreError>;

    /// Remember where the audit log with this name ends now, in place of where it
    /// ended before.
    async fn keep_audit_end(&self, log: &str, body: &str, now: u64) -> Result<(), StoreError>;
    /// Where they ended, those first that were kept last. A store on the same
    /// machine as the log may forget all of them when it ends.
    async fn audit_ends(&self) -> Result<Vec<String>, StoreError>;

    /// Up to `most` records of this kind in all tenants, by ID, starting after
    /// `after`. All that is there, whoever has written it.
    async fn list_records(
        &self,
        kind: RecordKind,
        after: Option<&str>,
        most: usize,
    ) -> Result<Vec<Listed>, StoreError>;

    /// Leave a message for the key keepers of the other instances.
    async fn tell_keepers(&self, body: &str, now: u64) -> Result<(), StoreError>;
    /// Messages of all key keepers after the one with this ID, the oldest first, and
    /// `most` of them at most. One with a smaller ID may turn up a moment later.
    async fn told_keepers(&self, after: i64, most: u32)
    -> Result<Vec<InstanceMessage>, StoreError>;
    /// The key keeper with this name is there, and has this to say, in place of
    /// what it said before.
    async fn show_keeper(&self, name: &str, body: &str, now: u64) -> Result<(), StoreError>;
    /// What all of them have to say.
    async fn keepers(&self) -> Result<Vec<String>, StoreError>;

    /// Leave an order of the operators for all instances. It stays there for good: some
    /// of them may be off for a long time.
    async fn give_order(&self, body: &str, now: u64) -> Result<(), StoreError>;
    /// The last orders that there were, `most` of them at most, the newest first.
    async fn orders(&self, most: u32) -> Result<Vec<String>, StoreError>;

    // ---- housekeeping --------------------------------------------------
    /// Drop expired flows, codes, tokens, requests and messages. Returns how many
    /// were removed.
    async fn purge_expired(&self, now: u64) -> Result<usize, StoreError>;
    /// Cheap liveness check of the backend (for readiness probes).
    async fn ping(&self) -> Result<(), StoreError>;
    /// Leave a letter from or to an instance that has no keys yet, and take those away that
    /// are older than [`LETTERS_KEPT_SECS`]. An IAMS that is running has nothing to do with
    /// them.
    async fn send_letter(&self, _body: &str, _now: u64) -> Result<(), StoreError> {
        Err(StoreError::Invalid("no letters go this way".into()))
    }
    /// The last letters that there are, `most` of them at most, the newest first.
    async fn letters(&self, _most: u32) -> Result<Vec<String>, StoreError> {
        Err(StoreError::Invalid("no letters go this way".into()))
    }
    /// Where other instances are that use this store at the moment, as far as it knows.
    /// Only commands ask that.
    async fn others_here(&self) -> Result<Vec<String>, StoreError> {
        Ok(Vec::new())
    }
}
