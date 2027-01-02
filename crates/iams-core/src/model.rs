//! Persistent records.
//!
//! Secrets never appear here in the clear: passwords and client secrets are
//! Argon2id PHC strings, TOTP seeds are sealed (encrypted) by the caller, and
//! codes, tokens and recovery codes are stored as SHA-256 fingerprints.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::ids::{RoleId, TenantId, UserId};
use crate::network;
use crate::permission::Permission;
use crate::policy::LockoutPolicy;
use crate::saml::Saml;

/// Later than the end of any role.
pub const FOR_GOOD: u64 = u64::MAX;

/// Seconds after which an unfinished credential check is considered abandoned.
pub const PENDING_ATTEMPT_TTL: u64 = 60;

/// Shows that a record was made by whoever keeps the keys, and not by somebody
/// who found a way to write to the store. What it covers, and who checks it,
/// is up to `iams-oidc`; here it is only stored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Card {
    /// Grows with every change to the record.
    pub serial: u64,
    /// Signature (base64url). Empty if nobody has signed yet.
    pub signature: String,
    /// What shows that it wasn't somebody with a copy of the keys. Earlier versions of IAMS
    /// leave it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mark: Option<String>,
}

impl Card {
    /// Whether both are on the same version of a record. The mark says nothing about that:
    /// whoever carries the record may have left it out.
    pub fn is_same_version(&self, other: &Self) -> bool {
        (self.serial, &self.signature) == (other.serial, &other.signature)
    }
}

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
    /// Switched off because nobody has used it for a long time. An
    /// administrator can enable it again.
    Unused,
}

/// When somebody last signed in to an account, or an application of theirs
/// renewed its tokens. To the day: it isn't written down more often.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastUse {
    /// Unix time.
    pub at: u64,
    /// The authority's, for this account and time. It only signs what it has
    /// seen, so nobody else can keep an account alive.
    pub signature: String,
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
    /// See [`Passkey::counts_from`].
    #[serde(default, skip_serializing_if = "is_zero")]
    pub counts_from: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// Most passkeys one account can hold.
pub const MAX_PASSKEYS: usize = 20;

/// Most browsers remembered per account; the least recently used goes first.
pub const MAX_KNOWN_DEVICES: usize = 10;

/// How long a replaced password can still be used as proof, together with an
/// emailed link, to take an account back (see [`User::change_password`]).
pub const PREVIOUS_PASSWORD_SECS: u64 = 7 * 24 * 60 * 60;

/// A browser the user has completed a sign-in with, or the network it was in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownDevice {
    /// Fingerprint of the browser's device cookie, or of the network. Specific
    /// to this account.
    pub fingerprint: String,
    /// Unix time.
    pub last_seen: u64,
    /// The first time, going by the authority's clock.
    #[serde(default)]
    pub since: u64,
    /// The authority's, for this account and browser, for [`since`](Self::since)
    /// and for the account's [`User::browsers_since`]. It only signs what somebody
    /// uses who has shown all that it takes to sign in, so nobody else can add
    /// one. Networks have none: nobody else can make up their fingerprints.
    #[serde(default)]
    pub signature: String,
}

/// Note that it was used. Returns whether it was already known, and whether
/// the list changed. If there are too many, the one not seen for longest goes.
fn note_use(known: &mut Vec<KnownDevice>, fingerprint: &str, now: u64) -> (bool, bool) {
    const DAY: u64 = 24 * 60 * 60;
    if let Some(d) = known.iter_mut().find(|d| d.fingerprint == fingerprint) {
        let stale = now.saturating_sub(d.last_seen) >= DAY;
        if stale {
            d.last_seen = now;
        }
        return (true, stale);
    }
    if known.len() >= MAX_KNOWN_DEVICES
        && let Some(oldest) = (0..known.len()).min_by_key(|i| known[*i].last_seen)
    {
        known.swap_remove(oldest);
    }
    known.push(KnownDevice {
        fingerprint: fingerprint.to_string(),
        last_seen: now,
        since: now,
        signature: String::new(),
    });
    (false, true)
}

/// Where an attempt to sign in comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Browser {
    /// The user has completed a sign-in with it before.
    Known,
    /// Any other. It may be the owner's new phone, or anybody.
    New,
}

/// What was wrong in an attempt to sign in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Wrong {
    /// The password. Anybody can type a wrong one.
    Password,
    /// The code that comes after it. Whoever gets that far has the password.
    Code,
}

/// Attempts to sign in, for the lockout.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attempts {
    /// Failed credential checks since the last complete sign-in.
    pub failed_logins: u32,
    /// Credential checks reserved but not yet finished (in flight).
    #[serde(default)]
    pub pending_attempts: u32,
    /// When the most recent attempt was reserved; in-flight reservations
    /// older than [`PENDING_ATTEMPT_TTL`] are treated as abandoned.
    #[serde(default)]
    pub pending_since: Option<u64>,
    /// Locked out until this Unix time.
    pub locked_until: Option<u64>,
    /// Wrong codes since the last lockout was over, or in the one that is on.
    #[serde(default)]
    pub wrong_codes: u32,
    /// Lockouts with wrong codes since the last complete sign-in.
    #[serde(default)]
    pub code_lockouts: u32,
}

/// So many lockouts with wrong codes are like any other: people have a new phone,
/// or a clock that is wrong.
const ORDINARY_CODE_LOCKOUTS: u32 = 3;

/// How long the next ones take, in seconds, and all after them.
const CODE_PAUSES: [u64; 3] = [60 * 60, 4 * 60 * 60, 24 * 60 * 60];

/// Six digits are safe only as long as nobody can go on trying them. Whoever
/// does so has the password, so strangers can't bring this about.
fn code_pause(lockouts: u32) -> u64 {
    match lockouts.checked_sub(ORDINARY_CODE_LOCKOUTS + 1) {
        None => 0,
        Some(n) => CODE_PAUSES[(n as usize).min(CODE_PAUSES.len() - 1)],
    }
}

impl Attempts {
    fn is_locked(&self, now: u64) -> bool {
        self.locked_until.is_some_and(|until| now < until)
    }

    fn reserve(&mut self, now: u64, policy: &LockoutPolicy) -> bool {
        if self.locked_until.is_some_and(|until| now >= until) {
            self.locked_until = None;
            self.failed_logins = 0;
            self.wrong_codes = 0;
        }
        if self
            .pending_since
            .is_some_and(|t| now.saturating_sub(t) > PENDING_ATTEMPT_TTL)
        {
            // Reservations whose request never finished (crash, timeout).
            self.pending_attempts = 0;
            self.pending_since = None;
        }
        if self.is_locked(now)
            || self.failed_logins.saturating_add(self.pending_attempts) >= policy.max_failures
        {
            return false;
        }
        self.pending_attempts += 1;
        self.pending_since = Some(now);
        true
    }

    fn finish(&mut self) {
        self.pending_attempts = self.pending_attempts.saturating_sub(1);
        if self.pending_attempts == 0 {
            self.pending_since = None;
        }
    }

    fn fail(&mut self, from: Browser, wrong: Wrong, now: u64, policy: &LockoutPolicy) {
        self.finish();
        self.failed_logins = self.failed_logins.saturating_add(1);
        if wrong == Wrong::Code {
            self.wrong_codes = self.wrong_codes.saturating_add(1);
        }
        if self.failed_logins < policy.max_failures {
            return;
        }
        let mut secs = policy.lock_secs;
        if self.wrong_codes > 0 {
            self.code_lockouts = self.code_lockouts.saturating_add(1);
            // Never in the owner's own browser.
            if from == Browser::New {
                secs = secs.max(code_pause(self.code_lockouts));
            }
        }
        self.locked_until = Some(now.saturating_add(secs));
        self.failed_logins = 0;
    }

    /// Everything is forgiven, but not checks that are still running.
    fn forgive(&mut self) {
        *self = Self {
            pending_attempts: self.pending_attempts,
            pending_since: self.pending_since,
            ..Self::default()
        };
    }
}

/// Wrong passwords allowed per hour on the page a security alert links to.
pub const MAX_LINK_PROOFS: u32 = 5;
const LINK_PROOF_WINDOW: u64 = 60 * 60;

/// Attempts to prove ownership through an alert link. Counted apart from the
/// sign-in lockout: an intruder can trigger that one at will, and must not be
/// able to keep the owner from taking the account back.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkProofs {
    /// Attempts in the current window.
    pub count: u32,
    /// When the window started.
    pub since: u64,
}

/// What a system that knows who works there has to do with an account. It says so
/// through SCIM (RFC 7643).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provisioned {
    /// Which system, as in the configuration file.
    pub source: String,
    /// What it calls the account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    /// It says that this person is not there any more. The account stays off until
    /// it says something else, or no longer looks after the account.
    #[serde(default)]
    pub has_left: bool,
    /// The account is off for that reason and no other, so it can be on again
    /// when the system says that they are back.
    #[serde(default)]
    pub switched_off: bool,
    /// The system has deleted the account, as far as it can tell. IAMS keeps it, or
    /// somebody else could get the name and what applications know under it.
    #[serde(default)]
    pub removed: bool,
}

impl Provisioned {
    /// By `source`, for somebody who is there.
    pub fn by(source: impl Into<String>, external_id: Option<String>) -> Self {
        Self {
            source: source.into(),
            external_id,
            has_left: false,
            switched_off: false,
            removed: false,
        }
    }
}

/// The password an account had before it was changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreviousPassword {
    /// As in [`User::password_hash`].
    pub hash: String,
    /// Not accepted from this Unix time on.
    pub until: u64,
}

/// A registered WebAuthn credential. Nothing here is secret: the private key
/// never leaves the user's device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Passkey {
    /// Credential ID (base64url).
    pub credential_id: String,
    /// COSE public key (base64url).
    pub public_key: String,
    /// Label chosen by the user.
    pub name: String,
    /// Last signature counter seen (zero for synced passkeys).
    pub sign_count: u32,
    /// The passkey can be synced between devices (a password manager or
    /// platform account) rather than being bound to one piece of hardware.
    pub synced: bool,
    /// How browsers can reach it (`internal`, `hybrid`, `usb`, ...). Only a
    /// hint: it lets a computer offer "use your phone" straight away.
    #[serde(default)]
    pub transports: Vec<String>,
    /// Unix time.
    pub created_at: u64,
    /// Unix time.
    pub last_used_at: Option<u64>,
    /// It is as if it weren't there before this Unix time. The authority says
    /// so if whoever added it may be a thief, which leaves the owner time to
    /// read their mail. 0 if there was no reason for it.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub counts_from: u64,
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
    /// See [`Passkey::counts_from`]. For all of the codes.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub codes_count_from: u64,
    /// Registered passkeys.
    #[serde(default)]
    pub passkeys: Vec<Passkey>,
    /// The user asked to add a passkey; offer it at the next sign-in.
    #[serde(default)]
    pub passkey_requested: bool,
    /// The user said "not now": don't offer a passkey again before this time.
    #[serde(default)]
    pub passkey_offer_after: u64,
}

impl MfaState {
    /// Whether a password alone is not enough to sign in. What was added and
    /// doesn't count yet makes no difference.
    pub fn enabled(&self, now: u64) -> bool {
        self.totp_enabled(now) || self.has_passkey(now)
    }

    /// Whether codes from an authenticator app count.
    pub fn totp_enabled(&self, now: u64) -> bool {
        self.totp.as_ref().is_some_and(|t| t.counts_from <= now)
    }

    /// Whether at least one passkey counts. Such an account no longer accepts
    /// TOTP codes at sign-in: they can be phished, so honouring them would let
    /// an attacker sidestep the passkey.
    pub fn has_passkey(&self, now: u64) -> bool {
        self.passkeys.iter().any(|p| p.counts_from <= now)
    }

    /// Whether nobody has added anything, not even something that doesn't count
    /// yet.
    pub fn is_empty(&self) -> bool {
        self.totp.is_none() && self.passkeys.is_empty()
    }

    /// When the first of what doesn't count yet does, if there is anything.
    pub fn waits_until(&self, now: u64) -> Option<u64> {
        let all = self.passkeys.iter().map(|p| p.counts_from);
        let all = all.chain(self.totp.iter().map(|t| t.counts_from));
        let all = all.chain([self.codes_count_from]);
        all.filter(|from| *from > now).min()
    }

    /// Recovery codes stand in for another factor; without one they must not
    /// linger.
    pub fn drop_orphaned_recovery_codes(&mut self) {
        if self.is_empty() {
            self.recovery_hashes.clear();
        }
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
    /// Argon2id hash, sealed (see [`crate::password::Sealed`]); `None` means
    /// password sign-in is disabled.
    pub password_hash: Option<String>,
    /// Account state.
    pub status: UserStatus,
    /// Assigned roles (must belong to the same tenant).
    pub roles: BTreeSet<RoleId>,
    /// When some of them end, as Unix time. From then on, they are worth nothing;
    /// see [`User::has_role`].
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub role_ends: BTreeMap<RoleId, u64>,
    /// What operators have signed to approve some of them, if roles for administrators take
    /// that. Whoever reads it checks the signatures.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub appointments: BTreeMap<RoleId, String>,
    /// Second factors.
    pub mfa: MfaState,
    /// Attempts from browsers that this user has never signed in with.
    #[serde(flatten)]
    pub attempts: Attempts,
    /// Attempts from [`User::known_devices`]. Counted apart, so that strangers
    /// can't lock the owner out.
    #[serde(default)]
    pub known_attempts: Attempts,
    /// Access tokens issued before this Unix time are no longer accepted.
    /// Moved forward by disabling, password change, MFA reset and "sign out
    /// everywhere", which makes JWT access tokens revocable in practice.
    #[serde(default)]
    pub tokens_valid_after: u64,
    /// Sessions that ended before their time, because somebody has signed out in
    /// one browser.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ended_sessions: Vec<EndedSession>,
    /// Browsers this user has signed in with; any other one raises an alert.
    #[serde(default)]
    pub known_devices: Vec<KnownDevice>,
    /// Keys of browsers that the owner has confirmed by mail, to administrate with
    /// them. Each has the authority's signature, as in
    /// [`known_devices`](Self::known_devices), but for another purpose.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub confirmed_keys: Vec<KnownDevice>,
    /// The networks they were in. Some of the codes that come by e-mail are
    /// kept for them.
    #[serde(default)]
    pub known_networks: Vec<KnownDevice>,
    /// The last password, for a few days after it was changed.
    #[serde(default)]
    pub previous_password: Option<PreviousPassword>,
    /// Links in security alerts sent before this Unix time no longer work.
    #[serde(default)]
    pub alert_links_after: u64,
    /// Changes whenever [`User::known_devices`] and [`User::known_networks`] are
    /// forgotten. Those from before are for another number, and don't count any
    /// more.
    #[serde(default)]
    pub browsers_since: u64,
    /// Passwords tried through such links.
    #[serde(default)]
    pub link_proofs: LinkProofs,
    /// Kept for emergencies: it stays on however long nobody uses it, and
    /// administrators hear of it when somebody does.
    #[serde(default)]
    pub for_emergencies: bool,
    /// Another system says whether this person is still there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provisioned: Option<Provisioned>,
    /// When it was last enabled again. Being unused counts from then on.
    #[serde(default)]
    pub enabled_at: u64,
    /// Somebody at the machine has let the owner in again. What they add until this
    /// Unix time to sign in with counts at once.
    #[serde(default)]
    pub let_in_until: u64,
    /// Not covered by [`User::card`]: it has a signature of its own.
    #[serde(default)]
    pub last_use: Option<LastUse>,
    /// The owner has been told that the account will be switched off at this
    /// Unix time.
    #[serde(default)]
    pub warned_of: u64,
    /// When somebody had the right password during an attack, and that was held
    /// back because nothing else protects this account. Until its owner turns up,
    /// the password is no good in new browsers.
    #[serde(default)]
    pub held_back: Option<u64>,
    /// When the owner was last told that somebody has the password, because they
    /// got no further than that.
    #[serde(default)]
    pub told_of_password: u64,
    /// Unix time.
    pub created_at: u64,
    /// Unix time.
    pub updated_at: u64,
    /// Optimistic-concurrency version, bumped by the store on every write.
    /// Updates carrying a stale version are rejected, so a slow request can
    /// never overwrite a newer change (e.g. silently re-enable a disabled user).
    #[serde(default)]
    pub version: u64,
    /// Covers who this is, what they may do and how they sign in; not the
    /// counters that change with every sign-in.
    #[serde(default)]
    pub card: Card,
}

impl User {
    /// Whether nobody has ever signed in to this account, and nobody can: it is
    /// waiting for its owner to choose a password.
    pub fn is_waiting_for_owner(&self) -> bool {
        self.status == UserStatus::Active && self.has_no_owner_yet()
    }

    /// Whether nobody has ever signed in to this account, or could have.
    pub fn has_no_owner_yet(&self) -> bool {
        let mfa = &self.mfa;
        self.password_hash.is_none()
            && self.previous_password.is_none()
            && mfa.passkeys.is_empty()
            && mfa.totp.is_none()
            && mfa.recovery_hashes.is_empty()
            && self.last_use.is_none()
            && self.known_devices.is_empty()
    }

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
            role_ends: BTreeMap::new(),
            appointments: BTreeMap::new(),
            mfa: MfaState::default(),
            attempts: Attempts::default(),
            known_attempts: Attempts::default(),
            tokens_valid_after: 0,
            ended_sessions: Vec::new(),
            known_devices: Vec::new(),
            confirmed_keys: Vec::new(),
            known_networks: Vec::new(),
            previous_password: None,
            alert_links_after: 0,
            browsers_since: 0,
            link_proofs: LinkProofs::default(),
            for_emergencies: false,
            provisioned: None,
            enabled_at: 0,
            let_in_until: 0,
            last_use: None,
            warned_of: 0,
            held_back: None,
            told_of_password: 0,
            created_at: now,
            updated_at: now,
            version: 0,
            card: Card::default(),
        }
    }

    /// Whether the account has this role at that Unix time. [`FOR_GOOD`] asks for
    /// one that doesn't end.
    pub fn has_role(&self, role: RoleId, at: u64) -> bool {
        let ends = self.role_ends.get(&role);
        self.roles.contains(&role) && ends.is_none_or(|end| at < *end)
    }

    /// The roles that it has at that Unix time.
    pub fn roles_at(&self, at: u64) -> impl Iterator<Item = &RoleId> {
        self.roles.iter().filter(move |r| self.has_role(**r, at))
    }

    /// Whether it had a role after `since` that has ended by itself by now.
    pub fn role_has_ended(&self, since: u64, now: u64) -> bool {
        let ends = self.role_ends.values();
        ends.into_iter().any(|end| since < *end && *end <= now)
    }

    /// Give it a role, until then or for good. Whatever operators have approved before was
    /// for another time.
    pub fn give_role(&mut self, role: RoleId, until: Option<u64>) {
        self.roles.insert(role);
        self.appointments.remove(&role);
        match until {
            Some(end) => self.role_ends.insert(role, end),
            None => self.role_ends.remove(&role),
        };
    }

    /// Take a role away. Whether it had that one, even if it has ended.
    pub fn take_role(&mut self, role: RoleId) -> bool {
        self.role_ends.remove(&role);
        self.appointments.remove(&role);
        self.roles.remove(&role)
    }

    /// Whether the account is enabled.
    pub fn is_active(&self) -> bool {
        self.status == UserStatus::Active
    }

    /// Whether an access token issued at `iat` is still honoured.
    pub fn accepts_token_issued_at(&self, iat: u64) -> bool {
        iat >= self.tokens_valid_after
    }

    /// Invalidate every access token issued before `now`.
    pub fn revoke_access_tokens(&mut self, now: u64) {
        self.tokens_valid_after = self.tokens_valid_after.max(now);
        self.updated_at = now;
    }

    /// End the session with this ID, which would have been good until then. If there
    /// are too many to remember, all others that have begun before end as well.
    pub fn end_session(&mut self, id: &str, until: u64, now: u64) {
        if until <= now || self.has_ended(id) {
            return;
        }
        self.ended_sessions.retain(|s| s.until > now);
        if self.ended_sessions.len() >= MAX_ENDED_SESSIONS {
            self.revoke_access_tokens(now);
            self.ended_sessions.retain(|s| s.at >= now);
        }
        self.ended_sessions.push(EndedSession {
            id: id.into(),
            at: now,
            until,
        });
        self.updated_at = now;
    }

    /// Whether that session is one of [`User::ended_sessions`].
    pub fn has_ended(&self, session: &str) -> bool {
        self.ended_sessions.iter().any(|s| s.id == session)
    }

    /// Set a new password. With `keep_previous`, the old one stays usable for
    /// [`PREVIOUS_PASSWORD_SECS`] as *proof of ownership* (never to sign in),
    /// so that someone who breaks in and changes the password does not leave
    /// the real owner with nothing to prove who they are. Changing it several
    /// times keeps the oldest, or an intruder could push it out.
    pub fn change_password(&mut self, hash: String, now: u64, keep_previous: bool) {
        let old = self.password_hash.replace(hash);
        self.expire_previous_password(now);
        if keep_previous && self.previous_password.is_none() {
            self.previous_password = old.map(|hash| PreviousPassword {
                hash,
                until: now.saturating_add(PREVIOUS_PASSWORD_SECS),
            });
        }
        // Whoever had the old one has nothing any more.
        if self.attempts.wrong_codes > 0 {
            self.attempts.forgive();
        }
        self.attempts.code_lockouts = 0;
        self.held_back = None;
        self.updated_at = now;
    }

    /// Forget the previous password once its time is up.
    pub fn expire_previous_password(&mut self, now: u64) {
        if self
            .previous_password
            .as_ref()
            .is_some_and(|p| now >= p.until)
        {
            self.previous_password = None;
        }
    }

    /// Spend one attempt at proving ownership through an alert link, before
    /// the password is checked. `false` when there are none left.
    pub fn reserve_link_proof(&mut self, now: u64) -> bool {
        if now.saturating_sub(self.link_proofs.since) >= LINK_PROOF_WINDOW {
            self.link_proofs = LinkProofs {
                count: 0,
                since: now,
            };
        }
        let left = self.link_proofs.count < MAX_LINK_PROOFS;
        if left {
            self.link_proofs.count += 1;
        }
        left
    }

    /// Give that attempt back: the password was right.
    pub fn release_link_proof(&mut self) {
        self.link_proofs.count = self.link_proofs.count.saturating_sub(1);
    }

    /// Note a completed sign-in from a browser. Returns whether it was
    /// already known, and whether the record changed and needs saving.
    pub fn remember_device(&mut self, fingerprint: &str, now: u64) -> (bool, bool) {
        note_use(&mut self.known_devices, fingerprint, now)
    }

    /// Keep the key of a browser that the owner has confirmed. If there are too many,
    /// the oldest goes.
    pub fn remember_key(&mut self, key: KnownDevice) {
        let keys = &mut self.confirmed_keys;
        keys.retain(|k| k.fingerprint != key.fingerprint);
        if keys.len() >= MAX_KNOWN_DEVICES
            && let Some(oldest) = (0..keys.len()).min_by_key(|i| keys[*i].since)
        {
            keys.remove(oldest);
        }
        keys.push(key);
    }

    /// The same for the network it was in.
    pub fn remember_network(&mut self, fingerprint: &str, now: u64) -> (bool, bool) {
        note_use(&mut self.known_networks, fingerprint, now)
    }

    /// Forget every browser but the one with this fingerprint, all networks, and all
    /// keys that were confirmed.
    pub fn forget_places_but(&mut self, fingerprint: Option<&str>) {
        self.known_devices
            .retain(|d| Some(d.fingerprint.as_str()) == fingerprint);
        self.known_networks.clear();
        self.confirmed_keys.clear();
        // The authority puts a number here that there has never been.
        self.browsers_since = self.browsers_since.saturating_add(1);
    }

    /// Whether this is an ordinary account that is on, and that nobody seems to
    /// have used since `then`. Goes by what is written down, whoever wrote it.
    pub fn is_idle_since(&self, then: u64) -> bool {
        let last_use = self.last_use.as_ref().map_or(0, |u| u.at);
        self.is_active()
            && !self.for_emergencies
            && self.created_at.max(self.enabled_at).max(last_use) < then
    }

    /// Whether another system says that this person is not there any more. As long
    /// as it does, nobody enables the account.
    pub fn has_left(&self) -> bool {
        self.provisioned.as_ref().is_some_and(|p| p.has_left)
    }

    /// Let somebody sign in again.
    pub fn enable(&mut self, now: u64) {
        self.status = UserStatus::Active;
        self.enabled_at = now;
        // They may have tried a few times before they asked for help.
        self.unlock(now);
    }

    /// Clear lockout state (administrative unlock).
    pub fn unlock(&mut self, now: u64) {
        self.attempts = Attempts::default();
        self.known_attempts = Attempts::default();
        self.held_back = None;
        self.updated_at = now;
    }

    fn attempts_from(&mut self, browser: Browser) -> &mut Attempts {
        match browser {
            Browser::Known => &mut self.known_attempts,
            Browser::New => &mut self.attempts,
        }
    }

    /// Whether a lockout is on, and somebody has the password: there were wrong
    /// codes before it.
    pub fn is_locked_for_codes(&self, browser: Browser, now: u64) -> bool {
        let attempts = match browser {
            Browser::Known => &self.known_attempts,
            Browser::New => &self.attempts,
        };
        attempts.is_locked(now) && attempts.wrong_codes > 0
    }

    /// Whether the lockout policy currently blocks signing in from there.
    pub fn is_locked(&self, browser: Browser, now: u64) -> bool {
        match browser {
            Browser::Known => self.known_attempts.is_locked(now),
            Browser::New => self.attempts.is_locked(now),
        }
    }

    /// Spend one attempt from the lockout budget **before** checking a
    /// credential. Returns `false` (and changes nothing) when the account is
    /// locked or the budget is used up by failures plus checks in flight.
    ///
    /// Invariant, for known and for new browsers:
    /// `failed_logins + pending_attempts <= max_failures`. With a
    /// budget of 5, at most 5 credential checks can ever be outstanding or
    /// failed before the account locks, however requests interleave, and a
    /// successful sign-in forgives past failures without forgetting checks
    /// that are still running.
    pub fn reserve_attempt(&mut self, from: Browser, now: u64, policy: &LockoutPolicy) -> bool {
        let ok = self.attempts_from(from).reserve(now, policy);
        if ok {
            self.updated_at = now;
        }
        ok
    }

    /// The reserved attempt failed: count it, and lock the account once the
    /// budget is spent.
    pub fn fail_attempt(&mut self, from: Browser, wrong: Wrong, now: u64, policy: &LockoutPolicy) {
        self.attempts_from(from).fail(from, wrong, now, policy);
        self.updated_at = now;
    }

    /// The reserved attempt succeeded but sign-in is not finished yet (a
    /// second factor is still required): give the attempt back without
    /// forgiving earlier failures.
    pub fn release_attempt(&mut self, from: Browser) {
        self.attempts_from(from).finish();
    }

    /// The same, and the password is of no use in new browsers from now on.
    /// Returns whether that is new.
    pub fn hold_back(&mut self, now: u64) -> bool {
        self.release_attempt(Browser::New);
        let is_new = self.held_back.is_none();
        self.held_back.get_or_insert(now);
        is_new
    }

    /// Reserve and immediately fail an attempt (convenience for callers that
    /// verify synchronously).
    pub fn record_failed_login(&mut self, from: Browser, now: u64, policy: &LockoutPolicy) {
        if self.reserve_attempt(from, now, policy) {
            self.fail_attempt(from, Wrong::Password, now, policy);
        }
    }

    /// A password and a passkey both checked out: forgive past failures.
    /// Unlike [`User::record_successful_login`] this finishes no reservation,
    /// because checking a passkey never takes one.
    pub fn forgive_failures(&mut self, from: Browser) {
        let attempts = self.attempts_from(from);
        attempts.failed_logins = 0;
        attempts.wrong_codes = 0;
        attempts.code_lockouts = 0;
    }

    /// A reserved attempt completed a full sign-in: forgive past failures there
    /// (checks still in flight stay counted). Those from elsewhere may be
    /// somebody else's.
    pub fn record_successful_login(&mut self, from: Browser, now: u64) {
        let attempts = self.attempts_from(from);
        attempts.finish();
        attempts.forgive();
        if from == Browser::Known {
            // That is the owner, and the account is looked after.
            self.held_back = None;
        }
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
    /// Covers everything.
    #[serde(default)]
    pub card: Card,
}

/// A change to an account that opens a door: whoever gets an administrator to
/// make one of these can go on from there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Opening {
    /// Remove every second factor.
    MfaReset,
    /// Send codes and alerts somewhere else.
    Email {
        /// The new address.
        email: String,
    },
    /// Give the account a role.
    Role {
        /// Which.
        role: RoleId,
        /// When it ends, as Unix time.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        until: Option<u64>,
    },
    /// Let a disabled account sign in again.
    Enable,
}

impl Opening {
    /// Whether this makes any difference to `user`.
    pub fn matters_to(&self, user: &User) -> bool {
        match self {
            Self::MfaReset => user.mfa != MfaState::default(),
            Self::Email { email } => user.email.as_ref() != Some(email),
            Self::Role { role, until } => {
                !user.roles.contains(role) || user.role_ends.get(role) != until.as_ref()
            }
            Self::Enable => !user.is_active(),
        }
    }

    /// Make the change.
    pub fn apply(&self, user: &mut User, now: u64) {
        match self {
            Self::MfaReset => {
                user.mfa = MfaState::default();
                user.revoke_access_tokens(now);
            }
            Self::Email { email } => {
                user.email = Some(email.clone());
                // The old mailbox may be the problem: its earlier links stop
                // working.
                user.alert_links_after = now;
            }
            Self::Role { role, until } => user.give_role(*role, *until),
            Self::Enable => user.enable(now),
        }
        user.updated_at = now;
    }
}

/// An administrator has asked for a change, and another one has to approve it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeRequest {
    /// Random.
    pub id: String,
    /// Tenant.
    pub tenant_id: TenantId,
    /// Whose account is to be changed.
    pub user_id: UserId,
    /// How.
    pub change: Opening,
    /// Who asked for it.
    pub asked_by: UserId,
    /// Unix time.
    pub asked_at: u64,
    /// Good until then.
    pub expires_at: u64,
    /// [`Card::serial`] of the account, and of that of whoever asked.
    pub serials: (u64, u64),
    /// The same, sealed by the authority. This is what counts; the rest is for
    /// people to read.
    pub sealed: String,
    /// What operators have to sign, if it takes them. Another administrator can't approve it
    /// then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub for_operators: Option<String>,
}

impl ChangeRequest {
    /// Whether the two accounts are as they were when this was asked for.
    pub fn is_up_to_date(&self, user: &User, asked_by: &User, now: u64) -> bool {
        self.serials == (user.card.serial, asked_by.card.serial)
            && !asked_by.role_has_ended(self.asked_at, now)
    }
}

/// How an OAuth client authenticates at the token endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientKind {
    /// Server-side app holding a secret (`client_secret_basic` / `_post`).
    Confidential {
        /// Argon2id hash of the client secret, sealed like a password.
        secret_hash: String,
    },
    /// Server-side app that signs with a key of its own (`private_key_jwt`).
    Keys {
        /// The public ones, each a JWK as text. More than one while a new one
        /// takes over.
        keys: Vec<String>,
    },
    /// Browser, mobile or CLI app; PKCE is its only proof.
    Public,
    /// It knows nothing of OpenID Connect. It gets a signed statement by way of the
    /// browser, and no tokens. Its `redirect_uris` are where it wants that.
    Saml(Saml),
}

/// Somebody has signed out in one browser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndedSession {
    /// Which session.
    pub id: String,
    /// When, as Unix time.
    pub at: u64,
    /// It would have ended then anyway, as Unix time.
    pub until: u64,
}

/// So many sessions of one account can end one by one. Nobody signs out more often in
/// the time that a session lasts.
pub const MAX_ENDED_SESSIONS: usize = 30;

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
    /// Where it wants to hear that somebody was signed out (OpenID Connect
    /// Back-Channel Logout).
    #[serde(default)]
    pub backchannel_logout_uri: Option<String>,
    /// The only networks that its secret or key is good in. Everywhere, if there
    /// are none.
    #[serde(default)]
    pub networks: Vec<String>,
    /// Exact-match allow-list of where a browser may go after signing out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub post_logout_redirect_uris: Vec<String>,
    /// It isn't enough that somebody has signed in to another application.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub own_sign_in: bool,
    /// Unix time.
    pub created_at: u64,
    /// Covers everything.
    #[serde(default)]
    pub card: Card,
}

impl OAuthClient {
    /// Whether the client is a public client.
    pub fn is_public(&self) -> bool {
        matches!(self.kind, ClientKind::Public)
    }

    /// Whether what it gets passes through the hands of its users, wherever they are.
    pub fn is_with_its_users(&self) -> bool {
        matches!(self.kind, ClientKind::Public | ClientKind::Saml(_))
    }

    /// How to talk to it, if it only knows SAML.
    pub fn saml(&self) -> Option<&Saml> {
        match &self.kind {
            ClientKind::Saml(saml) => Some(saml),
            _ => None,
        }
    }

    /// Whether its secret or key is good in the hands of whoever sends it from
    /// there.
    pub fn may_be_at(&self, address: Option<&str>) -> bool {
        self.networks.is_empty() || network::is_in(&self.networks, address)
    }

    /// Whether the client can call IAMS's own APIs (it may request an
    /// `iams:` scope), and is therefore worth far more to an attacker.
    pub fn is_trusted(&self) -> bool {
        self.allowed_scopes.iter().any(|s| s.starts_with("iams:"))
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
        /// When the password was accepted. Changing it or signing out
        /// everywhere ends sign-ins that are only half done, too.
        #[serde(default)]
        password_at: u64,
        /// Proof of that, from whoever checked it.
        #[serde(default)]
        ticket: String,
    },
    /// Password accepted, but from a browser that the account doesn't know;
    /// waiting for the code that was sent by e-mail.
    EmailCode {
        /// The authenticated user.
        user_id: UserId,
        /// As in [`LoginStage::SecondFactor`].
        password_at: u64,
        /// As in [`LoginStage::SecondFactor`]. It is good for nothing without
        /// the code, which only the authority can compare.
        ticket: String,
    },
    /// A password was entered in a new browser during an attack, and nobody says
    /// whether it was right; waiting for whatever comes after that.
    Undisclosed {
        /// The account of that name, if there is one.
        user_id: Option<UserId>,
        /// As in [`LoginStage::SecondFactor`].
        password_at: u64,
        /// As in [`LoginStage::SecondFactor`], if there is a way to go on.
        ticket: Option<String>,
        /// Whether what comes next is the code that was sent by e-mail.
        #[serde(default)]
        by_mail: bool,
        /// Passwords entered so far. Whoever goes back to enter another one
        /// doesn't start from nothing.
        tries: u32,
    },
    /// Fully signed in; the browser is being offered (or told) to register a
    /// passkey before returning to the application.
    PasskeySetup {
        /// The authenticated user.
        user_id: UserId,
        /// When they signed in.
        auth_time: u64,
        /// The sign-in cannot be finished without registering.
        required: bool,
        /// Proof of the sign-in, from whoever checked it.
        #[serde(default)]
        ticket: String,
    },
    /// Fully signed in, and somebody has added a way to sign in that doesn't
    /// count yet; the owner is being asked whether it was them.
    Notice {
        /// The authenticated user.
        user_id: UserId,
        /// When they signed in.
        auth_time: u64,
        /// Proof of the sign-in, from whoever checked it.
        ticket: String,
    },
}

impl PendingAuthorization {
    /// How far somebody has come: one of [`STEPS`](Self::STEPS). If there are
    /// too many sign-ins, the oldest of the step that most of them are at go.
    /// Whoever opens thousands of pages, or types something wrong into all of
    /// them, pushes out only their own.
    pub fn progress(&self) -> u8 {
        match self.stage {
            LoginStage::Password if self.attempts == 0 => 0,
            LoginStage::Password => 1,
            // Any password leads there. That the right one makes no difference
            // is on purpose: somebody could find out by filling the store.
            LoginStage::Undisclosed { .. } => 2,
            // Takes the right password or passkey.
            _ => 3,
        }
    }

    /// How many steps there are.
    pub const STEPS: usize = 4;
}

impl LoginStage {
    /// Whether both are the same step for the same user, reached at whatever
    /// time.
    pub fn same_step(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::SecondFactor { user_id: a, .. }, Self::SecondFactor { user_id: b, .. })
            | (Self::EmailCode { user_id: a, .. }, Self::EmailCode { user_id: b, .. }) => a == b,
            // Of two at the same time, the first one counts, whichever was right.
            (Self::Undisclosed { .. }, Self::Undisclosed { .. }) => true,
            (
                Self::PasskeySetup {
                    user_id: a,
                    auth_time: when_a,
                    required: must_a,
                    ..
                },
                Self::PasskeySetup {
                    user_id: b,
                    auth_time: when_b,
                    required: must_b,
                    ..
                },
            ) => (a, when_a, must_a) == (b, when_b, must_b),
            (
                Self::Notice {
                    user_id: a,
                    auth_time: when_a,
                    ..
                },
                Self::Notice {
                    user_id: b,
                    auth_time: when_b,
                    ..
                },
            ) => (a, when_a) == (b, when_b),
            _ => self == other,
        }
    }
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
    /// WebAuthn challenge for the page currently shown. Replaced every time a
    /// submission is accepted for checking, so it is good for one attempt.
    #[serde(default)]
    pub webauthn_challenge: String,
    /// What was asked for, sealed by whoever will grant it. The fields above
    /// are for everybody else.
    #[serde(default)]
    pub request: String,
    /// Unix time.
    pub expires_at: u64,
    /// Optimistic-concurrency version, bumped by the store on every update.
    #[serde(default)]
    pub version: u64,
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
    /// What the code is good for, sealed by whoever issues tokens for it.
    #[serde(default)]
    pub grant: String,
}

/// A refresh token. Stored by fingerprint and rotated on every use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshToken {
    /// Fingerprint of the token.
    pub token_hash: String,
    /// All tokens descending from one authorization share a family, so
    /// detected reuse can revoke the lot.
    pub family_id: String,
    /// Fingerprint of what all tokens of the family begin with, so that one
    /// that was used long ago is still recognised. Empty if nobody knows.
    #[serde(default)]
    pub mark: String,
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
    /// What the token is good for, sealed by whoever issues tokens for it.
    #[serde(default)]
    pub grant: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    const NEW: Browser = Browser::New;
    const KNOWN: Browser = Browser::Known;

    /// Whoever has the link from an invitation may choose a password then.
    #[test]
    fn only_an_account_that_nobody_ever_used_waits_for_its_owner() {
        let new = User::new(TenantId::generate(), "dana".into(), 1);
        assert!(new.is_waiting_for_owner());
        let seen = || KnownDevice {
            fingerprint: "x".into(),
            last_seen: 1,
            since: 1,
            signature: "x".into(),
        };
        let changes: [&dyn Fn(&mut User); 9] = [
            &|u| u.password_hash = Some("x".into()),
            &|u| {
                u.previous_password = Some(PreviousPassword {
                    hash: "x".into(),
                    until: 2,
                });
            },
            &|u| {
                u.mfa.passkeys.push(Passkey {
                    credential_id: "x".into(),
                    public_key: "x".into(),
                    name: "x".into(),
                    sign_count: 0,
                    synced: false,
                    transports: Vec::new(),
                    created_at: 1,
                    last_used_at: None,
                    counts_from: 0,
                });
            },
            &|u| {
                u.mfa.totp = Some(TotpEnrollment {
                    sealed_secret: "x".into(),
                    last_used_step: None,
                    enrolled_at: 1,
                    counts_from: 0,
                });
            },
            &|u| u.mfa.recovery_hashes.push("x".into()),
            &|u| {
                u.last_use = Some(LastUse {
                    at: 1,
                    signature: "x".into(),
                });
            },
            &|u| u.known_devices.push(seen()),
            &|u| u.status = UserStatus::Disabled,
            &|u| u.status = UserStatus::Unused,
        ];
        for (n, change) in changes.iter().enumerate() {
            let mut user = new.clone();
            change(&mut user);
            assert!(!user.is_waiting_for_owner(), "{n}");
        }
    }

    #[test]
    fn lockout_cycle() {
        let policy = LockoutPolicy {
            max_failures: 3,
            lock_secs: 100,
        };
        let mut u = User::new(TenantId::generate(), "alice".into(), 0);
        u.record_failed_login(NEW, 10, &policy);
        u.record_failed_login(NEW, 11, &policy);
        assert!(!u.is_locked(NEW, 11));
        u.record_failed_login(NEW, 12, &policy);
        assert!(u.is_locked(NEW, 12));
        assert!(u.is_locked(NEW, 111));
        assert!(!u.is_locked(NEW, 112));
        u.record_failed_login(NEW, 200, &policy);
        assert_eq!(u.attempts.locked_until, None);
        assert_eq!(u.attempts.failed_logins, 1);
        u.record_successful_login(NEW, 201);
        assert_eq!(u.attempts.failed_logins, 0);
    }

    #[test]
    fn reservations_bound_parallel_attempts() {
        let policy = LockoutPolicy {
            max_failures: 3,
            lock_secs: 100,
        };
        let mut u = User::new(TenantId::generate(), "alice".into(), 0);
        // Three checks may be in flight; the fourth is refused up front.
        assert!(u.reserve_attempt(NEW, 10, &policy));
        assert!(u.reserve_attempt(NEW, 10, &policy));
        assert!(u.reserve_attempt(NEW, 10, &policy));
        assert!(!u.reserve_attempt(NEW, 10, &policy));
        // One turns out correct and completes sign-in: past failures are
        // forgiven but the two checks still running stay counted.
        u.record_successful_login(NEW, 10);
        assert_eq!(u.attempts.pending_attempts, 2);
        assert!(u.reserve_attempt(NEW, 10, &policy));
        assert!(!u.reserve_attempt(NEW, 10, &policy));
        // The rest fail: the account locks.
        for _ in 0..3 {
            u.fail_attempt(NEW, Wrong::Password, 11, &policy);
        }
        assert!(u.is_locked(NEW, 11));
        assert!(!u.reserve_attempt(NEW, 50, &policy));
        // After the lock expires there is a full budget again.
        assert!(u.reserve_attempt(NEW, 111, &policy));
        assert_eq!(u.attempts.pending_attempts, 1);
    }

    #[test]
    fn forgiving_failures_leaves_checks_in_flight_counted() {
        let policy = LockoutPolicy {
            max_failures: 3,
            lock_secs: 100,
        };
        let mut u = User::new(TenantId::generate(), "alice".into(), 0);
        u.record_failed_login(NEW, 10, &policy);
        assert!(u.reserve_attempt(NEW, 10, &policy));
        assert!(u.reserve_attempt(NEW, 10, &policy));
        u.forgive_failures(NEW);
        assert_eq!(
            (u.attempts.failed_logins, u.attempts.pending_attempts),
            (0, 2)
        );
        assert!(u.reserve_attempt(NEW, 10, &policy));
        assert!(!u.reserve_attempt(NEW, 10, &policy));
    }

    #[test]
    fn strangers_do_not_lock_the_owner_out() {
        let policy = LockoutPolicy {
            max_failures: 2,
            lock_secs: 100,
        };
        let mut u = User::new(TenantId::generate(), "alice".into(), 0);
        for _ in 0..3 {
            u.record_failed_login(NEW, 10, &policy);
        }
        assert!(u.is_locked(NEW, 10) && !u.is_locked(KNOWN, 10));
        // Signing in gives the strangers no more tries.
        assert!(u.reserve_attempt(KNOWN, 11, &policy));
        u.record_successful_login(KNOWN, 11);
        assert!(!u.reserve_attempt(NEW, 11, &policy));
        // Whoever has one of the owner's browsers has no more tries than that.
        for _ in 0..3 {
            u.record_failed_login(KNOWN, 12, &policy);
        }
        assert!(!u.reserve_attempt(KNOWN, 12, &policy));
        // An administrator unlocks both.
        u.unlock(13);
        assert!(u.reserve_attempt(NEW, 13, &policy) && u.reserve_attempt(KNOWN, 13, &policy));
    }

    #[test]
    fn only_wrong_codes_make_the_pauses_longer() {
        let policy = LockoutPolicy::default();
        let mut u = User::new(TenantId::generate(), "alice".into(), 0);
        let clock = std::cell::Cell::new(100);
        // Locks it, with so many wrong codes among the rest.
        let lock = |u: &mut User, from: Browser, codes: u32| {
            let now = clock.get();
            for n in 0..policy.max_failures {
                assert!(u.reserve_attempt(from, now, &policy));
                let wrong = if n < codes {
                    Wrong::Code
                } else {
                    Wrong::Password
                };
                u.fail_attempt(from, wrong, now, &policy);
            }
            assert_eq!(u.is_locked_for_codes(from, now), codes > 0);
            let until = u.attempts_from(from).locked_until.unwrap();
            clock.set(until);
            until - now
        };
        let usual = policy.lock_secs;
        for _ in 0..20 {
            assert_eq!(lock(&mut u, NEW, 0), usual);
        }
        for pause in [usual, usual, usual, 3600, 4 * 3600, 86_400, 86_400] {
            // One is enough. It doesn't matter what comes after it, or between.
            assert_eq!(lock(&mut u, NEW, 1), pause);
            assert_eq!(lock(&mut u, NEW, 0), usual);
            assert_eq!(lock(&mut u, KNOWN, 5), usual);
        }
        // Getting in ends it, and so does a new password.
        let now = clock.get();
        assert!(u.reserve_attempt(NEW, now, &policy));
        u.record_successful_login(NEW, now);
        for pause in [usual, usual, usual, 3600] {
            assert_eq!(lock(&mut u, NEW, 5), pause);
        }
        let now = clock.get();
        u.change_password("another".into(), now, false);
        assert_eq!(u.attempts, Attempts::default());
        // An administrator may have set pauses that are longer than that.
        let long = LockoutPolicy {
            lock_secs: 7 * 86_400,
            ..policy
        };
        for _ in 0..5 {
            u.record_failed_login(NEW, now, &long);
        }
        assert_eq!(u.attempts.locked_until, Some(now + 7 * 86_400));
    }

    /// Whoever sees which sign-ins are pushed out must not learn from it which
    /// passwords were right.
    #[test]
    fn a_page_that_says_nothing_counts_the_same_for_right_and_wrong() {
        let undisclosed = |ticket: Option<&str>| LoginStage::Undisclosed {
            user_id: ticket.map(|_| UserId::generate()),
            password_at: 5,
            ticket: ticket.map(Into::into),
            by_mail: ticket.is_some(),
            tries: 1,
        };
        let at = |stage, attempts| PendingAuthorization {
            id: "a".into(),
            flow_fingerprint: "fp".into(),
            client_id: "c".into(),
            tenant_id: TenantId::generate(),
            redirect_uri: "https://app.example/cb".into(),
            scopes: vec!["openid".into()],
            state: None,
            nonce: None,
            code_challenge: "x".repeat(43),
            stage,
            attempts,
            webauthn_challenge: String::new(),
            expires_at: 600,
            version: 0,
            request: String::new(),
        };
        let right = at(undisclosed(Some("x")), 1).progress();
        assert_eq!(right, at(undisclosed(None), 1).progress());
        let asked = LoginStage::EmailCode {
            user_id: UserId::generate(),
            password_at: 5,
            ticket: String::new(),
        };
        let steps = [
            at(LoginStage::Password, 0).progress(),
            at(LoginStage::Password, 1).progress(),
            right,
            at(asked, 1).progress(),
        ];
        assert_eq!(steps, [0, 1, 2, 3]);
        assert_eq!(steps.len(), PendingAuthorization::STEPS);
    }

    #[test]
    fn records_from_before_all_this_still_load() {
        let mut u = User::new(TenantId::generate(), "alice".into(), 0);
        u.attempts.failed_logins = 2;
        let mut json = serde_json::to_value(&u).unwrap();
        let fields = json.as_object_mut().unwrap();
        for new in [
            "held_back",
            "told_of_password",
            "wrong_codes",
            "code_lockouts",
        ] {
            assert!(fields.remove(new).is_some(), "{new}");
        }
        let known = fields["known_attempts"].as_object_mut().unwrap();
        for new in ["wrong_codes", "code_lockouts"] {
            assert!(known.remove(new).is_some(), "{new}");
        }
        assert_eq!(serde_json::from_value::<User>(json).unwrap(), u);
    }

    #[test]
    fn counters_from_before_known_browsers_still_load() {
        let mut u = User::new(TenantId::generate(), "alice".into(), 0);
        u.attempts.failed_logins = 4;
        u.attempts.locked_until = Some(9);
        let mut json = serde_json::to_value(&u).unwrap();
        // Where they have always been.
        assert_eq!(
            (&json["failed_logins"], &json["locked_until"]),
            (&4.into(), &9.into())
        );
        json.as_object_mut()
            .unwrap()
            .remove("known_attempts")
            .unwrap();
        assert_eq!(serde_json::from_value::<User>(json).unwrap(), u);
    }

    #[test]
    fn records_from_before_passkeys_still_load() {
        let old = r#"{"totp":null,"pending_totp":null,"recovery_hashes":[]}"#;
        assert_eq!(
            serde_json::from_str::<MfaState>(old).unwrap(),
            MfaState::default()
        );
    }

    #[test]
    fn abandoned_reservations_expire() {
        let policy = LockoutPolicy {
            max_failures: 2,
            lock_secs: 100,
        };
        let mut u = User::new(TenantId::generate(), "alice".into(), 0);
        assert!(u.reserve_attempt(NEW, 10, &policy));
        assert!(u.reserve_attempt(NEW, 10, &policy));
        assert!(!u.reserve_attempt(NEW, 10 + PENDING_ATTEMPT_TTL, &policy));
        // A crashed request must not shrink the budget forever.
        assert!(u.reserve_attempt(NEW, 11 + PENDING_ATTEMPT_TTL, &policy));
        assert!(!u.is_locked(NEW, 11 + PENDING_ATTEMPT_TTL));
    }

    #[test]
    fn devices_are_remembered_up_to_a_limit() {
        let mut u = User::new(TenantId::generate(), "a".into(), 0);
        assert_eq!(u.remember_device("a", 100), (false, true));
        assert_eq!(u.remember_device("a", 200), (true, false), "no write");
        assert_eq!(u.remember_device("a", 100 + 86_400), (true, true));
        for i in 0..MAX_KNOWN_DEVICES as u64 {
            u.remember_device(&format!("d{i}"), 200_000 + i);
        }
        assert_eq!(u.known_devices.len(), MAX_KNOWN_DEVICES);
        assert!(!u.remember_device("a", 300_000).0, "oldest was dropped");
        assert!(u.remember_device("d9", 300_000).0);
        // Networks are counted on their own.
        for i in 0..100 {
            assert_eq!(u.remember_network(&format!("n{i}"), i), (false, true));
        }
        assert_eq!(u.known_networks.len(), MAX_KNOWN_DEVICES);
        assert_eq!(u.known_devices.len(), MAX_KNOWN_DEVICES);
    }

    #[test]
    fn keys_of_browsers_are_kept_up_to_a_limit() {
        let mut u = User::new(TenantId::generate(), "a".into(), 0);
        let key = |n: u64, since| KnownDevice {
            fingerprint: format!("key {n}"),
            last_seen: 1000 - since,
            since,
            signature: String::new(),
        };
        let last = MAX_KNOWN_DEVICES as u64;
        for n in (0..=last).rev() {
            u.remember_key(key(n, 100 - n));
        }
        // The one that was confirmed first has gone, not the last one in the list.
        assert_eq!(u.confirmed_keys.len(), MAX_KNOWN_DEVICES);
        assert!(!u.confirmed_keys.contains(&key(last, 100 - last)));
        u.remember_key(key(0, 500));
        assert_eq!(u.confirmed_keys.len(), MAX_KNOWN_DEVICES);
        assert_eq!(u.confirmed_keys.last(), Some(&key(0, 500)));
    }

    #[test]
    fn the_previous_password_cannot_be_pushed_out() {
        let mut u = User::new(TenantId::generate(), "a".into(), 0);
        u.change_password("owner".into(), 100, true);
        assert!(u.previous_password.is_none(), "there was none before");
        u.change_password("intruder 1".into(), 200, true);
        u.change_password("intruder 2".into(), 300, true);
        let p = u.previous_password.clone().unwrap();
        assert_eq!(p.hash, "owner");
        assert_eq!(u.password_hash.as_deref(), Some("intruder 2"));
        // Time's up.
        u.change_password("later".into(), p.until, true);
        assert_eq!(u.previous_password.unwrap().hash, "intruder 2");
        let mut u = User::new(TenantId::generate(), "a".into(), 0);
        u.change_password("a".into(), 1, false);
        u.change_password("b".into(), 2, false);
        assert!(u.previous_password.is_none());
    }
}
