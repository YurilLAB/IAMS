//! Signed records, and what may be changed in them by whom.
//!
//! A signature covers everything about an account that decides who somebody is
//! and what they may do. Counters, last-used times and the like are left out:
//! they change with every sign-in, and lying about them gets nobody in.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use iams_core::model::{
    Card, ClientKind, EndedSession, MfaState, OAuthClient, PREVIOUS_PASSWORD_SECS, Passkey,
    PreviousPassword, Role, User, UserStatus,
};
use iams_core::{Contents, Permission, RoleId, TenantId, UserId};
use iams_crypto::{SigningKey, VerifyingKey, b64, hash};
use serde::Serialize;

/// Signed along with the record, so that it can't pass for anything else.
const PURPOSE: &str = "iams/record/v1";
/// What the audit log calls a record that is new, and nothing else has happened to.
pub(super) const CREATED: &str = "created";
/// It was in the store or in the settings before anybody could reach the server.
pub(super) const FOUND: &str = "signed as it was found";
/// An older version of an account was brought up to date.
pub(super) const TAKEN_BEFORE: &str = "taken away before";
/// One of the recovery codes was used.
pub(super) const CODE_USED: &str = "recovery code used";
/// Operators have approved the role with the ID that follows, which the account had before.
pub(super) const ROLE_APPROVED: &str = "role approved: ";
/// The clock may be set between question and answer.
pub(super) const LEEWAY: u64 = 60;

mod private {
    pub trait Sealed {}
}

/// Something with a signature.
pub trait Record: private::Sealed {
    /// The signature and its serial number.
    fn card(&self) -> &Card;
    #[doc(hidden)]
    fn card_mut(&mut self) -> &mut Card;
    /// What is signed under this serial number. Adding a field that is left
    /// out while it has no value keeps existing signatures good.
    #[doc(hidden)]
    fn message(&self, serial: u64) -> Vec<u8>;
    /// The organisation it belongs to.
    fn tenant(&self) -> TenantId;
    /// For the log.
    fn describe(&self) -> (&'static str, String);
    /// What people call it.
    fn called(&self) -> &str;
}

fn message(kind: &str, serial: u64, facts: &impl Serialize) -> Vec<u8> {
    serde_json::to_vec(&(PURPOSE, kind, serial, facts)).expect("records serialize")
}

#[derive(Serialize)]
struct UserFacts<'a> {
    id: UserId,
    tenant_id: TenantId,
    username: &'a str,
    email: &'a Option<String>,
    display_name: &'a Option<String>,
    password_hash: &'a Option<String>,
    previous_password: &'a Option<PreviousPassword>,
    status: UserStatus,
    roles: &'a BTreeSet<RoleId>,
    /// Sealed seed, and when it was added.
    totp: Option<(&'a str, u64)>,
    recovery_hashes: &'a [String],
    passkeys: Vec<PasskeyFacts<'a>>,
    tokens_valid_after: u64,
    alert_links_after: u64,
    created_at: u64,
    // Added later, hence left out as long as they say nothing.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    for_emergencies: bool,
    #[serde(skip_serializing_if = "is_zero")]
    enabled_at: u64,
    #[serde(skip_serializing_if = "is_zero")]
    browsers_since: u64,
    #[serde(skip_serializing_if = "is_zero")]
    totp_counts_from: u64,
    #[serde(skip_serializing_if = "is_zero")]
    codes_count_from: u64,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    role_ends: &'a BTreeMap<RoleId, u64>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    appointments: &'a BTreeMap<RoleId, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    provisioned: Option<ProvisionedFacts<'a>>,
    #[serde(skip_serializing_if = "<[EndedSession]>::is_empty")]
    ended_sessions: &'a [EndedSession],
    #[serde(skip_serializing_if = "is_zero")]
    let_in_until: u64,
}

#[derive(Serialize)]
struct ProvisionedFacts<'a> {
    source: &'a str,
    external_id: Option<&'a str>,
    has_left: bool,
    switched_off: bool,
    removed: bool,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

#[derive(Serialize)]
struct PasskeyFacts<'a> {
    credential_id: &'a str,
    public_key: &'a str,
    name: &'a str,
    synced: bool,
    created_at: u64,
    #[serde(skip_serializing_if = "is_zero")]
    counts_from: u64,
}

fn passkeys(mfa: &MfaState) -> impl Iterator<Item = PasskeyFacts<'_>> {
    mfa.passkeys.iter().map(|p| PasskeyFacts {
        credential_id: &p.credential_id,
        public_key: &p.public_key,
        name: &p.name,
        synced: p.synced,
        created_at: p.created_at,
        counts_from: p.counts_from,
    })
}

impl private::Sealed for User {}
impl Record for User {
    fn card(&self) -> &Card {
        &self.card
    }

    fn card_mut(&mut self) -> &mut Card {
        &mut self.card
    }

    fn message(&self, serial: u64) -> Vec<u8> {
        let totp = self.mfa.totp.as_ref();
        let facts = UserFacts {
            id: self.id,
            tenant_id: self.tenant_id,
            username: &self.username,
            email: &self.email,
            display_name: &self.display_name,
            password_hash: &self.password_hash,
            previous_password: &self.previous_password,
            status: self.status,
            roles: &self.roles,
            totp: totp.map(|t| (t.sealed_secret.as_str(), t.enrolled_at)),
            recovery_hashes: &self.mfa.recovery_hashes,
            passkeys: passkeys(&self.mfa).collect(),
            tokens_valid_after: self.tokens_valid_after,
            alert_links_after: self.alert_links_after,
            created_at: self.created_at,
            for_emergencies: self.for_emergencies,
            enabled_at: self.enabled_at,
            browsers_since: self.browsers_since,
            totp_counts_from: totp.map_or(0, |t| t.counts_from),
            codes_count_from: self.mfa.codes_count_from,
            role_ends: &self.role_ends,
            appointments: &self.appointments,
            provisioned: self.provisioned.as_ref().map(|p| ProvisionedFacts {
                source: &p.source,
                external_id: p.external_id.as_deref(),
                has_left: p.has_left,
                switched_off: p.switched_off,
                removed: p.removed,
            }),
            ended_sessions: &self.ended_sessions,
            let_in_until: self.let_in_until,
        };
        message("user", serial, &facts)
    }

    fn tenant(&self) -> TenantId {
        self.tenant_id
    }

    fn describe(&self) -> (&'static str, String) {
        ("account", self.id.to_string())
    }

    fn called(&self) -> &str {
        &self.username
    }
}

#[derive(Serialize)]
struct RoleFacts<'a> {
    id: RoleId,
    tenant_id: TenantId,
    name: &'a str,
    description: &'a Option<String>,
    permissions: &'a BTreeSet<Permission>,
    created_at: u64,
}

impl private::Sealed for Role {}
impl Record for Role {
    fn card(&self) -> &Card {
        &self.card
    }

    fn card_mut(&mut self) -> &mut Card {
        &mut self.card
    }

    fn message(&self, serial: u64) -> Vec<u8> {
        let facts = RoleFacts {
            id: self.id,
            tenant_id: self.tenant_id,
            name: &self.name,
            description: &self.description,
            permissions: &self.permissions,
            created_at: self.created_at,
        };
        message("role", serial, &facts)
    }

    fn tenant(&self) -> TenantId {
        self.tenant_id
    }

    fn describe(&self) -> (&'static str, String) {
        ("role", self.id.to_string())
    }

    fn called(&self) -> &str {
        &self.name
    }
}

#[derive(Serialize)]
struct ClientFacts<'a> {
    client_id: &'a str,
    tenant_id: TenantId,
    name: &'a str,
    kind: &'a ClientKind,
    redirect_uris: &'a [String],
    allowed_scopes: &'a BTreeSet<String>,
    created_at: u64,
    // Applications from before it existed keep their signature.
    #[serde(skip_serializing_if = "Option::is_none")]
    backchannel_logout_uri: Option<&'a str>,
    // Likewise.
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    networks: &'a [String],
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    post_logout_redirect_uris: &'a [String],
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    own_sign_in: bool,
}

impl private::Sealed for OAuthClient {}
impl Record for OAuthClient {
    fn card(&self) -> &Card {
        &self.card
    }

    fn card_mut(&mut self) -> &mut Card {
        &mut self.card
    }

    fn message(&self, serial: u64) -> Vec<u8> {
        let facts = ClientFacts {
            client_id: &self.client_id,
            tenant_id: self.tenant_id,
            name: &self.name,
            kind: &self.kind,
            redirect_uris: &self.redirect_uris,
            allowed_scopes: &self.allowed_scopes,
            created_at: self.created_at,
            backchannel_logout_uri: self.backchannel_logout_uri.as_deref(),
            networks: &self.networks,
            post_logout_redirect_uris: &self.post_logout_redirect_uris,
            own_sign_in: self.own_sign_in,
        };
        message("client", serial, &facts)
    }

    fn tenant(&self) -> TenantId {
        self.tenant_id
    }

    fn describe(&self) -> (&'static str, String) {
        ("application", self.client_id.clone())
    }

    fn called(&self) -> &str {
        &self.name
    }
}

/// Whether `record` is exactly what the authority signed.
pub fn is_genuine(key: &VerifyingKey, record: &impl Record) -> bool {
    let card = record.card();
    // An empty signature is what records from before had.
    !card.signature.is_empty()
        && b64::decode(&card.signature)
            .is_some_and(|sig| key.verify(&record.message(card.serial), &sig))
}

/// Take as long as [`is_genuine`] does for an account, where there is none. The time
/// that an answer takes would say so otherwise.
pub(super) fn check_nobody(key: &VerifyingKey) {
    let mut nobody = User::new(TenantId::generate(), "nobody".into(), 0);
    // Wrong, but nobody can see that without doing all the work.
    nobody.card.signature = b64::encode([1; 64]);
    std::hint::black_box(is_genuine(key, &nobody));
}

/// The same without what the authority has not signed.
pub fn genuine_in(key: &VerifyingKey, mut contents: Contents) -> Contents {
    contents.users.retain(|u| is_genuine(key, u));
    contents.roles.retain(|r| is_genuine(key, r));
    contents.clients.retain(|c| is_genuine(key, c));
    contents
}

/// Sign `record`, as newer than the version it was made from and everything
/// signed before `now`.
pub(super) fn sign(key: &SigningKey, record: &mut impl Record, now: u64) {
    let serial = now.max(record.card().serial.saturating_add(1));
    sign_as(key, record, serial);
}

/// Sign `record` under this serial number.
pub(super) fn sign_as(key: &SigningKey, record: &mut impl Record, serial: u64) {
    let signature = b64::encode(key.sign(&record.message(serial)));
    *record.card_mut() = Card {
        serial,
        signature,
        mark: None,
    };
}

/// Which version of a record this is. The serial number alone doesn't say that: whoever
/// has the master key can sign something else under the same one.
pub(super) fn fingerprint(card: &Card) -> String {
    hash::fingerprint(&card.signature)
}

/// One thing that is different about an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Change {
    Password,
    PreviousPassword,
    PreviousPasswordExpired,
    /// What people read, not the user name.
    Name,
    Email,
    /// What another system has to do with it, and says about it.
    Provisioned,
    Disabled,
    /// Switched off because nobody uses it.
    Unused,
    Enabled,
    ForEmergencies,
    NotForEmergencies,
    RoleGiven(RoleId),
    /// Until this Unix time.
    RoleLent(RoleId, u64),
    RoleTaken(RoleId),
    TotpAdded,
    TotpRemoved,
    PasskeyAdded,
    PasskeyRemoved,
    RecoveryCodesReplaced,
    RecoveryCodesCleared,
    /// Access tokens from before don't work any more.
    SignedOut,
    /// Somebody has signed out in one browser.
    SessionEnded,
    /// Links in earlier alerts don't work any more.
    LinksCut,
    /// Most of the browsers that the account knew are strangers again.
    BrowsersForgotten,
    /// Somebody at the machine has let the owner in again.
    LetIn,
}

impl Change {
    pub(super) const ROLE_GIVEN: &str = "role given: ";
    pub(super) const ROLE_LENT: &str = "role given until ";
    pub(super) const ROLE_TAKEN: &str = "role taken: ";

    /// Whether this closes a door. An older version of the account would open
    /// it again.
    pub(super) fn takes_away(&self) -> bool {
        matches!(
            self,
            Self::Password
                | Self::Disabled
                | Self::Provisioned
                | Self::NotForEmergencies
                | Self::RoleTaken(_)
                | Self::TotpRemoved
                | Self::PasskeyRemoved
                | Self::RecoveryCodesCleared
                | Self::SignedOut
                | Self::SessionEnded
                | Self::LinksCut
                | Self::BrowsersForgotten
        )
    }

    /// All that there are.
    #[cfg(test)]
    pub(super) fn one_of_each(role: RoleId) -> Vec<Self> {
        let next = |change: Option<&Self>| {
            Some(match change {
                None => Self::Password,
                Some(Self::Password) => Self::PreviousPassword,
                Some(Self::PreviousPassword) => Self::PreviousPasswordExpired,
                Some(Self::PreviousPasswordExpired) => Self::Name,
                Some(Self::Name) => Self::Email,
                Some(Self::Email) => Self::Provisioned,
                Some(Self::Provisioned) => Self::Disabled,
                Some(Self::Disabled) => Self::Unused,
                Some(Self::Unused) => Self::Enabled,
                Some(Self::Enabled) => Self::ForEmergencies,
                Some(Self::ForEmergencies) => Self::NotForEmergencies,
                Some(Self::NotForEmergencies) => Self::RoleGiven(role),
                Some(Self::RoleGiven(_)) => Self::RoleLent(role, 1),
                Some(Self::RoleLent(..)) => Self::RoleTaken(role),
                Some(Self::RoleTaken(_)) => Self::TotpAdded,
                Some(Self::TotpAdded) => Self::TotpRemoved,
                Some(Self::TotpRemoved) => Self::PasskeyAdded,
                Some(Self::PasskeyAdded) => Self::PasskeyRemoved,
                Some(Self::PasskeyRemoved) => Self::RecoveryCodesReplaced,
                Some(Self::RecoveryCodesReplaced) => Self::RecoveryCodesCleared,
                Some(Self::RecoveryCodesCleared) => Self::SignedOut,
                Some(Self::SignedOut) => Self::SessionEnded,
                Some(Self::SessionEnded) => Self::LinksCut,
                Some(Self::LinksCut) => Self::BrowsersForgotten,
                Some(Self::BrowsersForgotten) => Self::LetIn,
                Some(Self::LetIn) => return None,
            })
        };
        let mut all = Vec::new();
        while let Some(change) = next(all.last()) {
            all.push(change);
        }
        all
    }

    /// Whether somebody can sign in with it from now on.
    pub(super) fn lets_in(&self) -> bool {
        matches!(
            self,
            Self::TotpAdded | Self::PasskeyAdded | Self::RecoveryCodesReplaced
        )
    }

    /// Whether an administrator can be made to do this for somebody else, who
    /// then goes on from there. See [`Opening`](iams_core::model::Opening).
    pub(super) fn opens_a_door(&self) -> bool {
        matches!(
            self,
            Self::TotpRemoved
                | Self::PasskeyRemoved
                | Self::RecoveryCodesCleared
                | Self::Email
                | Self::RoleGiven(_)
                | Self::RoleLent(..)
                | Self::Enabled
        )
    }
}

impl fmt::Display for Change {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Password => "password",
            Self::PreviousPassword => "previous password",
            Self::PreviousPasswordExpired => "previous password expired",
            Self::Name => "name",
            Self::Email => "e-mail address",
            Self::Provisioned => "what another system says",
            Self::Disabled => "disabled",
            Self::Unused => "switched off because nobody uses it",
            Self::Enabled => "enabled",
            Self::ForEmergencies => "kept for emergencies",
            Self::NotForEmergencies => "no longer kept for emergencies",
            Self::RoleGiven(id) => return write!(f, "{}{id}", Self::ROLE_GIVEN),
            Self::RoleLent(id, end) => return write!(f, "{}{end}: {id}", Self::ROLE_LENT),
            Self::RoleTaken(id) => return write!(f, "{}{id}", Self::ROLE_TAKEN),
            Self::TotpAdded => "authenticator app added",
            Self::TotpRemoved => "authenticator app removed",
            Self::PasskeyAdded => "passkey added",
            Self::PasskeyRemoved => "passkey removed",
            Self::RecoveryCodesReplaced => "recovery codes replaced",
            Self::RecoveryCodesCleared => "recovery codes cleared",
            Self::SignedOut => "signed out",
            Self::SessionEnded => "signed out in one browser",
            Self::LinksCut => "alert links cut",
            Self::BrowsersForgotten => "known browsers forgotten",
            Self::LetIn => "let in again",
        })
    }
}

/// Since when there are ways to sign in, and from when on they count, is not for the
/// server to say. Those that are new in `after` have been added `now`, and count from
/// `new` on. Otherwise somebody could pass theirs off as an old one, which the owner
/// can't throw out with the link from an alert.
pub(super) fn set_times(before: &User, after: &mut User, now: u64, new: u64) {
    let (had, has) = (&before.mfa, &mut after.mfa);
    if let Some(app) = &mut has.totp {
        let old = had.totp.as_ref();
        let old = old.filter(|t| t.sealed_secret == app.sealed_secret);
        let times = old.map(|t| (t.enrolled_at, t.counts_from));
        (app.enrolled_at, app.counts_from) = times.unwrap_or((now, new));
    }
    for passkey in &mut has.passkeys {
        let mut old = had.passkeys.iter();
        let same = |p: &&Passkey| {
            (&p.credential_id, &p.public_key) == (&passkey.credential_id, &passkey.public_key)
        };
        let times = old.find(same).map(|p| (p.created_at, p.counts_from));
        (passkey.created_at, passkey.counts_from) = times.unwrap_or((now, new));
    }
    has.codes_count_from = if has.recovery_hashes == had.recovery_hashes {
        had.codes_count_from
    } else if has.recovery_hashes.is_empty() {
        0
    } else {
        new
    };
}

/// What is different between two versions of an account. `Err` for things that
/// nobody can change.
pub(super) fn changes(
    before: &User,
    after: &User,
    now: u64,
) -> Result<BTreeSet<Change>, &'static str> {
    let fixed = |u: &User| (u.id, u.tenant_id, u.username.clone(), u.created_at);
    if fixed(before) != fixed(after) {
        return Err("change what cannot change");
    }
    let mut found = BTreeSet::new();
    let mut note = |different: bool, change: Change| {
        if different {
            found.insert(change);
        }
    };

    note(
        before.password_hash != after.password_hash,
        Change::Password,
    );
    if before.previous_password != after.previous_password {
        match (&before.previous_password, &after.previous_password) {
            (Some(p), None) if now >= p.until => note(true, Change::PreviousPasswordExpired),
            (_, None) => note(true, Change::PreviousPassword),
            (_, Some(p))
                if before.password_hash.as_ref() == Some(&p.hash)
                    && p.until <= now + PREVIOUS_PASSWORD_SECS + LEEWAY =>
            {
                note(true, Change::PreviousPassword);
            }
            _ => return Err("make up a previous password"),
        }
    }
    note(before.display_name != after.display_name, Change::Name);
    note(before.email != after.email, Change::Email);
    note(before.provisioned != after.provisioned, Change::Provisioned);
    if before.status != after.status {
        note(after.status == UserStatus::Active, Change::Enabled);
        note(after.status == UserStatus::Disabled, Change::Disabled);
        note(after.status == UserStatus::Unused, Change::Unused);
        if after.status == UserStatus::Unused && !before.is_active() {
            return Err("switch off an account that is off");
        }
    }
    if before.enabled_at != after.enabled_at && !after.is_active() {
        return Err("make an account look enabled");
    }
    if before.for_emergencies != after.for_emergencies {
        note(after.for_emergencies, Change::ForEmergencies);
        note(!after.for_emergencies, Change::NotForEmergencies);
    }
    if after.role_ends.keys().any(|r| !after.roles.contains(r)) {
        return Err("end a role that nobody has");
    }
    for role in before.roles.union(&after.roles).copied() {
        let end = |u: &User| {
            let has = u.roles.contains(&role);
            has.then(|| u.role_ends.get(&role).copied())
        };
        let (had, has) = (end(before), end(after));
        if had == has {
            continue;
        }
        if had.is_some() && has.is_some() && before.has_role(role, now) {
            // Going by an older version, it would still be the other way.
            return Err("change when a role ends");
        }
        note(has == Some(None), Change::RoleGiven(role));
        if let Some(Some(end)) = has {
            note(true, Change::RoleLent(role, end));
        }
        note(has.is_none(), Change::RoleTaken(role));
    }

    let totp = |u: &User| {
        let t = u.mfa.totp.as_ref();
        t.map(|t| (t.sealed_secret.clone(), t.enrolled_at))
    };
    if totp(before) != totp(after) {
        note(before.mfa.totp.is_some(), Change::TotpRemoved);
        note(after.mfa.totp.is_some(), Change::TotpAdded);
    }
    let keys = |u: &User| -> BTreeSet<String> {
        let whole = |p| serde_json::to_string(&p).expect("facts serialize");
        passkeys(&u.mfa).map(whole).collect()
    };
    let (had, has) = (keys(before), keys(after));
    if has.len() != after.mfa.passkeys.len() {
        return Err("add a passkey twice");
    }
    note(!has.is_subset(&had), Change::PasskeyAdded);
    note(!had.is_subset(&has), Change::PasskeyRemoved);
    let (had, has) = (&before.mfa.recovery_hashes, &after.mfa.recovery_hashes);
    if had != has {
        note(has.is_empty(), Change::RecoveryCodesCleared);
        note(!has.is_empty(), Change::RecoveryCodesReplaced);
    }

    // These only ever move forward, and not beyond the present: an account
    // that was signed out for good would be of no use to its owner either.
    for (was, is, change) in [
        (
            before.tokens_valid_after,
            after.tokens_valid_after,
            Change::SignedOut,
        ),
        (before.enabled_at, after.enabled_at, Change::Enabled),
        (
            before.alert_links_after,
            after.alert_links_after,
            Change::LinksCut,
        ),
    ] {
        if is < was || (is > was && is > now + LEEWAY) {
            return Err("turn back the clock");
        }
        note(is > was, change);
    }
    // What has ended stays that way for as long as it matters.
    let is_revived = |s: &EndedSession| {
        !after.ended_sessions.contains(s) && s.until > now && after.accepts_token_issued_at(s.at)
    };
    if before.ended_sessions.iter().any(is_revived) {
        return Err("bring back a session");
    }
    let new = |s: &EndedSession| !before.ended_sessions.contains(s);
    note(after.ended_sessions.iter().any(new), Change::SessionEnded);
    // No time, and what number exactly is not for the server to say.
    if after.browsers_since < before.browsers_since {
        return Err("bring back a browser");
    }
    note(
        after.browsers_since > before.browsers_since,
        Change::BrowsersForgotten,
    );
    note(before.let_in_until != after.let_in_until, Change::LetIn);
    Ok(found)
}

/// Whether this is an account that somebody has only just created: nobody can
/// have given it any rights, or another way to sign in than a password.
pub(super) fn is_blank(user: &User) -> bool {
    let User {
        status,
        roles,
        role_ends,
        appointments,
        mfa,
        tokens_valid_after,
        previous_password,
        alert_links_after,
        browsers_since,
        enabled_at,
        provisioned,
        ended_sessions,
        let_in_until,
        ..
    } = user;
    *status == UserStatus::Active
        && roles.is_empty()
        && role_ends.is_empty()
        && appointments.is_empty()
        && *mfa == MfaState::default()
        && *tokens_valid_after == 0
        && previous_password.is_none()
        && *alert_links_after == 0
        && *browsers_since == 0
        && *enabled_at == 0
        && provisioned.is_none()
        && ended_sessions.is_empty()
        && *let_in_until == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use iams_core::model::{LastUse, Provisioned, TotpEnrollment};
    use iams_crypto::Algorithm;

    const NOW: u64 = 1_800_000_000;

    fn user() -> User {
        let mut u = User::new(TenantId::generate(), "alice".into(), NOW - 1000);
        u.email = Some("alice@acme.example".into());
        u.password_hash = Some("current".into());
        u.mfa.recovery_hashes = vec!["a".into(), "b".into()];
        u.mfa.totp = Some(TotpEnrollment {
            sealed_secret: "seed".into(),
            last_used_step: None,
            enrolled_at: NOW - 900,
            counts_from: 0,
        });
        u.mfa.passkeys.push(passkey("one"));
        u.roles.insert(RoleId::generate());
        u
    }

    fn passkey(id: &str) -> Passkey {
        Passkey {
            credential_id: id.into(),
            public_key: "key".into(),
            name: "Phone".into(),
            sign_count: 0,
            synced: true,
            transports: Vec::new(),
            created_at: NOW - 900,
            last_used_at: None,
            counts_from: 0,
        }
    }

    #[test]
    fn only_the_authority_says_since_when_there_is_a_way_to_sign_in() {
        let before = user();
        let long_ago = NOW - 5000;
        let pretend = |u: &mut User| {
            let app = u.mfa.totp.as_mut().unwrap();
            (app.enrolled_at, app.counts_from) = (long_ago, 1);
            for p in &mut u.mfa.passkeys {
                (p.created_at, p.counts_from) = (long_ago, 1);
            }
        };
        let times = |u: &User| {
            let app = u.mfa.totp.as_ref().unwrap();
            let app = (app.enrolled_at, app.counts_from);
            let passkeys = u.mfa.passkeys.iter();
            let passkeys = passkeys.map(|p| (p.created_at, p.counts_from));
            (app, passkeys.collect::<Vec<_>>())
        };

        // What was there stays as it was.
        let mut after = before.clone();
        after.mfa.passkeys.push(passkey("two"));
        pretend(&mut after);
        set_times(&before, &mut after, NOW, NOW + 9);
        let (old, new) = ((NOW - 900, 0), (NOW, NOW + 9));
        assert_eq!(times(&after), (old, vec![old, new]));

        // Another app, and another key by an old name.
        let mut after = before.clone();
        after.mfa.totp.as_mut().unwrap().sealed_secret = "other seed".into();
        after.mfa.passkeys[0].public_key = "other key".into();
        pretend(&mut after);
        set_times(&before, &mut after, NOW, NOW + 9);
        assert_eq!(times(&after), (new, vec![new]));
    }

    /// Everything there is to change about an account, and what it counts as.
    /// `None`: nothing that matters.
    #[allow(clippy::type_complexity)]
    fn all_fields() -> Vec<(&'static str, fn(&mut User), Option<Change>)> {
        vec![
            ("email", |u| u.email = None, Some(Change::Email)),
            (
                "display_name",
                |u| u.display_name = Some("Alice".into()),
                Some(Change::Name),
            ),
            (
                "provisioned",
                |u| u.provisioned = Some(Provisioned::by("hr", None)),
                Some(Change::Provisioned),
            ),
            (
                "password_hash",
                |u| u.password_hash = Some("new".into()),
                Some(Change::Password),
            ),
            (
                "previous_password",
                |u| {
                    u.previous_password = Some(PreviousPassword {
                        hash: "current".into(),
                        until: NOW + 100,
                    });
                },
                Some(Change::PreviousPassword),
            ),
            (
                "status",
                |u| u.status = UserStatus::Disabled,
                Some(Change::Disabled),
            ),
            (
                "unused",
                |u| u.status = UserStatus::Unused,
                Some(Change::Unused),
            ),
            ("enabled_at", |u| u.enabled_at = NOW, Some(Change::Enabled)),
            ("let_in_until", |u| u.let_in_until = 1, Some(Change::LetIn)),
            (
                "for_emergencies",
                |u| u.for_emergencies = true,
                Some(Change::ForEmergencies),
            ),
            (
                "last_use",
                |u| {
                    u.last_use = Some(LastUse {
                        at: NOW,
                        signature: String::new(),
                    });
                },
                None,
            ),
            ("warned_of", |u| u.warned_of = NOW, None),
            ("totp", |u| u.mfa.totp = None, Some(Change::TotpRemoved)),
            (
                "recovery",
                |u| u.mfa.recovery_hashes = vec!["x".into()],
                Some(Change::RecoveryCodesReplaced),
            ),
            (
                "recovery cleared",
                |u| u.mfa.recovery_hashes.clear(),
                Some(Change::RecoveryCodesCleared),
            ),
            (
                "passkey",
                |u| u.mfa.passkeys.push(passkey("two")),
                Some(Change::PasskeyAdded),
            ),
            (
                "passkey removed",
                |u| u.mfa.passkeys.clear(),
                Some(Change::PasskeyRemoved),
            ),
            (
                "tokens_valid_after",
                |u| u.tokens_valid_after = NOW,
                Some(Change::SignedOut),
            ),
            (
                "alert_links_after",
                |u| u.alert_links_after = NOW,
                Some(Change::LinksCut),
            ),
            (
                "browsers_since",
                |u| u.forget_places_but(None),
                Some(Change::BrowsersForgotten),
            ),
            (
                "ended_sessions",
                |u| u.end_session("one", NOW + 100, NOW),
                Some(Change::SessionEnded),
            ),
            ("failed_logins", |u| u.attempts.failed_logins = 3, None),
            (
                "pending_attempts",
                |u| u.attempts.pending_attempts = 1,
                None,
            ),
            (
                "pending_since",
                |u| u.attempts.pending_since = Some(NOW),
                None,
            ),
            (
                "locked_until",
                |u| u.attempts.locked_until = Some(NOW),
                None,
            ),
            (
                "known_devices",
                |u| {
                    u.remember_device("x", NOW);
                },
                None,
            ),
            (
                "confirmed_keys",
                |u| u.confirmed_keys = std::mem::take(&mut u.clone().known_devices),
                None,
            ),
            ("held_back", |u| u.held_back = Some(NOW), None),
            ("told_of_password", |u| u.told_of_password = NOW, None),
            ("wrong_codes", |u| u.attempts.wrong_codes = 1, None),
            (
                "known_networks",
                |u| {
                    u.remember_network("x", NOW);
                },
                None,
            ),
            ("link_proofs", |u| u.link_proofs.count = 2, None),
            ("updated_at", |u| u.updated_at = NOW, None),
            ("version", |u| u.version = 9, None),
            (
                "pending_totp",
                |u| u.mfa.pending_totp = Some("s".into()),
                None,
            ),
            (
                "passkey_requested",
                |u| u.mfa.passkey_requested = true,
                None,
            ),
            (
                "passkey_offer_after",
                |u| u.mfa.passkey_offer_after = NOW,
                None,
            ),
            (
                "last_used_step",
                |u| u.mfa.totp.as_mut().unwrap().last_used_step = Some(7),
                None,
            ),
            ("sign_count", |u| u.mfa.passkeys[0].sign_count = 7, None),
            (
                "last_used_at",
                |u| u.mfa.passkeys[0].last_used_at = Some(NOW),
                None,
            ),
            (
                "transports",
                |u| u.mfa.passkeys[0].transports = vec!["usb".into()],
                None,
            ),
        ]
    }

    #[test]
    fn a_signature_covers_what_matters_and_nothing_else() {
        let key = SigningKey::generate(Algorithm::EdDSA);
        let public = key.verifying_key();
        let mut signed = user();
        assert!(!is_genuine(public, &signed));
        sign(&key, &mut signed, NOW);
        assert!(is_genuine(public, &signed));
        for (field, change, counts) in all_fields() {
            let mut other = signed.clone();
            change(&mut other);
            assert_eq!(is_genuine(public, &other), counts.is_none(), "{field}");
            let found: Vec<_> = changes(&signed, &other, NOW).unwrap().into_iter().collect();
            assert_eq!(found, counts.into_iter().collect::<Vec<_>>(), "{field}");
        }
        // Every single property of a passkey or an app.
        let swaps: [fn(&mut User); 7] = [
            |u| u.mfa.passkeys[0].public_key = "mine".into(),
            |u| u.mfa.passkeys[0].credential_id = "mine".into(),
            |u| u.mfa.passkeys[0].name = "mine".into(),
            |u| u.mfa.passkeys[0].synced = false,
            |u| u.mfa.passkeys[0].created_at = 0,
            |u| u.mfa.totp.as_mut().unwrap().sealed_secret = "mine".into(),
            |u| u.mfa.totp.as_mut().unwrap().enrolled_at = 0,
        ];
        for swap in swaps {
            let mut other = signed.clone();
            swap(&mut other);
            assert!(!is_genuine(public, &other));
            // Counts as one gone and another one added.
            assert_eq!(changes(&signed, &other, NOW).unwrap().len(), 2);
        }
        let mut older = signed.clone();
        older.card.serial -= 1;
        assert!(!is_genuine(public, &older), "the serial number is covered");
        let other_key = SigningKey::generate(Algorithm::EdDSA);
        assert!(!is_genuine(other_key.verifying_key(), &signed));
    }

    /// Everything that another system says decides something.
    #[test]
    fn what_another_system_says_is_covered_entirely() {
        let key = SigningKey::generate(Algorithm::EdDSA);
        let mut signed = user();
        signed.provisioned = Some(Provisioned::by("hr", None));
        sign(&key, &mut signed, NOW);
        let tries: [fn(&mut Provisioned); 5] = [
            |p| p.source = "other".into(),
            |p| p.external_id = Some("7".into()),
            |p| p.has_left = true,
            |p| p.switched_off = true,
            |p| p.removed = true,
        ];
        for attempt in tries {
            let mut other = signed.clone();
            attempt(other.provisioned.as_mut().unwrap());
            assert!(!is_genuine(key.verifying_key(), &other), "{other:?}");
            let found = changes(&signed, &other, NOW).unwrap();
            assert_eq!(found, BTreeSet::from([Change::Provisioned]));
        }
    }

    /// An administrator would be none any more if somebody could take it out of the store.
    #[test]
    fn what_operators_have_signed_is_covered() {
        let key = SigningKey::generate(Algorithm::EdDSA);
        let (mut signed, role) = (user(), RoleId::generate());
        signed.roles.insert(role);
        signed.appointments.insert(role, "x".into());
        sign(&key, &mut signed, NOW);
        let tries: [fn(&mut User); 3] = [
            |u| u.appointments.clear(),
            |u| *u.appointments.first_entry().unwrap().get_mut() = "y".into(),
            |u| {
                u.appointments.insert(RoleId::generate(), "x".into());
            },
        ];
        for attempt in tries {
            let mut other = signed.clone();
            attempt(&mut other);
            assert!(!is_genuine(key.verifying_key(), &other), "{other:?}");
        }
    }

    #[test]
    fn a_new_signature_is_newer() {
        let key = SigningKey::generate(Algorithm::EdDSA);
        let mut u = user();
        sign(&key, &mut u, NOW);
        assert_eq!(u.card.serial, NOW);
        // Even if the clock was set back.
        for (now, serial) in [(NOW, NOW + 1), (NOW - 50, NOW + 2), (NOW + 9, NOW + 9)] {
            sign(&key, &mut u, now);
            assert_eq!(u.card.serial, serial);
        }
    }

    #[test]
    fn some_things_cannot_be_changed_by_anybody() {
        let u = user();
        let tries: [fn(&mut User); 11] = [
            |u| u.id = UserId::generate(),
            |u| u.tenant_id = TenantId::generate(),
            |u| u.username = "bob".into(),
            |u| u.created_at = 0,
            |u| {
                u.previous_password = Some(PreviousPassword {
                    hash: "made up".into(),
                    until: NOW,
                });
            },
            |u| {
                u.previous_password = Some(PreviousPassword {
                    hash: "current".into(),
                    until: NOW * 2,
                });
            },
            |u| u.tokens_valid_after = NOW * 2,
            |u| u.alert_links_after = NOW * 2,
            |u| u.enabled_at = NOW * 2,
            |u| {
                // An account that has just been disabled wasn't enabled.
                u.status = UserStatus::Disabled;
                u.enabled_at = NOW;
            },
            |u| u.mfa.passkeys.push(passkey("one")),
        ];
        for attempt in tries {
            let mut other = u.clone();
            attempt(&mut other);
            assert!(changes(&u, &other, NOW).is_err(), "{other:?}");
        }
        // Back in time.
        let mut later = u.clone();
        later.tokens_valid_after = NOW;
        assert!(changes(&later, &u, NOW).is_err());
        let mut later = u.clone();
        later.enabled_at = NOW;
        assert!(changes(&later, &u, NOW).is_err());
        let mut later = u.clone();
        later.browsers_since = 7;
        assert!(changes(&later, &u, NOW).is_err());
        // What has ended, for as long as its cookie would be good.
        let mut later = u.clone();
        later.end_session("one", NOW + 100, NOW);
        let again = Err("bring back a session");
        assert_eq!(changes(&later, &u, NOW + 99), again);
        assert_eq!(changes(&later, &u, NOW + 100), Ok(BTreeSet::new()));
        let mut sooner = later.clone();
        sooner.ended_sessions[0].until = NOW + 1;
        assert_eq!(changes(&later, &sooner, NOW), again);
        let mut other = u.clone();
        other.end_session("two", NOW + 100, NOW);
        assert_eq!(changes(&later, &other, NOW), again);
        // Unless all of them have.
        let mut everywhere = u.clone();
        everywhere.tokens_valid_after = NOW + 1;
        let found = changes(&later, &everywhere, NOW + 1).unwrap();
        assert_eq!(found, BTreeSet::from([Change::SignedOut]));
        // Why an account is off matters: nobody may cover up the other reason.
        let mut disabled = u.clone();
        disabled.status = UserStatus::Disabled;
        let mut unused = u;
        unused.status = UserStatus::Unused;
        assert!(changes(&disabled, &unused, NOW).is_err());
        let found = changes(&unused, &disabled, NOW).unwrap();
        assert_eq!(found, BTreeSet::from([Change::Disabled]));
    }

    /// Accounts signed before these properties existed stay genuine.
    #[test]
    fn what_was_added_later_is_only_covered_once_it_is_used() {
        let words = [
            "for_emergencies",
            "enabled_at",
            "browsers_since",
            "provisioned",
            "ended_sessions",
            "let_in_until",
            "appointments",
        ];
        let mut u = user();
        let text = |u: &User| String::from_utf8(u.message(1)).unwrap();
        assert!(words.iter().all(|w| !text(&u).contains(w)), "{}", text(&u));
        u.for_emergencies = true;
        u.enabled_at = NOW;
        u.browsers_since = 1;
        u.provisioned = Some(Provisioned::by("hr", None));
        u.end_session("one", NOW + 100, NOW);
        u.let_in_until = NOW;
        u.appointments.insert(RoleId::generate(), "x".into());
        assert!(words.iter().all(|w| text(&u).contains(w)), "{}", text(&u));
    }

    #[test]
    fn roles_and_applications_are_covered_entirely() {
        let key = SigningKey::generate(Algorithm::EdDSA);
        let public = key.verifying_key();
        let mut role = Role {
            id: RoleId::generate(),
            tenant_id: TenantId::generate(),
            name: "viewer".into(),
            description: None,
            permissions: BTreeSet::from([Permission::parse("docs:read").unwrap()]),
            created_at: NOW,
            card: Card::default(),
        };
        sign(&key, &mut role, NOW);
        assert!(is_genuine(public, &role));
        let tries: [fn(&mut Role); 6] = [
            |r| r.id = RoleId::generate(),
            |r| r.tenant_id = TenantId::generate(),
            |r| r.name = "admin".into(),
            |r| r.description = Some("x".into()),
            |r| r.permissions = BTreeSet::from([Permission::parse("iams:*").unwrap()]),
            |r| r.created_at = 0,
        ];
        for attempt in tries {
            let mut other = role.clone();
            attempt(&mut other);
            assert!(!is_genuine(public, &other), "{other:?}");
        }

        let mut client = OAuthClient {
            client_id: "web".into(),
            tenant_id: TenantId::generate(),
            name: "Web".into(),
            kind: ClientKind::Public,
            redirect_uris: vec!["https://app.example/cb".into()],
            allowed_scopes: BTreeSet::from(["openid".into()]),
            backchannel_logout_uri: None,
            networks: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            own_sign_in: false,
            created_at: NOW,
            card: Card::default(),
        };
        sign(&key, &mut client, NOW);
        assert!(is_genuine(public, &client));
        let tries: [fn(&mut OAuthClient); 11] = [
            |c| c.client_id = "other".into(),
            |c| c.tenant_id = TenantId::generate(),
            |c| c.name = "Bank".into(),
            |c| {
                c.kind = ClientKind::Confidential {
                    secret_hash: "mine".into(),
                };
            },
            |c| c.redirect_uris.push("https://evil.example/cb".into()),
            |c| {
                c.allowed_scopes.insert("iams:admin".into());
            },
            |c| c.created_at = 0,
            |c| c.backchannel_logout_uri = Some("https://app.example/out".into()),
            |c| c.networks = vec!["203.0.113.0/24".into()],
            |c| c.post_logout_redirect_uris = vec!["https://evil.example/".into()],
            |c| c.own_sign_in = true,
        ];
        for attempt in tries {
            let mut other = client.clone();
            attempt(&mut other);
            assert!(!is_genuine(public, &other), "{other:?}");
        }
        // Applications from before that existed are still genuine.
        let facts = String::from_utf8(client.message(client.card.serial)).unwrap();
        assert!(!facts.contains("logout"), "{facts}");
        assert!(!facts.contains("networks"), "{facts}");
        assert!(!facts.contains("own_sign_in"), "{facts}");
        // Nobody can keep them from hearing of it.
        client.backchannel_logout_uri = Some("https://app.example/out".into());
        sign(&key, &mut client, NOW);
        assert!(is_genuine(public, &client));
        client.backchannel_logout_uri = None;
        assert!(!is_genuine(public, &client));
        // Nobody can take a stolen secret elsewhere by writing to the store.
        client.networks = vec!["10.0.0.0/8".into()];
        sign(&key, &mut client, NOW);
        assert!(is_genuine(public, &client));
        for networks in [vec![], vec!["10.0.0.0/8".into(), "192.0.2.0/24".into()]] {
            client.networks = networks;
            assert!(!is_genuine(public, &client));
        }
        // Nor open it with the sign-in for another one.
        client.own_sign_in = true;
        sign(&key, &mut client, NOW);
        client.own_sign_in = false;
        assert!(!is_genuine(public, &client));
    }

    #[test]
    fn a_role_ends_when_it_was_said_to() {
        let key = SigningKey::generate(Algorithm::EdDSA);
        let public = key.verifying_key();
        let mut before = user();
        let (old, new) = (*before.roles.first().unwrap(), RoleId::generate());
        let facts = String::from_utf8(before.message(1)).unwrap();
        assert!(
            !facts.contains("role_ends"),
            "earlier accounts stay genuine"
        );
        let found = |before: &User, change: &dyn Fn(&mut User)| {
            let mut after = before.clone();
            change(&mut after);
            let found = changes(before, &after, NOW);
            found.map(|all| all.into_iter().collect::<Vec<_>>())
        };
        let lend = |role, end| move |u: &mut User| u.give_role(role, Some(end));
        let lent = found(&before, &lend(new, NOW + 9)).unwrap();
        assert_eq!(lent, [Change::RoleLent(new, NOW + 9)]);
        assert!(lent[0].opens_a_door() && !lent[0].takes_away());
        assert_eq!(
            lent[0].to_string(),
            format!("role given until {}: {new}", NOW + 9)
        );

        // While somebody has a role, that is all there is to it: a version from
        // before would say something else, and be as genuine.
        let later = Err("change when a role ends");
        assert_eq!(found(&before, &lend(old, NOW + 9)), later);
        before.give_role(new, Some(NOW + 9));
        sign(&key, &mut before, NOW);
        for end in [NOW + 8, NOW + 10] {
            assert_eq!(found(&before, &lend(new, end)), later);
        }
        assert_eq!(found(&before, &|u| u.give_role(new, None)), later);
        let made_up = |u: &mut User| {
            u.role_ends.insert(RoleId::generate(), NOW);
        };
        assert_eq!(found(&before, &made_up), Err("end a role that nobody has"));
        assert_eq!(
            found(&before, &|u| {
                u.roles.remove(&new);
            }),
            Err("end a role that nobody has")
        );
        let taken = found(&before, &|u| {
            u.take_role(new);
        });
        assert_eq!(taken.unwrap(), [Change::RoleTaken(new)]);

        // Nobody can put it off by writing to the store.
        assert!(is_genuine(public, &before));
        for change in [
            (&|u: &mut User| u.give_role(new, None)) as &dyn Fn(&mut User),
            &lend(new, NOW + 10),
        ] {
            let mut other = before.clone();
            change(&mut other);
            assert!(!is_genuine(public, &other));
        }

        // Once it has ended, it can be given again.
        before.give_role(new, Some(NOW));
        assert_eq!(
            found(&before, &lend(new, NOW + 5)).unwrap(),
            [Change::RoleLent(new, NOW + 5)]
        );
        assert_eq!(
            found(&before, &|u| u.give_role(new, None)).unwrap(),
            [Change::RoleGiven(new)]
        );
    }

    #[test]
    fn a_blank_account_has_nothing() {
        let blank = User::new(TenantId::generate(), "new".into(), NOW);
        assert!(is_blank(&blank));
        for (field, change, counts) in all_fields() {
            if matches!(
                counts,
                None | Some(
                    Change::Email
                        | Change::Name
                        | Change::Password
                        | Change::ForEmergencies
                        | Change::TotpRemoved
                        | Change::PasskeyRemoved
                        | Change::RecoveryCodesCleared
                )
            ) {
                continue;
            }
            let mut other = blank.clone();
            change(&mut other);
            assert!(!is_blank(&other), "{field}");
        }
        assert!(!is_blank(&user()));
    }
}
