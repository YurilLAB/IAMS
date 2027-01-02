//! The authority itself. It runs in the key keeper, or in the server where
//! there is none.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};

use iams_audit::{AuditLog, Event, Outcome, Outline};
use iams_core::breached::{LookupHash, Near};
use iams_core::model::{
    Browser, Card, ChangeRequest, ClientKind, KnownDevice, OAuthClient, Opening, Role, User,
    UserStatus,
};
use iams_core::password::{PasswordHasher, Sealed};
use iams_core::permission::builtin;
use iams_core::policy::{PasswordPolicy, PasswordProblem};
use iams_core::store::RecordKind;
use iams_core::{Clock, Contents, Permission, RoleId, TenantId, UserId, rbac, validate};
use iams_crypto::client_key::{self, ClientKey};
use iams_crypto::dpop::{self, DpopError};
use iams_crypto::issued::Kind;
use iams_crypto::jwt::{self, JwtError, Validation};
use iams_crypto::{
    KeyError, KeyRing, SealKey, Shielded, SigningKey, VerifyingKey, b64, hash, random,
};
use iams_fault::{Mutex, RwLock};
use iams_mfa::{TotpConfig, recovery, totp};
use iams_webauthn::{Assertion, RelyingParty, StoredCredential};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::aftermath;
use super::alarms::{Alarm, Alarms, HoldRules, LONGEST_HOLD_SECS};
use super::appointed::Appointers;
use super::compared::{FINGERPRINT, NAME, UNMARKED};
use super::configured::Configured;
use super::decoy::{Decoys, Place};
use super::doubts::{Company, Shown as ShownVersion, Worth};
use super::ends::{self, KeptEnd};
use super::instances::{self, Exchanged, Instances, Reported, Told};
use super::keepers::{ForKeepers, HeardKeepers, InstancesThere, Keepers, Letter, News};
use super::losses::{Losses, StoreList};
use super::membership::Membership;
use super::newest::{Newest, SIGNED, on_top_of};
use super::noted::Noted;
use super::orders::{self, HEARD_WITHIN_SECS, HeardOrders, Orders};
use super::outside::ToCollector;
use super::policies::{Computer, Device, Missing, Policies, Policy, Visit};
use super::records::{self, Change, Record, check_nobody, is_genuine};
use super::repeated::Repeated;
use super::restart::{Journal, Line, Run};
use super::runs::{Began, Marked, Origin, Runs};
use super::said::Said;
use super::sources::{self, Shown as ShownToken, Source, Sources};
use super::typed::{FirstPassword, Typed, TypingKeys};
use super::unused::{self, Counting};
use super::{
    AsItIs, Ask, Authority, CONFIRM_FOR_SECS, CONSOLE, COPIED_KEYS, Caller, Checked, CodeUsed,
    Confirmed, DECOY, DECOY_BUT_RIGHT, Finished, FreshRefreshToken, InvitationClaims, Invited,
    Leak, LinkClaims, MailCode, NewPassword, NewSession, Once, PasskeyAccepted, PasskeyProof,
    Passwords, Possession, Proof, REPEATED, Refusal, Replacing, Reply, Requested, Sender, Shown,
    TOO_MANY, TokenOrigin, Tokens, TotpAccepted, Unconfirmed, Which, Wish, browser_code_context,
    browsers, invitation_context, mail_code_context, network_of, off, reason,
};
use crate::LONGEST_TOKEN_SECS;
use crate::alert::{LINK_TTL_SECS, SECURITY_NOTICE, is_suspect};
use crate::authorize::scopes_allowed;
use crate::claims::{AccessClaims, Confirmation, IdClaims};
use crate::defence::{
    ADMINISTRATOR_ADDED, ADMINISTRATOR_LEFT, ALARM, APPLICATION_ACCESS, AUDIT_LOG_CUT,
    AUDIT_LOG_TOUCHED, BROWSER_CONFIRMED, BROWSER_SWAPPED, INSTANCE_REFUSED, NOT_AS_SHOWN,
    ORDERS_MISSING, POLICY_REFUSED, RECORD_OUTDATED, SOURCE_ELSEWHERE, SOURCE_ENDS,
};
use crate::invite::INVITATION_TTL_SECS;
use crate::logout::{self, LogoutClaims};
use crate::seen::{Latest, Seen};
use crate::{
    ADMIN_SCOPES, LocalhostCodes, PasskeyPolicy, ProviderConfig, SCOPE_ACCOUNT,
    SCOPE_ADMIN_CLIENTS, SCOPE_ADMIN_RECOVERY, SCOPE_ADMIN_ROLES, SCOPE_ADMIN_USERS, SCOPE_EMAIL,
    SCOPE_OFFLINE_ACCESS, SCOPE_OPENID, SCOPE_PROFILE, SameNetwork,
};
use iams_crypto::keeper::{KeeperKey, KeeperSecret};

mod appointing;
mod external;
mod saml;
mod sessions;

/// What the authority goes by. It learns this once, when it starts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rules {
    issuer: String,
    access_token_ttl: u64,
    id_token_ttl: u64,
    refresh_token_ttl: u64,
    /// See [`ProviderConfig::password_recheck`]; `None` without a list.
    password_recheck: Option<u64>,
    code_ttl: u64,
    login_ttl: u64,
    leeway: u64,
    step_up_max_age: u64,
    totp: TotpConfig,
    passwordless: bool,
    admin_requires_mfa: bool,
    admin_session_max_age: u64,
    admin_requires_passkey: bool,
    admin_requires_dpop: bool,
    admin_requires_approval: bool,
    /// See [`ProviderConfig::admin_role_max`].
    admin_role_max: u64,
    admin_same_network: SameNetwork,
    localhost_codes: LocalhostCodes,
    admin_idle_max: u64,
    admin_url: Option<String>,
    /// Wrong passwords and codes per account that are more than the lockout
    /// lets through, and in how many seconds.
    guesses: (u32, u64),
    passwords: PasswordPolicy,
    /// See [`ProviderConfig::sign_ins_since`].
    sign_ins_since: u64,
    /// See [`ProviderConfig::unused_after`].
    unused_after: u64,
    /// See [`ProviderConfig::new_method_wait`].
    new_method_wait: u64,
    /// Changes one administrator can make in an hour.
    admin_changes: Option<u32>,
    /// See [`Rules::with_codes_by_mail`].
    codes_by_mail: bool,
    /// See [`ProviderConfig::session_max`].
    session_max: u64,
    session_idle: u64,
    session_same_network: bool,
    /// See [`ProviderConfig::alarm_hold`] and [`ProviderConfig::alarms_since`].
    hold: HoldRules,
    /// See [`ProviderConfig::stop_after_alarm`].
    stop_after_alarm: bool,
}

impl Rules {
    /// The address of the installation.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The part of `config` that matters here. `recheck` says whether there is
    /// a list of leaked passwords, `admin_changes` how many changes the server
    /// lets an administrator make in an hour.
    pub fn new(config: &ProviderConfig, recheck: bool, admin_changes: Option<u32>) -> Self {
        let lockout = &config.lockout;
        Self {
            issuer: config.issuer.clone(),
            access_token_ttl: config.access_token_ttl,
            id_token_ttl: config.id_token_ttl,
            refresh_token_ttl: config.refresh_token_ttl,
            password_recheck: recheck.then_some(config.password_recheck),
            code_ttl: config.code_ttl,
            login_ttl: config.login_ttl,
            leeway: config.leeway,
            step_up_max_age: config.step_up_max_age,
            totp: config.totp,
            passwordless: config.passkeys != PasskeyPolicy::Off,
            admin_requires_mfa: config.admin_requires_mfa,
            admin_session_max_age: config.admin_session_max_age,
            admin_requires_passkey: config.admin_requires_passkey,
            admin_requires_dpop: config.admin_requires_dpop,
            admin_requires_approval: config.admin_requires_approval,
            admin_role_max: config.admin_role_max,
            admin_same_network: config.admin_same_network,
            localhost_codes: config.localhost_codes,
            admin_idle_max: config.admin_idle_max,
            admin_url: config.admin_url.clone(),
            // The lockout is what users notice; an administrator may lift it
            // now and then. This is for a server that has stopped counting.
            guesses: (
                lockout.max_failures.saturating_mul(2).max(10),
                lockout.lock_secs.max(60),
            ),
            passwords: config.password_policy.clone(),
            sign_ins_since: config.sign_ins_since,
            unused_after: config.unused_after,
            new_method_wait: config.new_method_wait,
            admin_changes: admin_changes.map(|n| n.saturating_mul(2)),
            codes_by_mail: false,
            session_max: config.session_max,
            session_idle: config.session_idle,
            session_same_network: config.session_same_network,
            hold: HoldRules {
                secs: config.alarm_hold.min(LONGEST_HOLD_SECS),
                since: config.alarms_since,
            },
            stop_after_alarm: config.stop_after_alarm,
        }
    }

    /// Whether a password alone is not enough in a browser that is new to an
    /// account with an e-mail address, whatever the server says.
    #[must_use]
    pub fn with_codes_by_mail(mut self, codes_by_mail: bool) -> Self {
        self.codes_by_mail = codes_by_mail;
        self
    }

    /// Accounts that nobody has used for this many seconds are switched off.
    /// 0 for never.
    pub fn unused_after(&self) -> u64 {
        self.unused_after
    }
}

const REQUEST: &[u8] = b"iams/request/v1";
const CHALLENGE: &[u8] = b"iams/passkey-challenge/v1";
const TICKET: &[u8] = b"iams/ticket/v1";
const CODE: &[u8] = b"iams/code/v1";
const REFRESH: &[u8] = b"iams/refresh/v1";
const LINK: &[u8] = b"iams/alert-link/v1";
const APPROVAL: &[u8] = b"iams/approval/v1";
const INVITATION: &[u8] = b"iams/invitation/v1";
const WAITING: &[u8] = b"iams/waits-for-browser/v1";
/// In the audit log, along with a used recovery code.
const USED_CODE: &str = "code";
/// Until then, somebody has to approve a change or it won't be made.
const APPROVAL_TTL_SECS: u64 = 24 * 60 * 60;
/// Why a password is wrong that could not be read at all.
pub const UNREADABLE: &str = "unreadable";
/// Sealed text starts with this, which isn't base64url.
const SEAL_VERSION: &str = "v1.";

/// Whoever has the key for tokens doesn't sign, which can end by itself.
fn not_signed(e: KeyError) -> Refusal {
    Refusal::Failed(format!("cannot sign a token: {e}"))
}

fn shown_version(kind: RecordKind, record: &impl Record) -> ShownVersion {
    ShownVersion {
        kind,
        id: record.describe().1,
        name: record.called().into(),
        serial: record.card().serial,
        fingerprint: records::fingerprint(record.card()),
    }
}

fn password_context(user: UserId) -> Vec<u8> {
    format!("iams/password/{user}").into_bytes()
}

fn totp_context(user: UserId) -> Vec<u8> {
    format!("iams/totp/{user}").into_bytes()
}

fn client_context(client_id: &str) -> Vec<u8> {
    format!("iams/client-secret/{client_id}").into_bytes()
}

/// What an application asked for.
#[derive(Serialize, Deserialize)]
struct Request {
    client: String,
    tenant: iams_core::TenantId,
    redirect_uri: String,
    scopes: Vec<String>,
    nonce: Option<String>,
    code_challenge: String,
    flow: String,
    exp: u64,
    #[serde(default)]
    wish: Wish,
    /// See [`OAuthClient::own_sign_in`].
    #[serde(default)]
    own_sign_in: bool,
    /// The application only knows SAML.
    #[serde(default)]
    saml: bool,
}

/// What somebody has shown so far.
#[derive(Clone, Serialize, Deserialize)]
struct Ticket {
    /// The same for every step of a sign-in, which counts once. Tickets from
    /// before an update have none.
    #[serde(default)]
    id: String,
    user: UserId,
    /// The browser, or whatever else it takes to use this.
    flow: String,
    at: u64,
    exp: u64,
    /// The run that made it, see [`Run::counts`].
    #[serde(default)]
    by: String,
    /// Which password, and the fingerprint of the hash it matched.
    password: Option<(Which, String)>,
    otp: bool,
    recovery: bool,
    /// Whether it can be synced.
    passkey: Option<bool>,
    /// Since when the account has known the browser, if it does.
    #[serde(default)]
    known_since: Option<u64>,
    /// It waits for this code, which went to the owner of the account.
    #[serde(default)]
    mail_code: Option<String>,
    /// Enough to sign in, judging by the account at that time.
    complete: bool,
}

/// What a code or refresh token is good for.
#[derive(Serialize, Deserialize)]
struct Grant {
    user: UserId,
    tenant: iams_core::TenantId,
    client: String,
    scopes: Vec<String>,
    auth_time: u64,
    amr: Vec<String>,
    exp: u64,
    /// Fingerprint of the code or refresh token.
    secret: String,
    /// Fingerprint of the authorization code that opened a voted family.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    family: Option<[u8; 32]>,
    /// For codes only.
    code: Option<CodeGrant>,
    /// Fingerprint of the application's key, if it has one.
    #[serde(default)]
    key: Option<String>,
    /// Where an administrator was when the code was redeemed.
    #[serde(default)]
    network: Option<String>,
    /// A refresh token for the admin API has to be used by then.
    #[serde(default)]
    idle_until: Option<u64>,
    /// See [`AccessClaims::settled`].
    #[serde(default)]
    settled: bool,
    /// The session that it is part of, if there are any.
    #[serde(default)]
    sid: Option<String>,
    /// Where they were when they signed in, and at which computer.
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    computer: Computer,
}

impl Grant {
    fn is_for_admins(&self) -> bool {
        is_for_admins(&self.scopes)
    }
}

fn is_for_admins(scopes: &[String]) -> bool {
    scopes.iter().any(|s| ADMIN_SCOPES.contains(&&**s))
}

/// What an administrator has asked for, and what everything looked like then.
#[derive(Serialize, Deserialize)]
struct Asked {
    id: String,
    user: UserId,
    /// Of the account, as it was. Whatever has happened to it since, its owner
    /// saying "this wasn't me" for example, makes the request worthless.
    serial: u64,
    change: Opening,
    by: UserId,
    /// The same for the account of whoever asked.
    by_serial: u64,
    at: u64,
    /// What operators get to see, if it takes them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    for_operators: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct CodeGrant {
    redirect_uri: String,
    code_challenge: String,
    nonce: Option<String>,
    #[serde(default)]
    at: u64,
    /// The run that made it, see [`Run::counts`].
    #[serde(default)]
    by: String,
    /// Where the browser was, if it is for a program on the same computer.
    #[serde(default)]
    network: Option<String>,
}

/// Who makes a change.
struct By {
    /// For the audit log.
    name: String,
    /// They change somebody else's account, or what goes for all of them.
    is_admin: bool,
}

impl By {
    fn administrator(id: UserId) -> Self {
        Self {
            name: id.to_string(),
            is_admin: true,
        }
    }

    fn somebody(name: impl ToString) -> Self {
        Self {
            name: name.to_string(),
            is_admin: false,
        }
    }
}

/// A sign-in that has everything but a browser that is confirmed.
#[derive(Serialize, Deserialize)]
struct Waiting {
    grant: Grant,
    nonce: Option<String>,
    /// What only the message to the owner of the account says.
    code: String,
    until: u64,
    /// As in [`CodeGrant`].
    at: u64,
    by: String,
}

/// What a request to an API is for, going by its address.
enum About<'a> {
    /// These changes to the caller's own account.
    Own(&'a BTreeSet<Change>),
    /// A new record of this kind.
    New(&'a str),
    /// These changes to an account. The roles are there for their names.
    Account(UserId, &'a BTreeSet<Change>, &'a [Role]),
    /// An application, and what changes about it, as in the address.
    Client(&'a str, &'a str),
    /// Saying yes to a request.
    Approval(&'a str),
}

impl About<'_> {
    /// Whether this is what the API does at `path`.
    fn is_at(&self, path: &str) -> bool {
        let Some(path) = decoded(path) else {
            return false;
        };
        match self {
            Self::Own(_) => path.starts_with("/account/v1/"),
            Self::New(kind) => path == format!("/admin/v1/{kind}"),
            Self::Account(id, changes, roles) => {
                let rest = path.strip_prefix("/admin/v1/users/");
                rest.and_then(|r| r.split_once('/'))
                    .is_some_and(|(user, what)| {
                        // As the server reads it, in capitals or not.
                        user.parse() == Ok(*id)
                            && changes.iter().all(|c| Self::is_done_by(c, what, roles))
                    })
            }
            Self::Client(id, what) => path == format!("/admin/v1/clients/{id}/{what}"),
            Self::Approval(id) => path == format!("/admin/v1/approvals/{id}/approve"),
        }
    }

    fn is_done_by(change: &Change, what: &str, roles: &[Role]) -> bool {
        match change {
            Change::Disabled => what == "disable",
            // An administrator who disables it again means that it stays so.
            Change::Provisioned => matches!(what, "provisioned-by" | "disable"),
            Change::Enabled => what == "enable",
            Change::ForEmergencies | Change::NotForEmergencies => what == "for-emergencies",
            Change::Email | Change::LinksCut => what == "email",
            Change::TotpRemoved | Change::PasskeyRemoved | Change::RecoveryCodesCleared => {
                what == "mfa/reset"
            }
            Change::RoleGiven(_) | Change::RoleLent(..) => what == "roles",
            Change::RoleTaken(id) => what.strip_prefix("roles/").is_some_and(|role| {
                let named = |r: &Role| r.id == *id && r.name == role;
                role == id.to_string() || roles.iter().any(named)
            }),
            Change::SignedOut | Change::PreviousPasswordExpired => true,
            _ => false,
        }
    }

    /// Repeating a request is fine, as long as it is about the same. Nothing
    /// if it isn't: every new record is another one.
    fn subject(&self) -> String {
        match self {
            Self::Own(changes) => format!("own account: {changes:?}"),
            Self::New(_) => String::new(),
            Self::Account(id, changes, _) => format!("{id}: {changes:?}"),
            Self::Client(id, what) => format!("{what} of {id}"),
            Self::Approval(id) => format!("approval of {id}"),
        }
    }
}

/// A path as the server reads it: `%2D` is as good as `-` there.
fn decoded(path: &str) -> Option<String> {
    let mut parts = path.split('%');
    let mut bytes = parts.next()?.as_bytes().to_vec();
    for part in parts {
        let (hex, rest) = part.split_at_checked(2)?;
        let is_hex = hex.bytes().all(|b| b.is_ascii_hexdigit());
        bytes.push(u8::from_str_radix(hex, 16).ok().filter(|_| is_hex)?);
        bytes.extend_from_slice(rest.as_bytes());
    }
    String::from_utf8(bytes).ok()
}

/// Whether an administrator can't make these changes while an alarm holds them up:
/// all that would let somebody in, or let another system say who may come in.
fn waits_for_an_alarm(before: &User, after: &User, changes: &BTreeSet<Change>) -> bool {
    let source = |u: &User| u.provisioned.as_ref().map(|p| p.source.clone());
    let is_handed_over = source(after).is_some_and(|now| source(before) != Some(now));
    is_handed_over || changes.iter().any(Change::opens_a_door)
}

/// What has changed about an application, for the audit log and in the address of
/// the API. Nothing if it is more than one thing, or something that stays.
fn change_of_client(
    before: &OAuthClient,
    after: &OAuthClient,
) -> Option<(&'static str, &'static str)> {
    let same_but_address = OAuthClient {
        backchannel_logout_uri: after.backchannel_logout_uri.clone(),
        ..before.clone()
    };
    let same_but_networks = OAuthClient {
        networks: after.networks.clone(),
        ..before.clone()
    };
    let same_but_way_back = OAuthClient {
        post_logout_redirect_uris: after.post_logout_redirect_uris.clone(),
        ..before.clone()
    };
    let same_but_sessions = OAuthClient {
        own_sign_in: after.own_sign_in,
        ..before.clone()
    };
    let same_but_secret = OAuthClient {
        kind: after.kind.clone(),
        ..before.clone()
    };
    if *after == same_but_address {
        return Some(("backchannel_logout_uri", "backchannel-logout-uri"));
    }
    if *after == same_but_networks {
        return Some(("networks", "networks"));
    }
    if *after == same_but_way_back {
        return Some(("post_logout_redirect_uris", "post-logout-redirect-uris"));
    }
    if *after == same_but_sessions {
        return Some(("own_sign_in", "own-sign-in"));
    }
    if *after != same_but_secret {
        return None;
    }
    match (&before.kind, &after.kind) {
        (ClientKind::Confidential { .. }, ClientKind::Confidential { .. }) => {
            Some(("secret", "rotate-secret"))
        }
        // Never back: a secret can be read where it is checked.
        (ClientKind::Confidential { .. } | ClientKind::Keys { .. }, ClientKind::Keys { .. }) => {
            Some(("keys", "jwks"))
        }
        (ClientKind::Saml(_), ClientKind::Saml(_)) => Some(("saml", "saml")),
        _ => None,
    }
}

/// So many in so long.
#[derive(Debug, Clone, Copy)]
struct Tally {
    count: u32,
    since: u64,
}

impl Tally {
    fn is_over(&self, within: u64, now: u64) -> bool {
        now.saturating_sub(self.since) >= within
    }
}

type Tallies<K> = HashMap<K, Tally>;

/// Counts one for `whom`, unless there have been too many already.
fn count<K: Eq + std::hash::Hash>(
    tallies: &mut Tallies<K>,
    whom: K,
    (most, within): (u32, u64),
    now: u64,
) -> bool {
    if tallies.len() >= 10_000 {
        tallies.retain(|_, t| !t.is_over(within, now));
    }
    let tally = tallies.entry(whom).or_insert(Tally {
        count: 0,
        since: now,
    });
    if tally.is_over(within, now) {
        *tally = Tally {
            count: 0,
            since: now,
        };
    }
    let ok = tally.count < most;
    tally.count += u32::from(ok);
    ok
}

/// Who tries: strangers and the owner of an account count apart.
type Whom = (UserId, Browser);

/// Adds what was counted before the start. The latest window is the one that
/// counts.
fn add(tallies: &mut Tallies<Whom>, whom: Whom, before: Tally) {
    let tally = tallies.entry(whom).or_insert(Tally { count: 0, ..before });
    if before.since > tally.since {
        *tally = Tally { count: 0, ..before };
    }
    tally.count = tally.count.saturating_add(before.count);
}

/// Goes with the process that has it. See [`super::restart`] for what must not
/// be forgotten.
#[derive(Debug, Default)]
struct Memory {
    /// Nobody can reach the server before that.
    open: bool,
    newest: Newest,
    /// For each kind of browser, so that strangers use up nothing but their own.
    guesses: Tallies<Whom>,
    /// What was asked for after that.
    refused: Tallies<Whom>,
    repeated: Repeated,
    changes: Tallies<UserId>,
    /// How often each session was used instead of signing in.
    continued: Tallies<String>,
    /// Those that were used too often, once it is on record.
    overused: Tallies<String>,
    /// Accounts that each source has switched off.
    switched_off: Tallies<String>,
    /// The last code of each authenticator app.
    steps: HashMap<UserId, u64>,
    /// Hashes of used recovery codes, with the ticket they were used with. It
    /// may be used again if the account could not be saved.
    recovery_codes: HashMap<String, String>,
    /// Used passkey challenges, with the time they expire anyway.
    challenges: HashMap<String, u64>,
    /// Passwords that may be looked up, and until when.
    leaks: HashMap<String, (u64, LookupHash)>,
    alarms: Alarms,
}

/// How many of the records in the store have been signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Signed {
    /// The folder with the keys is new, and nobody here knows anything about
    /// the store.
    NewFolder,
    /// None. The store is from an earlier version.
    NotYet,
    /// It was interrupted, or is going on.
    Partly,
    /// All of them, but nobody has signed yet which browsers the accounts know.
    /// An earlier version has left it at that.
    ButBrowsers,
    /// That was interrupted, or is going on.
    Browsers,
    /// Everything. What isn't signed was written by somebody else.
    Completely,
}

/// A file that remembers this. Whoever can only change the store can't make
/// the authority sign everything in it again.
#[derive(Debug)]
pub struct Mark {
    file: File,
    signed: Signed,
}

impl Mark {
    /// `file` must be open for reading and appending. It starts out empty.
    pub fn read(mut file: File) -> io::Result<Self> {
        let mut text = String::new();
        file.read_to_string(&mut text)?;
        // A line that was cut short says nothing.
        let says = |line: &str| text.lines().any(|l| l == line);
        let steps = [
            (Self::COMPLETELY, Signed::Completely),
            (Self::BROWSERS, Signed::Browsers),
            (Self::RECORDS, Signed::ButBrowsers),
            (Self::PARTLY, Signed::Partly),
        ];
        let last = steps.into_iter().find(|(line, _)| says(line));
        let signed = last.map_or(Signed::NotYet, |(_, signed)| signed);
        Ok(Self { file, signed })
    }

    const PARTLY: &str = "Signing the records in the store.";
    const RECORDS: &str = "The records in the store are signed.";
    const BROWSERS: &str = "Signing which browsers the accounts know.";
    const COMPLETELY: &str = "The browsers that the accounts know are signed.";

    /// The folder it is in has nothing from an earlier version of IAMS. What is
    /// not signed yet can't come from there.
    #[must_use]
    pub fn in_new_folder(mut self) -> Self {
        if self.signed == Signed::NotYet {
            self.signed = Signed::NewFolder;
        }
        self
    }

    /// Everything was signed once, and somebody has removed this file.
    pub fn was_there(mut self) -> Result<Self, Refusal> {
        self.advance(Signed::Completely)?;
        Ok(self)
    }

    /// What it says.
    pub fn signed(&self) -> Signed {
        self.signed
    }

    fn advance(&mut self, to: Signed) -> Result<(), Refusal> {
        if to <= self.signed {
            return Ok(());
        }
        let lines = match to {
            // The first one is for earlier versions.
            Signed::Completely => format!("{}\n{}", Self::RECORDS, Self::COMPLETELY),
            Signed::Browsers => Self::BROWSERS.into(),
            _ => Self::PARTLY.into(),
        };
        // In front as well: the last one may have been cut short.
        write!(self.file, "\n{lines}\n")
            .and_then(|()| self.file.sync_data())
            .map_err(|e| Refusal::Failed(e.to_string()))?;
        self.signed = to;
        Ok(())
    }
}

/// The server looks at an account, and asks right away. Between the two, a role can
/// end, or an app begins to count. That is nobody's fault.
const JUST_NOW_SECS: u64 = 60;

/// Looking a password up takes a request to an online service at most.
const LEAK_TTL_SECS: u64 = 120;
/// More than there are sign-ins in that time.
const MOST_LEAKS: usize = 10_000;
/// More than a list has with the same prefix: about 2,000 of 2 billion.
const MOST_NEAR: usize = 10_000;

/// Everything that only the authority may have.
#[derive(Debug)]
pub struct Keys {
    /// Sign tokens.
    pub tokens: Arc<KeyRing>,
    /// Signs everything in the store.
    pub records: SigningKey,
    /// Encrypts whatever others keep for it.
    pub seal: SealKey,
    /// The seed of the keys that browsers encrypt passwords for.
    pub typing: Shielded,
    /// Tells decoys from the real thing.
    pub decoys: Shielded,
    /// Where the keys come from that sign statements for applications that only know SAML.
    pub saml: Shielded,
}

/// The last order that another instance goes by.
#[derive(Debug, Default)]
struct Behind {
    order: u64,
    /// Since when this one should have it, too.
    since: Option<u64>,
    /// People have heard that this one is missing.
    told: u64,
}

/// Decides on its own keys.
#[derive(Debug)]
pub struct LocalAuthority {
    release: Option<super::release::Boundary>,
    tokens: Arc<KeyRing>,
    records: SigningKey,
    seal: SealKey,
    typing: TypingKeys,
    decoys: Decoys,
    saml: saml::SamlKeys,
    hasher: PasswordHasher,
    rules: RwLock<Rules>,
    clock: Arc<dyn Clock>,
    pub(super) audit: Arc<AuditLog>,
    /// Proofs of possession that have been used for a change.
    seen: Seen,
    /// Sign-ins that are complete, and codes that were redeemed.
    used: Seen,
    /// Challenges that browsers have answered. Whoever has one session can get any
    /// number of them, so they are apart from the rest as well.
    answered: Seen,
    /// What applications have said who they are with. Apart from the rest, so
    /// that a busy one keeps nobody from signing in.
    asserted: Seen,
    /// Refresh tokens. An honest server asks once for each, because the store
    /// says so.
    refreshed: Latest,
    mark: Mutex<Option<Mark>>,
    configured: Mutex<Configured>,
    sources: Mutex<Sources>,
    policies: Mutex<Policies>,
    counting: Mutex<Counting>,
    run: Run,
    began: u64,
    journal: Mutex<Journal>,
    memory: Mutex<Memory>,
    /// For the codes in e-mails, if another process sends them.
    codes: OnceLock<SealKey>,
    watch_key: [u8; 32],
    instances: Mutex<Instances>,
    keepers: Mutex<Keepers>,
    /// What this one marks things with, and others.
    runs: Mutex<Runs>,
    /// What was in the audit log at the start, until it has been compared.
    outline: Mutex<Option<Outline>>,
    /// Compares what the store has with the audit log.
    losses: Mutex<Losses>,
    /// Nobody else uses the store, whatever somebody may say there.
    is_alone: bool,
    /// When everything was heard for the last time that other instances have said.
    heard_at: Mutex<Option<u64>>,
    /// See [`Self::with_operators`].
    has_operators: bool,
    /// See [`Self::with_orders`].
    orders: Option<Arc<dyn Orders>>,
    /// What others say about them.
    behind: Mutex<Behind>,
    /// The operators have said that this instance has to end, and why.
    over: OnceLock<String>,
    /// See [`Self::with_appointers`].
    appointers: Option<Appointers>,
    /// What organisations are called.
    organisations: Mutex<HashMap<TenantId, String>>,
    /// Backups that a command makes.
    noted: Mutex<Noted>,
    /// Whether the security contacts have got mail, and when.
    mailed_at: OnceLock<u64>,
    /// Keeps the audit log somewhere else.
    pub(super) collector: Option<ToCollector>,
}

impl Authority for LocalAuthority {
    fn ask(&self, question: Ask) -> Result<Reply, Refusal> {
        self.counting.lock().wake(self.now());
        self.look_at_collector();
        let answer = self.answer(question);
        if let Err(Refusal::Forbidden(attempt)) = &answer {
            self.alarm(attempt);
        }
        answer
    }
}

/// Recovery codes that were used, going by this log.
fn used_codes(log: &[iams_audit::Record]) -> impl Iterator<Item = (String, String)> {
    let own = log.iter().filter(|r| r.action == SIGNED);
    let used = own.filter_map(|r| r.details.get(USED_CODE));
    used.map(|code| (code.clone(), String::new()))
}

thread_local! {
    /// The machine whose question this thread is answering.
    static ASKED_BY: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// Answer something that the machine with this name has asked. If that raises an alarm, it says
/// which one it was.
pub fn on_behalf_of<T>(machine: Option<&str>, answer: impl FnOnce() -> T) -> T {
    struct Before(Option<String>);
    impl Drop for Before {
        fn drop(&mut self) {
            ASKED_BY.set(self.0.take());
        }
    }
    let _before = Before(ASKED_BY.replace(machine.map(Into::into)));
    answer()
}

impl LocalAuthority {
    /// `hasher` is for checking passwords.
    pub fn new(
        keys: Keys,
        hasher: PasswordHasher,
        rules: Rules,
        clock: Arc<dyn Clock>,
        audit: Arc<AuditLog>,
    ) -> Self {
        let runs = Runs::new(clock.now());
        let counting = Counting::from_now_on(rules.unused_after, clock.now());
        let began = clock.now();
        let run = Run::begin(began);
        let watch_key = *keys
            .decoys
            .with(|seed| hash::derive_key(seed, "names between instances"));
        Self {
            release: None,
            tokens: keys.tokens,
            records: keys.records,
            seal: keys.seal,
            typing: TypingKeys::new(keys.typing),
            decoys: Decoys::new(keys.decoys),
            saml: saml::SamlKeys::new(keys.saml),
            hasher,
            rules: RwLock::new(rules),
            clock,
            audit,
            seen: Seen::default(),
            used: Seen::default(),
            answered: Seen::default(),
            asserted: Seen::default(),
            refreshed: Latest::default(),
            mark: Mutex::default(),
            configured: Mutex::default(),
            sources: Mutex::default(),
            policies: Mutex::default(),
            counting: Mutex::new(counting),
            run,
            began,
            journal: Mutex::default(),
            memory: Mutex::default(),
            codes: OnceLock::new(),
            watch_key,
            instances: Mutex::default(),
            keepers: Mutex::new(Keepers::new(began)),
            runs: Mutex::new(runs),
            outline: Mutex::default(),
            losses: Mutex::default(),
            is_alone: false,
            heard_at: Mutex::default(),
            has_operators: false,
            orders: None,
            behind: Mutex::default(),
            over: OnceLock::new(),
            appointers: None,
            organisations: Mutex::default(),
            noted: Mutex::default(),
            mailed_at: OnceLock::new(),
            collector: None,
        }
    }

    /// There is no other instance that uses the same store. If somebody turns up there who
    /// says that they are one, that is on record, and they count for nothing.
    #[must_use]
    pub fn alone(mut self, is_alone: bool) -> Self {
        self.is_alone = is_alone;
        self.runs.lock().are_alone(is_alone);
        self
    }

    /// Enrol this keeper and pin the other approved identities before loading history.
    pub fn with_membership(
        self,
        key: KeeperSecret,
        allowed: &BTreeSet<KeeperKey>,
    ) -> Result<Self, String> {
        if self.outline.lock().is_some() {
            return Err("set keeper membership before reading the audit log".into());
        }
        let membership = Membership::new(key, allowed)?;
        self.instances.lock().membership = membership.clone();
        self.keepers.lock().membership = membership.clone();
        self.runs.lock().membership = membership;
        Ok(self)
    }

    /// Hear what the operators want of all instances.
    #[must_use]
    pub fn with_orders(self, orders: Arc<dyn Orders>) -> Self {
        Self {
            orders: Some(orders),
            ..self
        }
    }

    /// Why this instance has to end, if the operators have said so.
    pub fn ends(&self) -> Option<&str> {
        self.over.get().map(String::as_str)
    }

    fn order(&self) -> u64 {
        self.orders.as_ref().map_or(0, |orders| orders.number())
    }

    /// Whether commands take the approval of operators here.
    #[must_use]
    pub fn with_operators(self, has_operators: bool) -> Self {
        Self {
            has_operators,
            ..self
        }
    }

    /// The other instances that use this store, were there since then, and have operators: the
    /// name of the log, and when. `kept` is what the store has of them, and `log` the one here.
    pub fn operators_elsewhere(
        &self,
        log: &[iams_audit::Record],
        kept: &[String],
        since: u64,
    ) -> Vec<(String, u64)> {
        ends::with_operators(&self.seal, &Outline::of(log), kept, since)
    }

    /// Go on counting how long accounts are unused.
    #[must_use]
    pub fn with_counting(self, counting: Counting) -> Self {
        *self.counting.lock() = counting;
        self
    }

    /// Remember what was taken away before the start, and which recovery codes
    /// were used, going by the audit log.
    #[must_use]
    pub fn with_history(self, log: &[iams_audit::Record]) -> Self {
        *self.outline.lock() = Some(Outline::of(log));
        self.keepers.lock().say_again(log);
        self.runs.lock().learn(log, self.me().as_deref());
        self.noted.lock().learn_from(log);
        *self.losses.lock() = Losses::on_record(log);
        let is_mail = |r: &&iams_audit::Record| {
            r.action == "alert.email"
                && r.outcome == Outcome::Success
                && r.details.get("alert").is_some_and(|a| a == SECURITY_NOTICE)
        };
        if let Some(mail) = log.iter().rfind(is_mail) {
            let _ = self.mailed_at.set(mail.ts);
        }
        {
            let memory = &mut self.memory.lock();
            memory.newest = Newest::on_record(log);
            memory.alarms = Alarms::on_record(log, self.now());
            memory.recovery_codes.extend(used_codes(log));
        }
        self
    }

    /// Go on with the wrong guesses and used codes from before the start.
    pub fn with_journal(self, mut journal: Journal) -> io::Result<Self> {
        let (now, totp) = (self.now(), self.rules.read().totp);
        // The clock may have been wrong at the time.
        let tally = |since: u64, count| Tally {
            count,
            since: since.min(now),
        };
        {
            let memory = &mut *self.memory.lock();
            for line in journal.take() {
                match line {
                    Line::Wrong(user, browser, since, count) => {
                        let before = tally(since, count);
                        add(&mut memory.guesses, (user, browser), before);
                    }
                    Line::Refused(user, browser, since, count) => {
                        let before = tally(since, count);
                        add(&mut memory.refused, (user, browser), before);
                    }
                    Line::Used(user, used) if used <= totp.step_at(now) + totp.skew_steps => {
                        let last = memory.steps.entry(user).or_default();
                        *last = used.max(*last);
                    }
                    Line::Used(..) => {}
                }
            }
        }
        journal.rewrite(&self.worth_keeping())?;
        *self.journal.lock() = journal;
        Ok(self)
    }

    /// What the journal needs to say about before.
    fn worth_keeping(&self) -> Vec<Line> {
        let now = self.now();
        let (within, totp) = {
            let rules = self.rules.read();
            (rules.guesses.1, rules.totp)
        };
        let memory = self.memory.lock();
        let counts = |t: &Tally| t.count > 0 && !t.is_over(within, now);
        let guesses = memory.guesses.iter().filter(|(_, t)| counts(t));
        let guesses = guesses.map(|((user, b), t)| Line::Wrong(*user, *b, t.since, t.count));
        let refused = memory.refused.iter().filter(|(_, t)| counts(t));
        let refused = refused.map(|((user, b), t)| Line::Refused(*user, *b, t.since, t.count));
        // Older ones are refused because of their age.
        let codes = memory.steps.iter();
        let codes = codes.filter(|(_, used)| **used + totp.skew_steps >= totp.step_at(now));
        let codes = codes.map(|(user, used)| Line::Used(*user, *used));
        guesses.chain(refused).chain(codes).collect()
    }

    /// Before anybody hears of it, or it could be tried again after a restart.
    fn note_down(&self, line: &Line) -> Result<(), Refusal> {
        let mut journal = self.journal.lock();
        let written = if journal.is_long() {
            // It is in there.
            journal.rewrite(&self.worth_keeping())
        } else {
            journal.add(line)
        };
        written.map_err(|e| {
            Refusal::Failed(format!(
                "cannot write down who tried a password or code: {e}"
            ))
        })
    }

    /// Keep `mark` up to date: everything is signed once the server is about to
    /// listen.
    #[must_use]
    pub fn with_mark(self, mark: Mark) -> Self {
        *self.mark.lock() = Some(mark);
        self
    }

    /// Record what a command leaves there. To be called before [`Self::with_history`].
    #[must_use]
    pub fn with_noted(self, noted: Noted) -> Self {
        *self.noted.lock() = noted;
        self
    }

    /// Go on with this list.
    #[must_use]
    pub fn with_configured(self, configured: Configured) -> Self {
        *self.configured.lock() = configured;
        self
    }

    /// From now on, nobody but whoever has this key can read the codes that are to
    /// be sent. Not a question: only for the process it lives in.
    pub fn hide_codes(&self, key: SealKey) {
        // The first one counts.
        let _ = self.codes.set(key);
    }

    /// The key that shows whether a record is genuine.
    pub fn records_key(&self) -> &VerifyingKey {
        self.records.verifying_key()
    }

    /// Go by other rules. Not a question: only for the process it lives in.
    pub fn set_rules(&self, rules: Rules) {
        *self.rules.write() = rules;
    }

    pub(super) fn now(&self) -> u64 {
        self.clock.now()
    }

    pub(super) fn record(&self, event: Event) -> Result<(), Refusal> {
        let recorded = self.audit.record(self.now(), event);
        let record = recorded.map_err(|e| Refusal::Failed(e.to_string()))?;
        self.hurry(&record);
        Ok(())
    }

    /// Someone other than the server's own code is asking, or has changed what
    /// the server keeps. Not a question: only for the process it lives in.
    pub fn alarm(&self, attempt: &str) {
        if !self.memory.lock().alarms.rings(attempt, self.now()) {
            return;
        }
        // Recorded first: whoever is behind this may be able to stop the log.
        let mut event = Event::new("system", ALARM, Outcome::Denied).detail("tried_to", attempt);
        if let Some(machine) = ASKED_BY.with_borrow(Clone::clone) {
            event = event.detail("front", machine);
        }
        if let Some(until) = self.held_until() {
            event = event.detail("hold_until", until);
        }
        if self.must_stop().is_some() {
            event = event.detail("then", "stopped");
        }
        let recorded = self.audit.record(self.now(), event);
        let alarm = match &recorded {
            Ok(record) => {
                self.hurry(record);
                Alarm::of(record)
            }
            Err(_) => Alarm::unrecorded(self.now(), attempt),
        };
        if attempt == COPIED_KEYS {
            tracing::error!(
                "somebody else than IAMS has made something with a copy of its keys; see \"After a \
                 break-in\" in docs/RECOVERY.md"
            );
        } else {
            tracing::error!(
                attempt,
                "the server tried something that it never does by itself; someone may have taken \
                 it over, or changed its store"
            );
        }
        if let Err(e) = recorded {
            tracing::error!(error = %e, "cannot record it");
            self.memory.lock().alarms.try_again(attempt, self.now());
        }
        if let Some(alarm) = alarm {
            self.memory.lock().alarms.tell(alarm);
        }
    }

    /// Whether it is time to record this, which happens next.
    fn is_news(&self, what: &str) -> bool {
        self.memory.lock().alarms.is_news(what, self.now())
    }

    /// Whether there was an alarm here that nobody has looked into, and the settings say
    /// that IAMS ends then: when that was, and what somebody has tried.
    pub fn must_stop(&self) -> Option<(u64, String)> {
        let (hold, stops) = {
            let rules = self.rules.read();
            (rules.hold, rules.stop_after_alarm)
        };
        let memory = self.memory.lock();
        let alarm = memory.alarms.open_here(hold).filter(|_| stops);
        alarm.map(|a| (a.at, a.tried_to.clone()))
    }

    /// Until when there are things that no administrator can do, because of an
    /// alarm here or in another instance.
    fn held_until(&self) -> Option<u64> {
        let rules = self.rules.read().hold;
        self.memory.lock().alarms.held_until(rules, self.now())
    }

    /// For whatever an intruder would like to leave behind.
    fn is_not_held(&self, by: &str, target: impl ToString, what: &str) -> Result<(), Refusal> {
        let Some(until) = self.held_until() else {
            return Ok(());
        };
        self.record(
            Event::new(by, "authz.on_hold", Outcome::Denied)
                .target(target)
                .detail("changes", what)
                .detail("hold_until", until),
        )?;
        Err(Refusal::Held(until))
    }

    fn seal(&self, context: &[u8], contents: &impl Serialize) -> String {
        let json = serde_json::to_vec(contents).expect("plain structs serialize");
        self.seal.seal(context, &json)
    }

    fn open<T: DeserializeOwned>(&self, context: &[u8], sealed: &str) -> Option<T> {
        let json = self.seal.open(context, sealed).ok()?;
        serde_json::from_slice(&json).ok()
    }

    /// What this instance is called among the others: after its audit log. Nothing if that
    /// is empty.
    fn me(&self) -> Option<String> {
        self.audit.end().map(|end| end.log())
    }

    /// See [`super::runs`]. What goes with the mark is in the audit log before anybody can
    /// see it.
    fn marked(&self, contents: &impl Serialize) -> Result<Vec<u8>, Refusal> {
        let json = serde_json::to_vec(contents).expect("plain structs serialize");
        self.put_on_record()?;
        Ok(self.runs.lock().mark(&json))
    }

    /// An access token with this in it, for tests in which nobody can sign in.
    #[doc(hidden)]
    pub fn token_for_tests(&self, claims: &impl Serialize) -> Result<String, Refusal> {
        let json = self.marked(claims)?;
        let issued = jwt::issue_json(self.tokens.active(), jwt::TYP_ACCESS_TOKEN, &json);
        issued.map_err(not_signed)
    }

    /// This key keeper is there. To be called before anything else is on record for the
    /// start, so that the log shows that there was none of an earlier version before it.
    pub fn has_begun(&self) -> Result<(), Refusal> {
        self.put_on_record()
    }

    fn put_on_record(&self) -> Result<(), Refusal> {
        let mut runs = self.runs.lock();
        if let Some(event) = runs.to_record() {
            self.record(event)?;
            runs.is_on_record(self.now());
        }
        Ok(())
    }

    /// Who has made `json`, which has a good signature or seal, at `made_at`. If somebody has
    /// a copy of the keys, that is an alarm.
    fn origin(&self, json: &[u8], made_at: u64, lasts: u64) -> Origin {
        let now = self.now();
        let origin = self.runs.lock().origin(json, (made_at, lasts), now);
        if origin == Origin::Copy {
            self.alarm(COPIED_KEYS);
        }
        origin
    }

    /// Something that comes back from outside, and was good for `lasts` after `made_at`.
    fn open_marked<T: DeserializeOwned>(
        &self,
        context: &[u8],
        sealed: &str,
        lasts: u64,
        made_at: impl Fn(&T) -> u64,
    ) -> Result<T, Refusal> {
        let not_ours = || Refusal::Wrong("not a link from here".into());
        let json = self.seal.open(context, sealed).map_err(|_| not_ours())?;
        let contents = serde_json::from_slice(&json).map_err(|_| not_ours())?;
        match self.origin(&json, made_at(&contents), lasts) {
            Origin::Keeper | Origin::Older => Ok(contents),
            Origin::Unknown => Err(Refusal::Expired),
            Origin::Copy => Err(not_ours()),
        }
    }

    pub(super) fn origin_of_token(&self, token: String) -> Result<TokenOrigin, Refusal> {
        let claims = self.access_claims(&token)?;
        let json = jwt::payload(&token).unwrap_or_default();
        let lasts = self.rules.read().access_token_ttl;
        if claims.exp.saturating_sub(claims.iat) > LONGEST_TOKEN_SECS {
            // No key keeper makes any that are good for so long.
            self.alarm(COPIED_KEYS);
            return Ok(TokenOrigin::Copy);
        }
        Ok(match self.origin(&json, claims.iat, lasts) {
            Origin::Keeper if self.runs.lock().membership.name().is_some() => TokenOrigin::Enrolled,
            Origin::Keeper => {
                let key = Marked::read(&json).and_then(|m| self.runs.lock().key_of(m.run()));
                key.map_or(TokenOrigin::Unknown, TokenOrigin::Keeper)
            }
            Origin::Older => TokenOrigin::Older,
            Origin::Unknown => TokenOrigin::Unknown,
            Origin::Copy => TokenOrigin::Copy,
        })
    }

    /// Whether somebody has shown the mark of a key keeper that there is none of.
    fn look_for_made_up_marks(&self) {
        if self.runs.lock().is_made_up(self.now()) {
            self.alarm(COPIED_KEYS);
        }
    }

    /// The account that the server shows, as it is now: without what has been
    /// taken away since. Fails unless it is a genuine record.
    fn current(&self, user: &User) -> Result<Box<User>, Refusal> {
        self.genuine_user(user)?;
        self.without_what_was_taken(user)
    }

    fn without_what_was_taken(&self, user: &User) -> Result<Box<User>, Refusal> {
        let now = self.memory.lock().newest.version_of(user);
        if now.is_none() {
            self.is_outdated(user)?;
        }
        now.map(Box::new).ok_or(Refusal::Outdated)
    }

    /// The store had a newer version of this account, and has this one again: somebody
    /// has changed it, or it was restored from a backup.
    fn is_outdated(&self, user: &User) -> Result<(), Refusal> {
        let had = self.memory.lock().newest.is_put_back(user, self.now());
        let Some(had) = had else { return Ok(()) };
        let event = Event::new("system", RECORD_OUTDATED, Outcome::Denied);
        let event = event.tenant(user.tenant_id).target(user.id);
        self.record(
            event
                .detail("username", &user.username)
                .detail("serial", user.card.serial)
                .detail("had", had),
        )
    }

    pub(super) fn which_changed(&self, shown: Vec<(UserId, u64)>) -> Result<Vec<UserId>, Refusal> {
        let newest = &self.memory.lock().newest;
        let shown = shown.into_iter();
        let changed = shown.filter(|(id, serial)| newest.has_changed(*id, *serial));
        Ok(changed.map(|(id, _)| id).collect())
    }

    pub(super) fn as_it_is(&self, user: Box<User>) -> Result<AsItIs, Refusal> {
        self.genuine_user(&user)?;
        let now = self.memory.lock().newest.look_at(&user);
        if now.replaced {
            self.is_outdated(&user)?;
        }
        Ok(now)
    }

    /// Sign the next version of an account.
    fn sign_user(&self, user: &mut User) -> Result<(), Refusal> {
        let serial = self.next_serial(user.id, user.card.serial.saturating_add(1));
        records::sign_as(&self.records, user, serial);
        self.memory.lock().newest.is_signed_here(user);
        self.mark(user)
    }

    /// Whoever has a copy of the keys can sign a record as well, but not mark it. So the other
    /// instances know at once that this one has done it.
    fn mark(&self, record: &mut impl Record) -> Result<(), Refusal> {
        self.put_on_record()?;
        let fingerprint = records::fingerprint(record.card());
        let mark = self.runs.lock().mark_version(&fingerprint);
        record.card_mut().mark = Some(mark);
        Ok(())
    }

    fn next_serial(&self, user: UserId, at_least: u64) -> u64 {
        let at_least = self.now().max(at_least);
        self.memory.lock().newest.next_serial(user, at_least)
    }

    fn genuine_user(&self, user: &User) -> Result<(), Refusal> {
        self.is_signed(user)?;
        self.counts(RecordKind::Account, user)
    }

    /// That alone says nothing if somebody has a copy of the keys.
    fn is_signed(&self, user: &User) -> Result<(), Refusal> {
        let is_signed = is_genuine(self.records_key(), user).then_some(());
        is_signed.ok_or_else(|| Refusal::forbidden("use an account it made up"))
    }

    fn genuine_client(&self, client: &OAuthClient) -> Result<(), Refusal> {
        self.is_signed_client(client)?;
        self.counts(RecordKind::Application, client)
    }

    /// The same as [`Self::is_signed`].
    fn is_signed_client(&self, client: &OAuthClient) -> Result<(), Refusal> {
        let is_signed = is_genuine(self.records_key(), client).then_some(());
        is_signed.ok_or_else(|| Refusal::forbidden("use an application it made up"))
    }

    /// Whether this is a version from before it got another secret or other keys, or before they
    /// were only good in other networks, or from before it heard something else with SAML. Then
    /// it comes with older ones, too.
    fn has_old_secret(&self, client: &OAuthClient) -> bool {
        client.card.serial < self.memory.lock().newest.secret_since(&client.client_id)
    }

    fn genuine_role(&self, role: &Role) -> Result<(), Refusal> {
        if !is_genuine(self.records_key(), role) {
            return Err(Refusal::forbidden("use a role it made up"));
        }
        self.counts(RecordKind::Role, role)
    }

    /// Fails if somebody else than IAMS has signed this version, which has a good signature.
    /// The server can't know that. See [`super::doubts`].
    fn counts(&self, kind: RecordKind, record: &impl Record) -> Result<(), Refusal> {
        // Commands don't wait for anybody. Neither they nor a start make something genuine
        // that was made from what isn't, or somebody would only have to wait for that.
        if self.is_starting().is_ok() {
            return self.has_made(record).then_some(()).ok_or(Refusal::Outdated);
        }
        let shown = shown_version(kind, record);
        let worth = || self.losses.lock().worth(shown.clone(), self.now());
        if worth() == Worth::Doubtful {
            if self.has_mark(record.card()) {
                let version = [shown.fingerprint.clone()];
                self.losses.lock().are_said(&version);
            }
            if self.is_alone {
                self.settle()?;
            }
        }
        // Until that is settled, nobody can use it, and nothing is signed that was made from it.
        // Instances of an earlier version don't mark anything, and theirs has to count.
        let is_good = match worth() {
            Worth::Good => true,
            Worth::Doubtful => self.runs.lock().may_be_older(self.now()),
            Worth::Nothing => false,
        };
        is_good.then_some(()).ok_or(Refusal::Outdated)
    }

    /// Whether IAMS has signed this version, here or elsewhere, as far as anybody can say
    /// without asking the other instances. Its signature is good, but so is that of somebody
    /// with a copy of the keys. For commands, before they change anything.
    pub fn has_made(&self, record: &impl Record) -> bool {
        let Some(kind) = RecordKind::parse(record.describe().0) else {
            return false;
        };
        let known = self.losses.lock().knows_of(&shown_version(kind, record));
        known.unwrap_or_else(|| self.has_mark(record.card()))
    }

    /// Whether an instance that is known has signed this version, or this one before.
    fn has_mark(&self, card: &Card) -> bool {
        let mark = card.mark.as_deref();
        let fingerprint = records::fingerprint(card);
        mark.is_some_and(|mark| self.runs.lock().has_signed(mark, &fingerprint))
    }

    /// Put on record what has turned out to be somebody else's work, or not.
    fn settle(&self) -> Result<(), Refusal> {
        if !self.losses.lock().has_doubts() {
            return Ok(());
        }
        let now = self.now();
        let (me, heard_at) = (self.me(), *self.heard_at.lock());
        let company = Company {
            is_alone: self.is_alone,
            may_be_older: self.runs.lock().may_be_older(now),
            ..self.keepers.lock().company(me.as_deref(), heard_at, now)
        };
        let settled = self.losses.lock().settle(&company);
        for event in settled.events {
            self.record(event)?;
        }
        if settled.is_forged {
            self.alarm(COPIED_KEYS);
        }
        Ok(())
    }

    /// Checks a password or code, but not more of them for one account than an
    /// honest server would. Known browsers have as many as all others, whatever
    /// happens there. After a restart, the answers are the same as without it.
    fn guess<T>(
        &self,
        user: UserId,
        browser: Browser,
        check: impl FnOnce() -> Result<T, Refusal>,
    ) -> Result<T, Refusal> {
        let (limit, now, whom) = (self.rules.read().guesses, self.now(), (user, browser));
        let since = |tallies: &Tallies<Whom>| tallies.get(&whom).map_or(now, |t| t.since);
        // Counted first, or many at once would get around it.
        let refused_since = {
            let memory = &mut *self.memory.lock();
            if count(&mut memory.guesses, whom, limit, now) {
                None
            } else if count(&mut memory.refused, whom, limit, now) {
                Some(since(&memory.refused))
            } else {
                // An honest server hears the other answer once or twice, if at
                // all, and then stops by itself. Only one that goes on is up to
                // something.
                return Err(Refusal::forbidden("guess a password or code"));
            }
        };
        if let Some(since) = refused_since {
            // Forgetting this would give nobody another guess. But whoever ends
            // the server every now and then would never set off the alarm.
            self.note_down(&Line::Refused(user, browser, since, 1))?;
            return Err(Refusal::Wrong(TOO_MANY.into()));
        }
        let checked = match check() {
            Ok(checked) => checked,
            Err(why) => {
                let since = since(&self.memory.lock().guesses);
                self.note_down(&Line::Wrong(user, browser, since, 1))?;
                return Err(why);
            }
        };
        if let Some(tally) = self.memory.lock().guesses.get_mut(&whom) {
            tally.count = tally.count.saturating_sub(1);
        }
        Ok(checked)
    }

    // ---- signing in ----------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub(super) fn request(
        &self,
        client: OAuthClient,
        redirect_uri: String,
        scopes: Vec<String>,
        nonce: Option<String>,
        code_challenge: String,
        flow: String,
        wish: Wish,
    ) -> Result<Requested, Refusal> {
        self.genuine_client(&client)?;
        if !client.redirect_uris.contains(&redirect_uri) {
            return Err(Refusal::forbidden("send a code somewhere else"));
        }
        if scopes_allowed(&client, &scopes).is_err() {
            return Err(Refusal::forbidden(
                "give an application more than it may ask for",
            ));
        }
        let saml = client.saml().is_some();
        let request = Request {
            client: client.client_id,
            tenant: client.tenant_id,
            redirect_uri,
            scopes,
            nonce,
            code_challenge,
            flow,
            exp: self.now() + self.rules.read().login_ttl,
            wish,
            own_sign_in: client.own_sign_in,
            saml,
        };
        Ok(Requested {
            request: self.seal(REQUEST, &request),
            challenge: self.challenge()?,
        })
    }

    pub(super) fn challenge(&self) -> Result<String, Refusal> {
        let now = self.now();
        let expires = now + self.rules.read().login_ttl;
        let sealed = self.seal(CHALLENGE, &(expires, now, self.run.id()));
        // Browsers want base64url.
        let challenge = sealed.strip_prefix(SEAL_VERSION);
        Ok(challenge.expect("the current version").to_string())
    }

    /// When this challenge ends. Fails unless it is from here, and from after the
    /// start.
    fn end_of(&self, challenge: &str) -> Result<u64, Refusal> {
        let sealed = format!("{SEAL_VERSION}{challenge}");
        if let Some((expires, at, by)) = self.open::<(u64, u64, String)>(CHALLENGE, &sealed) {
            return self
                .run
                .counts(&by, at)
                .then_some(expires)
                .ok_or(Refusal::Expired);
        }
        // Those of earlier versions only say when they end.
        Err(match self.open::<u64>(CHALLENGE, &sealed) {
            Some(_) => Refusal::Expired,
            None => Refusal::Wrong("challenge_mismatch".into()),
        })
    }

    /// Fails unless this is a challenge from here that nobody has used. Returns
    /// when it would have ended.
    fn use_challenge(&self, challenge: &str) -> Result<u64, Refusal> {
        let expires = self.end_of(challenge)?;
        let now = self.now();
        if expires <= now {
            return Err(Refusal::Expired);
        }
        let used = &mut self.memory.lock().challenges;
        if used.len() >= 1000 {
            used.retain(|_, expires| *expires > now);
        }
        match used.insert(challenge.to_string(), expires) {
            None => Ok(expires),
            Some(_) => Err(Refusal::Wrong("challenge_mismatch".into())),
        }
    }

    pub(super) fn typing_key(&self, challenge: String) -> Result<String, Refusal> {
        Ok(self.typing.public(self.end_of(&challenge)?))
    }

    fn read(&self, typed: Typed) -> Result<Passwords, Refusal> {
        match typed {
            Typed::Readable(passwords) => Ok(passwords),
            Typed::Encrypted { challenge, message } => self.decrypt(&challenge, &message),
        }
    }

    fn decrypt<T: DeserializeOwned>(&self, challenge: &str, message: &str) -> Result<T, Refusal> {
        // An old page, or a copy of something that was sent before.
        let unreadable = || Refusal::Wrong(UNREADABLE.into());
        let end = self.use_challenge(challenge).map_err(|_| unreadable())?;
        let typed = self.typing.open(challenge, end, message);
        typed.ok_or_else(unreadable)
    }

    /// Whether something from then still counts for `user`.
    fn still_counts(&self, user: &User, at: u64) -> bool {
        user.accepts_token_issued_at(at) && at >= self.rules.read().sign_ins_since
    }

    /// Whether it is a stranger who tries a password or code for `user`. The
    /// server may say what it likes: it needs what only the owner's browser,
    /// application or mail has.
    fn who_tries(&self, user: &User, shown: &Shown) -> Browser {
        let is_known = match shown {
            Shown::Nothing => false,
            Shown::Browser(_) => self.known_since(user, shown).is_some(),
            Shown::Token(token) => self.access_claims(token).is_ok_and(|c| {
                c.sub == user.id && c.has_scope(SCOPE_ACCOUNT) && self.still_counts(user, c.iat)
            }),
            Shown::Link(token) => self
                .open_alert_link(token.clone())
                .is_ok_and(|link| link.u == user.id && link.t >= user.alert_links_after),
        };
        if is_known {
            Browser::Known
        } else {
            Browser::New
        }
    }

    /// Since when `user` has known the browser, if that is what was shown.
    fn known_since(&self, user: &User, shown: &Shown) -> Option<u64> {
        match shown {
            Shown::Browser(cookie) => browsers::known_since(self.records_key(), user, cookie),
            _ => None,
        }
    }

    /// Whether this sign-in is more than a thief could have with a password and
    /// one code that they talked the owner into giving them.
    fn is_settled(&self, ticket: &Ticket) -> bool {
        let is_old = |since: u64| self.is_settled_since(since);
        ticket.passkey.is_some() || ticket.known_since.is_some_and(is_old)
    }

    /// Whether the owner has had the time to notice what came into being then.
    fn is_settled_since(&self, at: u64) -> bool {
        at.saturating_add(self.rules.read().new_method_wait) <= self.now()
    }

    /// Fails if a policy of their organisation is against it. Otherwise, says until when
    /// that is so.
    fn check_policies(&self, visit: &Visit<'_>) -> Result<u64, Refusal> {
        let answer = self.policies.lock().check(visit);
        let (policy, missing) = match answer {
            Ok(until) => return Ok(until),
            Err(against) => against,
        };
        self.record(
            Event::new(visit.user.id.to_string(), POLICY_REFUSED, Outcome::Denied)
                .tenant(visit.user.tenant_id)
                .ip(visit.address.map(ToString::to_string))
                .detail("client_id", visit.client)
                .detail("policy", &policy)
                .detail("missing", &missing),
        )?;
        Err(Refusal::Policy { policy, missing })
    }

    /// The same for whoever wants tokens. An application on a server asks from there, so
    /// what counts is where its user has signed in. All others run where the user is.
    fn check_policies_again(
        &self,
        grant: &Grant,
        user: &User,
        client: &OAuthClient,
        sender: &Sender,
    ) -> Result<u64, Refusal> {
        let address = if client.is_with_its_users() {
            &sender.ip
        } else {
            &grant.address
        };
        self.check_policies(&Visit {
            user,
            client: &grant.client,
            for_admins: grant.is_for_admins(),
            amr: &grant.amr,
            address: address.as_deref(),
            computer: grant.computer,
            confirmed: Some(self.is_confirmed(grant, user)),
            now: self.now(),
        })
    }

    /// Whether whoever has this is in a browser that the owner has confirmed. That is a
    /// matter of its key: a server that somebody has taken over sees all else that a
    /// browser sends, and could send it along with a key of its own.
    fn is_confirmed(&self, grant: &Grant, user: &User) -> bool {
        let key = grant.key.as_deref();
        key.is_some_and(|key| browsers::is_confirmed(self.records_key(), user, key))
    }

    /// `why`, or what the owner can do about it.
    fn or_to_confirm(
        &self,
        why: Refusal,
        grant: Grant,
        nonce: Option<String>,
        user: &User,
    ) -> Refusal {
        let is_all = matches!(
            why,
            Refusal::Policy {
                missing: Missing::Device(Device::Confirmed),
                ..
            }
        );
        // No other application has a page that the link could lead to.
        let can_be = grant.client.starts_with(CONSOLE) && grant.key.is_some();
        if !is_all || !can_be || user.email.is_none() {
            return why;
        }
        let code = random::token();
        let sealed = match self.codes.get() {
            Some(key) => key.seal(&browser_code_context(user.id), code.as_bytes()),
            None => code.clone(),
        };
        let now = self.now();
        let waiting = Waiting {
            grant,
            nonce,
            code,
            until: now + CONFIRM_FOR_SECS,
            at: now,
            by: self.run.id().into(),
        };
        Refusal::Unconfirmed(Unconfirmed {
            waiting: self.seal(WAITING, &waiting),
            code: sealed.into(),
            expires_in: CONFIRM_FOR_SECS,
        })
    }

    pub(super) fn who_waits(&self, waiting: String) -> Result<UserId, Refusal> {
        // Whoever has a browser can send anything here.
        let waiting: Option<Waiting> = self.open(WAITING, &waiting);
        waiting.map(|w| w.grant.user).ok_or(Refusal::Expired)
    }

    pub(super) fn confirm_browser(
        &self,
        waiting: String,
        answer: String,
        user: Box<User>,
        client: OAuthClient,
        sender: Sender,
    ) -> Result<Confirmed, Refusal> {
        if self.release.is_some() {
            return Err(super::release::denied());
        }
        let waiting: Waiting = self.open(WAITING, &waiting).ok_or(Refusal::Expired)?;
        let grant = waiting.grant;
        let user = self.check_owner(&grant, &user, &client)?;
        let now = self.now();
        if now >= waiting.until || !self.run.counts(&waiting.by, waiting.at) {
            return Err(Refusal::Expired);
        }
        let key = self.key_of(&sender)?;
        let key = key.ok_or_else(|| Refusal::Wrong(reason::NO_KEY.into()))?;
        let event = |action, outcome| {
            Event::new(user.id.to_string(), action, outcome)
                .tenant(user.tenant_id)
                .ip(sender.ip.clone())
                .detail("client_id", &client.client_id)
        };
        let expected = browsers::answer_with(&waiting.code, &key);
        if !hash::ct_eq(answer.as_bytes(), expected.as_bytes()) {
            let event = event(BROWSER_CONFIRMED, Outcome::Failure);
            self.record(event.detail("reason", reason::NO_CODE))?;
            return Err(Refusal::Wrong(reason::NO_CODE.into()));
        }
        // It has the message, so it is the owner's. But it isn't the one that has signed
        // in: something in between has put another key in the place of this one.
        if grant.key.as_ref() != Some(&key) {
            self.record(event(BROWSER_SWAPPED, Outcome::Denied))?;
            return Err(Refusal::Wrong(reason::OTHER_BROWSER.into()));
        }
        let (confirmed, mut owner) = (event(BROWSER_CONFIRMED, Outcome::Success), user.clone());
        let key = browsers::confirm(&self.records, &user, &key, now);
        owner.remember_key(key.clone());
        // It may be closed by now, or they may be somewhere else.
        let until = self.check_policies_again(&grant, &owner, &client, &sender)?;
        if !self.used.first_time(&waiting.code, waiting.until, now)? {
            return Err(Refusal::Expired);
        }
        self.record(confirmed)?;
        let scopes = grant.scopes.clone();
        let (nonce, wanted) = (waiting.nonce, scopes.clone());
        let tokens = self.issue(grant, wanted, nonce, &owner, sender.ip, until, None)?;
        Ok(Confirmed {
            key,
            tokens,
            scopes,
        })
    }

    /// From when on the ways to sign in count that somebody has just added to
    /// `user`. They could be a thief who wants to stay, so the owner gets some
    /// time to read their mail and put an end to it.
    fn new_counts_from(&self, user: &User, proof: &Proof) -> Result<u64, Refusal> {
        let is_settled = match proof {
            Proof::Ticket { ticket, flow } => self.is_settled(&self.ticket(ticket, user.id, flow)?),
            Proof::Token(caller) => self.check_caller(caller)?.1.settled,
            _ => false,
        };
        let (now, wait) = (self.now(), self.rules.read().new_method_wait);
        // Nobody has much to lose in an account that has only just been made.
        let is_new = user.created_at.saturating_add(wait) > now;
        // They have the link from whoever is at the machine, and nothing else to sign in with.
        let is_let_in = user.let_in_until > now;
        // Somebody else may be sitting in the server that passes this sign-in on.
        let is_settled = (is_settled || is_let_in) && self.held_until().is_none();
        let at_once = wait == 0 || is_settled || is_new;
        Ok(if at_once { 0 } else { now + wait })
    }

    // ---- accounts that nobody uses -------------------------------------

    pub(super) fn counted_since(&self) -> Result<u64, Refusal> {
        Ok(self.counting.lock().since())
    }

    pub(super) fn switched_off_at(&self, user: Box<User>) -> Result<Option<u64>, Refusal> {
        self.current(&user)?;
        let after = self.rules.read().unused_after;
        if after == 0 || user.for_emergencies || !user.is_active() {
            return Ok(None);
        }
        let used = unused::last_use(self.records_key(), &user).unwrap_or_default();
        let last = used.max(self.no_earlier_than(&user));
        Ok(Some(last.saturating_add(after)))
    }

    /// When it began to matter whether anybody uses `user`.
    fn no_earlier_than(&self, user: &User) -> u64 {
        let since = self.counting.lock().since();
        since.max(user.created_at).max(user.enabled_at)
    }

    /// Whether nobody has used `user` for so long that nobody can any more,
    /// even if the server hasn't got round to switching it off.
    fn is_unused(&self, user: &User) -> bool {
        let after = self.rules.read().unused_after;
        if after == 0 || user.for_emergencies {
            return false;
        }
        let is_over = |t: u64| self.now() >= t.saturating_add(after);
        // Checking a signature takes a while. This is usually enough.
        is_over(self.no_earlier_than(user))
            && unused::last_use(self.records_key(), user).is_none_or(is_over)
    }

    /// Whether anybody can use `user` at all.
    fn is_on(&self, user: &User) -> bool {
        user.is_active() && !self.is_unused(user)
    }

    fn new_ticket(&self, user: UserId, flow: String) -> Ticket {
        let now = self.now();
        Ticket {
            id: random::token(),
            user,
            flow,
            at: now,
            exp: now + self.rules.read().login_ttl,
            by: self.run.id().into(),
            password: None,
            otp: false,
            recovery: false,
            passkey: None,
            known_since: None,
            mail_code: None,
            complete: false,
        }
    }

    /// What `user` has shown before, with `flow`: the browser that comes with it,
    /// or the link or token. Whoever can only copy it from the store has neither.
    fn ticket(&self, sealed: &str, user: UserId, flow: &str) -> Result<Ticket, Refusal> {
        let mut ticket: Ticket = self
            .open(TICKET, sealed)
            .ok_or_else(|| Refusal::forbidden("make up a proof"))?;
        if ticket.user != user {
            return Err(Refusal::forbidden("use the proof of somebody else"));
        }
        if ticket.exp <= self.now() || !self.run.counts(&ticket.by, ticket.at) {
            return Err(Refusal::Expired);
        }
        if ticket.flow != flow {
            return Err(Refusal::forbidden(
                "go on with the sign-in of another browser",
            ));
        }
        if ticket.id.is_empty() {
            ticket.id = hash::fingerprint(sealed);
        }
        Ok(ticket)
    }

    /// The next step of a sign-in in the browser `flow`, for which the current
    /// password must have been given before.
    fn after_password(&self, sealed: &str, user: &User, flow: &str) -> Result<Ticket, Refusal> {
        let before = self.ticket(sealed, user.id, flow)?;
        if !matches!(before.password, Some((Which::Current, _))) {
            return Err(Refusal::forbidden("skip the password"));
        }
        if !self.still_counts(user, before.at) {
            return Err(Refusal::Expired);
        }
        Ok(Ticket {
            id: before.id,
            password: before.password,
            known_since: before.known_since,
            ..self.new_ticket(user.id, before.flow)
        })
    }

    /// The part of a sealed hash that a password is compared with.
    fn open_hash(&self, context: &[u8], stored: &str) -> Result<Vec<u8>, Refusal> {
        let opened = Sealed::parse(stored).and_then(|s| self.seal.open(context, s.sealed).ok());
        let broken = || Refusal::Failed("a password hash could not be opened".into());
        Ok(opened.ok_or_else(broken)?.to_vec())
    }

    /// Take as long as checking a password does.
    fn wrong_anyway(&self, password: &str, why: &str) -> Refusal {
        self.hasher.verify_dummy(password);
        Refusal::Wrong(why.into())
    }

    pub(super) fn check_password(
        &self,
        user: Option<Box<User>>,
        which: Which,
        typed: Typed,
        flow: String,
        from: Option<String>,
        shown: Shown,
    ) -> Result<Checked, Refusal> {
        let Passwords { password, .. } = self.read(typed)?;
        let Some(user) = user else {
            check_nobody(self.records_key());
            return Err(self.wrong_anyway(&password, "unknown_user"));
        };
        let user = self.current(&user)?;
        let browser = self.who_tries(&user, &shown);
        let found = self.find_password(&user, &[which], &password, browser);
        let is_wrong = matches!(&found, Err(Refusal::Wrong(why)) if why != TOO_MANY);
        let is_everywhere =
            is_wrong && browser == Browser::New && self.is_everywhere(&password, user.id);
        if self.decoys.is_account(user.id) {
            let (password, why) = match &found {
                Ok(_) => ("right", DECOY_BUT_RIGHT),
                Err(Refusal::Wrong(_)) => ("wrong", DECOY),
                Err(e) => return Err(e.clone()),
            };
            self.decoy_used("account", from, |event| {
                event
                    .tenant(user.tenant_id)
                    .target(user.id)
                    .detail("username", &user.username)
                    .detail("password", password)
            })?;
            // Whoever tries it learns nothing from the answer.
            return Err(Refusal::Wrong(why.into()));
        }
        if !self.is_on(&user) {
            let right = match found {
                Ok(_) => true,
                Err(Refusal::Wrong(_)) => false,
                Err(e) => return Err(e),
            };
            let why = match (user.status, right) {
                (UserStatus::Disabled, false) => off::DISABLED,
                (UserStatus::Disabled, true) => off::DISABLED_BUT_RIGHT,
                (_, false) => off::UNUSED,
                (_, true) => off::UNUSED_BUT_RIGHT,
            };
            return Err(Refusal::Wrong(why.into()));
        }
        let (_, stored) = match found {
            Err(Refusal::Wrong(_)) if is_everywhere => {
                return Err(Refusal::Wrong(REPEATED.into()));
            }
            found => found?,
        };
        let is_current = which == Which::Current;
        let upgraded = if is_current && self.hasher.needs_rehash(stored) {
            Some(self.hash_password(user.id, &password)?)
        } else {
            None
        };
        Ok(Checked {
            // This comes first. If a second factor begins to count right now, it may
            // be enough, but the server doesn't take one for enough that isn't.
            ticket: self.password_ticket(&user, which, stored, flow, &shown),
            needs_code: self.needs_code(&user, &shown),
            needs_factor: user.mfa.enabled(self.now()),
            leak: is_current.then(|| self.offer_lookup(&password)).flatten(),
            upgraded,
        })
    }

    /// Whether this wrong password has been tried on many accounts.
    fn is_everywhere(&self, password: &str, user: UserId) -> bool {
        let now = self.now();
        let repeated = &mut self.memory.lock().repeated;
        repeated.is_everywhere(password, user, now)
    }

    fn decoy_used(
        &self,
        what: &str,
        from: Option<String>,
        more: impl FnOnce(Event) -> Event,
    ) -> Result<(), Refusal> {
        let event = more(
            Event::new("system", "decoy.used", Outcome::Denied)
                .ip(from)
                .detail("decoy", what),
        );
        let detail = |name| event.details.get(name).map(String::as_str);
        // Printed with quotes, and without control characters.
        let which = detail("left_at").or(detail("username")).map(String::from);
        let sent_by = detail("sent_by").map(String::from);
        let from = event.source_ip.clone();
        let recorded = self.record(event);
        tracing::error!(
            what,
            ?which,
            ?from,
            sent_by,
            "somebody has used a decoy; they have been where it was left"
        );
        recorded
    }

    pub(super) fn check_decoy(
        &self,
        secret: String,
        from: Option<String>,
        by_other_site: bool,
    ) -> Result<bool, Refusal> {
        let Some(place) = self.decoys.place_of(&secret) else {
            return Ok(false);
        };
        self.decoy_used("secret", from, |event| {
            let event = event.detail("left_at", &place);
            if by_other_site {
                event.detail("sent_by", "the page of another site")
            } else {
                event
            }
        })?;
        Ok(true)
    }

    pub(super) fn bait(&self, address: String) -> Result<String, Refusal> {
        let ip: IpAddr = address
            .parse()
            .map_err(|_| Refusal::Failed("not an address".into()))?;
        let ip = match ip {
            IpAddr::V4(ip) => ip.to_ipv6_mapped(),
            IpAddr::V6(ip) => ip,
        };
        Ok(self.decoys.secret(Kind::ClientSecret, &Place::Given(ip)))
    }

    pub(super) fn decoy_client(&self) -> Result<String, Refusal> {
        Ok(self.decoys.client_id())
    }

    pub(super) fn decoy_account(&self) -> Result<UserId, Refusal> {
        Ok(self.decoys.account())
    }

    pub(super) fn audit_end(&self) -> Result<Option<KeptEnd>, Refusal> {
        // Whoever asks does so every few seconds.
        match self.audit.is_all_there() {
            Ok(true) => {}
            Ok(false) => {
                let event = Event::new("system", AUDIT_LOG_TOUCHED, Outcome::Failure);
                self.record(event)?;
            }
            Err(e) => tracing::error!(error = %e, "cannot look at the audit log"),
        }
        self.record_backups()?;
        let Some(end) = self.audit.end() else {
            return Ok(None);
        };
        let sealed = ends::seal(&self.seal, end, self.now(), self.has_operators);
        Ok(sealed.map(|sealed| KeptEnd {
            end,
            sealed,
            mailed_at: self.mailed_at.get().copied(),
            backup: self.noted.lock().last(),
        }))
    }

    fn record_backups(&self) -> Result<(), Refusal> {
        let now = self.now();
        let me = self.me();
        let others = self.keepers.lock().count(me.as_deref(), now) > 1;
        let mut noted = self.noted.lock();
        match noted.new_ones(&self.seal) {
            Ok(new) => {
                for (digest, event) in new {
                    self.record(event)?;
                    noted.is_on_record(digest, self.now());
                }
            }
            Err(e) => tracing::error!(error = %e, "cannot read which backups were made"),
        }
        if let Some(event) = noted.overdue(self.began, others, now) {
            self.record(event)?;
        }
        Ok(())
    }

    /// Audit logs that the store knows of and that aren't among these: which, how many
    /// records it had, and when that was.
    pub fn other_logs(
        &self,
        logs: &[Vec<iams_audit::Record>],
        kept: &[String],
    ) -> Vec<(String, u64, u64)> {
        let outlines: Vec<_> = logs.iter().map(|log| Outline::of(log)).collect();
        ends::missing(&self.seal, &outlines, kept)
    }

    pub(super) fn check_audit_ends(&self, kept: Vec<String>) -> Result<(), Refusal> {
        let Some(outline) = self.outline.lock().take() else {
            return Err(Refusal::forbidden(
                "ask twice where the audit log has ended",
            ));
        };
        let silence = self.losses.lock().silence(self.now());
        let ends = ends::compare(&self.seal, &outline, &kept);
        let was_cut = ends.iter().any(|e| e.action == AUDIT_LOG_CUT);
        self.losses.lock().has_ends(was_cut);
        let others = ends::others(&self.seal, &outline, &kept);
        self.keepers.lock().were_there(others);
        for event in silence.into_iter().chain(ends) {
            self.record_and_learn(event)?;
        }
        Ok(())
    }

    /// Something that may say that others were there before.
    fn record_and_learn(&self, event: Event) -> Result<(), Refusal> {
        let mut runs = self.runs.lock();
        runs.look_for_others(&event.action, &event.details);
        drop(runs);
        self.record(event)
    }

    pub(super) fn list_store(&self, part: StoreList) -> Result<Vec<(RecordKind, String)>, Refusal> {
        let now = self.now();
        let put_back = self.memory.lock().newest.find_put_back(&part.records, now);
        let compared = self.losses.lock().list(part, put_back, now);
        for event in compared.events {
            self.record_and_learn(event)?;
        }
        self.memory.lock().newest.is_known(&compared.put_back);
        Ok(compared.strange)
    }

    pub(super) fn look_at(&self, shown: Contents) -> Result<(), Refusal> {
        let genuine = records::genuine_in(self.records_key(), shown);
        let cards = genuine.users.iter().map(Record::card);
        let cards = cards.chain(genuine.roles.iter().map(Record::card));
        let cards = cards.chain(genuine.clients.iter().map(Record::card));
        let marked = cards.filter(|card| self.has_mark(card));
        let marked: Vec<_> = marked.map(records::fingerprint).collect();
        self.losses.lock().are_said(&marked);
        self.losses.lock().look_at(&genuine, self.now());
        self.settle()?;
        for user in &genuine.users {
            self.is_outdated(user)?;
            self.memory.lock().newest.is_told_of(user, self.now());
        }
        Ok(())
    }

    pub(super) fn tell_keepers(
        &self,
        got: Option<u64>,
        saved: Vec<(UserId, u64)>,
    ) -> Result<ForKeepers, Refusal> {
        // The others will know this one by it.
        self.put_on_record()?;
        let me = self.me();
        let runs = &mut *self.runs.lock();
        let keepers = &mut *self.keepers.lock();
        keepers.add_earlier(runs.untold());
        for (account, serial) in saved {
            if self.memory.lock().newest.is_saved_here(account, serial) {
                keepers.add(News::Saved { account, serial });
            }
        }
        keepers.add_alarms(self.memory.lock().alarms.untold());
        let who = (&*runs, me, self.order());
        Ok(keepers.tell(&self.seal, who, got, self.now()))
    }

    pub(super) fn hear_orders(&self, given: Vec<String>) -> Result<HeardOrders, Refusal> {
        let Some(orders) = &self.orders else {
            return Ok(HeardOrders::default());
        };
        let (before, now) = (orders.number(), self.now());
        let given = orders::opened(&self.seal, &given);
        let obeyed = orders.obey(&given, now, &mut |event| self.record(event))?;
        if let Some(keepers) = &obeyed.keepers {
            self.runs.lock().membership.allow(keepers);
            self.runs.lock().are_others(now);
            self.keepers.lock().are_others();
        }
        if let Some(why) = obeyed.ends {
            let _ = self.over.set(why);
        }
        Ok(HeardOrders {
            is_new: orders.number() != before,
            ends: self.ends().map(str::to_owned),
        })
    }

    /// Another instance goes by a later order than this one, and has done so for a while.
    /// The store should have it.
    fn is_an_order_missing(&self) -> Result<(), Refusal> {
        let (own, now) = (self.order(), self.now());
        let mut behind = self.behind.lock();
        if behind.order <= own {
            behind.since = None;
            return Ok(());
        }
        let since = *behind.since.get_or_insert(now);
        if now < since.saturating_add(HEARD_WITHIN_SECS) || behind.told == behind.order {
            return Ok(());
        }
        let event = Event::new("system", ORDERS_MISSING, Outcome::Failure)
            .detail("here", own)
            .detail("elsewhere", behind.order);
        self.record(event)?;
        behind.told = behind.order;
        Ok(())
    }

    pub(super) fn hear_keepers(
        &self,
        messages: Vec<String>,
        signs: Option<Vec<String>>,
    ) -> Result<HeardKeepers, Refusal> {
        let now = self.now();
        let mut keepers = self.keepers.lock();
        let heard = keepers.hear(&self.seal, &messages, signs.as_deref(), now);
        drop(keepers);
        for alarm in heard.alarms.clone() {
            let rules = self.rules.read().hold;
            let event = self.memory.lock().alarms.hear(alarm, rules, now);
            if let Some(event) = event {
                self.record(event)?;
            }
        }
        for event in heard.missing_events().chain(heard.behind.iter().cloned()) {
            self.record(event)?;
        }
        for stranger in &heard.strangers {
            let event = Event::new("system", INSTANCE_REFUSED, Outcome::Denied);
            self.record(match stranger {
                Some(keeper) => event.detail("keeper", keeper),
                None => event,
            })?;
        }
        {
            let mut behind = self.behind.lock();
            if heard.order > behind.order {
                // This one may have heard of those before.
                (behind.order, behind.since) = (heard.order, None);
            }
        }
        if signs.is_some() {
            self.is_an_order_missing()?;
        }
        self.hear_who_began(&heard.began)?;
        for name in &heard.older {
            let event = self.runs.lock().hear_of_older(name, now);
            if let Some(event) = event {
                self.record(event)?;
            }
        }
        for letter in heard.messages {
            self.hear_letter(letter)?;
        }
        if signs.is_some() {
            *self.heard_at.lock() = Some(now);
            self.settle()?;
        }
        Ok(HeardKeepers {
            strange: heard.strange,
            is_new: heard.is_new,
        })
    }

    fn hear_who_began(&self, all: &[Began]) -> Result<(), Refusal> {
        let me = self.me();
        for began in all {
            let events = self.runs.lock().hear(began, me.as_deref(), self.now());
            for event in events {
                self.record(event)?;
            }
        }
        Ok(())
    }

    /// One message. Whoever has a copy of the keys can write one, too, but not with the mark
    /// of a keeper that is known. Without it, only what is taken away counts.
    fn hear_letter(&self, letter: Letter) -> Result<(), Refusal> {
        let now = self.now();
        self.hear_who_began(&letter.began)?;
        let is_by_another = {
            let runs = self.runs.lock();
            runs.is_by_a_keeper(&letter.json) || runs.may_be_older(now)
        };
        for (target, serial, changes, event) in letter.signed {
            let event = match is_by_another {
                true => event,
                false => event.detail(UNMARKED, "yes"),
            };
            self.hear_signed((target, serial, changes, event))?;
        }
        if is_by_another {
            for (account, serial) in letter.saved {
                let newest = &mut self.memory.lock().newest;
                newest.is_saved_elsewhere(account, serial, now);
            }
            self.losses.lock().are_said(&letter.versions);
        }
        Ok(())
    }

    fn hear_signed(
        &self,
        (target, serial, changes, event): (String, u64, String, Event),
    ) -> Result<(), Refusal> {
        let is_known = {
            let newest = &self.memory.lock().newest;
            newest.has_heard(&target, serial, &changes)
        };
        if !is_known {
            // For the next start as well.
            let recorded = self.audit.record(self.now(), event);
            let recorded = recorded.map_err(|e| Refusal::Failed(e.to_string()))?;
            self.memory.lock().newest.hear(&recorded);
            self.losses.lock().hear(&recorded);
        }
        Ok(())
    }

    /// Learn from the log of another instance with the same store what was taken away
    /// there. It must have been verified. Only before anybody can reach the server.
    pub fn learn_from(&self, log: &[iams_audit::Record]) -> Result<(), Refusal> {
        self.is_starting()?;
        let signed = log.iter().filter_map(News::in_log);
        for signed in signed.filter_map(News::signed_elsewhere) {
            self.hear_signed(signed)?;
        }
        // Everything else that it has signed is genuine as well. Nobody needs that on record:
        // the next start finds what is made from it now.
        let mut losses = self.losses.lock();
        log.iter().for_each(|record| losses.hear(record));
        drop(losses);
        self.memory.lock().recovery_codes.extend(used_codes(log));
        Ok(())
    }

    pub(super) fn count_instances(&self) -> Result<InstancesThere, Refusal> {
        let me = self.me();
        let keepers = self.keepers.lock();
        Ok(InstancesThere {
            there: keepers.count(me.as_deref(), self.now()),
            behind: keepers.behind(),
        })
    }

    pub(super) fn tally(&self) -> Result<iams_audit::Tally, Refusal> {
        Ok(self.audit.tally())
    }

    pub(super) fn can_record(&self) -> Result<bool, Refusal> {
        Ok(self.audit.can_record(self.now()))
    }

    pub(super) fn notices(&self) -> Result<Vec<iams_audit::Bundle>, Refusal> {
        self.remind();
        self.look_for_made_up_marks();
        Ok(self.audit.take_bundles())
    }

    /// Whether there was an alarm that nobody has looked into.
    pub(super) fn has_open_alarm(&self) -> Result<bool, Refusal> {
        let rules = self.rules.read().hold;
        Ok(self.memory.lock().alarms.open(rules).is_some())
    }

    /// Say so again if it is time. There is somebody who asks every few seconds.
    fn remind(&self) {
        let (rules, now) = (self.rules.read().hold, self.now());
        let event = self.memory.lock().alarms.reminds(rules, now);
        // If it can't be recorded, nobody hears of it, and it is still time.
        if event.is_some_and(|event| self.record(event).is_ok()) {
            self.memory.lock().alarms.has_reminded(now);
        }
    }

    /// Only about people who have been signed out, or whoever has taken over the
    /// server could do that to anybody.
    pub(super) fn logout_token(
        &self,
        user: Box<User>,
        client: Box<OAuthClient>,
        session: Option<String>,
    ) -> Result<String, Refusal> {
        self.genuine_user(&user)?;
        self.genuine_client(&client)?;
        if user.tenant_id != client.tenant_id || client.backchannel_logout_uri.is_none() {
            return Err(Refusal::forbidden("tell the wrong application"));
        }
        let now = self.now();
        let is_due = match &session {
            None => logout::is_due(user.tokens_valid_after, now),
            Some(id) => {
                let mut ended = user.ended_sessions.iter();
                ended.any(|s| s.id == *id && logout::is_due(s.at, now))
            }
        };
        if !is_due {
            return Err(Refusal::Expired);
        }
        let claims = LogoutClaims {
            iss: &self.rules.read().issuer,
            sub: user.id.to_string(),
            sid: session,
            aud: &client.client_id,
            iat: now,
            exp: now + logout::TOKEN_TTL,
            jti: b64::encode(*random::bytes::<16>()),
            events: LogoutClaims::events(),
        };
        let key = self.tokens.active();
        jwt::issue(key, jwt::TYP_LOGOUT_TOKEN, &claims).map_err(not_signed)
    }

    pub(super) fn name_of_stranger(&self, typed: String) -> Result<String, Refusal> {
        Ok(self.typing.stranger(&typed))
    }

    pub(super) fn network_mark(
        &self,
        user: Box<User>,
        address: String,
    ) -> Result<Option<String>, Refusal> {
        let user = self.current(&user)?;
        Ok(network_of(&address).map(|network| self.typing.network(&user, &network)))
    }

    pub(super) fn check_new_password(
        &self,
        user: Box<User>,
        or_previous: bool,
        typed: Typed,
        flow: String,
        shown: Shown,
    ) -> Result<Replacing, Refusal> {
        let Passwords {
            password,
            new_password,
        } = self.read(typed)?;
        let user = self.current(&user)?;
        let which = [Which::Current, Which::Previous];
        let which = if or_previous { &which[..] } else { &which[..1] };
        let browser = self.who_tries(&user, &shown);
        let (which, stored) = self.find_password(&user, which, &password, browser)?;
        let new = new_password.unwrap_or_else(|| "".into());
        let problem = match self.rules.read().passwords.check(&new, &user.username) {
            Ok(()) if new == password => Some(PasswordProblem::Same),
            Ok(()) => None,
            Err(problem) => Some(problem),
        };
        let new = match problem {
            Some(problem) => Err(problem),
            None => Ok(NewPassword {
                hash: self.hash_password(user.id, &new)?,
                leak: self.offer_lookup(&new),
            }),
        };
        Ok(Replacing {
            ticket: self.password_ticket(&user, which, stored, flow, &shown),
            new,
        })
    }

    pub(super) fn invitation(&self, user: Box<User>) -> Result<String, Refusal> {
        if !user.is_waiting_for_owner() {
            return Err(Refusal::forbidden("invite somebody who is there already"));
        }
        let user = self.current(&user)?;
        // They may have come, or somebody has disabled the account, a moment ago.
        let is_waiting = user.is_waiting_for_owner();
        let email = user.email.as_deref().filter(|_| is_waiting);
        let email = email.ok_or(Refusal::Expired)?;
        let claims = InvitationClaims {
            u: user.id,
            e: hash::fingerprint(email),
            t: self.now(),
            until: None,
        };
        let token = self.seal.seal(INVITATION, &self.marked(&claims)?);
        Ok(match self.codes.get() {
            Some(key) => key.seal(&invitation_context(user.id), token.as_bytes()),
            None => token,
        })
    }

    /// Whether nobody can sign in to this account, because it is there to catch thieves.
    pub fn is_decoy(&self, id: UserId) -> bool {
        self.decoys.is_account(id)
    }

    /// The same for whoever is at the machine, and good for `secs`: they give the link to
    /// the owner of `user`, who doesn't need to have an address. Only before anybody can
    /// reach the server.
    pub fn local_invitation(&self, user: &User, secs: u64) -> Result<String, Refusal> {
        self.is_starting()?;
        let user = self.current(user)?;
        if !user.is_waiting_for_owner() {
            return Err(Refusal::forbidden("invite somebody who is there already"));
        }
        let now = self.now();
        let claims = InvitationClaims {
            u: user.id,
            e: hash::fingerprint(user.email.as_deref().unwrap_or_default()),
            t: now,
            until: Some(now.saturating_add(secs)),
        };
        Ok(self.seal.seal(INVITATION, &self.marked(&claims)?))
    }

    pub(super) fn open_invitation(&self, token: String) -> Result<Invited, Refusal> {
        let claims = self.invitation_claims(&token)?;
        let is_over = self.now().saturating_sub(claims.t) >= INVITATION_TTL_SECS
            || claims.until.is_some_and(|until| self.now() >= until)
            || claims.t < self.rules.read().sign_ins_since;
        Ok(Invited {
            user: claims.u,
            at: claims.t,
            is_over,
        })
    }

    fn invitation_claims(&self, token: &str) -> Result<InvitationClaims, Refusal> {
        let at = |claims: &InvitationClaims| claims.t;
        self.open_marked(INVITATION, token, INVITATION_TTL_SECS, at)
    }

    /// Whether whoever has this link may choose the first password.
    fn is_invited(&self, user: &User, token: &str) -> Result<(), Refusal> {
        let claims = self.invitation_claims(token)?;
        if claims.u != user.id {
            return Err(Refusal::forbidden("use the invitation of somebody else"));
        }
        // The address may have been a mistake, and somebody else's.
        let address = user.email.as_deref().unwrap_or_default();
        let is_theirs = hash::fingerprint(address) == claims.e;
        // If the account was taken back from somebody, theirs is worth nothing.
        let is_over =
            self.open_invitation(token.to_string())?.is_over || claims.t < user.alert_links_after;
        (is_theirs && !is_over && user.is_waiting_for_owner())
            .then_some(())
            .ok_or(Refusal::Expired)
    }

    pub(super) fn choose_first_password(
        &self,
        user: Box<User>,
        token: String,
        typed: Typed,
    ) -> Result<Result<NewPassword, PasswordProblem>, Refusal> {
        let user = self.current(&user)?;
        // Before anything that takes time.
        self.is_invited(&user, &token)?;
        let new = match typed {
            Typed::Readable(passwords) => passwords.new_password.unwrap_or_else(|| "".into()),
            Typed::Encrypted { challenge, message } => {
                let typed: FirstPassword = self.decrypt(&challenge, &message)?;
                typed.new_password
            }
        };
        if let Err(problem) = self.rules.read().passwords.check(&new, &user.username) {
            return Ok(Err(problem));
        }
        Ok(Ok(NewPassword {
            hash: self.hash_password(user.id, &new)?,
            leak: self.offer_lookup(&new),
        }))
    }

    /// Which of these the password is, and the stored hash of it. Counts as one
    /// guess.
    fn find_password<'a>(
        &self,
        user: &'a User,
        which: &[Which],
        password: &str,
        browser: Browser,
    ) -> Result<(Which, &'a str), Refusal> {
        let now = self.now();
        let context = password_context(user.id);
        let mut known = Vec::new();
        for which in which {
            let stored = match which {
                Which::Current => user.password_hash.as_ref(),
                Which::Previous => {
                    let previous = user.previous_password.as_ref();
                    previous.filter(|p| now < p.until).map(|p| &p.hash)
                }
            };
            if let Some(stored) = stored {
                known.push((*which, stored.as_str(), self.open_hash(&context, stored)?));
            }
        }
        if known.is_empty() {
            return Err(self.wrong_anyway(password, "no_password"));
        }
        self.guess(user.id, browser, || {
            let mut known = known.into_iter();
            let found = known.find(|(_, stored, result)| {
                let derived = self.hasher.derive(password, stored).unwrap_or_default();
                hash::ct_eq(&derived, result)
            });
            let (which, stored, _) = found.ok_or_else(|| Refusal::Wrong("bad_password".into()))?;
            Ok((which, stored))
        })
    }

    /// For an account, and of no use to anybody else.
    fn hash_password(&self, user: UserId, password: &str) -> Result<String, Refusal> {
        let hash = self.hasher.hash(password);
        let mut hash = hash.map_err(|e| Refusal::Failed(e.to_string()))?;
        self.seal_hash(&password_context(user), &mut hash, false)?;
        Ok(hash)
    }

    /// Whether somebody who has the password of `user` has to show that they get
    /// the mail as well.
    fn needs_code(&self, user: &User, shown: &Shown) -> bool {
        self.rules.read().codes_by_mail
            && user.email.is_some()
            && !user.mfa.enabled(self.now())
            && self.who_tries(user, shown) == Browser::New
    }

    fn password_ticket(
        &self,
        user: &User,
        which: Which,
        stored: &str,
        flow: String,
        shown: &Shown,
    ) -> String {
        let ticket = Ticket {
            password: Some((which, hash::fingerprint(stored))),
            known_since: self.known_since(user, shown),
            complete: which == Which::Current
                && !user.mfa.enabled(self.now())
                && !self.needs_code(user, shown),
            ..self.new_ticket(user.id, flow)
        };
        self.seal(TICKET, &ticket)
    }

    /// Whoever has seen the hash of a password could guess it on their own, so
    /// the server gets only the start, and an answer. Nothing without a list.
    fn offer_lookup(&self, password: &str) -> Option<Leak> {
        self.rules.read().password_recheck?;
        let hash = LookupHash::of(password);
        let leak = Leak {
            prefix: hash.prefix(),
            id: random::token(),
        };
        let now = self.now();
        let leaks = &mut self.memory.lock().leaks;
        if leaks.len() >= MOST_LEAKS {
            leaks.retain(|_, (until, _)| now < *until);
        }
        // It would be missed only by a lookup that has not been made yet.
        if leaks.len() < MOST_LEAKS {
            leaks.insert(leak.id.clone(), (now + LEAK_TTL_SECS, hash));
        }
        Some(leak)
    }

    pub(super) fn is_leaked(&self, id: String, near: Near) -> Result<bool, Refusal> {
        // Taken out, or asking again and again would spell out the hash.
        let offered = self.memory.lock().leaks.remove(&id);
        let now = self.now();
        let (_, hash) = offered
            .filter(|(until, _)| now < *until)
            .ok_or(Refusal::Expired)?;
        let found = near.values.len();
        if found > MOST_NEAR {
            return Err(Refusal::Failed("the list is too long".into()));
        }
        // Real lists cover next to nothing of what a hash can be. The answer to
        // one that covers half would be the next bit of this one.
        let possible = 1_u64.checked_shl(near.bits).unwrap_or(u64::MAX);
        if found as u64 * 1000 > possible {
            return Err(Refusal::Forbidden("spell out a password".into()));
        }
        Ok(hash.is_in(&near))
    }

    pub(super) fn check_client_secret(
        &self,
        client: OAuthClient,
        derived: String,
    ) -> Result<bool, Refusal> {
        self.genuine_client(&client)?;
        let ClientKind::Confidential { secret_hash } = &client.kind else {
            return Ok(false);
        };
        let result = self.open_hash(&client_context(&client.client_id), secret_hash)?;
        let derived = b64::decode(&derived).unwrap_or_default();
        Ok(hash::ct_eq(&derived, &result) && !self.has_old_secret(&client))
    }

    pub(super) fn check_client_assertion(
        &self,
        client: OAuthClient,
        assertion: String,
    ) -> Result<Result<Once, String>, Refusal> {
        self.genuine_client(&client)?;
        let no = |why: &str| Ok(Err(why.to_string()));
        let ClientKind::Keys { keys } = &client.kind else {
            return no("assertion_without_registered_key");
        };
        if self.has_old_secret(&client) {
            return no("assertion_with_unknown_key");
        }
        let keys: Vec<_> = keys
            .iter()
            .filter_map(|k| ClientKey::parse(k).ok())
            .collect();
        let issuer = self.rules.read().issuer.clone();
        let now = self.now();
        let signed = client_key::verify(&assertion, &keys, &client.client_id, &issuer, now);
        let signed = match signed {
            Ok(signed) => signed,
            Err(why) => return no(why),
        };
        // Nobody knows any more whether this one was used.
        if self.run.began_after(signed.made) {
            return no("assertion_from_before_the_start");
        }
        if !self.asserted.first_time(&signed.id, signed.expires, now)? {
            return no("assertion_used_before");
        }
        Ok(Ok(Once {
            what: signed.id,
            until: signed.expires,
        }))
    }

    pub(super) fn watch_key(&self) -> Result<[u8; 32], Refusal> {
        Ok(self.watch_key)
    }

    pub(super) fn exchange(
        &self,
        say: Option<String>,
        heard: Vec<String>,
    ) -> Result<Exchanged, Refusal> {
        self.exchange_with(0, say, heard)
    }

    /// The server with this number has just started, and has a machine of its own. Not a question:
    /// only for the process that knows which one that is.
    pub fn server_arrives(&self, server: u8) {
        self.instances.lock().arrives(server);
    }

    /// The answer to [`Ask::Exchange`] for one of several servers, each of
    /// which hears what the others have said.
    pub fn exchange_with(
        &self,
        server: u8,
        say: Option<String>,
        heard: Vec<String>,
    ) -> Result<Exchanged, Refusal> {
        let (now, instances) = (self.now(), &mut *self.instances.lock());
        // This is not for the server to say: it could keep others quiet.
        let reported = self.audit.take_shared(instances::MOST_REPORTED);
        let reported: Vec<_> = reported.into_iter().map(Reported::from).collect();
        // It may have been another server here that had it recorded.
        let from_here = (instances.has_several() && !reported.is_empty()).then(|| Told {
            at: now,
            said: String::new(),
            reported: reported.clone(),
            is_first: false,
        });
        let to_tell = if say.is_none() && reported.is_empty() {
            None
        } else {
            let say = say.unwrap_or_default();
            let sealed = instances.tell(server, &self.seal, say, reported, now);
            Some(sealed.ok_or_else(|| Refusal::Failed("too much to tell".into()))?)
        };
        let (mut heard, strange) = instances.hear(server, &self.seal, &heard, now);
        heard.extend(from_here);
        Ok(Exchanged {
            to_tell,
            heard,
            strange,
        })
    }

    /// Eight digits. With five tries for each, and five wrong ones for the account
    /// in 15 minutes, guessing one takes centuries.
    pub(super) fn mail_code(
        &self,
        user: Box<User>,
        ticket: String,
        flow: String,
    ) -> Result<MailCode, Refusal> {
        let user = self.current(&user)?;
        let ticket = self.after_password(&ticket, &user, &flow)?;
        let code = u64::from_be_bytes(*random::bytes()) % 100_000_000;
        let code = format!("{code:08}");
        let ticket = Ticket {
            mail_code: Some(code.clone()),
            ..ticket
        };
        let code = match self.codes.get() {
            Some(key) => key.seal(&mail_code_context(user.id), code.as_bytes()),
            None => code,
        };
        Ok(MailCode {
            code: code.into(),
            ticket: self.seal(TICKET, &ticket),
        })
    }

    pub(super) fn check_mail_code(
        &self,
        user: Box<User>,
        code: String,
        ticket: String,
        flow: String,
    ) -> Result<String, Refusal> {
        let user = self.current(&user)?;
        let next = self.after_password(&ticket, &user, &flow)?;
        // There is none in a ticket that another instance has made, of an
        // earlier version.
        let expected = self.ticket(&ticket, user.id, &flow)?.mail_code;
        let expected = expected.ok_or(Refusal::Expired)?;
        // Nobody is asked for one in a browser that the account knows.
        self.guess(user.id, Browser::New, || {
            hash::ct_eq(code.as_bytes(), expected.as_bytes())
                .then_some(())
                .ok_or_else(|| Refusal::Wrong("bad_code".into()))
        })?;
        if user.mfa.enabled(self.now()) {
            // Since the password, they have added one, or it has begun to count.
            return Err(Refusal::Expired);
        }
        let ticket = Ticket {
            complete: true,
            ..next
        };
        Ok(self.seal(TICKET, &ticket))
    }

    pub(super) fn know_browser(
        &self,
        user: Box<User>,
        fingerprint: String,
        proof: Proof,
    ) -> Result<KnownDevice, Refusal> {
        let user = self.current(&user)?;
        let is_enough = match proof {
            Proof::Setup => {
                self.is_starting()?;
                self.advance(Signed::Browsers)?;
                true
            }
            Proof::Ticket { ticket, flow } => {
                let ticket = self.ticket(&ticket, user.id, &flow)?;
                // The owner may have ended this sign-in, and had all browsers
                // forgotten with it.
                if !self.still_counts(&user, ticket.at) {
                    return Err(Refusal::Expired);
                }
                ticket.complete
            }
            _ => false,
        };
        if !is_enough {
            return Err(Refusal::forbidden("make a browser known"));
        }
        let now = self.now();
        Ok(KnownDevice {
            signature: browsers::sign(&self.records, &user, &fingerprint, now),
            fingerprint,
            last_seen: now,
            since: now,
        })
    }

    pub(super) fn is_known_browser(
        &self,
        user: Box<User>,
        browser: KnownDevice,
    ) -> Result<bool, Refusal> {
        let user = self.current(&user)?;
        Ok(browsers::is_signed(self.records_key(), &user, &browser))
    }

    /// Check a code, and remember it so that it doesn't work twice.
    fn use_totp(
        &self,
        user: UserId,
        sealed_seed: &str,
        code: &str,
        last_used_step: Option<u64>,
        browser: Browser,
    ) -> Result<u64, Refusal> {
        let seed = self
            .seal
            .open(&totp_context(user), sealed_seed)
            .map_err(|_| Refusal::Failed("the seed of an app could not be opened".into()))?;
        let (cfg, now) = (self.rules.read().totp, self.now());
        let step = self.guess(user, browser, || {
            let steps = &mut self.memory.lock().steps;
            let last = last_used_step.max(steps.get(&user).copied());
            // The time is what the clock here says. Otherwise an intruder could
            // find out today which codes will be right next week.
            let step = totp::verify(&seed, code, now, &cfg, last)
                .ok_or_else(|| Refusal::Wrong("bad_code".into()))?;
            steps.insert(user, step);
            Ok(step)
        })?;
        self.note_down(&Line::Used(user, step))?;
        Ok(step)
    }

    pub(super) fn check_totp(
        &self,
        user: Box<User>,
        code: String,
        ticket: Option<String>,
        flow: String,
        shown: Shown,
    ) -> Result<TotpAccepted, Refusal> {
        let user = self.current(&user)?;
        let browser = self.who_tries(&user, &shown);
        let ticket = match ticket {
            Some(password) => {
                let ticket = self.after_password(&password, &user, &flow)?;
                if user.mfa.has_passkey(self.now()) {
                    // No downgrade: a code can be phished, a passkey can't.
                    return Err(Refusal::Wrong("passkey_required".into()));
                }
                Ticket {
                    complete: true,
                    ..ticket
                }
            }
            None => self.new_ticket(user.id, flow),
        };
        let app = user.mfa.totp.as_ref();
        let app = app.ok_or_else(|| Refusal::Wrong("no_app".into()))?;
        if app.counts_from > self.now() {
            return Err(Refusal::Wrong(reason::TOO_NEW.into()));
        }
        let (seed, last) = (&app.sealed_secret, app.last_used_step);
        let step = self.use_totp(user.id, seed, &code, last, browser)?;
        let ticket = Ticket {
            otp: true,
            ..ticket
        };
        Ok(TotpAccepted {
            step,
            ticket: self.seal(TICKET, &ticket),
        })
    }

    pub(super) fn check_new_totp(
        &self,
        user: Box<User>,
        sealed_seed: String,
        code: String,
        shown: Shown,
    ) -> Result<u64, Refusal> {
        let user = self.current(&user)?;
        let browser = self.who_tries(&user, &shown);
        self.use_totp(user.id, &sealed_seed, &code, None, browser)
    }

    pub(super) fn use_recovery_code(
        &self,
        user: Box<User>,
        code: String,
        ticket: String,
        flow: String,
        shown: Shown,
    ) -> Result<CodeUsed, Refusal> {
        let mut user = self.current(&user)?;
        let browser = self.who_tries(&user, &shown);
        let ticket = self.after_password(&ticket, &user, &flow)?;
        let used = self.guess(user.id, browser, || {
            let before = user.mfa.recovery_hashes.clone();
            let right = recovery::consume(&mut user.mfa.recovery_hashes, &code);
            let left = &user.mfa.recovery_hashes;
            let used = before.into_iter().find(|h| !left.contains(h));
            let used = used.filter(|_| right);
            let used = used.ok_or_else(|| Refusal::Wrong("bad_code".into()))?;
            if user.mfa.codes_count_from > self.now() {
                return Err(Refusal::Wrong(reason::TOO_NEW.into()));
            }
            // An older copy of the account still has it.
            let codes = &mut self.memory.lock().recovery_codes;
            let with = codes.entry(used.clone());
            if with.or_insert_with(|| ticket.id.clone()) != &ticket.id {
                return Err(Refusal::Wrong("used_code".into()));
            }
            Ok(used)
        })?;
        self.sign_user(&mut user)?;
        let event = Self::signed_event(user.id.to_string(), &*user, records::CODE_USED);
        // Spent, and hashed. The next start reads it.
        self.record(event.detail(USED_CODE, used))?;
        let ticket = Ticket {
            recovery: true,
            complete: true,
            ..ticket
        };
        Ok(CodeUsed {
            user,
            ticket: self.seal(TICKET, &ticket),
        })
    }

    pub(super) fn check_passkey(
        &self,
        user: Box<User>,
        challenge: String,
        proof: PasskeyProof,
        ticket: Option<String>,
        flow: String,
    ) -> Result<PasskeyAccepted, Refusal> {
        let user = self.current(&user)?;
        let ticket = match ticket {
            Some(password) => self.after_password(&password, &user, &flow)?,
            None if self.rules.read().passwordless => self.new_ticket(user.id, flow),
            None => return Err(Refusal::forbidden("skip the password")),
        };
        self.use_challenge(&challenge)?;
        let wrong = |reason: &str| Refusal::Wrong(reason.into());
        let rp = RelyingParty::from_issuer(&self.rules.read().issuer);
        let rp = rp.ok_or_else(|| wrong("unavailable"))?;
        let mut passkeys = user.mfa.passkeys.iter();
        let passkey = passkeys
            .find(|p| p.credential_id == proof.credential_id)
            .ok_or_else(|| wrong("unknown_passkey"))?;
        let (Some(client_data), Some(authenticator_data), Some(signature)) = (
            b64::decode(&proof.client_data),
            b64::decode(&proof.authenticator_data),
            b64::decode(&proof.signature),
        ) else {
            return Err(wrong("malformed"));
        };
        let sign_count = rp
            .verify_assertion(
                &challenge,
                StoredCredential {
                    public_key: &b64::decode(&passkey.public_key).unwrap_or_default(),
                    sign_count: passkey.sign_count,
                    backup_eligible: passkey.synced,
                },
                Assertion {
                    client_data: &client_data,
                    authenticator_data: &authenticator_data,
                    signature: &signature,
                },
            )
            .map_err(|e| wrong(e.code()))?;
        if passkey.counts_from > self.now() {
            return Err(wrong(reason::TOO_NEW));
        }
        let ticket = Ticket {
            passkey: Some(passkey.synced),
            complete: true,
            ..ticket
        };
        Ok(PasskeyAccepted {
            sign_count,
            ticket: self.seal(TICKET, &ticket),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn finish(
        &self,
        request: String,
        ticket: String,
        flow: String,
        user: Box<User>,
        code_hash: String,
        ip: Option<String>,
        managed: bool,
        session: Option<String>,
    ) -> Result<Finished, Refusal> {
        let user = self.current(&user)?;
        let request = self.opened_request(&request)?;
        let ticket = self.ticket(&ticket, user.id, &flow)?;
        if ticket.flow != request.flow {
            return Err(Refusal::forbidden(
                "go on with the sign-in of another browser",
            ));
        }
        if ticket.mail_code.is_some() {
            return Err(Refusal::forbidden("skip the code from the mail"));
        }
        if !ticket.complete {
            return Err(Refusal::forbidden("skip the second factor"));
        }
        if user.tenant_id != request.tenant {
            return Err(Refusal::forbidden("sign in to another organisation"));
        }
        let now = self.now();
        if request.exp <= now || !self.is_on(&user) || !self.still_counts(&user, ticket.at) {
            return Err(Refusal::Expired);
        }
        // One sign-in is for one application, and for one area of the admin API.
        if !self.used.first_time(&ticket.id, ticket.exp, now)? {
            return Err(Refusal::forbidden("use one sign-in twice"));
        }
        let amr = how(&ticket);
        let known = ticket
            .known_since
            .is_some_and(|at| self.is_settled_since(at));
        let computer = Computer { known, managed };
        self.check_policies(&Visit {
            user: &user,
            client: &request.client,
            for_admins: is_for_admins(&request.scopes),
            amr: &amr,
            address: ip.as_deref(),
            computer,
            confirmed: None,
            now,
        })?;
        let before = session.as_deref();
        let session = self.begin_session(&user, ticket.at, &amr, ip.as_deref(), known, before);
        let (sid, session) = session.unzip();
        let mut event = Event::new(user.id.to_string(), "auth.login", Outcome::Success)
            .tenant(user.tenant_id)
            .ip(ip.clone())
            .detail("client_id", &request.client)
            .detail("amr", amr.join(" "));
        if let Some(sid) = &sid {
            event = event.detail("session", sid);
        }
        let grant = Grant {
            user: user.id,
            tenant: user.tenant_id,
            auth_time: ticket.at,
            amr,
            settled: self.is_settled(&ticket),
            sid,
            computer,
            ..self.grant_for_code(&request, code_hash, ip.as_deref())
        };
        if let Some(gate) = &self.release {
            let done = self.finished(request, &grant, &user, session);
            self.check_code(gate, &ticket, &user, &grant, &done)?;
            self.record(event)?;
            return Ok(done);
        }
        self.record(event)?;
        if user.for_emergencies {
            self.record(
                Event::new(user.id.to_string(), "emergency.used", Outcome::Success)
                    .tenant(user.tenant_id)
                    .target(user.id)
                    .ip(ip)
                    .detail("username", &user.username),
            )?;
        }
        Ok(self.finished(request, &grant, &user, session))
    }

    fn opened_request(&self, request: &str) -> Result<Request, Refusal> {
        self.open(REQUEST, request)
            .ok_or_else(|| Refusal::forbidden("make up a request"))
    }

    /// For a code with this hash, but nobody has it yet.
    fn grant_for_code(&self, request: &Request, code_hash: String, ip: Option<&str>) -> Grant {
        let now = self.now();
        let is_here = validate::is_on_this_computer(&request.redirect_uri);
        Grant {
            user: UserId(Default::default()),
            tenant: request.tenant,
            client: request.client.clone(),
            scopes: request.scopes.clone(),
            auth_time: 0,
            amr: Vec::new(),
            exp: now + self.rules.read().code_ttl,
            secret: code_hash,
            family: None,
            code: Some(CodeGrant {
                redirect_uri: request.redirect_uri.clone(),
                code_challenge: request.code_challenge.clone(),
                nonce: request.nonce.clone(),
                at: now,
                by: self.run.id().into(),
                network: ip.filter(|_| is_here).and_then(network_of),
            }),
            key: None,
            network: None,
            idle_until: None,
            settled: false,
            sid: None,
            address: ip.map(ToString::to_string),
            computer: Computer::default(),
        }
    }

    fn finished(
        &self,
        request: Request,
        grant: &Grant,
        user: &User,
        session: Option<NewSession>,
    ) -> Finished {
        Finished {
            approved_expiry: self.release.is_some().then_some(grant.exp),
            grant: self.seal(CODE, grant),
            saml: request.saml.then_some(request.client),
            redirect_uri: request.redirect_uri,
            auth_time: grant.auth_time,
            amr: grant.amr.clone(),
            last_use: unused::use_now(&self.records, user, self.now()),
            session,
        }
    }

    // ---- tokens --------------------------------------------------------

    /// Fails unless `grant` came with this `secret`, and `user` and `client`
    /// are the ones it was made for. Returns the account as it is now.
    fn check_grant(
        &self,
        grant: &Grant,
        secret: &str,
        user: &User,
        client: &OAuthClient,
    ) -> Result<Box<User>, Refusal> {
        let fingerprint = hash::fingerprint(secret);
        if !hash::ct_eq(fingerprint.as_bytes(), grant.secret.as_bytes()) {
            return Err(Refusal::forbidden(
                "use a code or refresh token it doesn't have",
            ));
        }
        self.check_owner(grant, user, client)
    }

    /// Whether it is for this user and application, and still counts.
    fn check_owner(
        &self,
        grant: &Grant,
        user: &User,
        client: &OAuthClient,
    ) -> Result<Box<User>, Refusal> {
        let user = self.current(user)?;
        self.genuine_client(client)?;
        let same = (user.id, user.tenant_id) == (grant.user, grant.tenant)
            && client.client_id == grant.client;
        if !same {
            return Err(Refusal::forbidden("issue tokens for somebody else"));
        }
        if !self.is_on(&user) || !self.still_counts(&user, grant.auth_time) {
            return Err(Refusal::Expired);
        }
        Ok(user)
    }

    /// What a code is good for, if whoever has it is the one who has asked for it. It is
    /// the first and last time. Returns the account as it is now.
    fn spend_code(
        &self,
        grant: &str,
        code: &str,
        verifier: &str,
        user: &User,
        client: &OAuthClient,
    ) -> Result<(Grant, CodeGrant, Box<User>), Refusal> {
        let made_up = || Refusal::forbidden("make up a code");
        let mut grant: Grant = self.open(CODE, grant).ok_or_else(made_up)?;
        let for_code = grant.code.take().ok_or_else(made_up)?;
        let user = self.check_grant(&grant, code, user, client)?;
        let challenge = hash::pkce_s256(verifier);
        if !hash::ct_eq(challenge.as_bytes(), for_code.code_challenge.as_bytes()) {
            return Err(Refusal::forbidden("use a code it doesn't have"));
        }
        if self.now() > grant.exp || !self.run.counts(&for_code.by, for_code.at) {
            return Err(Refusal::Expired);
        }
        if !self.used.first_time(&grant.secret, grant.exp, self.now())? {
            return Err(Refusal::forbidden("use a code twice"));
        }
        Ok((grant, for_code, user))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn redeem_code(
        &self,
        grant: String,
        code: String,
        verifier: String,
        redirect_uri: String,
        user: Box<User>,
        client: OAuthClient,
        sender: Sender,
    ) -> Result<Tokens, Refusal> {
        if client.saml().is_some() {
            return Err(Refusal::forbidden(
                "get tokens for an application that takes none",
            ));
        }
        let (mut grant, for_code, user) =
            self.spend_code(&grant, &code, &verifier, &user, &client)?;
        if redirect_uri != for_code.redirect_uri {
            return Err(Refusal::forbidden("use a code it doesn't have"));
        }
        let network = sender.ip.as_deref().and_then(network_of);
        let mut elsewhere = for_code
            .network
            .is_some_and(|was| network.is_some_and(|is| is != was));
        if elsewhere {
            let rules = self.rules.read();
            let admins_may = rules.admin_same_network == SameNetwork::Off;
            elsewhere = rules.localhost_codes != LocalhostCodes::Anywhere;
            if rules.localhost_codes == LocalhostCodes::SameNetwork
                || grant.is_for_admins() && !admins_may
            {
                return Err(Refusal::Wrong(reason::NOT_THIS_COMPUTER.into()));
            }
        }
        grant.exp = self.now() + self.rules.read().refresh_token_ttl;
        grant.key = self.key_of(&sender)?;
        if grant.is_for_admins() {
            let rules = self.rules.read();
            if rules.admin_requires_dpop && grant.key.is_none() {
                return Err(Refusal::Wrong(reason::NO_KEY.into()));
            }
            // Later than that, nobody lets them in anyway.
            let end = grant.auth_time.saturating_add(rules.admin_session_max_age);
            grant.exp = grant.exp.min(end);
            if rules.admin_same_network != SameNetwork::Off {
                grant.network = sender.ip.as_deref().and_then(network_of);
            }
        }
        let until = match self.check_policies_again(&grant, &user, &client, &sender) {
            Ok(until) => until,
            Err(why) => return Err(self.or_to_confirm(why, grant, for_code.nonce, &user)),
        };
        let scopes = grant.scopes.clone();
        let tokens = self.issue(grant, scopes, for_code.nonce, &user, sender.ip, until, None);
        tokens.map(|t| Tokens { elsewhere, ..t })
    }

    pub(super) fn refresh(
        &self,
        grant: String,
        token: String,
        scopes: Vec<String>,
        user: Box<User>,
        client: OAuthClient,
        sender: Sender,
    ) -> Result<Tokens, Refusal> {
        let grant: Grant = self
            .open(REFRESH, &grant)
            .ok_or_else(|| Refusal::forbidden("make up a refresh token"))?;
        let user = self.check_grant(&grant, &token, &user, &client)?;
        if scopes.is_empty() || !scopes.iter().all(|s| grant.scopes.contains(s)) {
            return Err(Refusal::forbidden(
                "give an application more than it may ask for",
            ));
        }
        let idle_until = grant.idle_until.unwrap_or(u64::MAX);
        let due_at = self.password_due_at(&grant.amr, grant.auth_time);
        let until = grant.exp.min(idle_until).min(due_at);
        if self.now() >= until {
            return Err(Refusal::Expired);
        }
        // Whoever has a copy of the token has neither of these.
        if grant.key.is_some() && self.key_of(&sender)? != grant.key {
            return Err(Refusal::Wrong(reason::OTHER_KEY.into()));
        }
        let network = sender.ip.as_deref().and_then(network_of);
        let check_network = self.rules.read().admin_same_network != SameNetwork::Off;
        if check_network && grant.network.is_some() && network != grant.network {
            return Err(Refusal::Wrong(reason::OTHER_NETWORK.into()));
        }
        if !self.refreshed.is_new(&grant.secret) {
            return Err(Refusal::forbidden("use a refresh token twice"));
        }
        let until = self.check_policies_again(&grant, &user, &client, &sender)?;
        self.issue(grant, scopes, None, &user, sender.ip, until, Some(&token))
    }

    /// The key that the sender of a token request has shown to have.
    fn key_of(&self, sender: &Sender) -> Result<Option<String>, Refusal> {
        let Some(possession) = &sender.possession else {
            return Ok(None);
        };
        // Used twice, it would be with a code or refresh token that was used
        // twice, and that is noticed.
        let proof = self.verify_possession(possession, None);
        Ok(Some(proof.map_err(|e| Refusal::Wrong(e.to_string()))?.key))
    }

    fn verify_possession(
        &self,
        possession: &Possession,
        token: Option<&str>,
    ) -> Result<dpop::Proof, DpopError> {
        let rules = self.rules.read();
        possession.verify(&rules.issuer, rules.admin_url.as_deref(), token, self.now())
    }

    /// When someone who signed in with a password has to do so again. It can
    /// only be compared with newly leaked ones while it is being typed: what
    /// is stored is a hash made to be useless for that.
    fn password_due_at(&self, amr: &[String], auth_time: u64) -> u64 {
        match self.rules.read().password_recheck {
            Some(after) if amr.iter().any(|m| m == "pwd") => auth_time.saturating_add(after),
            _ => u64::MAX,
        }
    }

    /// The only place where tokens are made: for a code, or in the place of the
    /// refresh token `before`. None is good any longer than `until`.
    #[allow(clippy::too_many_arguments)]
    fn issue(
        &self,
        grant: Grant,
        scopes: Vec<String>,
        nonce: Option<String>,
        user: &User,
        ip: Option<String>,
        until: u64,
        before: Option<&str>,
    ) -> Result<Tokens, Refusal> {
        let (rules, now) = (self.rules.read().clone(), self.now());
        let grant_type = match before {
            None => "authorization_code",
            Some(_) => "refresh_token",
        };
        let has = |s: &str| scopes.iter().any(|x| x == s);
        let access = AccessClaims {
            iss: rules.issuer.clone(),
            sub: user.id,
            aud: rules.issuer.clone(),
            exp: until.min(now + rules.access_token_ttl),
            iat: now,
            jti: random::token(),
            client_id: grant.client.clone(),
            scope: scopes.join(" "),
            tid: user.tenant_id,
            auth_time: grant.auth_time,
            amr: grant.amr.clone(),
            cnf: grant.key.clone().map(|jkt| Confirmation { jkt }),
            net: grant.network.clone(),
            settled: grant.settled && has(SCOPE_ACCOUNT),
        };
        let id = has(SCOPE_OPENID).then(|| IdClaims {
            iss: rules.issuer.clone(),
            sub: user.id,
            aud: grant.client.clone(),
            azp: grant.client.clone(),
            exp: until.min(now + rules.id_token_ttl),
            iat: now,
            auth_time: grant.auth_time,
            nonce,
            acr: acr(&grant.amr),
            amr: grant.amr.clone(),
            sid: grant.sid.clone(),
            tid: user.tenant_id,
            preferred_username: has(SCOPE_PROFILE).then(|| user.username.clone()),
            name: user.display_name.clone().filter(|_| has(SCOPE_PROFILE)),
            email: user.email.clone().filter(|_| has(SCOPE_EMAIL)),
        });
        let event = Event::new(&grant.client, "oauth.token", Outcome::Success)
            .tenant(user.tenant_id)
            .target(user.id)
            .ip(ip)
            .detail("grant_type", grant_type);
        // Keep the existing audit-before-signing sequence for a local key.
        // With an external key, first require a committed result. The token
        // still cannot leave the authority until the audit append succeeds.
        let external = if let Some(gate) = &self.release {
            let input = external::credential(&grant.secret)?;
            let family = if before.is_some() {
                grant.family.ok_or_else(super::release::denied)?
            } else {
                input
            };
            Some((gate, input, family, event))
        } else {
            self.record(event)?;
            None
        };
        let due_at = self.password_due_at(&grant.amr, grant.auth_time);
        let refresh = grant.scopes.iter().any(|s| s == SCOPE_OFFLINE_ACCESS);
        let refresh = refresh.then(|| {
            let token = Kind::RefreshToken.next(before);
            // An application that waits until its access token expires is in
            // time.
            let idle = rules.admin_idle_max.max(rules.access_token_ttl + 60);
            let grant = Grant {
                exp: grant.exp.min(due_at),
                family: external.as_ref().map(|e| e.2),
                secret: hash::fingerprint(&token),
                idle_until: grant.is_for_admins().then_some(now + idle),
                ..grant
            };
            FreshRefreshToken {
                approved_issue: external.is_some().then_some(now),
                expires_at: grant.exp.min(grant.idle_until.unwrap_or(u64::MAX)),
                grant: self.seal(REFRESH, &grant),
                token,
            }
        });
        if let Some((gate, input, family, event)) = external {
            let signed = self.check_tokens(
                gate,
                user,
                (input, family, before.is_some()),
                &access,
                id.as_ref(),
                refresh.as_ref(),
            )?;
            self.record(event)?;
            return Ok(Tokens {
                access_token: signed.access,
                id_token: Some(signed.identity),
                refresh,
                elsewhere: false,
                has_key: access.cnf.is_some(),
                expires_in: access.exp.saturating_sub(self.now()),
                last_use: unused::use_now(&self.records, user, now),
            });
        }
        let key = self.tokens.active();
        Ok(Tokens {
            access_token: jwt::issue_json(key, jwt::TYP_ACCESS_TOKEN, &self.marked(&access)?)
                .map_err(not_signed)?,
            id_token: id
                .map(|claims| jwt::issue(key, jwt::TYP_ID_TOKEN, &claims))
                .transpose()
                .map_err(not_signed)?,
            refresh,
            elsewhere: false,
            has_key: access.cnf.is_some(),
            expires_in: access.exp.saturating_sub(now),
            last_use: unused::use_now(&self.records, user, now),
        })
    }

    // ---- records -------------------------------------------------------

    fn log_change(&self, by: String, record: &impl Record, what: &str) -> Result<(), Refusal> {
        self.log_change_for(by, None, record, what)
    }

    fn log_change_for(
        &self,
        by: String,
        asked_by: Option<UserId>,
        record: &impl Record,
        what: &str,
    ) -> Result<(), Refusal> {
        let mut event = Self::signed_event(by, record, what);
        if let Some(id) = asked_by {
            event = event.detail("asked_by", id);
        }
        let recorded = self.audit.record(self.now(), event);
        let recorded = recorded.map_err(|e| Refusal::Failed(e.to_string()))?;
        self.memory.lock().newest.learn_from(&recorded);
        self.losses.lock().hear(&recorded);
        self.keepers.lock().signed(&recorded);
        Ok(())
    }

    fn signed_event(by: String, record: &impl Record, what: &str) -> Event {
        let (kind, id) = record.describe();
        let event = Event::new(by, SIGNED, Outcome::Success)
            .target(id)
            .detail("kind", kind)
            .detail("changes", what)
            // For the next start, see `Newest`.
            .detail("serial", record.card().serial)
            // For whoever compares the store with the log.
            .detail(FINGERPRINT, records::fingerprint(record.card()));
        if [records::CREATED, records::FOUND].contains(&what) {
            // Should it ever be gone, nothing else says who that was.
            event.detail(NAME, record.called())
        } else {
            event
        }
    }

    /// Nobody has a reason to touch an account that is a decoy, administrators
    /// included.
    fn look_out_for_decoys(&self, user: &User, by: &str) -> Result<(), Refusal> {
        if !self.decoys.is_account(user.id) {
            return Ok(());
        }
        self.decoy_used("account", None, |event| {
            event
                .tenant(user.tenant_id)
                .target(user.id)
                .detail("username", &user.username)
                .detail("changed_by", by)
        })
    }

    /// [`Proof::Setup`] is good for as long as nobody can reach the server.
    fn check_setup(&self) -> Result<(), Refusal> {
        self.is_starting()?;
        self.advance(Signed::Partly)
    }

    fn is_starting(&self) -> Result<(), Refusal> {
        let open = self.memory.lock().open;
        (!open)
            .then_some(())
            .ok_or_else(|| Refusal::forbidden("set itself up again"))
    }

    fn advance(&self, to: Signed) -> Result<(), Refusal> {
        let mut mark = self.mark.lock();
        mark.as_mut().map_or(Ok(()), |mark| mark.advance(to))
    }

    fn access_claims(&self, token: &str) -> Result<AccessClaims, Refusal> {
        let rules = self.rules.read();
        let expected = Validation {
            issuer: &rules.issuer,
            audience: &rules.issuer,
            typ: jwt::TYP_ACCESS_TOKEN,
            now: self.now(),
            leeway: rules.leeway,
        };
        jwt::decode(&self.tokens, token, &expected).map_err(|e| match e {
            JwtError::Expired => Refusal::Expired,
            _ => Refusal::forbidden("make up an access token"),
        })
    }

    /// Who is calling an API, from their token: with their account as it is now.
    /// [`Self::check_possession`] comes next.
    fn check_caller(&self, caller: &Caller) -> Result<(Caller, AccessClaims), Refusal> {
        let claims = self.access_claims(&caller.token)?;
        match self.origin_of_token(caller.token.clone())? {
            TokenOrigin::Keeper(_) | TokenOrigin::Enrolled | TokenOrigin::Older => {}
            // The server has asked before, and known better.
            TokenOrigin::Unknown | TokenOrigin::Copy => return Err(Refusal::Expired),
        }
        let user = *self.current(&caller.user)?;
        if (user.id, user.tenant_id) != (claims.sub, claims.tid) {
            return Err(Refusal::forbidden("use somebody else's access token"));
        }
        if !user.is_active() || !self.still_counts(&user, claims.iat) {
            return Err(Refusal::Expired);
        }
        if caller.roles.iter().any(|r| r.tenant_id != claims.tid) {
            return Err(Refusal::forbidden("use a role it made up"));
        }
        for role in &caller.roles {
            self.genuine_role(role)?;
        }
        let caller = Caller {
            user: self.with_what_counts(user, &caller.roles),
            ..caller.clone()
        };
        Ok((caller, claims))
    }

    /// If the token goes with a key of the application, that has signed this
    /// very request: the method,
    /// the address, and so whose account it is about. A server that belongs to
    /// somebody else can't make anything else of it.
    fn check_possession(
        &self,
        caller: &Caller,
        claims: &AccessClaims,
        about: &About<'_>,
        said: &Said,
    ) -> Result<(), Refusal> {
        let Some(Confirmation { jkt: key }) = &claims.cnf else {
            return Ok(());
        };
        let made_up = || Refusal::forbidden("use a token without its key");
        let possession = caller.possession.as_ref().ok_or_else(made_up)?;
        let proof = match self.verify_possession(possession, Some(&caller.token)) {
            Err(DpopError::WrongTime) => return Err(Refusal::Expired),
            proof => proof.map_err(|_| made_up())?,
        };
        if proof.key != *key {
            return Err(made_up());
        }
        // Nobody knows any more whether this one was used.
        if self.run.began_after(proof.made) {
            return Err(Refusal::Expired);
        }
        if !about.is_at(&possession.path)
            || possession.method == "GET"
            || !self
                .seen
                .first_time_for(&proof.id, &about.subject(), proof.expires, self.now())?
        {
            return Err(Refusal::forbidden("make something else of a request"));
        }
        // What is in the request is for the application to say, if it does.
        let is_that = |claim| said.is(claim, proof.made);
        if !proof.change.as_ref().is_none_or(is_that) {
            // Not an alarm: that is for what only a break-in brings about. And everybody can
            // write what they like about their own account.
            let is_own = matches!(about, About::Own(_));
            if !is_own && self.is_news(&format!("{NOT_AS_SHOWN} {}", claims.sub)) {
                let event = Event::new(claims.sub.to_string(), NOT_AS_SHOWN, Outcome::Denied)
                    .tenant(claims.tid)
                    .detail("client_id", &claims.client_id)
                    .detail("path", &possession.path);
                self.record(event)?;
            }
            return Err(Refusal::NotAsShown);
        }
        Ok(())
    }

    fn is_recent(&self, claims: &AccessClaims) -> Result<(), Refusal> {
        let age = self.now().saturating_sub(claims.auth_time);
        (age <= self.rules.read().step_up_max_age)
            .then_some(())
            .ok_or(Refusal::Expired)
    }

    /// Someone who may use this area of the admin API to do that. The same
    /// rules as in the API itself, which has already checked them and given
    /// better answers.
    fn check_admin(
        &self,
        caller: &Caller,
        claims: &AccessClaims,
        scope: &str,
        permission: &str,
    ) -> Result<(), Refusal> {
        if !claims.has_scope(scope) {
            return Err(Refusal::forbidden("use the token of one area for another"));
        }
        let (session, budget) = {
            let r = self.rules.read();
            if r.admin_requires_mfa && !claims.used_mfa() {
                return Err(Refusal::forbidden("administrate without a second factor"));
            }
            if r.admin_requires_passkey && !claims.used_passkey() {
                return Err(Refusal::forbidden("administrate without a passkey"));
            }
            if r.admin_requires_dpop && claims.cnf.is_none() {
                return Err(Refusal::forbidden("use a token without its key"));
            }
            (r.admin_session_max_age, r.admin_changes)
        };
        self.is_recent(claims)?;
        if self.now().saturating_sub(claims.auth_time) > session {
            return Err(Refusal::Expired);
        }
        if !self.may(caller, permission) {
            return Err(Refusal::forbidden("do what an administrator may not do"));
        }
        if let Some(most) = budget {
            let changes = &mut self.memory.lock().changes;
            if !count(changes, claims.sub, (most, 3600), self.now()) {
                return Err(Refusal::forbidden("make very many changes"));
            }
        }
        Ok(())
    }

    /// Whether `caller` has this built-in permission.
    fn may(&self, caller: &Caller, permission: &str) -> bool {
        let permission = Permission::parse(permission).expect("built in");
        let (user, roles, now) = (&caller.user, &caller.roles, self.now());
        rbac::authorize(user, roles, user.tenant_id, &permission, now).is_allowed()
    }

    /// `answer`, without an alarm if whoever makes the change, as the server shows them,
    /// has lost a role a moment ago.
    fn unless_over<T>(&self, proof: &Proof, answer: Result<T, Refusal>) -> Result<T, Refusal> {
        let (Proof::Token(caller)
        | Proof::Approval {
            approved_by: caller,
            ..
        }) = proof
        else {
            return answer;
        };
        if !matches!(answer, Err(Refusal::Forbidden(_))) {
            return answer;
        }
        let (user, now) = (&caller.user, self.now());
        let just_now = now.saturating_sub(JUST_NOW_SECS);
        let is_gone = |after: Box<User>| {
            // The number is the time, or more.
            !user.roles.is_subset(&after.roles) && after.card.serial > just_now
        };
        if user.role_has_ended(just_now, now) || self.current(user).is_ok_and(is_gone) {
            return Err(Refusal::Expired);
        }
        answer
    }

    /// The caller must hold every permission that `roles` add up to, and still at
    /// that Unix time.
    fn check_covers<'a>(
        caller: &Caller,
        roles: impl IntoIterator<Item = &'a RoleId>,
        at: u64,
    ) -> Result<(), Refusal> {
        for id in roles {
            let known = caller.roles.iter().find(|r| r.id == *id);
            // Without the record there is no telling what it stands for.
            let role = known.ok_or_else(|| Refusal::forbidden("hide a role"))?;
            let tenant = caller.user.tenant_id;
            let wanted = role.permissions.iter();
            if rbac::first_uncovered(&caller.user, &caller.roles, tenant, wanted, at).is_some() {
                return Err(Refusal::forbidden(
                    "reach further than an administrator may",
                ));
            }
        }
        Ok(())
    }

    /// Whether administrators may give this role to somebody, until then or for
    /// good.
    fn may_give(&self, caller: &Caller, id: RoleId, until: Option<u64>) -> Result<(), Refusal> {
        Self::check_covers(caller, [&id], rbac::last_second(until))?;
        let most = self.rules.read().admin_role_max;
        let latest = self.now().saturating_add(most);
        let is_for_admins = |r: &Role| r.id == id && rbac::is_for_admins(r);
        let is_too_long = |latest: u64| until.is_none_or(|end| end > latest);
        if most == 0 || !is_too_long(latest) || !caller.roles.iter().any(is_for_admins) {
            return Ok(());
        }
        if !is_too_long(latest.saturating_add(JUST_NOW_SECS)) {
            // The clock was set back a moment ago.
            return Err(Refusal::Outdated);
        }
        Err(Refusal::forbidden("make an administrator for that long"))
    }

    /// Whether `ticket` is for a password that `user` still has.
    fn proves_password(ticket: &Ticket, user: &User, accept_previous: bool) -> bool {
        let Some((which, proven)) = &ticket.password else {
            return false;
        };
        let stored = match which {
            Which::Current => user.password_hash.as_ref(),
            Which::Previous => user
                .previous_password
                .as_ref()
                .filter(|_| accept_previous)
                .map(|p| &p.hash),
        };
        stored.is_some_and(|hash| hash::fingerprint(hash) == *proven)
    }

    /// Whether whoever has the link `token` has shown a password with it.
    fn has_password_too(
        &self,
        user: &User,
        token: &str,
        ticket: Option<&str>,
    ) -> Result<bool, Refusal> {
        let Some(ticket) = ticket else {
            return Ok(false);
        };
        let ticket = self.ticket(ticket, user.id, &hash::fingerprint(token))?;
        Ok(Self::proves_password(&ticket, user, true))
    }

    /// The browsers that `after` knows, once it has forgotten those of `before`.
    /// Whichever is still there was known already, or somebody uses it who has
    /// the owner's mail and password. That is what it takes to sign in with it.
    fn sign_browsers(&self, before: &User, after: &mut User, proof: &Proof) -> Result<(), Refusal> {
        let is_owner = match proof {
            Proof::Link { token, ticket } => {
                self.has_password_too(before, token, ticket.as_deref())?
            }
            _ => false,
        };
        // Everything that was signed so far has a smaller one.
        let number = before.card.serial.max(before.browsers_since);
        after.browsers_since = self.next_serial(after.id, number.saturating_add(1));
        let mut known = std::mem::take(&mut after.known_devices);
        known.retain_mut(|browser| {
            let was_known = browsers::is_signed(self.records_key(), before, browser);
            if !was_known {
                browser.since = self.now();
            }
            was_known || is_owner
        });
        for browser in &mut known {
            let (fingerprint, since) = (&browser.fingerprint, browser.since);
            browser.signature = browsers::sign(&self.records, after, fingerprint, since);
        }
        after.known_devices = known;
        Ok(())
    }

    /// Whether every sign-in method that is gone was added so late that it can
    /// be the work of whoever caused the alert. Older ones stay, or a password
    /// and a link would be all it takes to get around them.
    fn removes_only_suspects(before: &User, after: &User, alert_at: u64) -> bool {
        let app = before.mfa.totp.iter();
        let app = app.filter(|t| {
            let left = after.mfa.totp.as_ref();
            left.is_none_or(|l| l.sealed_secret != t.sealed_secret)
        });
        let passkeys = before.mfa.passkeys.iter();
        let passkeys = passkeys.filter(|p| {
            let mut left = after.mfa.passkeys.iter();
            !left.any(|l| l.credential_id == p.credential_id)
        });
        let added = app.map(|t| (t.enrolled_at, t.counts_from));
        let mut added = added.chain(passkeys.map(|p| (p.created_at, p.counts_from)));
        added.all(|(at, counts_from)| is_suspect(at, counts_from, alert_at))
    }

    /// Whether `proof` allows all these changes to `user`, which make it into
    /// `after`. Says who makes them.
    fn may_change(
        &self,
        user: &User,
        after: &User,
        changes: &BTreeSet<Change>,
        proof: &Proof,
    ) -> Result<By, Refusal> {
        let too_far = || Err(Refusal::forbidden("change an account without the owner"));
        // People choose their passwords through `check_new_password`. A server
        // that only passes on a sign-in has none to offer but its own.
        let chosen = after.password_hash.as_deref();
        let chosen = chosen.is_some_and(|hash| Sealed::parse(hash).is_some());
        // Whoever comes with a proof can tidy up as well.
        let tidying = |c: &Change| *c == Change::PreviousPasswordExpired;
        match proof {
            Proof::Setup => {
                self.check_setup()?;
                Ok(By::somebody("system"))
            }
            Proof::Nothing => {
                let unused = changes.contains(&Change::Unused) && self.is_unused(user);
                let ok = |c: &Change| match c {
                    Change::Unused | Change::SignedOut => unused,
                    c => tidying(c),
                };
                if !changes.iter().all(ok) {
                    return too_far();
                }
                Ok(By::somebody("system"))
            }
            Proof::Ticket { ticket, flow } => {
                let ticket = self.ticket(ticket, user.id, flow)?;
                let password = Self::proves_password(&ticket, user, false);
                let ok = |c: &Change| match c {
                    Change::Password => password && chosen,
                    Change::PreviousPassword | Change::SignedOut => password,
                    Change::PasskeyAdded | Change::RecoveryCodesReplaced => ticket.complete,
                    c => tidying(c),
                };
                if !changes.iter().all(ok) {
                    return too_far();
                }
                if !self.still_counts(user, ticket.at) {
                    return Err(Refusal::Expired);
                }
                Ok(By::somebody(user.id))
            }
            Proof::Link { token, ticket } => {
                let link = self.open_alert_link(token.clone())?;
                if link.u != user.id {
                    return Err(Refusal::forbidden("use the link of somebody else"));
                }
                if link.t < user.alert_links_after {
                    return Err(Refusal::Expired);
                }
                let password = self.has_password_too(user, token, ticket.as_deref())?;
                let ok = |c: &Change| match c {
                    Change::SignedOut | Change::BrowsersForgotten => true,
                    Change::Password => password && chosen,
                    Change::PreviousPassword
                    | Change::TotpRemoved
                    | Change::PasskeyRemoved
                    | Change::RecoveryCodesCleared
                    | Change::LinksCut => password,
                    c => tidying(c),
                };
                if !changes.iter().all(ok) || !Self::removes_only_suspects(user, after, link.t) {
                    return too_far();
                }
                Ok(By::somebody(user.id))
            }
            Proof::Invitation { token } => {
                self.is_invited(user, token)?;
                if !changes.iter().all(|c| *c == Change::Password && chosen) {
                    return too_far();
                }
                Ok(By::somebody(user.id))
            }
            Proof::Token(caller) => {
                let (caller, claims) = &self.check_caller(caller)?;
                if claims.has_scope(SCOPE_ACCOUNT) && user.id == claims.sub {
                    let said = Said::of_user(after, changes, &[]);
                    self.check_possession(caller, claims, &About::Own(changes), &said)?;
                    self.may_change_own(user, changes, caller, claims)?;
                    return Ok(By::somebody(claims.sub));
                }
                let about = About::Account(user.id, changes, &caller.roles);
                let said = Said::of_user(after, changes, &caller.roles);
                let said = said.with_source(user, after);
                self.check_possession(caller, claims, &about, &said)?;
                let may = self.may_administrate(user, changes, caller, claims);
                self.unless_over(proof, may)?;
                if self.takes_operators(user, changes, caller)? {
                    return Err(Refusal::forbidden("do without the operators"));
                }
                if self.rules.read().admin_requires_approval
                    && changes.iter().any(Change::opens_a_door)
                {
                    return Err(Refusal::forbidden("do without a second administrator"));
                }
                Ok(By::administrator(claims.sub))
            }
            Proof::Approval {
                request,
                asked_by,
                approved_by: caller,
                signatures,
            } => {
                let (caller, claims) = &self.check_caller(caller)?;
                let request: Asked = self
                    .open(APPROVAL, request)
                    .ok_or_else(|| Refusal::forbidden("make up a request"))?;
                let said = Said::of_user(after, changes, &caller.roles);
                let said = said.in_answer_to(&request.change);
                self.check_possession(caller, claims, &About::Approval(&request.id), &said)?;
                let may = self.may_administrate(user, changes, caller, claims);
                self.unless_over(proof, may)?;
                let needs = self.takes_operators(user, changes, caller)?;
                self.is_approved(&request, signatures, needs, request.by == claims.sub)?;
                self.check_request(&request, asked_by, user, after, changes)?;
                Ok(By::administrator(claims.sub))
            }
            // The authority has made this change itself.
            Proof::Session { .. } => Ok(By::somebody(user.id)),
            Proof::Provisioning { token, from, roles } => {
                let source = self.good_source(token, from.as_deref())?;
                let key = self.records_key();
                let is_admin = sources::may_be_admin(key, user, roles, self.now());
                sources::may_change(&source, user, after, changes, is_admin)?;
                if changes.contains(&Change::Disabled) {
                    self.may_switch_off(&source)?;
                }
                Ok(By::somebody(source.name))
            }
        }
    }

    /// Whether this is what was asked for, and nothing has happened since that
    /// speaks against it.
    fn check_request(
        &self,
        request: &Asked,
        asked_by: &User,
        user: &User,
        after: &User,
        changes: &BTreeSet<Change>,
    ) -> Result<(), Refusal> {
        let something_else = || Refusal::forbidden("have one change approved and make another");
        if (request.user, request.by) != (user.id, asked_by.id) {
            return Err(something_else());
        }
        let asked_by = self.current(asked_by)?;
        let now = self.now();
        if now.saturating_sub(request.at) >= APPROVAL_TTL_SECS
            || request.at < self.rules.read().sign_ins_since
            || (request.serial, request.by_serial) != (user.card.serial, asked_by.card.serial)
            || asked_by.role_has_ended(request.at, now)
        {
            return Err(Refusal::Outdated);
        }
        let mut wanted = user.clone();
        request.change.apply(&mut wanted, now);
        let doors = |changes: &BTreeSet<Change>| -> BTreeSet<Change> {
            let all = changes.iter().copied();
            all.filter(Change::opens_a_door).collect()
        };
        let asked_for = records::changes(user, &wanted, now).map_err(Refusal::forbidden)?;
        if doors(&asked_for) != doors(changes) || wanted.email != after.email {
            return Err(something_else());
        }
        Ok(())
    }

    /// The account API.
    fn may_change_own(
        &self,
        user: &User,
        changes: &BTreeSet<Change>,
        caller: &Caller,
        claims: &AccessClaims,
    ) -> Result<(), Refusal> {
        let otp = match &caller.ticket {
            Some(ticket) => {
                let with = hash::fingerprint(&caller.token);
                self.ticket(ticket, user.id, &with)?.otp
            }
            None => false,
        };
        for change in changes {
            let ok = match change {
                Change::SignedOut | Change::PreviousPasswordExpired => continue,
                Change::TotpAdded | Change::PasskeyRemoved | Change::RecoveryCodesCleared => true,
                Change::RecoveryCodesReplaced => otp || changes.contains(&Change::TotpAdded),
                // Nobody signs in with one that doesn't count yet, so the owner
                // has no code to show if somebody else has added it.
                Change::TotpRemoved => {
                    let just_now = self.now().saturating_sub(JUST_NOW_SECS);
                    otp || !user.mfa.totp_enabled(just_now)
                }
                _ => false,
            };
            if !ok {
                return Err(Refusal::forbidden("change an account without the owner"));
            }
            self.is_recent(claims)?;
        }
        Ok(())
    }

    /// The admin API. One token opens one area of it.
    fn may_administrate(
        &self,
        target: &User,
        changes: &BTreeSet<Change>,
        caller: &Caller,
        claims: &AccessClaims,
    ) -> Result<(), Refusal> {
        let too_far = || Err(Refusal::forbidden("do what an administrator may not do"));
        if target.tenant_id != claims.tid {
            return too_far();
        }
        let now = self.now();
        let all = |ok: fn(&Change) -> bool| changes.iter().all(ok);
        if claims.has_scope(SCOPE_ADMIN_ROLES) {
            self.check_admin(caller, claims, SCOPE_ADMIN_ROLES, builtin::ROLES_ASSIGN)?;
            for change in changes {
                match change {
                    Change::RoleGiven(role) => self.may_give(caller, *role, None)?,
                    Change::RoleLent(role, end) => self.may_give(caller, *role, Some(*end))?,
                    // The account's other roles matter, too.
                    Change::RoleTaken(_) => Self::check_covers(caller, target.roles_at(now), now)?,
                    Change::PreviousPasswordExpired => {}
                    _ => return too_far(),
                }
            }
            return Ok(());
        }
        let (scope, permission, ok) = if claims.has_scope(SCOPE_ADMIN_RECOVERY) {
            if target.id == claims.sub {
                return too_far();
            }
            let ok = all(|c| {
                matches!(
                    c,
                    Change::TotpRemoved
                        | Change::PasskeyRemoved
                        | Change::RecoveryCodesCleared
                        | Change::SignedOut
                        | Change::PreviousPasswordExpired
                )
            });
            (SCOPE_ADMIN_RECOVERY, builtin::USERS_MFA_RESET, ok)
        } else {
            let ok = all(|c| {
                matches!(
                    c,
                    Change::Email
                        | Change::LinksCut
                        | Change::Provisioned
                        | Change::Enabled
                        | Change::Disabled
                        | Change::ForEmergencies
                        | Change::NotForEmergencies
                        | Change::SignedOut
                        | Change::PreviousPasswordExpired
                )
            });
            (SCOPE_ADMIN_USERS, builtin::USERS_WRITE, ok)
        };
        if !ok {
            return too_far();
        }
        self.check_admin(caller, claims, scope, permission)?;
        Self::check_covers(caller, target.roles_at(now), now)?;
        let opens = changes.iter().any(Change::opens_a_door);
        match rbac::out_of_reach(&caller.user, &caller.roles, target, opens, now) {
            Some(_) => Err(Refusal::forbidden("become an administrator for longer")),
            None => Ok(()),
        }
    }

    /// An administrator who may do this, for records other than accounts.
    fn administrator(
        &self,
        proof: &Proof,
        (about, said): (&About<'_>, &Said),
        scope: &str,
        permission: &str,
    ) -> Result<Caller, Refusal> {
        let Proof::Token(caller) = proof else {
            return Err(Refusal::forbidden("do without an administrator"));
        };
        let (caller, claims) = self.check_caller(caller)?;
        self.check_possession(&caller, &claims, about, said)?;
        let may = self.check_admin(&caller, &claims, scope, permission);
        self.unless_over(proof, may)?;
        Ok(caller)
    }

    /// Encrypt a hash that is still an ordinary one, from the configuration or
    /// freshly made. One that is encrypted already has to belong there.
    ///
    /// The server makes some of them, and it makes them like the authority does.
    /// A weaker one would be easy to guess for whoever gets the keys one day, and
    /// one that takes an hour would keep everybody else waiting. What was there
    /// `at_the_start` may be older.
    fn seal_hash(
        &self,
        context: &[u8],
        stored: &mut String,
        at_the_start: bool,
    ) -> Result<(), Refusal> {
        if Sealed::parse(stored).is_some() {
            return self.open_hash(context, stored).map(drop);
        }
        if !at_the_start && self.hasher.needs_rehash(stored) {
            return Err(Refusal::forbidden("use a hash with settings of its own"));
        }
        let sealed = Sealed::from_phc(stored, |result| self.seal.seal(context, result));
        let broken = || Refusal::Failed("a password hash is not an Argon2id hash".into());
        *stored = sealed.ok_or_else(broken)?;
        Ok(())
    }

    pub(super) fn change_user(
        &self,
        before: Option<Box<User>>,
        after: Box<User>,
        proof: Proof,
    ) -> Result<Box<User>, Refusal> {
        let (now, mut after) = (self.now(), after);
        let mut asked_by = None;
        let mut takes_away = false;
        let mut about_admin = None;
        let mut approval = None;
        let made_from = before.clone();
        let (by, what) = if let Some(shown) = before {
            // Saving it may have failed the last time, and the server makes the
            // same change to an older version again.
            let before = self.current(&shown)?;
            let is_behind = before != shown;
            let wanted = is_behind.then(|| after.clone());
            if is_behind {
                *after = on_top_of(&before, &shown, *after);
            }
            if let Proof::Session { session } = &proof {
                *after = self.without_session(&before, session)?;
            }
            after.card = before.card.clone();
            after.appointments.clone_from(&before.appointments);
            records::set_times(&before, &mut after, now, 0);
            let changes = records::changes(&before, &after, now).map_err(Refusal::forbidden)?;
            if is_behind && matches!(proof, Proof::Provisioning { .. }) {
                // It may have been told off, or lost the account, a moment ago.
                return Err(Refusal::Outdated);
            }
            if changes.is_empty() {
                if is_behind && !is_genuine(self.records_key(), &*after) {
                    return self.catch_up(after, &shown);
                }
                return Ok(after);
            }
            // If nobody has used an account, but then somebody does, it stays on.
            takes_away =
                changes.iter().any(Change::takes_away) && !changes.contains(&Change::Unused);
            let by = self.may_change(&before, &after, &changes, &proof);
            let By { name: by, is_admin } = by.map_err(|no| match (&no, wanted) {
                (Refusal::Forbidden(_), Some(wanted)) if self.was_fine(&shown, &wanted, &proof) => {
                    Refusal::Outdated
                }
                _ => no,
            })?;
            approval = self.approval_of(&proof);
            after.appointments = Self::appointments(&before, &after, approval.as_ref());
            if changes.contains(&Change::Password) && !matches!(proof, Proof::Setup) {
                // Whoever knew the old one is there. What was tried before says nothing
                // about them any more, and the server has lifted the lockout.
                let refused = &mut self.memory.lock().refused;
                refused.retain(|(id, _), _| *id != after.id);
            }
            if changes.contains(&Change::Enabled) && after.has_left() {
                // Another system has just said so.
                return Err(Refusal::Expired);
            }
            if changes.contains(&Change::Provisioned)
                && !matches!(proof, Proof::Provisioning { .. })
                && !sources::may_hand_over(&self.sources.lock(), &before, &after)
            {
                return Err(Refusal::forbidden("make up what another system says"));
            }
            if changes.iter().any(Change::lets_in) {
                let from = self.new_counts_from(&before, &proof)?;
                records::set_times(&before, &mut after, now, from);
            }
            if changes.contains(&Change::BrowsersForgotten) {
                self.sign_browsers(&before, &mut after, &proof)?;
            }
            match &proof {
                Proof::Token(_) => self.look_out_for_decoys(&before, &by)?,
                Proof::Approval {
                    asked_by: first, ..
                } => {
                    asked_by = Some(first.id);
                    self.look_out_for_decoys(&before, &by)?;
                }
                _ => {}
            }
            let names: Vec<_> = changes.iter().map(ToString::to_string).collect();
            let names = names.join(", ");
            if is_admin && waits_for_an_alarm(&before, &after, &changes) {
                self.is_not_held(&by, after.id, &names)?;
            }
            about_admin = match &proof {
                Proof::Provisioning { roles, .. } => {
                    self.switches_off_admin(&before, &changes, roles, &by)
                }
                proof => {
                    let made = self.makes_admin(&after, &changes, proof);
                    if made.is_some() || self.opens_admin(&before, &changes, proof) {
                        self.may_give_powers()?;
                    }
                    made
                }
            };
            (by, names)
        } else if matches!(proof, Proof::Setup) {
            self.check_setup()?;
            after.card = Card::default();
            ("system".into(), records::FOUND.into())
        } else if let Proof::Provisioning { token, from, .. } = &proof {
            let source = self.good_source(token, from.as_deref())?;
            sources::may_create(&source, &after)?;
            after.id = UserId::generate();
            (after.created_at, after.updated_at) = (now, now);
            after.card = Card::default();
            (source.name, records::CREATED.into())
        } else {
            let (scope, permission) = (SCOPE_ADMIN_USERS, builtin::USERS_WRITE);
            let said = Said::of_new_user(&after, self.decoys.is_account(after.id));
            let what = (&About::New("users"), &said);
            let caller = self.administrator(&proof, what, scope, permission)?;
            if after.tenant_id != caller.user.tenant_id || !records::is_blank(&after) {
                return Err(Refusal::forbidden(
                    "create an account that is more than new",
                ));
            }
            self.is_not_held(&caller.user.id.to_string(), &after.username, "created")?;
            // Nobody else has this ID, and it is as new as it says.
            let is_decoy = self.decoys.is_account(after.id);
            let id = is_decoy.then(|| self.decoys.account());
            after.id = id.unwrap_or_else(UserId::generate);
            (after.created_at, after.updated_at) = (now, now);
            after.card = Card::default();
            (caller.user.id.to_string(), records::CREATED.into())
        };
        let context = password_context(after.id);
        let is_setup = matches!(proof, Proof::Setup);
        if let Some(stored) = &mut after.password_hash {
            self.seal_hash(&context, stored, is_setup)?;
        }
        if let Some(previous) = &mut after.previous_password {
            self.seal_hash(&context, &mut previous.hash, is_setup)?;
        }
        if let Some((approved, _)) = &approval {
            self.record_approval(approved, &by, &after)?;
        }
        self.sign_user(&mut after)?;
        self.log_change_for(by, asked_by, &*after, &what)?;
        if let Some(event) = about_admin {
            self.record(event)?;
        }
        if let Some(shown) = made_from.filter(|_| takes_away) {
            let newest = &mut self.memory.lock().newest;
            newest.has_taken_away(&after, &shown);
        }
        Ok(after)
    }

    /// Whether the server could make this change to the version that it shows. If it
    /// can't any more, somebody has pressed a button twice, and the first time has
    /// used up the proof.
    fn was_fine(&self, shown: &User, wanted: &User, proof: &Proof) -> bool {
        let is_for_once = matches!(proof, Proof::Ticket { .. } | Proof::Link { .. });
        let mut after = wanted.clone();
        after.card = shown.card.clone();
        let now = self.now();
        records::set_times(shown, &mut after, now, 0);
        let changes = records::changes(shown, &after, now);
        is_for_once && changes.is_ok_and(|c| self.may_change(shown, &after, &c, proof).is_ok())
    }

    /// What the security contacts should hear if `user` becomes an administrator.
    /// Whoever gets in likes to leave a second one behind, and the one whose
    /// sign-in they use for it may not be reading their mail any more.
    fn makes_admin(&self, user: &User, changes: &BTreeSet<Change>, proof: &Proof) -> Option<Event> {
        let (Proof::Token(caller)
        | Proof::Approval {
            approved_by: caller,
            ..
        }) = proof
        else {
            return None;
        };
        // For how long is said below.
        let given = changes.iter().find_map(|change| {
            let (id, end) = match change {
                Change::RoleGiven(id) => (id, None),
                Change::RoleLent(id, end) => (id, Some(*end)),
                _ => return None,
            };
            let is_it = |role: &&Role| {
                role.id == *id && is_genuine(self.records_key(), *role) && rbac::is_for_admins(role)
            };
            Some((caller.roles.iter().find(is_it)?, end))
        });
        let (role, end) = given?;
        let event = Event::new(
            caller.user.id.to_string(),
            ADMINISTRATOR_ADDED,
            Outcome::Success,
        )
        .tenant(user.tenant_id)
        .target(user.id)
        .detail("by", &caller.user.username)
        .detail("username", &user.username)
        .detail("role", &role.name);
        let event = match end {
            Some(end) => {
                let hours = end.saturating_sub(self.now()).div_ceil(3600);
                event.detail("hours", hours)
            }
            None => event,
        };
        Some(match proof {
            Proof::Approval {
                asked_by,
                signatures,
                ..
            } => {
                let event = event.detail("asked_by", &asked_by.username);
                match signatures.len() {
                    0 => event,
                    many => event.detail("operators", many),
                }
            }
            _ => event,
        })
    }

    /// Whether somebody opens the account of another administrator. That is as good as a
    /// new one.
    fn opens_admin(&self, user: &User, changes: &BTreeSet<Change>, proof: &Proof) -> bool {
        let (Proof::Token(caller)
        | Proof::Approval {
            approved_by: caller,
            ..
        }) = proof
        else {
            return false;
        };
        caller.user.id != user.id
            && changes.iter().any(Change::opens_a_door)
            && sources::may_be_admin(self.records_key(), user, &caller.roles, self.now())
    }

    /// The store has a version of `user` from before something was taken away,
    /// going by the audit log.
    /// For whoever has to see to it that somebody else can take over, and to hear of
    /// it if this isn't true.
    fn switches_off_admin(
        &self,
        user: &User,
        changes: &BTreeSet<Change>,
        roles: &[Role],
        source: &str,
    ) -> Option<Event> {
        let is_admin = sources::may_be_admin(self.records_key(), user, roles, self.now());
        (is_admin && changes.contains(&Change::Disabled)).then(|| {
            Event::new(source, ADMINISTRATOR_LEFT, Outcome::Success)
                .tenant(user.tenant_id)
                .target(user.id)
                .detail("username", &user.username)
        })
    }

    fn catch_up(&self, mut user: Box<User>, shown: &User) -> Result<Box<User>, Refusal> {
        self.sign_user(&mut user)?;
        self.log_change("system".into(), &*user, records::TAKEN_BEFORE)?;
        self.memory.lock().newest.has_taken_away(&user, shown);
        Ok(user)
    }

    /// An account from a backup, without what was taken from it since then, going by
    /// the audit log. The owner has more ways in than before if a password, a passkey or
    /// an app was replaced, and the log doesn't say which. Every sign-in ends, also one
    /// that somebody has kept a copy of. With `switch_off`, nobody can use the account
    /// until somebody has had a look at it, and if IAMS hasn't signed it, there is nothing in
    /// it that the owner could go on with. Without, whoever has the backup has said that it is
    /// in order. Only before anybody can reach the server.
    pub fn restored(&self, user: User, switch_off: bool) -> Result<User, Refusal> {
        self.is_starting()?;
        self.is_signed(&user)?;
        let mut after = self.without_what_was_taken(&user)?;
        let now = self.now();
        after.revoke_access_tokens(now);
        if switch_off {
            after.status = UserStatus::Disabled;
            if !self.has_made(&user) {
                aftermath::strip(&mut after, now);
            }
        }
        let mut what: Vec<_> = {
            let changes = records::changes(&user, &after, now).map_err(Refusal::forbidden)?;
            changes.iter().map(ToString::to_string).collect()
        };
        {
            let used = &self.memory.lock().recovery_codes;
            let left = &mut after.mfa.recovery_hashes;
            let before = left.len();
            left.retain(|code| !used.contains_key(code));
            if left.len() < before {
                what.push(records::CODE_USED.into());
            }
        }
        self.sign_user(&mut after)?;
        self.log_change("system".into(), &*after, &what.join(", "))?;
        Ok(*after)
    }

    /// An account for the authority of a new master key, `to`: the same person with the
    /// same roles, passkeys and password, but without anything that somebody else could
    /// have made or used who knew the old key: known browsers, links, the last password.
    /// If somebody else knows the password, that goes, and so do the app and the recovery
    /// codes, which were in the same hands. Only before anybody can reach the server.
    pub fn hand_over(&self, mut user: User, to: &Self, is_known: bool) -> Result<User, Refusal> {
        self.is_starting()?;
        self.genuine_user(&user)?;
        let (before, now) = (user.id, to.now());
        let is_decoy = self.decoys.is_account(before);
        if is_decoy {
            // Only the old key could tell that it is one.
            user.id = to.decoys.account();
        }
        user.previous_password = None;
        user.mfa.pending_totp = None;
        // After an attack, only its owner in a browser that is known here could have made
        // that password good again.
        let was_held_back = user.held_back.take().is_some();
        if (is_known || was_held_back) && !is_decoy || !self.can_open(&user, before) {
            user.password_hash = None;
            user.mfa.totp = None;
            user.mfa.recovery_hashes.clear();
        }
        if let Some(stored) = &mut user.password_hash {
            let (from, context) = (password_context(before), password_context(user.id));
            *stored = self.sealed_for(to, &from, &context, stored)?;
        }
        if let Some(app) = &mut user.mfa.totp {
            let seed = self.seal.open(&totp_context(before), &app.sealed_secret);
            let broken = |_| Refusal::Failed("the seed of an app could not be opened".into());
            let seed = seed.map_err(broken)?;
            app.sealed_secret = to.seal.seal(&totp_context(user.id), &seed);
        }
        user.forget_places_but(None);
        user.ended_sessions.clear();
        user.alert_links_after = user.alert_links_after.max(now);
        user.revoke_access_tokens(now);
        // The old key has signed that. Nobody is to be switched off for not being there.
        (user.last_use, user.warned_of) = (None, 0);
        if user.is_active() {
            user.enabled_at = now;
        }
        let signed = to.change_user(None, Box::new(user), Proof::Setup);
        signed.map(|user| *user)
    }

    /// Whether anybody could sign in with what is sealed in this account. If not, it is worth
    /// nothing, and one like that must not keep all others from going on. The app doesn't go
    /// alone, or the password would be enough.
    fn can_open(&self, user: &User, id: UserId) -> bool {
        let password = user.password_hash.as_ref();
        let app = user.mfa.totp.as_ref();
        password.is_none_or(|stored| self.open_hash(&password_context(id), stored).is_ok())
            && app.is_none_or(|app| {
                let seed = self.seal.open(&totp_context(id), &app.sealed_secret);
                seed.is_ok()
            })
    }

    /// The same for an application. Its secret stays, as only the application can have
    /// another one. But if it has got one since then, the authority of the new key would have
    /// no way to know, and the old one would be good again: it gets `unknown`, which is the
    /// hash of something that nobody knows. So does one whose secret can't be opened. One that
    /// only knows SAML has none: it gets the least settings.
    pub fn hand_over_client(
        &self,
        mut client: OAuthClient,
        to: &Self,
        unknown: impl FnOnce() -> String,
    ) -> Result<OAuthClient, Refusal> {
        self.is_starting()?;
        self.is_signed_client(&client)?;
        let context = client_context(&client.client_id);
        let can_open = match &client.kind {
            ClientKind::Confidential { secret_hash } => {
                self.open_hash(&context, secret_hash).is_ok()
            }
            _ => true,
        };
        let is_old = self.has_old_secret(&client);
        if let ClientKind::Saml(saml) = &mut client.kind {
            if is_old {
                *saml = saml.least();
            }
        } else if (is_old || !can_open) && client.kind != ClientKind::Public {
            client.kind = ClientKind::Confidential {
                secret_hash: unknown(),
            };
        } else if let ClientKind::Confidential { secret_hash } = &mut client.kind {
            *secret_hash = self.sealed_for(to, &context, &context, secret_hash)?;
        }
        to.change_client(None, client, Proof::Setup)
    }

    fn sealed_for(
        &self,
        to: &Self,
        context: &[u8],
        new_context: &[u8],
        stored: &str,
    ) -> Result<String, Refusal> {
        let result = Zeroizing::new(self.open_hash(context, stored)?);
        let hash = Sealed::parse(stored);
        let hash = hash.ok_or_else(|| Refusal::Failed("a password hash is broken".into()))?;
        Ok(hash.sealed_again(&to.seal.seal(new_context, &result)))
    }

    pub(super) fn unsaved(&self) -> Result<Vec<UserId>, Refusal> {
        Ok(self.memory.lock().newest.take_unsaved(self.now()))
    }

    pub(super) fn ask_for_change(
        &self,
        user: Box<User>,
        change: Opening,
        proof: Proof,
    ) -> Result<ChangeRequest, Refusal> {
        let Proof::Token(caller) = &proof else {
            return Err(Refusal::forbidden("do without an administrator"));
        };
        let user = self.current(&user)?;
        let (now, mut after) = (self.now(), user.clone());
        change.apply(&mut after, now);
        let changes = records::changes(&user, &after, now).map_err(Refusal::forbidden)?;
        let (caller, claims) = self.check_caller(caller)?;
        let about = About::Account(user.id, &changes, &caller.roles);
        let said = Said::of_user(&after, &changes, &caller.roles);
        self.check_possession(&caller, &claims, &about, &said)?;
        let may = self.may_administrate(&user, &changes, &caller, &claims);
        self.unless_over(&proof, may)?;
        self.look_out_for_decoys(&user, &claims.sub.to_string())?;
        let for_operators = match self.takes_operators(&user, &changes, &caller)? {
            true => Some(self.ask_operators(&user, &after, &change, &caller)?),
            false => None,
        };
        let asked = Asked {
            id: b64::encode(*random::bytes::<16>()),
            user: user.id,
            serial: user.card.serial,
            change: change.clone(),
            by: claims.sub,
            by_serial: caller.user.card.serial,
            at: now,
            for_operators,
        };
        Ok(ChangeRequest {
            id: asked.id.clone(),
            tenant_id: user.tenant_id,
            user_id: user.id,
            change,
            asked_by: asked.by,
            asked_at: now,
            expires_at: now + APPROVAL_TTL_SECS,
            serials: (asked.serial, asked.by_serial),
            sealed: self.seal(APPROVAL, &asked),
            for_operators: asked.for_operators,
        })
    }

    pub(super) fn saved(&self, user: Box<User>) -> Result<(), Refusal> {
        self.genuine_user(&user)?;
        self.memory.lock().newest.note_saved(&user, self.now());
        self.losses.lock().is_saved(user.id, self.now());
        Ok(())
    }

    pub(super) fn sign_role(&self, mut role: Role, proof: Proof) -> Result<Role, Refusal> {
        let (by, what) = if matches!(proof, Proof::Setup) {
            self.check_setup()?;
            ("system".into(), records::FOUND)
        } else {
            let (scope, permission) = (SCOPE_ADMIN_ROLES, builtin::ROLES_WRITE);
            let what = (&About::New("roles"), &Said::of_new_role(&role));
            let caller = self.administrator(&proof, what, scope, permission)?;
            let tenant = caller.user.tenant_id;
            let wanted = role.permissions.iter();
            let (user, roles, now) = (&caller.user, &caller.roles, self.now());
            if role.tenant_id != tenant
                || rbac::first_uncovered(user, roles, tenant, wanted, now).is_some()
            {
                let too_far = Refusal::forbidden("reach further than an administrator may");
                return self.unless_over(&proof, Err(too_far));
            }
            self.is_not_held(&caller.user.id.to_string(), &role.name, "created")?;
            // Nobody has this one yet.
            (role.id, role.created_at) = (RoleId::generate(), self.now());
            (caller.user.id.to_string(), records::CREATED)
        };
        role.card = Card::default();
        records::sign(&self.records, &mut role, self.now());
        self.mark(&mut role)?;
        self.log_change(by, &role, what)?;
        Ok(role)
    }

    pub(super) fn change_client(
        &self,
        before: Option<OAuthClient>,
        mut after: OAuthClient,
        proof: Proof,
    ) -> Result<OAuthClient, Refusal> {
        let by = if matches!(proof, Proof::Setup) {
            self.check_setup()?;
            if let Some(before) = &before {
                self.genuine_client(before)?;
            }
            None
        } else {
            if let Some(before) = &before
                && *before == after
            {
                // Somebody has saved it again as it was.
                self.genuine_client(before)?;
                return Ok(after);
            }
            let (scope, permission) = (SCOPE_ADMIN_CLIENTS, builtin::CLIENTS_WRITE);
            let (what, about, said) = match &before {
                Some(before) => {
                    let (what, path) = change_of_client(before, &after)
                        .ok_or_else(|| Refusal::forbidden("change an application"))?;
                    let said = Said::of_client(&after, path);
                    (what, About::Client(&before.client_id, path), said)
                }
                None => {
                    let said = Said::of_new_client(&after);
                    (records::CREATED, About::New("clients"), said)
                }
            };
            let about = (&about, &said);
            let caller = self.administrator(&proof, about, scope, permission)?;
            match &before {
                None if after.is_trusted() => {
                    return Err(Refusal::forbidden("register an application of its own"));
                }
                None => {}
                Some(before) => {
                    self.genuine_client(before)?;
                    if after.is_trusted() && !self.may(&caller, builtin::TRUSTED_CLIENTS_WRITE) {
                        let too_far = Refusal::forbidden("do what an administrator may not do");
                        return self.unless_over(&proof, Err(too_far));
                    }
                }
            }
            if after.tenant_id != caller.user.tenant_id {
                return Err(Refusal::forbidden("reach into another organisation"));
            }
            let target = if before.is_some() {
                &after.client_id
            } else {
                &after.name
            };
            self.is_not_held(&caller.user.id.to_string(), target, what)?;
            if before.is_none() {
                // Another one of this name would send people somewhere else.
                after.client_id = format!("c_{}", b64::encode(*random::bytes::<16>()));
                after.created_at = self.now();
            }
            Some((caller.user, what))
        };
        if let Some(uri) = &after.backchannel_logout_uri
            && validate::backchannel_logout_uri(uri, &after.redirect_uris).is_err()
        {
            return Err(Refusal::forbidden("send requests to somebody else"));
        }
        let is_good = |good: Vec<String>| good == after.post_logout_redirect_uris;
        if !validate::post_logout_redirect_uris(&after.post_logout_redirect_uris).is_ok_and(is_good)
        {
            return Err(Refusal::forbidden("send people somewhere else"));
        }
        let is_good = |good: Vec<String>| good == after.networks;
        if !validate::networks(&after.networks).is_ok_and(is_good)
            || (after.is_with_its_users() && !after.networks.is_empty())
        {
            return Err(Refusal::forbidden("register something that is no network"));
        }
        let gives_access =
            |what: &str| [records::CREATED, "secret", "keys", "networks", "saml"].contains(&what);
        if by.as_ref().is_some_and(|(_, what)| gives_access(what)) {
            self.may_give_powers()?;
        }
        let context = client_context(&after.client_id);
        match &mut after.kind {
            ClientKind::Confidential { secret_hash } => {
                self.seal_hash(&context, secret_hash, matches!(proof, Proof::Setup))?;
            }
            ClientKind::Keys { keys } => {
                let jwks: Vec<_> = keys.iter().flat_map(|k| serde_json::from_str(k)).collect();
                // As they are written down, or others could read them differently.
                let is_good =
                    |good: Vec<ClientKey>| good.iter().map(ClientKey::jwk).eq(keys.iter());
                if !ClientKey::all(&jwks).is_ok_and(is_good) {
                    return Err(Refusal::forbidden("register something that is no key"));
                }
            }
            ClientKind::Public => {}
            ClientKind::Saml(saml) => {
                let has_more = after.backchannel_logout_uri.is_some()
                    || !after.post_logout_redirect_uris.is_empty()
                    || !after.allowed_scopes.iter().eq([SCOPE_OPENID]);
                if saml.check().is_err() || has_more {
                    return Err(Refusal::forbidden("register something that isn't SAML"));
                }
            }
        }
        if before.is_none() {
            after.card = Card::default();
        }
        let least = self.memory.lock().newest.secret_since(&after.client_id);
        after.card.serial = after.card.serial.max(least);
        records::sign(&self.records, &mut after, self.now());
        self.mark(&mut after)?;
        if let Some((by, what)) = by {
            self.log_change(by.id.to_string(), &after, what)?;
            if gives_access(what) {
                // For whoever gets in, that is a way to stay.
                self.record(
                    Event::new(by.id.to_string(), APPLICATION_ACCESS, Outcome::Success)
                        .tenant(after.tenant_id)
                        .target(&after.client_id)
                        .detail("by", &by.username)
                        .detail("application", &after.name)
                        .detail("what", what),
                )?;
            }
        } else if let Some(before) = &before {
            // As in `change_user`.
            let is_same = before.kind == after.kind && before.networks == after.networks;
            let what = if is_same { "changed" } else { "secret" };
            self.log_change("system".into(), &after, what)?;
        } else {
            self.log_change("system".into(), &after, records::FOUND)?;
        }
        let is_other = |before: OAuthClient| {
            (before.kind, before.networks) != (after.kind.clone(), after.networks.clone())
        };
        if before.is_some_and(is_other) {
            let serial = after.card.serial;
            let newest = &mut self.memory.lock().newest;
            newest.has_new_secret(&after.client_id, serial);
        }
        Ok(after)
    }

    // ---- other secrets -------------------------------------------------

    pub(super) fn seal_totp(&self, user: UserId, seed: String) -> Result<String, Refusal> {
        let seed = b64::decode(&seed).ok_or_else(|| Refusal::Failed("not base64url".into()))?;
        Ok(self.seal.seal(&totp_context(user), &seed))
    }

    pub(super) fn alert_link(&self, user: UserId, kind: String) -> Result<String, Refusal> {
        let claims = LinkClaims {
            u: user,
            k: kind,
            // It counts for a week from now. One with a date to come would
            // outlast the intruder who asked for it.
            t: self.now(),
        };
        Ok(self.seal.seal(LINK, &self.marked(&claims)?))
    }

    pub(super) fn open_alert_link(&self, token: String) -> Result<LinkClaims, Refusal> {
        let at = |claims: &LinkClaims| claims.t;
        let claims = self.open_marked(LINK, &token, LINK_TTL_SECS, at)?;
        if self.now().saturating_sub(claims.t) >= LINK_TTL_SECS
            || claims.t < self.rules.read().sign_ins_since
        {
            return Err(Refusal::Expired);
        }
        Ok(claims)
    }

    pub(super) fn nothing_to_sign(&self) -> Result<(), Refusal> {
        self.is_starting()?;
        self.advance(Signed::Completely)
    }

    pub(super) fn was_created(&self, entry: String) -> Result<bool, Refusal> {
        self.is_starting()?;
        Ok(self.configured.lock().has(&entry))
    }

    pub(super) fn note_created(&self, entry: String) -> Result<(), Refusal> {
        self.is_starting()?;
        let noted = self.configured.lock().add(entry);
        noted.map_err(|e| Refusal::Failed(e.to_string()))
    }

    pub(super) fn add_source(&self, source: Source) -> Result<(), Refusal> {
        self.is_starting()?;
        self.sources.lock().add(source)
    }

    pub(super) fn add_policy(
        &self,
        policy: Policy,
        organisation: String,
        again: bool,
    ) -> Result<(), Refusal> {
        self.is_starting()?;
        // Their rules would change places with them.
        self.is_the_same("policies", &organisation, policy.tenant, again)?;
        self.policies.lock().add(policy)
    }

    pub(super) fn source_of(
        &self,
        token: String,
        from: Option<String>,
    ) -> Result<Option<Source>, Refusal> {
        let now = self.now();
        let shown = self.sources.lock().show(&token, from.as_deref(), now);
        let event = |action: &str, source: &Source| {
            Event::new("system", action, Outcome::Denied)
                .tenant(source.tenant)
                .target(&source.name)
        };
        let (source, is_good) = match shown {
            ShownToken::Unknown => return Ok(None),
            ShownToken::Elsewhere(source) => {
                self.record(event(SOURCE_ELSEWHERE, &source).ip(from))?;
                return Ok(None);
            }
            ShownToken::Over(source) => (source, false),
            ShownToken::Good(source) => (source, true),
        };
        if self.sources.lock().should_tell(&source, now) {
            let ends = event(SOURCE_ENDS, &source).detail("until", source.expires);
            self.record(ends.detail("is_over", !is_good))?;
        }
        Ok(is_good.then_some(source))
    }

    /// The one that this token belongs to, for whoever wants to change something. The
    /// server has asked already whether it is good.
    fn good_source(&self, token: &str, from: Option<&str>) -> Result<Source, Refusal> {
        match self.sources.lock().show(token, from, self.now()) {
            ShownToken::Good(source) => Ok(source),
            ShownToken::Over(_) => Err(Refusal::Expired),
            ShownToken::Elsewhere(_) | ShownToken::Unknown => {
                Err(Refusal::forbidden("speak for a source of accounts"))
            }
        }
    }

    /// Whether this source may switch off one more account now. The server counts,
    /// too, and has told it to wait long before.
    fn may_switch_off(&self, source: &Source) -> Result<(), Refusal> {
        let most = source.most_disabled.saturating_mul(2);
        let switched_off = &mut self.memory.lock().switched_off;
        count(switched_off, source.name.clone(), (most, 3600), self.now())
            .then_some(())
            .ok_or_else(|| Refusal::forbidden("switch off very many accounts"))
    }

    pub(super) fn open_for_business(&self) -> Result<(), Refusal> {
        self.advance(Signed::Completely)?;
        self.memory.lock().open = true;
        Ok(())
    }
}

/// What that is worth, in the words of the OpenID Connect Extended Authentication
/// Profile: no other page can have got it out of them.
fn acr(amr: &[String]) -> Option<String> {
    let has_passkey = amr.iter().any(|m| ["hwk", "swk"].contains(&&**m));
    has_passkey.then(|| crate::ACR_PASSKEY.to_string())
}

/// How somebody signed in, in the words of RFC 8176.
fn how(ticket: &Ticket) -> Vec<String> {
    let mut amr = Vec::new();
    if ticket.password.is_some() {
        amr.push("pwd");
    }
    if ticket.otp {
        amr.push("otp");
    }
    if let Some(synced) = ticket.passkey {
        // Software- or hardware-secured key, plus user verification.
        amr.extend([if synced { "swk" } else { "hwk" }, "user"]);
    }
    if ticket.otp || ticket.recovery || ticket.passkey.is_some() {
        amr.push("mfa");
    }
    amr.into_iter().map(String::from).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use iams_core::{RoleId, TenantId};

    #[test]
    fn a_mark_that_was_cut_short_says_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mark");
        let open = |text: &str| {
            std::fs::write(&path, text).unwrap();
            let mut options = File::options();
            let file = options.read(true).append(true).open(&path).unwrap();
            Mark::read(file).unwrap()
        };
        let (partly, records) = (Mark::PARTLY, Mark::RECORDS);
        assert_eq!(open("").signed(), Signed::NotYet);
        assert_eq!(open("").in_new_folder().signed(), Signed::NewFolder);
        // As earlier versions have written it.
        let text = format!("{partly}\n{records}\n");
        assert_eq!(open(&text).signed(), Signed::ButBrowsers);
        assert_eq!(open(&text).in_new_folder().signed(), Signed::ButBrowsers);

        let half = format!("{partly}\n{}", &records[..20]);
        let mut mark = open(&half);
        assert_eq!(mark.signed(), Signed::Partly);
        mark.advance(Signed::Browsers).unwrap();
        let read = || std::fs::read_to_string(&path).unwrap();
        assert!(read().starts_with(&half), "{}", read());
        assert_eq!(open(&read()).signed(), Signed::Browsers);
        mark.advance(Signed::Partly).unwrap();
        assert_eq!(open(&read()).signed(), Signed::Browsers, "never back");
        mark.advance(Signed::Completely).unwrap();
        let text = read();
        assert_eq!(open(&text).signed(), Signed::Completely);
        assert!(text.lines().any(|line| line == records), "{text}");
    }

    /// A signed request names a method and an address. What the keeper does
    /// for it must be what the API does there.
    #[test]
    fn an_address_stands_for_one_kind_of_change() {
        let (user, tenant) = (UserId::generate(), TenantId::generate());
        let role = |name: &str| Role {
            id: RoleId::generate(),
            tenant_id: tenant,
            name: name.into(),
            description: None,
            permissions: BTreeSet::new(),
            created_at: 0,
            card: Default::default(),
        };
        let roles = [role("helpdesk"), role("auditor")];
        let [helpdesk, auditor] = [roles[0].id, roles[1].id];
        let all = [
            (Change::Disabled, "disable"),
            (Change::Enabled, "enable"),
            (Change::Email, "email"),
            (Change::LinksCut, "email"),
            (Change::TotpRemoved, "mfa/reset"),
            (Change::PasskeyRemoved, "mfa/reset"),
            (Change::RecoveryCodesCleared, "mfa/reset"),
            (Change::RoleGiven(helpdesk), "roles"),
            (Change::RoleTaken(helpdesk), "roles/helpdesk"),
            (Change::RoleTaken(auditor), "roles/auditor"),
        ];
        let is_at = |changes: &[&Change], user: UserId, path: &str| {
            let changes = changes.iter().map(|c| **c).collect();
            About::Account(user, &changes, &roles).is_at(path)
        };
        for (_, there) in &all {
            let path = format!("/admin/v1/users/{user}/{there}");
            for (change, needs) in &all {
                let expected = needs == there;
                assert_eq!(is_at(&[change], user, &path), expected, "{change} {there}");
                // Signing somebody out goes with everything.
                let with = [change, &Change::SignedOut];
                assert_eq!(is_at(&with, user, &path), expected, "{change} {there}");
            }
            assert!(!is_at(&[&Change::Password], user, &path));
            assert!(!is_at(&[&Change::SignedOut], UserId::generate(), &path));
            let capitals = path.replace(&user.to_string(), &user.to_string().to_uppercase());
            assert!(is_at(&[&Change::SignedOut], user, &capitals));
        }
        let mixed = [&Change::Disabled, &Change::Email];
        let path = format!("/admin/v1/users/{user}/disable");
        assert!(!is_at(&mixed, user, &path));

        // One request gives one role.
        let give = |role| BTreeSet::from([Change::RoleGiven(role)]);
        let (one, other) = (give(helpdesk), give(auditor));
        let subject = |changes| About::Account(user, changes, &roles).subject();
        assert_ne!(subject(&one), subject(&other));

        let new = About::New("users");
        assert!(new.is_at("/admin/v1/users") && !new.is_at("/admin/v1/roles"));
        assert_eq!(new.subject(), "", "good for one, whatever it is");
        let client = About::Client("shop", "rotate-secret");
        assert!(client.is_at("/admin/v1/clients/shop/rotate-secret"));
        assert!(!client.is_at("/admin/v1/clients/shop2/rotate-secret"));
        assert!(!client.is_at("/admin/v1/clients/shop/backchannel-logout-uri"));
        let address = About::Client("shop", "backchannel-logout-uri");
        assert_ne!(address.subject(), client.subject());
        let own = About::Own(&one);
        assert!(own.is_at("/account/v1/mfa/totp") && !own.is_at("/admin/v1/users"));
        assert_ne!(own.subject(), About::Own(&other).subject());
    }
}
