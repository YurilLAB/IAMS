//! The one who decides who somebody is.
//!
//! Everything that would make an intruder powerful goes through here: finding
//! out whether a password is right, issuing tokens, giving somebody a role.
//! The server only *asks*. In a deployment the answers come from another
//! process, the key keeper, which has the keys and hears nothing from the
//! internet. So this module does not believe the server:
//!
//! * **It checks each factor itself**, and hands out a *ticket* for it.
//! * **Tokens are for people who signed in.** They take tickets, and later the
//!   authorization code or refresh token that only the application has. There
//!   is no way to ask for a token for somebody else.
//! * **Accounts, roles and applications carry its signature** ([`records`]).
//!   It signs changes for people who show that they may make them, by the
//!   same rules as the API. Records that somebody else has written count for
//!   nothing, and neither do tickets and grants that were tampered with.
//! * **Password hashes are encrypted** with a key that only it has.
//! * **What it does is in the audit log**, whatever the server says.
//!
//! The server keeps sealed tickets and grants. Existing sessions survive
//! a restart. People still signing in must start over because the authority
//! can no longer establish which tickets have already been used.
//!
//! What remains is described in `docs/THREAT_MODEL.md`: an intruder can act as
//! the people who sign in *while* they are in the server.

use std::net::IpAddr;

use iams_audit::{Bundle, Tally};
use iams_core::breached::Near;
use iams_core::model::{ChangeRequest, KnownDevice, LastUse, OAuthClient, Opening, Role, User};
use iams_core::policy::PasswordProblem;
use iams_core::store::RecordKind;
use iams_core::{Contents, TenantId, UserId};
use iams_crypto::Secret;
use iams_crypto::dpop::{self, DpopError};
use iams_saml::statement::No;
use serde::{Deserialize, Serialize};

use crate::alert::Visitor;
use crate::seen::Full;

pub mod aftermath;
mod alarms;
pub mod appointed;
mod browsers;
pub mod compared;
mod configured;
mod confirmed;
pub mod decoy;
mod doubts;
mod ends;
mod guarded;
mod instances;
mod keepers;
mod local;
mod losses;
mod membership;
mod newest;
mod noted;
pub mod orders;
mod outside;
pub mod policies;
pub mod records;
pub mod release;
mod repeated;
mod restart;
mod runs;
mod said;
pub mod sources;
pub(crate) mod typed;
mod unused;

pub use alarms::{LONGEST_HOLD_SECS, held_until};
pub use browsers::fingerprint as device_fingerprint;
pub use local::UNREADABLE;

/// Why an application doesn't get tokens. Also for the log.
pub(crate) mod reason {
    pub(crate) const NO_KEY: &str = "no key";
    pub(crate) const OTHER_KEY: &str = "another key";
    pub(crate) const OTHER_NETWORK: &str = "another network";
    /// It has the code to confirm a browser, but another one has begun the sign-in.
    pub(crate) const OTHER_BROWSER: &str = "another browser";
    /// It doesn't have that code.
    pub(crate) const NO_CODE: &str = "wrong code";
    /// The code was for a program on the computer that the browser runs on.
    pub(crate) const NOT_THIS_COMPUTER: &str = "code from another network";
    /// Right, but added so recently that it doesn't count yet.
    pub(crate) const TOO_NEW: &str = "too_new";
    /// The application takes people by their address, and the account has none.
    pub(crate) const NO_EMAIL: &str = "no e-mail address";
}

/// Why nobody can sign in to an account, whatever they know. For the log, and
/// never for whoever is trying.
pub mod off {
    /// An administrator has disabled it.
    pub const DISABLED: &str = "disabled";
    /// The same, and the password was right.
    pub const DISABLED_BUT_RIGHT: &str = "disabled, right password";
    /// Nobody has used it for a long time.
    pub const UNUSED: &str = "unused";
    /// The same, and the password was right.
    pub const UNUSED_BUT_RIGHT: &str = "unused, right password";
}

pub use configured::Configured;
pub use ends::KeptEnd;
pub use guarded::GuardedStore;
pub use instances::{Exchanged, LONGEST as LONGEST_MESSAGE, MOST_REPORTED, Reported, Told};
pub use keepers::{ForKeepers, HeardKeepers, InstancesThere};
pub use local::{Keys, LocalAuthority, Mark, Rules, Signed, on_behalf_of};
pub use losses::StoreList;
pub use noted::{BACKUP_MADE, BackupMade, Noted};
use orders::HeardOrders;
pub use outside::{OutsideLog, URGENT};
pub use policies::Policy;
pub use restart::Journal;
pub(crate) use runs::Marked;
pub use sources::Source;
pub use typed::{Passwords, TYPED_PASSWORD, Typed, Typing};
pub use unused::Counting;

/// Why the answer is no.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum Refusal {
    /// The password, code or passkey is wrong. Says how, for the log.
    #[error("wrong proof: {0}")]
    Wrong(String),
    /// The sign-in, or what was proven, is no longer good.
    #[error("the sign-in is no longer valid")]
    Expired,
    /// The record has changed in the meantime.
    #[error("the record is out of date")]
    Outdated,
    /// The application has signed that it has shown its user something else. It may have
    /// a mistake in it, or something on the way has changed the request: a proxy, or
    /// a server that belongs to somebody else.
    #[error("the request is not what the application has shown")]
    NotAsShown,
    /// A rule of their organisation is against it.
    #[error("the policy {policy:?} takes something else: {missing}")]
    Policy {
        /// Which.
        policy: String,
        /// What it takes.
        missing: policies::Missing,
    },
    /// The same, but it only takes that the owner of the account confirms the key of the
    /// browser. See [`Ask::ConfirmBrowser`].
    #[error("the browser is not confirmed")]
    Unconfirmed(Unconfirmed),
    /// Nothing gets to the collector of the audit log, and the settings say that nobody
    /// gets new powers then.
    #[error("the audit log does not get to its collector at the moment")]
    NotOnRecord,
    /// No server that is still itself asks for this.
    #[error("refused: {0}")]
    Forbidden(String),
    /// Nobody can do this until that Unix time, because there was an alarm.
    #[error("an alarm holds this up")]
    Held(u64),
    /// It should have worked and didn't.
    #[error("{0}")]
    Failed(String),
}

impl Refusal {
    pub(crate) fn forbidden(why: impl Into<String>) -> Self {
        Self::Forbidden(why.into())
    }
}

impl From<Full> for Refusal {
    fn from(_: Full) -> Self {
        Self::Failed("too much is going on to tell whether this happens only once".into())
    }
}

/// What the names of the applications begin with that are the administrator console of
/// an organisation. Nobody can register another one that does.
pub const CONSOLE: &str = "iams-console.";

/// So long, somebody can confirm their browser. A message may take a while.
pub(crate) const CONFIRM_FOR_SECS: u64 = 30 * 60;

/// What it takes to go on with a sign-in in a browser that isn't confirmed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unconfirmed {
    /// The sign-in. For the browser, which keeps it until then.
    pub waiting: String,
    /// For the link in a message to the owner of the account, and nobody else. If the
    /// server isn't to read it, it is sealed for [`browser_code_context`].
    #[serde(serialize_with = "typed::as_text")]
    pub code: Secret,
    /// So many seconds, both are good.
    pub expires_in: u64,
}

/// A browser is confirmed, and its sign-in goes on.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Confirmed {
    /// To be kept with the account.
    pub key: KnownDevice,
    /// What the application has been waiting for.
    pub tokens: Tokens,
    /// With them.
    pub scopes: Vec<String>,
}

/// Which of an account's passwords.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Which {
    /// The one to sign in with.
    Current,
    /// The one before that. Proves whose account it is, to somebody who also
    /// has the link from an alert; it doesn't sign in.
    Previous,
}

/// A passkey's answer. Binary fields are base64url.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyProof {
    /// Which passkey.
    pub credential_id: String,
    /// `response.clientDataJSON`
    pub client_data: String,
    /// `response.authenticatorData`
    pub authenticator_data: String,
    /// `response.signature`
    pub signature: String,
}

/// Why a record may be changed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Proof {
    /// The server is starting and nobody can reach it yet.
    Setup,
    /// Only tidying up.
    Nothing,
    /// They have just shown who they are.
    Ticket {
        /// For that.
        ticket: String,
        /// The browser that has come with it, as when the ticket was made.
        flow: String,
    },
    /// An access token for one of the APIs of IAMS.
    Token(Box<Caller>),
    /// One administrator has asked for this, and another one approves it.
    Approval {
        /// [`ChangeRequest::sealed`].
        request: String,
        /// Who asked.
        asked_by: Box<User>,
        /// Who approves. If operators have to, whoever hands in what they have signed.
        approved_by: Box<Caller>,
        /// Of the operators, if it takes them: see [`appointed`].
        signatures: Vec<String>,
    },
    /// The link from an alert, and a ticket for the password if there is one.
    Link {
        /// From the link.
        token: String,
        /// For a current or previous password, given together with this link:
        /// the flow is the fingerprint of `token`.
        ticket: Option<String>,
    },
    /// The link from an invitation. It is good for the first password.
    Invitation {
        /// From the link.
        token: String,
    },
    /// Somebody signs out in one browser, and this is its session.
    Session {
        /// [`NewSession::cookie`].
        session: String,
    },
    /// A system that knows who works there says so.
    Provisioning {
        /// Its token.
        token: String,
        /// The address that it has sent it from.
        from: Option<String>,
        /// The roles of the account that this is about. Without them it counts as
        /// that of an administrator.
        roles: Vec<Role>,
    },
}

/// What an application with a key of its own sends along (RFC 9449), to show
/// that it isn't somebody who only has a copy of its token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Possession {
    /// The `DPoP` header.
    pub proof: String,
    /// HTTP method of the request.
    pub method: String,
    /// Path of the request, from the root of the server.
    pub path: String,
}

impl Possession {
    /// Check it. `token` is the access token sent along. The admin API can have
    /// an address of its own.
    pub fn verify(
        &self,
        issuer: &str,
        admin_url: Option<&str>,
        token: Option<&str>,
        now: u64,
    ) -> Result<dpop::Proof, DpopError> {
        let base = match admin_url {
            Some(url) if self.path.starts_with("/admin/") => url,
            _ => issuer,
        };
        let request = dpop::Request {
            method: &self.method,
            url: &format!("{base}{}", self.path),
            access_token: token,
            now,
        };
        dpop::verify(&self.proof, &request)
    }
}

/// Where a request came from.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Sender {
    /// Client address.
    pub ip: Option<String>,
    /// If the application has a key.
    pub possession: Option<Possession>,
    /// The page of another site had somebody's browser send it. Whoever sits
    /// there may know nothing about it.
    #[serde(default)]
    pub by_other_site: bool,
}

impl From<Option<String>> for Sender {
    fn from(ip: Option<String>) -> Self {
        Self {
            ip,
            ..Self::default()
        }
    }
}

/// The network that an address belongs to, as far as one can tell: an
/// address may change from one request to the next, its first half rarely does.
pub fn network_of(ip: &str) -> Option<String> {
    Some(match ip.parse::<IpAddr>().ok()?.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            format!("{a}.{b}.{c}.0/24")
        }
        IpAddr::V6(ip) => {
            let [a, b, c, ..] = ip.segments();
            format!("{a:x}:{b:x}:{c:x}::/48")
        }
    })
}

/// Who is calling an API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Caller {
    /// Their access token.
    pub token: String,
    /// Their account.
    pub user: User,
    /// The roles that matter: theirs, those of the account to be changed, and
    /// those to be given to it.
    pub roles: Vec<Role>,
    /// For a code they gave with the call. The flow is the fingerprint of
    /// `token`.
    pub ticket: Option<String>,
    /// If their application has a key.
    pub possession: Option<Possession>,
}

/// What an application asks for besides that somebody signs in.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wish {
    /// They have to do so now, even if they have just done it elsewhere.
    pub fresh: bool,
    /// They choose the account themselves.
    pub select: bool,
    /// They did so within so many seconds.
    pub max_age: Option<u64>,
    /// They did so with a passkey.
    pub passkey: bool,
}

/// Whether somebody with a session has to sign in once more.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Going {
    /// They have.
    SignIn,
    /// Not if they press a button.
    Ask,
    /// They won't notice.
    Ahead,
}

/// Goes into the cookies of somebody who has signed in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewSession {
    /// The session. Only the authority can read it.
    pub cookie: String,
    /// For a key of the browser, as long as it has none.
    pub challenge: Option<String>,
}

/// Whose session it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionOf {
    /// As applications know it (`sid`).
    pub id: String,
    /// Whose.
    pub user: UserId,
    /// When they signed in, as Unix time.
    pub at: u64,
    /// Unix time.
    pub ends: u64,
}

/// From now on, a session is no good without the key of a browser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundSession {
    /// By this, the browser says which session it means. When a page of another site
    /// has sent it here, no cookie comes along with that.
    pub name: String,
    /// Takes the place of the other one.
    pub cookie: String,
    /// See [`Presence::Shown`].
    pub here: String,
}

/// Whether a browser has the key of its session, and whose that is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Here {
    /// Whose it is.
    pub session: SessionOf,
    /// Whether it has the key.
    pub presence: Presence,
}

/// Whether a browser has the key of its session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Presence {
    /// It has. This says so for a few minutes.
    Shown(String),
    /// It has to sign this, which is good once.
    Challenge(String),
}

/// A sign-in has begun.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Requested {
    /// What was asked for, to be handed back at the end.
    pub request: String,
    /// For the first page's passkey button.
    pub challenge: String,
}

/// A password was right.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checked {
    /// Proves it.
    pub ticket: String,
    /// It is not enough: a code has to be sent (see `mail_code`).
    pub needs_code: bool,
    /// It is not enough: there is a second factor that counts by now.
    pub needs_factor: bool,
    /// To find out whether attackers have it too, if there is a list.
    pub leak: Option<Leak>,
    /// The hash of the same password with the settings of today, if it was
    /// stored with others.
    pub upgraded: Option<String>,
}

/// A password was right, and here is the one that is to replace it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Replacing {
    /// Proves the first.
    pub ticket: String,
    /// Or why it won't do.
    pub new: Result<NewPassword, PasswordProblem>,
}

/// A password that somebody has chosen.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewPassword {
    /// For the account. Only the authority can use it.
    pub hash: String,
    /// To find out whether attackers have it already, if there is a list.
    pub leak: Option<Leak>,
}

/// How to ask whether a password has leaked, without knowing it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Leak {
    /// Which part of the list is needed.
    pub prefix: u32,
    /// For the question. Good once, and only for a minute or two.
    pub id: String,
}

/// What the code for `user` is sealed for, if the server isn't to read it (see
/// [`LocalAuthority::hide_codes`]).
pub fn mail_code_context(user: UserId) -> Vec<u8> {
    format!("iams/mail-code/v1/{user}").into_bytes()
}

/// What an invitation for `user` is sealed for, if the server isn't to read it.
pub fn invitation_context(user: UserId) -> Vec<u8> {
    format!("iams/invitation-mail/v1/{user}").into_bytes()
}

/// What the code is sealed for by which the owner of `user` confirms a browser, if the
/// server isn't to read it.
pub fn browser_code_context(user: UserId) -> Vec<u8> {
    format!("iams/browser-code/v1/{user}").into_bytes()
}

/// Where an access token with a good signature comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TokenOrigin {
    /// From a key keeper that has this public key (Ed25519, base64url). Whatever has a mark
    /// that is signed with it does.
    Keeper(String),
    /// An approved keeper signed this token. Check again on every use so a
    /// front cannot cache trust past a membership change on the backend.
    Enrolled,
    /// From a time or an instance without marks.
    Older,
    /// From one that nobody here has heard of, maybe because it has just started. Ask
    /// again a moment later.
    Unknown,
    /// Somebody has made it with a copy of the keys. That is on record.
    Copy,
}

/// What an alarm says if somebody has used a copy of the keys. It wasn't the server.
pub const COPIED_KEYS: &str = "pass on something that was made with a copy of the keys";

/// What a link in an invitation says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invited {
    /// Whom.
    pub user: UserId,
    /// When.
    pub at: u64,
    /// It is too old to be good for anything but another one.
    pub is_over: bool,
}

/// A code that is to be sent to somebody who has entered the right password.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailCode {
    /// For the message, and nothing else.
    #[serde(serialize_with = "typed::as_text")]
    pub code: Secret,
    /// The ticket for the password, which now waits for this code.
    pub ticket: String,
}

/// An authenticator-app code was right.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpAccepted {
    /// The time step to remember.
    pub step: u64,
    /// Proves it.
    pub ticket: String,
}

/// A recovery code was right.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeUsed {
    /// The account without that code.
    pub user: Box<User>,
    /// Proves it.
    pub ticket: String,
}

/// A passkey was right.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyAccepted {
    /// The signature counter to remember.
    pub sign_count: u32,
    /// Proves it.
    pub ticket: String,
}

/// Somebody is signed in, and an application will get a code for it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finished {
    /// In an external release, preserve the exact authorized expiry even
    /// when the vote round crossed a wall-clock second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_expiry: Option<u64>,
    /// What the code is good for.
    pub grant: String,
    /// Where to send it.
    pub redirect_uri: String,
    /// When they signed in.
    pub auth_time: u64,
    /// How (RFC 8176).
    pub amr: Vec<String>,
    /// To be saved with the account, if it isn't there yet for today.
    pub last_use: Option<LastUse>,
    /// For the next application, if there are sessions.
    pub session: Option<NewSession>,
    /// The application, if it only knows SAML. The code isn't for that one, but for
    /// [`Ask::Statement`].
    pub saml: Option<String>,
}

/// What an application that only knows SAML gets for a code.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stated {
    /// Signed.
    pub document: String,
    /// Where the browser takes it.
    pub answer_to: String,
}

/// What an application gets for a code or refresh token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tokens {
    /// JWT.
    pub access_token: String,
    /// JWT, if `openid` was granted.
    pub id_token: Option<String>,
    /// If `offline_access` was granted.
    pub refresh: Option<FreshRefreshToken>,
    /// They are no good without the application's key.
    pub has_key: bool,
    /// So many seconds, the access token is good.
    pub expires_in: u64,
    /// They went to another network than the browser is in, although the
    /// application is on the same computer.
    pub elsewhere: bool,
    /// To be saved with the account, if it isn't there yet for today.
    pub last_use: Option<LastUse>,
}

/// A new refresh token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FreshRefreshToken {
    /// Exact issuance time selected by the verifier for a voted rotation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_issue: Option<u64>,
    /// For the application. Nobody keeps a copy.
    pub token: String,
    /// What it is good for.
    pub grant: String,
    /// Until when.
    pub expires_at: u64,
}

/// Contents of the link in an alert.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkClaims {
    /// User.
    pub u: UserId,
    /// [`crate::alert::AlertKind::code`]
    pub k: String,
    /// When the event happened.
    pub t: u64,
}

/// Contents of the link in an invitation.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct InvitationClaims {
    /// User.
    u: UserId,
    /// Fingerprint of the address that it goes to.
    e: String,
    /// When.
    t: u64,
    /// Good until then, if that isn't [`crate::invite::INVITATION_TTL_SECS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    until: Option<u64>,
}

/// What shows that it isn't just anybody who tries a password or code. Strangers
/// have so many tries for an account, and those who show something have others,
/// which strangers can't use up. The server can't have those by saying so: it only
/// has what somebody has brought along.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Shown {
    /// Nothing.
    #[default]
    Nothing,
    /// The cookie of a browser that the account may know.
    Browser(String),
    /// The access token that they are signed in with.
    Token(String),
    /// The link from an alert.
    Link(String),
}

impl Shown {
    /// By somebody who is about to sign in.
    pub fn by(visitor: &Visitor) -> Self {
        let cookie = visitor.device.clone();
        cookie.map_or(Self::Nothing, Self::Browser)
    }
}

/// Why a password is wrong that was tried on a decoy.
pub const DECOY: &str = "decoy";
/// The same, and it was the one that was left there.
pub const DECOY_BUT_RIGHT: &str = "decoy, right password";
/// It is wrong for this account, as for many others that somebody has tried it
/// on.
pub const REPEATED: &str = "bad_password, the same for many accounts";
/// Why nothing is checked for an account any more. The server is supposed to stop
/// asking long before.
pub const TOO_MANY: &str = "too_many";

/// Answers questions. Implemented by [`LocalAuthority`] and by whoever passes
/// questions on to one. The questions are methods of `dyn Authority`.
pub trait Authority: std::fmt::Debug + Send + Sync {
    /// Answer one question.
    fn ask(&self, question: Ask) -> Result<Reply, Refusal>;
}

impl Ask {
    /// Whether the answer takes a while, because it takes Argon2id.
    pub fn is_hard(&self) -> bool {
        matches!(
            self,
            Self::Password { .. } | Self::NewPassword { .. } | Self::FirstPassword { .. }
        )
    }

    /// The RSA key that the answer takes: of which application, and for which of its
    /// certificates. The keeper makes each of them once, when it is first asked for. That takes
    /// up to a second, and longer on an older machine.
    pub fn rsa_key(&self) -> Option<(&str, u32)> {
        let (client, next) = match self {
            Self::Certificate { client, next } => (client, *next),
            Self::Statement { client, .. } => (client, false),
            _ => return None,
        };
        let number = client.saml()?.certificate.saturating_add(next.into());
        Some((&client.client_id, number))
    }
}

/// An account as it is now, only to look at: nobody has signed this.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AsItIs {
    /// Without what is known to have been taken from it since then.
    pub user: Box<User>,
    /// The version that the store has shown was replaced for good, so it decides about
    /// nothing. More may be different than what `user` says.
    pub replaced: bool,
}

/// Something that is worth nothing the second time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Once {
    /// Nothing else is called that.
    pub what: String,
    /// When it is worth nothing anyway.
    pub until: u64,
}

/// Every question is a variant of [`Ask`], the answer to it one of [`Reply`],
/// a method of `dyn Authority` for those who ask, and a method of the same
/// name of [`LocalAuthority`] that knows the answer.
macro_rules! questions {
    ($(
        $(#[$doc:meta])*
        $name:ident = $method:ident($($field:ident: $ty:ty),* $(,)?) -> $reply:ty;
    )*) => {
        /// A question.
        #[derive(Debug, Clone, Serialize, Deserialize)]
        pub enum Ask {
            $(
                $(#[$doc])*
                $name { $(
                    #[allow(missing_docs)]
                    $field: $ty
                ),* },
            )*
        }

        /// The answer to the question of the same name.
        #[derive(Debug, Clone, Serialize, Deserialize)]
        #[allow(missing_docs)]
        pub enum Reply {
            $($name($reply),)*
        }

        #[allow(clippy::too_many_arguments)]
        impl dyn Authority + '_ {
            $(
                $(#[$doc])*
                pub fn $method(&self, $($field: $ty),*) -> Result<$reply, Refusal> {
                    match self.ask(Ask::$name { $($field),* })? {
                        Reply::$name(answer) => Ok(answer),
                        _ => Err(Refusal::Failed("that was the answer to something else".into())),
                    }
                }
            )*
        }

        impl LocalAuthority {
            fn answer(&self, question: Ask) -> Result<Reply, Refusal> {
                match question {
                    $(Ask::$name { $($field),* } => self.$method($($field),*).map(Reply::$name),)*
                }
            }
        }
    };
}

questions! {
    /// An application wants somebody to sign in, in the browser that has the
    /// flow cookie with this fingerprint.
    Request = request(
        client: OAuthClient,
        redirect_uri: String,
        scopes: Vec<String>,
        nonce: Option<String>,
        code_challenge: String,
        flow: String,
        wish: Wish,
    ) -> Requested;

    /// Whose session is this, if it is one that isn't over? It may have been ended,
    /// which the account says.
    SessionOf = session_of(session: String) -> Option<SessionOf>;

    /// Is a session good enough for what was requested? `here` is what the browser
    /// has shown a few minutes ago.
    CanGoOn = can_go_on(
        request: String,
        session: String,
        here: Option<String>,
        user: Box<User>,
        ip: Option<String>,
        managed: bool,
    ) -> Going;

    /// It is: make a code, as with [`Ask::Finish`].
    GoOn = go_on(
        request: String,
        session: String,
        here: Option<String>,
        user: Box<User>,
        code_hash: String,
        ip: Option<String>,
        managed: bool,
    ) -> Finished;

    /// The browser has made a key for its session, and `proof` is signed with it.
    BindSession = bind_session(
        session: String,
        proof: String,
        ip: Option<String>,
    ) -> BoundSession;

    /// Does the browser still have the key?
    ShowHere = show_here(name: String, proof: Option<String>) -> Here;

    /// Who has signed in, for an application that only knows SAML. The same checks as with
    /// [`Ask::Redeem`]. `roles` are theirs.
    Statement = state(
        grant: String,
        code: String,
        verifier: String,
        user: Box<User>,
        roles: Vec<Role>,
        client: OAuthClient,
        ip: Option<String>,
    ) -> Stated;

    /// This request won't have a statement for an answer, and why.
    NoStatement = refuse_statement(
        client: OAuthClient,
        answer_to: String,
        request: String,
        no: No,
    ) -> String;

    /// The certificate by which such an application recognises what is for it (DER,
    /// Base64), or the one that comes after that.
    Certificate = certificate(client: OAuthClient, next: bool) -> String;

    /// A new challenge for a passkey, good for one answer.
    Challenge = challenge() -> String;

    /// The public key for passwords typed into a page with this challenge.
    TypingKey = typing_key(challenge: String) -> String;

    /// Is this the password? Without a user the answer is no, and takes as long.
    /// Wrong ones from strangers don't use up what the owner has, see [`Shown`].
    Password = check_password(
        user: Option<Box<User>>,
        which: Which,
        typed: Typed,
        flow: String,
        from: Option<String>,
        shown: Shown,
    ) -> Checked;

    /// Is this the password, and will the other one do in its place?
    /// `or_previous` takes the one that the account had before, too.
    NewPassword = check_new_password(
        user: Box<User>,
        or_previous: bool,
        typed: Typed,
        flow: String,
        shown: Shown,
    ) -> Replacing;

    /// Is the password that was just checked on this part of a list?
    Leaked = is_leaked(id: String, near: Near) -> bool;

    /// Is this one of the secrets that were left lying around for thieves? If
    /// so, it is on record, with where it came from.
    Decoy = check_decoy(secret: String, from: Option<String>, by_other_site: bool) -> bool;

    /// A secret for whoever is at this address and looks for one. It is a decoy.
    Bait = bait(address: String) -> String;

    /// The name of the application that such a secret seems to be for. There is
    /// none of that name.
    DecoyClient = decoy_client() -> String;

    /// An ID for an account that is a decoy.
    DecoyAccount = decoy_account() -> UserId;

    /// For a message to somebody who has no password yet, and nothing else: with
    /// this, they can choose one.
    Invitation = invitation(user: Box<User>) -> String;

    /// What such a link says.
    OpenInvitation = open_invitation(token: String) -> Invited;

    /// Will this do as the first password of `user`, who has come with such a link?
    FirstPassword = choose_first_password(
        user: Box<User>,
        token: String,
        typed: Typed,
    ) -> Result<NewPassword, PasswordProblem>;

    /// Has a key keeper made this access token? Its signature is good, but somebody may
    /// have a copy of the keys. The answer is the key that shows it, if there is one.
    TokenOrigin = origin_of_token(token: String) -> TokenOrigin;

    /// Before anybody can reach the server: this is one of the systems that say who
    /// works there.
    AddSource = add_source(source: Source) -> ();

    /// A rule of the organisation with this short name, from the configuration file.
    /// Only while nobody can reach the server yet. `again` if it may be another
    /// organisation than the last one of that name.
    AddPolicy = add_policy(policy: Policy, organisation: String, again: bool) -> ();

    /// What the organisation with this ID is called, for operators, who have to know which
    /// one it is. The rest as with [`Ask::AddPolicy`].
    NameOrganisation = name_organisation(
        tenant: TenantId,
        organisation: String,
        again: bool,
    ) -> ();

    /// Which of them does this token belong to, if it is good at that address?
    SourceOf = source_of(token: String, from: Option<String>) -> Option<Source>;

    /// By this, all instances recognise the names and addresses that they tell
    /// each other of. Nobody else can tell whose they are.
    WatchKey = watch_key() -> [u8; 32];

    /// This instance has something to tell the others, or `heard` what is in the
    /// store.
    Exchange = exchange(say: Option<String>, heard: Vec<String>) -> Exchanged;

    /// What has happened since the last time that people should hear of.
    Notices = notices() -> Vec<Bundle>;

    /// How many records the audit log has, and of what.
    Tally = tally() -> Tally;

    /// Whether anything can be recorded. If the last thing couldn't be, this tries again.
    CanRecord = can_record() -> bool;

    /// Where the audit log ends now, if there is anything in it. Whoever asks keeps
    /// it somewhere else.
    AuditEnd = audit_end() -> Option<KeptEnd>;

    /// Where this and other logs ended, going by the store. Good for one comparison
    /// with what the log had at the start.
    CheckAuditEnds = check_audit_ends(kept: Vec<String>) -> ();

    /// The store has these records. Once the list is complete, the authority says in the
    /// audit log what is gone, and after a start also if the store is older than that.
    /// It wants to have a look at these, because the log knows nothing about them.
    ListStore = list_store(part: StoreList) -> Vec<(RecordKind, String)>;

    /// Here they are. If they are genuine, the log says since when they were there.
    LookAt = look_at(shown: Contents) -> ();
    /// The next parcel for the collector of the audit log, if there is something to send.
    Parcel = parcel() -> Option<String>;

    /// What the collector has answered to that, or why there is no answer. Says whether
    /// more is waiting that can be sent at once.
    ParcelAnswered = parcel_answered(answer: Result<String, String>) -> bool;

    /// This instance is about to stop. The next parcel says so.
    SayGoodbye = say_goodbye() -> ();

    /// How much of the audit log is outside, if there is a collector.
    OutsideLog = outside_log() -> Option<OutsideLog>;

    /// What there is for the key keepers of the other instances, by way of the
    /// store. That has `got` the message with this number, and `saved` these
    /// versions of accounts.
    TellKeepers = tell_keepers(got: Option<u64>, saved: Vec<(UserId, u64)>) -> ForKeepers;

    /// This is what the store has from other key keepers. If there are `signs`,
    /// there are no other messages in it.
    HearKeepers = hear_keepers(messages: Vec<String>, signs: Option<Vec<String>>) -> HeardKeepers;

    /// These are the orders that the store has, which should be from the operators. See
    /// [`orders`].
    HearOrders = hear_orders(given: Vec<String>) -> HeardOrders;

    /// How many instances there are, as far as this one knows, and how many of them don't
    /// hear what it says.
    Instances = count_instances() -> InstancesThere;

    /// Whether there was an alarm, here or in another instance, that nobody has looked
    /// into.
    OpenAlarm = has_open_alarm() -> bool;

    /// Something for this application, by which it knows that the user was
    /// signed out a moment ago (see [`crate::logout`]), if only in one session.
    LogoutToken = logout_token(
        user: Box<User>,
        client: Box<OAuthClient>,
        session: Option<String>,
    ) -> String;

    /// What to call somebody in the log who has typed a user name that nobody
    /// has. It may be a password.
    Stranger = name_of_stranger(typed: String) -> String;

    /// Something to recognise the network by that this address belongs to, for
    /// this account only. Nobody else can tell which one it is.
    NetworkMark = network_mark(user: Box<User>, address: String) -> Option<String>;

    /// Is this the secret of an application? `derived` is what Argon2id makes of
    /// it (base64url).
    ClientSecret = check_client_secret(client: OAuthClient, derived: String) -> bool;

    /// Has this application signed that to say who it is? If not, the answer is
    /// why. It counts once here, and the server sees to it that it counts at no
    /// other instance.
    ClientAssertion = check_client_assertion(
        client: OAuthClient,
        assertion: String,
    ) -> Result<Once, String>;

    /// The password was right, but anybody can have it: make a code to send to
    /// the owner of the account, and a ticket that waits for it.
    MailCode = mail_code(user: Box<User>, ticket: String, flow: String) -> MailCode;

    /// Check such a code. The answer is the ticket for the next step.
    MailCodeTyped = check_mail_code(
        user: Box<User>,
        code: String,
        ticket: String,
        flow: String,
    ) -> String;

    /// The account is to know the browser with this fingerprint from now on. That
    /// takes a complete sign-in. The answer is the signature to keep with it.
    KnowBrowser = know_browser(user: Box<User>, fingerprint: String, proof: Proof) -> KnownDevice;

    /// Has the authority signed that the account knows this browser, and hasn't
    /// it been forgotten since then?
    IsKnownBrowser = is_known_browser(user: Box<User>, browser: KnownDevice) -> bool;

    /// Check a code from the user's authenticator app. `ticket` is for the
    /// password, if this is about signing in.
    Totp = check_totp(
        user: Box<User>,
        code: String,
        ticket: Option<String>,
        flow: String,
        shown: Shown,
    ) -> TotpAccepted;

    /// Check a code from an app that is only being set up.
    NewTotp = check_new_totp(
        user: Box<User>,
        sealed_seed: String,
        code: String,
        shown: Shown,
    ) -> u64;

    /// Use up a recovery code.
    RecoveryCode = use_recovery_code(
        user: Box<User>,
        code: String,
        ticket: String,
        flow: String,
        shown: Shown,
    ) -> CodeUsed;

    /// Check a passkey, on its own or after a password.
    Passkey = check_passkey(
        user: Box<User>,
        challenge: String,
        proof: PasskeyProof,
        ticket: Option<String>,
        flow: String,
    ) -> PasskeyAccepted;

    /// Every factor has passed, in the browser that has the flow cookie with
    /// this fingerprint: make a code good for what was requested. `code_hash`
    /// is the fingerprint of that. Works once for each sign-in. The `session` that
    /// the browser has from before goes on, if it is theirs.
    Finish = finish(
        request: String,
        ticket: String,
        flow: String,
        user: Box<User>,
        code_hash: String,
        ip: Option<String>,
        managed: bool,
        session: Option<String>,
    ) -> Finished;

    /// Tokens for an authorization code. Works once.
    Redeem = redeem_code(
        grant: String,
        code: String,
        verifier: String,
        redirect_uri: String,
        user: Box<User>,
        client: OAuthClient,
        sender: Sender,
    ) -> Tokens;

    /// Whose sign-in waits for them to confirm their browser, see
    /// [`Refusal::Unconfirmed`].
    WhoWaits = who_waits(waiting: String) -> UserId;

    /// The browser that `waiting` has begun in has the code from the message to the owner
    /// of the account. The `answer` shows that, and the sender's key that it is this
    /// browser and no other. Works once.
    ConfirmBrowser = confirm_browser(
        waiting: String,
        answer: String,
        user: Box<User>,
        client: OAuthClient,
        sender: Sender,
    ) -> Confirmed;

    /// Tokens for a refresh token.
    Refresh = refresh(
        grant: String,
        token: String,
        scopes: Vec<String>,
        user: Box<User>,
        client: OAuthClient,
        sender: Sender,
    ) -> Tokens;

    /// Sign a new or changed account. A password hash that is not sealed yet
    /// will be. The answer is what counts: a new account gets its ID here, and
    /// a changed one may have been changed by somebody else before.
    ChangeUser = change_user(
        before: Option<Box<User>>,
        after: Box<User>,
        proof: Proof,
    ) -> Box<User>;

    /// An administrator asks for a change that another one has to approve.
    AskForChange = ask_for_change(
        user: Box<User>,
        change: Opening,
        proof: Proof,
    ) -> ChangeRequest;

    /// Since when has it been counted how long accounts are unused?
    CountedSince = counted_since() -> u64;

    /// When will this account be switched off, if nobody uses it before? Once
    /// that has passed, the server can do it with [`Proof::Nothing`].
    SwitchedOffAt = switched_off_at(user: Box<User>) -> Option<u64>;

    /// The store has these accounts, in the versions with these serial numbers. Which
    /// of them may be different by now? It gives out what it likes.
    WhichChanged = which_changed(shown: Vec<(UserId, u64)>) -> Vec<UserId>;

    /// What is such an account now? This is for reading. Whoever wants to change
    /// something shows what the store has.
    AsItIs = as_it_is(user: Box<User>) -> AsItIs;

    /// An account has been saved: from now on, nothing older counts.
    Saved = saved(user: Box<User>) -> ();

    /// Which accounts have been signed and not saved? Asking for a change that
    /// changes nothing gets the newest version.
    Unsaved = unsaved() -> Vec<UserId>;

    /// Sign a new role, which gets its ID here.
    NewRole = sign_role(role: Role, proof: Proof) -> Role;

    /// Sign a new application, which gets its ID here, or one with a new secret.
    ChangeClient = change_client(
        before: Option<OAuthClient>,
        after: OAuthClient,
        proof: Proof,
    ) -> OAuthClient;

    /// Encrypt the seed of an authenticator app (base64url).
    SealTotp = seal_totp(user: UserId, seed: String) -> String;

    /// The secret in the link of an alert, dated now.
    AlertLink = alert_link(user: UserId, kind: String) -> String;

    /// Read such a link. Fails unless it is genuine and still works.
    OpenAlertLink = open_alert_link(token: String) -> LinkClaims;

    /// No earlier version has left anything in the store that still has to be
    /// signed. Whatever isn't signed was written by somebody else, also if this
    /// start fails. Only before the server listens, like the next two.
    NothingToSign = nothing_to_sign() -> ();

    /// Has the configuration file created this before?
    WasCreated = was_created(entry: String) -> bool;

    /// The configuration file has created this, or it was there before that
    /// was written down.
    NoteCreated = note_created(entry: String) -> ();

    /// The server is about to listen. [`Proof::Setup`] counts for nothing from
    /// now on.
    Open = open_for_business() -> ();
}
