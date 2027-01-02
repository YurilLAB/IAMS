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

use std::collections::HashSet;
use std::sync::Arc;

use iams_audit::{AuditError, AuditLog, Event};
use iams_core::breached::{PasswordScreen, Screening};
use iams_core::model::{ChangeRequest, OAuthClient, Opening, User};
use iams_core::password::PasswordHasher;
use iams_core::policy::{LockoutPolicy, PasswordPolicy, PasswordProblem};
use iams_core::{Clock, Store, StoreError, UserId};
use iams_crypto::{KeyRing, Secret, b64};
use iams_mfa::TotpConfig;
use serde::{Deserialize, Serialize};

use authority::appointed::Appointers;
use authority::{
    Authority, Checked, Leak, NewPassword, Proof, Refusal, Shown, Typed, Typing, Which,
};
use defence::NewBrowserCode;

pub mod alert;
pub mod authority;
pub mod authorize;
pub mod bearer;
pub mod claims;
pub mod defence;
pub mod discovery;
pub mod introspect;
pub mod invite;
pub mod login;
pub mod logout;
pub mod pages;
pub mod passkey;
pub mod provisioning;
pub mod queue;
pub mod saml;
pub mod screened;
pub mod seen;
pub mod sessions;
pub mod token;
pub mod unused;

/// How often to try to save a change to an account that others are using. The
/// one whom an administrator wants to disable may be doing that on purpose.
const SAVE_RETRIES: usize = 50;
/// How often to read an account again that may have been saved in the meantime.
const LOOKS: usize = 3;
/// About so many accounts at a time, or the question gets too long.
const ASKED_AT_ONCE: usize = 1000;

/// Standard OIDC scope.
pub const SCOPE_OPENID: &str = "openid";
/// Profile claims.
pub const SCOPE_PROFILE: &str = "profile";
/// E-mail claim.
pub const SCOPE_EMAIL: &str = "email";
/// In `acr_values` and `acr`: signed in with a passkey, which can't be given to a
/// fake page (OpenID Connect Extended Authentication Profile ACR Values).
pub const ACR_PASSKEY: &str = "phr";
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

/// What happens if a code for a program on somebody's own computer is used in
/// another network than the browser that it went to. Such programs run where the
/// browser runs. If they don't, somebody was talked into copying the code
/// out of the address bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LocalhostCodes {
    /// Nothing.
    Anywhere,
    /// It works, and the owner of the account is told.
    #[default]
    Notice,
    /// It doesn't work, and they are told.
    SameNetwork,
}

/// Whether an administrator's tokens are good in one network only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SameNetwork {
    /// They work anywhere.
    Off,
    /// They are only renewed there. For an admin API with an address of its
    /// own, which sees administrators come from somewhere else.
    ToRefresh,
    /// They only work there.
    Always,
}

/// Access tokens can be made to last for so long at most.
pub const LONGEST_TOKEN_SECS: u64 = 60 * 60;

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
    /// The TCP ports of applications that want to hear when somebody is signed
    /// out. None if they are not told.
    pub app_ports: Vec<u16>,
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
    /// Rules for new passwords.
    pub password_policy: PasswordPolicy,
    /// When a password alone is not enough in a new browser. Without `alerts`
    /// there is no way to send a code.
    pub new_browser_code: NewBrowserCode,
    /// Wrong passwords for this many accounts within minutes are an attack.
    /// 0 for not looking.
    pub attack_accounts: u32,
    /// Passwords per minute that new browsers in one IPv6 network of the usual
    /// size (/56) may send, and applications that aren't known yet. Four times
    /// as many for a /48. 0 for no limit.
    pub network_tries_per_minute: u32,
    /// Sign-ins, tokens and links from before this Unix time count for nothing.
    pub sign_ins_since: u64,
    /// Accounts that nobody has used for this many seconds are switched off,
    /// except for those [kept for emergencies](User::for_emergencies). 0 for
    /// never.
    pub unused_after: u64,
    /// Passkeys, authenticator apps and recovery codes that were added in a
    /// browser which the account hasn't known for this many seconds don't count
    /// until as many have passed. 0 for no waiting.
    pub new_method_wait: u64,
    /// For this many seconds after an alarm of the authority, no administrator can
    /// let anybody in or create anything. 0 for not waiting.
    pub alarm_hold: u64,
    /// Alarms from before this Unix time have been looked into and hold nothing up.
    pub alarms_since: u64,
    /// After an alarm of the authority in this instance, it ends, and doesn't start
    /// again until somebody has looked into it.
    pub stop_after_alarm: bool,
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
    /// The admin API only accepts sign-ins with a passkey.
    pub admin_requires_passkey: bool,
    /// Only applications with a key of their own (RFC 9449) get tokens for the
    /// admin API.
    pub admin_requires_dpop: bool,
    /// Changes that open a door (see [`Opening`]) take two administrators.
    pub admin_requires_approval: bool,
    /// Whose approval it takes to be an administrator, if it takes anybody's.
    pub appointers: Option<Appointers>,
    /// Seconds for which administrators can make somebody an administrator.
    /// 0 is for good.
    pub admin_role_max: u64,
    /// Whether tokens for the admin API are tied to a network.
    pub admin_same_network: SameNetwork,
    /// Codes for programs on people's own computers, used somewhere else. Those
    /// for the admin API never are, unless [`Self::admin_same_network`] is off.
    pub localhost_codes: LocalhostCodes,
    /// A refresh token for the admin API that isn't used for this many seconds
    /// expires.
    pub admin_idle_max: u64,
    /// The address of the admin API, if it isn't that of the issuer.
    pub admin_url: Option<String>,
    /// For so many seconds, whoever has signed in to one application doesn't have to
    /// do so for the next one. 0 is for never.
    pub session_max: u64,
    /// Less if they haven't opened any for so long.
    pub session_idle: u64,
    /// Only in the network where they signed in, unless their browser can show that
    /// it is still on the same computer.
    pub session_same_network: bool,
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
            app_ports: vec![443],
            step_up_max_age: 10 * 60,
            login_min_response: std::time::Duration::from_millis(400),
            lockout: LockoutPolicy::default(),
            password_policy: PasswordPolicy::default(),
            new_browser_code: NewBrowserCode::default(),
            attack_accounts: 30,
            network_tries_per_minute: 120,
            sign_ins_since: 0,
            unused_after: 45 * 24 * 60 * 60,
            new_method_wait: 24 * 60 * 60,
            alarm_hold: 0,
            alarms_since: 0,
            stop_after_alarm: false,
            totp: TotpConfig::default(),
            passkeys: PasskeyPolicy::default(),
            sign_in_alerts: SignInAlerts::default(),
            admin_requires_mfa: true,
            admin_session_max_age: 8 * 60 * 60,
            admin_requires_passkey: false,
            admin_requires_dpop: false,
            admin_requires_approval: false,
            appointers: None,
            admin_role_max: 0,
            admin_same_network: SameNetwork::Always,
            localhost_codes: LocalhostCodes::default(),
            admin_idle_max: 15 * 60,
            admin_url: None,
            session_max: 0,
            session_idle: 60 * 60,
            session_same_network: true,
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
    /// The authority said no.
    #[error("key keeper: {0}")]
    Refused(Refusal),
    /// Too many others are waiting for the same.
    #[error("too busy")]
    Busy,
    /// Hashing failed or a background task panicked.
    #[error("internal error: {0}")]
    Internal(String),
}

impl ProviderError {
    /// Whether the same request may well work in a moment.
    pub fn is_passing(&self) -> bool {
        match self {
            Self::Store(e) => e.is_passing(),
            Self::Busy | Self::Audit(AuditError::Io(_)) => true,
            Self::Audit(_) | Self::Refused(_) | Self::Internal(_) => false,
        }
    }
}

impl From<Refusal> for ProviderError {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            // The same as if the store had noticed: reload and try again.
            Refusal::Outdated => Self::Store(StoreError::Conflict(refusal.to_string())),
            refusal => Self::Refused(refusal),
        }
    }
}

/// A wrong answer is part of everyday life; anything else that keeps the
/// authority from saying yes ends the matter.
pub(crate) fn wrong_or<T>(answer: Result<T, Refusal>) -> Result<Result<T, String>, ProviderError> {
    match answer {
        Ok(yes) => Ok(Ok(yes)),
        Err(Refusal::Wrong(why)) => Ok(Err(why)),
        Err(Refusal::Forbidden(_)) => Ok(Err("refused".into())),
        Err(other) => Err(other.into()),
    }
}

impl From<queue::Busy> for ProviderError {
    fn from(_: queue::Busy) -> Self {
        Self::Busy
    }
}

/// The identity provider.
#[derive(Debug, Clone)]
pub struct Provider {
    /// Storage backend. In a deployment this is a
    /// [`authority::GuardedStore`].
    pub store: Arc<dyn Store>,
    /// Checks who somebody is, issues tokens, and signs records.
    pub authority: Arc<dyn Authority>,
    /// To verify tokens with.
    pub keys: Arc<KeyRing>,
    /// Time source.
    pub clock: Arc<dyn Clock>,
    /// For the secrets of applications.
    pub hasher: PasswordHasher,
    /// Who goes first when more come than can be checked.
    pub queues: Arc<queue::Queues>,
    /// Tamper-evident audit log.
    pub audit: Arc<AuditLog>,
    /// Passwords known to attackers, if a list is configured.
    pub breached: Option<Arc<dyn PasswordScreen>>,
    /// Public keys of key keepers, by which their access tokens are known.
    pub key_keepers: Arc<bearer::KeyKeepers>,
    /// Answers from `breached` that are still good.
    pub screened: Arc<screened::Screened>,
    /// Notices attacks on many accounts at once.
    pub watch: Arc<defence::Watch>,
    /// For pages on which nobody has entered anything yet. Without it, they are in the store.
    pub pages: Option<Arc<pages::Pages>>,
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

    /// Whether something that somebody did at `at` still counts for `user`.
    pub(crate) fn still_counts(&self, user: &User, at: u64) -> bool {
        user.accepts_token_issued_at(at) && at >= self.config.sign_ins_since
    }

    /// An account as the store shows it, and as it is, for whatever the authority isn't
    /// asked about: whether a token still counts, and who may read something. An older
    /// version is as genuine as the newest one, so the signature doesn't say. Nothing if
    /// there is no such account, or the store only has a version that was replaced for
    /// good.
    pub(crate) async fn user_as_it_is(
        &self,
        id: UserId,
    ) -> Result<Option<(User, User)>, ProviderError> {
        for _ in 0..LOOKS {
            let Some(shown) = self.store.user(id).await? else {
                return Ok(None);
            };
            let version = (id, shown.card.serial);
            if self.authority.which_changed(vec![version])?.is_empty() {
                return Ok(Some((shown.clone(), shown)));
            }
            let now = self.authority.as_it_is(Box::new(shown.clone()))?;
            if !now.replaced {
                return Ok(Some((shown, *now.user)));
            }
            // Somebody may have saved another one right after this was read.
        }
        Ok(None)
    }

    /// An account from the store as it is, only to look at.
    pub fn as_it_is(&self, mut user: User) -> Result<User, ProviderError> {
        self.bring_up_to_date(std::slice::from_mut(&mut user))?;
        Ok(user)
    }

    /// The same for all of these.
    pub fn as_they_are(&self, mut users: Vec<User>) -> Result<Vec<User>, ProviderError> {
        for some in users.chunks_mut(ASKED_AT_ONCE) {
            self.bring_up_to_date(some)?;
        }
        Ok(users)
    }

    fn bring_up_to_date(&self, users: &mut [User]) -> Result<(), ProviderError> {
        let shown = users.iter().map(|u| (u.id, u.card.serial)).collect();
        let changed: HashSet<_> = self.authority.which_changed(shown)?.into_iter().collect();
        for user in users.iter_mut().filter(|u| changed.contains(&u.id)) {
            *user = *self.authority.as_it_is(Box::new(user.clone()))?.user;
        }
        Ok(())
    }

    /// Whether this is the first time, at any instance, that something happens
    /// which is worth nothing afterwards. To be remembered until then.
    pub(crate) async fn is_first(&self, what: &str, until: u64) -> Result<bool, ProviderError> {
        let what = self.watch.name_for_store(what);
        Ok(self.store.first_time(&what, "", until, self.now()).await?)
    }

    /// Whether to tell somebody about it: once, until then. If nobody knows, once
    /// more is better than never.
    pub(crate) async fn is_news(&self, what: &str, until: u64) -> bool {
        self.is_first(what, until).await.unwrap_or_else(|e| {
            tracing::warn!(error = %e, "cannot tell whether that was reported before");
            true
        })
    }

    /// Record an audit event. Failure is an error: no audit, no action.
    pub fn record(&self, event: Event) -> Result<(), ProviderError> {
        self.audit.record(self.now(), event)?;
        Ok(())
    }

    /// Have a password checked, off the async runtime. Returns what follows from
    /// it, or what is wrong. Without a user it is wrong, and takes as long to
    /// find out. `turn` is over once that is done.
    pub(crate) async fn check_password(
        &self,
        user: Option<&User>,
        typed: Typed,
        flow: &str,
        from: Option<String>,
        shown: Shown,
        turn: queue::Turn,
    ) -> Result<Result<Checked, String>, ProviderError> {
        let authority = self.authority.clone();
        let (user, flow) = (user.cloned().map(Box::new), flow.to_string());
        let answer = iams_fault::blocking(move || {
            let _turn = turn;
            authority.check_password(user, Which::Current, typed, flow, from, shown)
        });
        wrong_or(
            answer
                .await
                .map_err(|e| ProviderError::Internal(e.to_string()))?,
        )
    }

    /// Have a password checked, and the one that is to replace it. Returns a
    /// ticket for the first, and the hash of the second or why it won't do. Or
    /// what is wrong with the first.
    pub async fn check_new_password(
        &self,
        user: &User,
        or_previous: bool,
        typed: Typed,
        flow: &str,
        shown: Shown,
    ) -> Result<Result<Replacement, String>, ProviderError> {
        // They are signed in, or have a link from an alert.
        let turn = self.password_turn(Some(user.id), None).await?;
        let (authority, list) = (self.authority.clone(), self.breached.clone());
        let (user, flow) = (Box::new(user.clone()), flow.to_string());
        let answer = iams_fault::blocking(move || {
            let checked = authority.check_new_password(user, or_previous, typed, flow, shown);
            // What follows is a question to somebody else.
            drop(turn);
            let checked = checked?;
            let hash = unless_leaked(checked.new, list.as_deref(), &*authority)?;
            let ticket = checked.ticket;
            Ok(Replacement { ticket, hash })
        });
        wrong_or(
            answer
                .await
                .map_err(|e| ProviderError::Internal(e.to_string()))?,
        )
    }

    /// Have the first password of somebody checked who has an invitation. Returns
    /// its hash, or why it won't do.
    async fn check_first_password(
        &self,
        user: &User,
        token: &str,
        typed: Typed,
    ) -> Result<Result<Result<String, PasswordProblem>, String>, ProviderError> {
        let turn = self.password_turn(Some(user.id), None).await?;
        let (authority, list) = (self.authority.clone(), self.breached.clone());
        let (user, token) = (Box::new(user.clone()), token.to_string());
        let answer = iams_fault::blocking(move || {
            let new = authority.choose_first_password(user, token, typed);
            drop(turn);
            unless_leaked(new?, list.as_deref(), &*authority)
        });
        let answer = answer.await;
        wrong_or(answer.map_err(|e| ProviderError::Internal(e.to_string()))?)
    }

    /// What a page or an application needs to encrypt passwords with, if there
    /// is no flow to get the challenge from.
    pub fn new_typing(&self) -> Result<Typing, ProviderError> {
        let challenge = self.authority.challenge()?;
        let key = self.authority.typing_key(challenge.clone())?;
        Ok(Typing { key, challenge })
    }

    /// Check the secret of an application, off the async runtime.
    async fn check_client_secret(
        &self,
        client: &OAuthClient,
        secret_hash: &str,
        secret: &str,
        from: Option<&str>,
    ) -> Result<bool, ProviderError> {
        // It comes with every request. Whoever has it doesn't have to wait
        // behind those who only try.
        let known = self.queues.derived(secret_hash, secret);
        let turn = match known {
            Some(_) => None,
            None => Some(self.secret_turn(from).await?),
        };
        let (hasher, authority) = (self.hasher.clone(), self.authority.clone());
        let (client, stored) = (client.clone(), secret_hash.to_string());
        let typed = Secret::from(secret);
        let answer = iams_fault::blocking(move || {
            let derived = known.unwrap_or_else(|| {
                let derived = hasher.derive(&typed, &stored);
                derived.map(|d| b64::encode(&*d)).unwrap_or_default().into()
            });
            drop(turn);
            let is_right = authority.check_client_secret(client, derived.to_string())?;
            Ok::<_, Refusal>(is_right.then_some(derived))
        });
        let derived = answer
            .await
            .map_err(|e| ProviderError::Internal(e.to_string()))??;
        let is_right = derived.is_some();
        if let Some(derived) = derived {
            self.queues.remember(secret_hash, secret, derived);
        }
        Ok(is_right)
    }

    /// Take as long as that, for an application that doesn't exist.
    async fn check_no_secret(&self, secret: &str, from: Option<&str>) -> Result<(), ProviderError> {
        let turn = self.secret_turn(from).await?;
        let (hasher, secret) = (self.hasher.clone(), Secret::from(secret));
        let answer = iams_fault::blocking(move || {
            let _turn = turn;
            hasher.verify_dummy(&secret);
        });
        answer
            .await
            .map_err(|e| ProviderError::Internal(e.to_string()))
    }

    /// Have a change to an account signed, and save it. Returns the account as
    /// saved.
    pub async fn save_user(
        &self,
        before: &User,
        after: User,
        proof: Proof,
    ) -> Result<User, ProviderError> {
        // Whatever nobody has asked for gives way to somebody who is using the
        // account.
        let give_way = matches!(proof, Proof::Nothing);
        // Of two who approve something at the same moment, only one has.
        let once = matches!(proof, Proof::Approval { .. });
        let (shown, after) = (Box::new(before.clone()), Box::new(after));
        let signed = *self.authority.change_user(Some(shown), after, proof)?;
        let mut next = signed.clone();
        for _ in 0..SAVE_RETRIES {
            let conflict = match self.save_signed_user(next).await {
                Err(ProviderError::Store(e @ StoreError::Conflict(_))) if !give_way => e,
                done => return done,
            };
            // Whoever tries passwords changes the counters all the time. That
            // must not keep anybody from changing theirs, or an administrator
            // from disabling the account.
            match self.store.user(signed.id).await? {
                Some(stored) if stored.card.is_same_version(&signed.card) && !once => {
                    return Ok(stored);
                }
                Some(stored) if stored.card.is_same_version(&before.card) => {
                    next = with_newer(signed.clone(), before, stored);
                }
                _ => return Err(conflict.into()),
            }
        }
        Err(StoreError::Conflict("user".into()).into())
    }

    /// Lift a lockout, and let the password be used in new browsers again.
    pub async fn unlock(&self, id: UserId) -> Result<User, ProviderError> {
        for _ in 0..SAVE_RETRIES {
            let mut user = self.store.user(id).await?.ok_or(StoreError::NotFound)?;
            user.unlock(self.now());
            // Whoever has locked it may still be trying.
            match self.store.update_user(user.clone()).await {
                Err(StoreError::Conflict(_)) => {}
                done => return Ok(done.map(|()| user)?),
            }
        }
        Err(StoreError::Conflict("user".into()).into())
    }

    /// Save what the authority has signed and the store doesn't have, because
    /// the database was out of reach or has been restored from a backup.
    pub async fn catch_up(&self) -> Result<(), ProviderError> {
        // The authority mentions some of them only once.
        self.store.ping().await?;
        let mut result = Ok(());
        for id in self.authority.unsaved()? {
            match self.save_newest(id).await {
                // Somebody is changing it. There will be another time.
                Ok(()) | Err(ProviderError::Store(StoreError::Conflict(_))) => {}
                failed => result = failed,
            }
        }
        result
    }

    async fn save_newest(&self, id: UserId) -> Result<(), ProviderError> {
        let Some(stored) = self.store.user(id).await? else {
            return Ok(());
        };
        let shown = Box::new(stored.clone());
        let newest = self
            .authority
            .change_user(Some(shown.clone()), shown, Proof::Nothing)?;
        if newest.card == stored.card {
            return Ok(self.authority.saved(newest)?);
        }
        self.save_signed_user(*newest).await?;
        tracing::warn!(
            account = %id,
            "the store had an older version of an account; the newest one is there now"
        );
        Ok(())
    }

    /// Have a change to an account sealed that another administrator has to
    /// approve, and keep it until then.
    pub async fn ask_for_change(
        &self,
        user: &User,
        change: Opening,
        proof: Proof,
    ) -> Result<ChangeRequest, ProviderError> {
        let user = Box::new(user.clone());
        let request = self.authority.ask_for_change(user, change, proof)?;
        self.store.create_change_request(request.clone()).await?;
        Ok(request)
    }

    /// Save a new account that has just been signed. The authority hears that it is there,
    /// or nobody would miss it.
    pub async fn create_signed_user(&self, user: &User) -> Result<(), ProviderError> {
        self.store.create_user(user.clone()).await?;
        Ok(self.authority.saved(Box::new(user.clone()))?)
    }

    /// Save an account that has just been signed.
    pub(crate) async fn save_signed_user(&self, user: User) -> Result<User, ProviderError> {
        self.store.update_user(user.clone()).await?;
        self.authority.saved(Box::new(user.clone()))?;
        Ok(user)
    }

    /// Look a password up in the configured breach list ([`Screening::NotFound`]
    /// without one). Failing to read a local list is an error, never "not
    /// breached".
    pub async fn screen_password(&self, password: &str) -> Result<Screening, ProviderError> {
        let Some(list) = self.breached.clone() else {
            return Ok(Screening::NotFound);
        };
        let password = Secret::from(password);
        iams_fault::blocking(move || list.screen(&password))
            .await
            .map_err(|e| ProviderError::Internal(e.to_string()))?
            .map_err(|e| ProviderError::Internal(format!("breached-password list: {e}")))
    }

    /// [`Self::screen_password`] for the password `user` has just signed in
    /// with, which usually has been looked up before. Only the authority knows
    /// it.
    pub(crate) async fn screen_current_password(
        &self,
        user: &User,
        leak: Option<Leak>,
    ) -> Result<Screening, ProviderError> {
        let (Some(list), Some(hash), Some(leak)) =
            (self.breached.clone(), user.password_hash.clone(), leak)
        else {
            return Ok(Screening::NotFound);
        };
        let (known, id, now) = (self.screened.clone(), user.id, self.now());
        let authority = self.authority.clone();
        iams_fault::blocking(move || {
            // Asked first: if the list is replaced during the lookup, the
            // answer is filed under the old one and never used.
            let edition = list.edition()?;
            let known_for = |e: &String| known.get(id, &hash, e, now);
            if let Some(answer) = edition.as_ref().and_then(known_for) {
                return Ok(answer);
            }
            let answer = look_up(&*list, &*authority, leak)?;
            if let Some(edition) = edition {
                known.put(id, &hash, &edition, answer, now);
            }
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
        iams_fault::blocking(move || hasher.hash(&secret))
            .await
            .map_err(|e| ProviderError::Internal(e.to_string()))?
            .map_err(|e| ProviderError::Internal(e.to_string()))
    }
}

/// A new password that may be used.
#[derive(Debug)]
pub struct Replacement {
    /// Proves the old one.
    pub ticket: String,
    /// For the account, or why it won't do.
    pub hash: Result<String, PasswordProblem>,
}

/// The hash of a password that somebody has chosen, unless attackers have it.
fn unless_leaked(
    new: Result<NewPassword, PasswordProblem>,
    list: Option<&dyn PasswordScreen>,
    authority: &dyn Authority,
) -> Result<Result<String, PasswordProblem>, Refusal> {
    let NewPassword { hash, leak } = match new {
        Ok(new) => new,
        Err(problem) => return Ok(Err(problem)),
    };
    let (Some(leak), Some(list)) = (leak, list) else {
        return Ok(Ok(hash));
    };
    let answer = look_up(list, authority, leak);
    let failed = |e| Refusal::Failed(format!("breached-password list: {e}"));
    Ok(match answer.map_err(failed)? {
        Screening::Breached => Err(PasswordProblem::Breached),
        // An outage elsewhere must not stop anyone replacing a password that may
        // be in the wrong hands.
        Screening::NotFound | Screening::Unavailable => Ok(hash),
    })
}

/// Look up a password that only the authority knows.
fn look_up(
    list: &dyn PasswordScreen,
    authority: &dyn Authority,
    leak: Leak,
) -> std::io::Result<Screening> {
    let Some(near) = list.near(leak.prefix)? else {
        return Ok(Screening::Unavailable);
    };
    match authority.is_leaked(leak.id, near) {
        Ok(true) => Ok(Screening::Breached),
        Ok(false) => Ok(Screening::NotFound),
        Err(e) => Err(std::io::Error::other(e)),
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
    // Otherwise it would end with a question mark.
    if params.is_empty() {
        return redirect_uri.to_string();
    }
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

/// `signed` was made from `before`, and meanwhile somebody has used the account.
/// What they have left in the `stored` version stays, unless it is what the
/// change is about.
fn with_newer(mut signed: User, before: &User, stored: User) -> User {
    signed.version = stored.version;
    if signed.attempts == before.attempts {
        signed.attempts = stored.attempts;
    }
    if signed.known_attempts == before.known_attempts {
        signed.known_attempts = stored.known_attempts;
    }
    if signed.known_devices == before.known_devices {
        signed.known_devices = stored.known_devices;
    }
    if signed.confirmed_keys == before.confirmed_keys {
        signed.confirmed_keys = stored.confirmed_keys;
    }
    if signed.known_networks == before.known_networks {
        signed.known_networks = stored.known_networks;
    }
    if signed.link_proofs == before.link_proofs {
        signed.link_proofs = stored.link_proofs;
    }
    if signed.last_use == before.last_use {
        signed.last_use = stored.last_use;
    }
    if signed.warned_of == before.warned_of {
        signed.warned_of = stored.warned_of;
    }
    if signed.held_back == before.held_back {
        signed.held_back = stored.held_back;
    }
    if signed.told_of_password == before.told_of_password {
        signed.told_of_password = stored.told_of_password;
    }
    if signed.mfa == before.mfa {
        signed.mfa = stored.mfa;
    }
    signed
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

    /// Somebody else has saved the account in between, with something in all of the
    /// fields that change without a signature.
    #[test]
    fn a_signed_change_leaves_what_others_have_noted() {
        let used = |n: u64| {
            let mut user = User::new(iams_core::TenantId(Default::default()), "alice".into(), 1);
            user.id = UserId(Default::default());
            user.version = n;
            user.remember_device(&format!("browser {n}"), n);
            user.remember_network(&format!("network {n}"), n);
            user.confirmed_keys.clone_from(&user.known_devices);
            user.mfa.recovery_hashes = vec![format!("code {n}")];
            user
        };
        let (before, stored) = (used(1), used(2));
        let mut signed = before.clone();
        signed.email = Some("new@acme.example".into());
        let mut expected = stored.clone();
        expected.email.clone_from(&signed.email);
        assert_eq!(with_newer(signed, &before, stored.clone()), expected);

        // Unless that was the change.
        let mut forgotten = before.clone();
        forgotten.forget_places_but(None);
        let kept = with_newer(forgotten.clone(), &before, stored);
        assert_eq!(kept.known_devices, []);
        assert_eq!(kept.confirmed_keys, []);
        assert_eq!(kept.known_networks, []);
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
