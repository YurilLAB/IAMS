//! Browser sign-in: password step, then (if enrolled) a second factor.
//! Passkeys, which can replace either, are in [`crate::passkey`].
//!
//! Concurrency rules (each closes a race found by adversarial testing):
//!
//! * **Reserve, then verify.** An attempt is taken from the account's
//!   lockout budget and from the flow's attempt budget *before* any
//!   credential is checked. However many requests arrive in parallel, no more
//!   guesses are evaluated than the budgets allow.
//! * **Version-checked flow updates.** A slow request cannot rewind a flow's
//!   stage or resurrect a finished flow.
//! * **One winner.** A flow is completed only by the request that atomically
//!   takes it from the store, so one authorization request yields one code.

use std::time::{Duration, Instant};

use iams_audit::{Event, Outcome};
use iams_core::breached::Screening;
use iams_core::model::{Browser, LoginStage, PendingAuthorization, User, UserStatus, Wrong};
use iams_core::{LoginGate, StoreError, UserId, validate};
use iams_crypto::{Secret, hash, random};
use iams_mfa::recovery;
use serde::Deserialize;

use crate::alert::{AlertKind, NEW_METHOD_WAITS, SignInMethod, Visitor};
use crate::authority::policies::{Device, Missing, SignIn};
use crate::authority::{
    DECOY, DECOY_BUT_RIGHT, Leak, MailCode, NewSession, Passwords, Proof, REPEATED, Refusal, Shown,
    Typed, Typing, UNREADABLE, off, reason,
};
use crate::defence::{Beyond, Certain, Entered};
use crate::passkey::{ContinueForm, PasskeyCreation, PasskeyRequest};
use crate::queue::{Busy, Turn};
use crate::{Provider, ProviderError, wrong_or};

/// Shown when a flow is unknown, expired, or bound to another browser.
pub const MSG_EXPIRED: &str =
    "This sign-in request has expired or is not valid. Go back to the application and start again.";
/// Shown when a flow is abandoned after too many failures.
pub const MSG_TOO_MANY: &str =
    "Too many unsuccessful attempts. Go back to the application and start again.";
/// Deliberately identical for unknown users, wrong passwords, locked and
/// disabled accounts, and those that nobody has used for a long time, so the
/// form cannot be used to enumerate accounts.
pub const MSG_BAD_CREDENTIALS: &str = "Incorrect username or password.";
/// The password was encrypted for another page, or this one was used before.
pub const MSG_OLD_PAGE: &str = "This page was out of date. Please enter it again.";
/// The same for everybody there, whatever they have typed.
pub const MSG_PAUSED: &str = "Too many failed sign-ins came from your network. For now, passwords \
    from there only work in browsers that you have signed in with before. Try again in an hour, or \
    from another network.";
/// Only while an attack is going on, and only in new browsers.
pub const MSG_NEEDS_SCRIPT: &str = "Passwords are being attacked at the moment. Turn on JavaScript \
    for this page, so that yours can be encrypted, or use a browser that you have signed in with before.";
/// The password was right, but somebody had it during an attack. So this is for
/// the owner, or the thief, who came back when it was over.
pub const MSG_HELD_BACK: &str = "Somebody else may know this password, so it only works in a \
    browser that you have signed in with before. If you don't have one, ask your administrator \
    for help.";
/// More than this machine can check. Nothing was counted.
pub const MSG_BUSY: &str = "Too many people are signing in at the moment. Try again in a moment.";
/// The password was right, but somebody has asked for too many codes, or too many
/// messages are waiting for the mail server. Never during an attack: then nobody
/// hears that it was right.
pub const MSG_NO_CODE: &str = "This browser is new to your account, which takes a code from an \
    e-mail, but no code was sent, because there have been too many. Use a browser that you \
    have signed in with before, a network that you have used it in, or a passkey, or try again in \
    an hour. If you didn't ask for the others, somebody knows your password: change it.";
/// Wrong code from an e-mail.
pub const MSG_BAD_EMAIL_CODE: &str = "That is not the code from the latest e-mail. Try again.";
/// Wrong second factor.
pub const MSG_BAD_CODE: &str = "That code is not valid. Try again.";
/// An authenticator-app code on an account that has moved on to passkeys.
pub const MSG_USE_PASSKEY: &str =
    "This account is protected by a passkey. Use your passkey or a recovery code.";
/// Right, but somebody has added it a short time ago.
pub const MSG_TOO_NEW: &str = "That was added a short time ago, from a browser that was new to this \
    account, so it doesn't work yet. For now, sign in as you did before.";

/// The account changed under a sign-in, or it took too long.
fn is_over(e: &ProviderError) -> bool {
    matches!(
        e,
        ProviderError::Refused(Refusal::Expired) | ProviderError::Store(StoreError::Conflict(_))
    )
}

/// Such a sign-in has to begin again, or a policy is against it.
pub(crate) fn or_expired(
    outcome: Result<LoginOutcome, ProviderError>,
) -> Result<LoginOutcome, ProviderError> {
    match outcome {
        Err(e) if is_over(&e) => Ok(LoginOutcome::Failed(MSG_EXPIRED)),
        Err(ProviderError::Refused(Refusal::Policy { policy, missing })) => {
            Ok(LoginOutcome::NotAllowed(policy_in_words(&policy, &missing)))
        }
        other => other,
    }
}

/// For somebody who has signed in, so they may know.
fn policy_in_words(policy: &str, missing: &Missing) -> String {
    let what = match missing {
        Missing::Role => "It is for people with certain roles, and you have none of those.".into(),
        Missing::Network => "It takes certain networks, such as that of the office or its VPN, \
            and you are in another one."
            .into(),
        Missing::Hours(open) => format!("It is open {open}."),
        Missing::Device(Device::Managed) => {
            "It takes a computer that your organisation looks after.".into()
        }
        Missing::Device(Device::Known) => "It takes a browser that you have been using here for a \
            while, and this one is new to your account."
            .into(),
        Missing::Device(Device::Confirmed) => {
            "It takes a browser that you have confirmed by e-mail.".into()
        }
        Missing::SignIn(SignIn::Passkey) => "It takes a passkey. Sign in again with yours. If you \
            don't have one yet, ask whoever looks after your account."
            .into(),
        Missing::SignIn(SignIn::SecondFactor) => {
            "It takes something besides your password, such as a passkey.".to_string()
        }
    };
    format!("You have signed in, but a rule of your organisation is against it: {policy}. {what}")
}

/// Why nobody can sign in to this account, for the log.
pub(crate) fn why_off(user: &User) -> Option<&'static str> {
    match user.status {
        UserStatus::Active => None,
        UserStatus::Disabled => Some(off::DISABLED),
        UserStatus::Unused => Some(off::UNUSED),
    }
}

/// What was in the field for the name, for the log.
fn as_typed(form: &PasswordForm) -> String {
    form.username.chars().take(64).collect()
}

fn in_words(browser: Browser) -> &'static str {
    match browser {
        Browser::Known => "known",
        Browser::New => "new",
    }
}

/// Retries for optimistic-concurrency conflicts on a single flow.
pub(crate) const FLOW_RETRIES: usize = 8;
/// So long, one request waits for another one that has put the same page into the store.
const ON_ITS_WAY: Duration = Duration::from_millis(40);

/// Password form submission.
#[derive(Debug, Clone, Deserialize)]
pub struct PasswordForm {
    /// Flow handle.
    pub pending: String,
    /// Username as typed.
    pub username: String,
    /// Password, from a browser that has not encrypted it.
    #[serde(default)]
    pub password: Secret,
    /// From one that has, see [`Typed::Encrypted`].
    #[serde(default)]
    pub sealed: String,
}

/// Second-factor form submission.
#[derive(Debug, Clone, Deserialize)]
pub struct SecondFactorForm {
    /// Flow handle.
    pub pending: String,
    /// TOTP code or recovery code.
    pub code: Secret,
}

/// Submission of a code that came by e-mail.
#[derive(Debug, Clone, Deserialize)]
pub struct EmailCodeForm {
    /// Flow handle.
    pub pending: String,
    /// The code. Spaces don't matter.
    pub code: Secret,
}

/// Back to the password, from a page that says nothing about it.
#[derive(Debug, Clone, Deserialize)]
pub struct AgainForm {
    /// Flow handle.
    pub pending: String,
}

/// Whose password was right, and what shows it.
struct AfterPassword {
    user_id: UserId,
    password_at: u64,
    ticket: String,
}

/// A code was right, so this is all it takes.
struct RightCode {
    user: User,
    ticket: String,
    extra: Extra,
}

/// What came of a code.
enum CodeCheck {
    Right(Box<RightCode>),
    /// They can try another one.
    Wrong(&'static str),
    /// Not with this sign-in.
    Over(&'static str),
}

/// What it took to sign in, besides a password or passkey.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Extra {
    /// Nothing out of the ordinary.
    Nothing,
    /// A passkey, by itself or after the password.
    Passkey,
    /// A recovery code. So many are left.
    RecoveryCode { left: usize },
    /// A code that was sent by e-mail, so the owner has heard of it.
    EmailCode,
}

/// What the HTTP layer should do next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginOutcome {
    /// Done: redirect the browser to the client with a code. If there is a session,
    /// the browser gets that, too.
    Redirect(String, Option<NewSession>),
    /// Show the password form again.
    PasswordForm {
        /// Flow handle.
        pending_id: String,
        /// Client display name.
        client_name: String,
        /// Error to display.
        error: Option<&'static str>,
        /// Set when passwordless sign-in should be offered.
        passkey: Option<PasskeyRequest>,
        /// To encrypt the password with.
        typing: Typing,
    },
    /// Show the second-factor form.
    SecondFactorForm {
        /// Flow handle.
        pending_id: String,
        /// Client display name.
        client_name: String,
        /// Error to display.
        error: Option<&'static str>,
        /// Set when the account has a passkey: ask for that (or a recovery
        /// code) rather than an authenticator-app code.
        passkey: Option<PasskeyRequest>,
        /// Authenticator-app codes are accepted.
        totp: bool,
    },
    /// Ask for the code that was sent by e-mail.
    EmailCodeForm {
        /// Flow handle.
        pending_id: String,
        /// Client display name.
        client_name: String,
        /// Error to display.
        error: Option<&'static str>,
    },
    /// Ask for whatever comes after the password, without saying whether that
    /// was right.
    UndisclosedForm {
        /// Flow handle.
        pending_id: String,
        /// Client display name.
        client_name: String,
        /// Error to display.
        error: Option<&'static str>,
        /// For anybody's passkey, not that of the account that was named.
        passkey: Option<PasskeyRequest>,
    },
    /// Signed in; show the passkey registration page.
    PasskeySetup {
        /// Flow handle.
        pending_id: String,
        /// Client display name.
        client_name: String,
        /// The user can't decline.
        required: bool,
        /// Error to display.
        error: Option<&'static str>,
        /// Input for the browser.
        creation: Box<PasskeyCreation>,
    },
    /// Passkey registered, and there is something to say about it. Continue
    /// after that.
    PasskeyAdded {
        /// Flow handle.
        pending_id: String,
        /// Client display name.
        client_name: String,
        /// New recovery codes, if any, in plaintext. This is the only time.
        codes: Vec<String>,
        /// When the passkey and the codes begin to work, if that isn't now.
        counts_from: Option<u64>,
    },
    /// Signed in, but somebody has added a way to sign in to this account that
    /// doesn't count yet. Ask whether it was them.
    Notice {
        /// Flow handle.
        pending_id: String,
        /// Client display name.
        client_name: String,
        /// The account's name.
        username: String,
        /// What was added.
        added: Vec<SignInMethod>,
        /// When the first of them begins to work.
        counts_from: u64,
        /// The secret of a link as in an alert, to stop it with.
        token: String,
    },
    /// The flow is over; show this message.
    Failed(&'static str),
    /// They are who they say, but a policy of their organisation doesn't let them go on.
    NotAllowed(String),
}

/// What was submitted, which decides the stages it is valid in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Expect {
    Password,
    SecondFactor,
    EmailCode,
    Passkey,
    PasskeySetup,
    Undisclosed,
}

impl Expect {
    fn valid_in(self, stage: &LoginStage) -> bool {
        matches!(
            (self, stage),
            (Self::Password | Self::Passkey, LoginStage::Password)
                | (
                    Self::SecondFactor | Self::Passkey,
                    LoginStage::SecondFactor { .. }
                )
                | (Self::EmailCode, LoginStage::EmailCode { .. })
                | (
                    Self::EmailCode | Self::Passkey | Self::Undisclosed,
                    LoginStage::Undisclosed { .. }
                )
                | (Self::PasskeySetup, LoginStage::PasskeySetup { .. })
        )
    }
}

/// An attempt taken from a flow's budget.
pub(crate) struct Attempt {
    /// The flow, already carrying the challenge for the *next* page.
    pub flow: PendingAuthorization,
    /// The challenge this submission has to answer.
    pub challenge: String,
}

impl Provider {
    pub(crate) async fn load_flow(
        &self,
        page: &str,
        flow_cookie: Option<&str>,
    ) -> Result<Option<PendingAuthorization>, ProviderError> {
        let Some(first) = self.pages.as_ref().and_then(|p| p.read(page)) else {
            let stored = self.store.pending(page).await?;
            return Ok(stored.filter(|p| self.is_theirs(p, flow_cookie)));
        };
        if !self.is_theirs(&first, flow_cookie) {
            return Ok(None);
        }
        // Until now, nobody has heard of it.
        let once = format!("page:{}", first.id);
        if self.is_first(&once, first.expires_at).await? {
            self.store.create_pending(first.clone()).await?;
            return Ok(Some(first));
        }
        // They have pressed the button twice, or gone back to the first page. In the first
        // case, it is on its way into the store.
        for _ in 0..FLOW_RETRIES {
            if let Some(flow) = self.store.pending(&first.id).await? {
                return Ok(Some(flow).filter(|p| self.is_theirs(p, flow_cookie)));
            }
            tokio::time::sleep(ON_ITS_WAY).await;
        }
        Ok(None)
    }

    /// Whether this browser can still go on with it.
    fn is_theirs(&self, p: &PendingAuthorization, flow_cookie: Option<&str>) -> bool {
        let cookie_ok = flow_cookie.is_some_and(|c| {
            hash::ct_eq(
                hash::fingerprint(c).as_bytes(),
                p.flow_fingerprint.as_bytes(),
            )
        });
        // Sign-ins begun before an update that sealed requests have none.
        p.expires_at > self.now() && cookie_ok && !p.request.is_empty()
    }

    /// What the first page brings back.
    pub(crate) async fn first_page(
        &self,
        flow: &PendingAuthorization,
    ) -> Result<String, ProviderError> {
        if let Some(pages) = &self.pages {
            let page = pages.send(flow);
            return page.map_err(|e| ProviderError::Internal(e.to_string()));
        }
        self.store.create_pending(flow.clone()).await?;
        Ok(flow.id.clone())
    }

    /// The same as [`Self::load_flow`], if that isn't to leave anything in the store yet.
    async fn look_at_flow(
        &self,
        page: &str,
        flow_cookie: Option<&str>,
    ) -> Result<Option<PendingAuthorization>, ProviderError> {
        match self.pages.as_ref().and_then(|p| p.read(page)) {
            Some(first) => Ok(Some(first).filter(|p| self.is_theirs(p, flow_cookie))),
            None => self.load_flow(page, flow_cookie).await,
        }
    }

    pub(crate) async fn client_name(&self, client_id: &str) -> Result<String, ProviderError> {
        Ok(self
            .store
            .client(client_id)
            .await?
            .map_or_else(|| client_id.to_string(), |c| c.name))
    }

    /// Atomically spend one attempt from the flow's budget, and with it the
    /// WebAuthn challenge the browser was given.
    pub(crate) async fn reserve_flow_attempt(
        &self,
        page: &str,
        flow_cookie: Option<&str>,
        expect: Expect,
    ) -> Result<Result<Attempt, &'static str>, ProviderError> {
        for _ in 0..FLOW_RETRIES {
            let Some(mut p) = self.load_flow(page, flow_cookie).await? else {
                return Ok(Err(MSG_EXPIRED));
            };
            if !expect.valid_in(&p.stage) {
                return Ok(Err(MSG_EXPIRED));
            }
            if p.attempts >= self.config.max_attempts_per_login {
                self.store.take_pending(&p.id).await?;
                return Ok(Err(MSG_TOO_MANY));
            }
            p.attempts += 1;
            let next = self.authority.challenge()?;
            let challenge = std::mem::replace(&mut p.webauthn_challenge, next);
            match self.store.update_pending(p.clone()).await {
                Ok(()) => {
                    p.version += 1;
                    return Ok(Ok(Attempt { flow: p, challenge }));
                }
                Err(StoreError::Conflict(_)) => continue,
                Err(StoreError::NotFound) => return Ok(Err(MSG_EXPIRED)),
                Err(e) => return Err(e.into()),
            }
        }
        // Persistent contention on one flow is itself suspicious.
        Ok(Err(MSG_EXPIRED))
    }

    /// After a failed attempt: show `page` again, or end the flow if its
    /// budget is spent.
    pub(crate) async fn after_failure(
        &self,
        pending: &PendingAuthorization,
        page: LoginOutcome,
    ) -> Result<LoginOutcome, ProviderError> {
        if pending.attempts >= self.config.max_attempts_per_login {
            self.store.take_pending(&pending.id).await?;
            return Ok(LoginOutcome::Failed(MSG_TOO_MANY));
        }
        Ok(page)
    }

    /// What the browser needs to encrypt a password on the first page.
    pub(crate) fn typing(&self, flow: &PendingAuthorization) -> Result<Typing, ProviderError> {
        let challenge = flow.webauthn_challenge.clone();
        Ok(Typing {
            key: self.authority.typing_key(challenge.clone())?,
            challenge,
        })
    }

    /// The first page.
    pub(crate) fn password_form(
        &self,
        flow: &PendingAuthorization,
        client_name: String,
        error: Option<&'static str>,
    ) -> Result<LoginOutcome, ProviderError> {
        Ok(LoginOutcome::PasswordForm {
            pending_id: flow.id.clone(),
            client_name,
            error,
            passkey: self.passwordless_request(flow),
            typing: self.typing(flow)?,
        })
    }

    /// The second-factor page, for the factors `user` has.
    pub(crate) fn second_factor_form(
        &self,
        flow: &PendingAuthorization,
        client_name: String,
        user: &User,
        error: Option<&'static str>,
    ) -> LoginOutcome {
        let now = self.now();
        LoginOutcome::SecondFactorForm {
            pending_id: flow.id.clone(),
            client_name,
            error,
            passkey: self.second_factor_request(flow, user),
            totp: user.mfa.totp_enabled(now) && !user.mfa.has_passkey(now),
        }
    }

    /// Move a flow from one stage to the next (version-checked, retried).
    /// Returns the updated flow, or `None` if it is no longer in `from`.
    pub(crate) async fn advance(
        &self,
        id: &str,
        from: &LoginStage,
        to: LoginStage,
    ) -> Result<Option<PendingAuthorization>, ProviderError> {
        for _ in 0..FLOW_RETRIES {
            let Some(mut p) = self.store.pending(id).await? else {
                return Ok(None);
            };
            if p.stage.same_step(&to) {
                // A parallel identical submission got here first.
                return Ok(Some(p));
            }
            if p.stage != *from {
                return Ok(None);
            }
            p.stage = to.clone();
            p.attempts = match (from, &to) {
                (LoginStage::Undisclosed { tries, .. }, LoginStage::Password) => *tries,
                _ => 0,
            };
            p.webauthn_challenge = self.authority.challenge()?;
            match self.store.update_pending(p.clone()).await {
                Ok(()) => {
                    p.version += 1;
                    return Ok(Some(p));
                }
                Err(StoreError::Conflict(_)) => continue,
                Err(StoreError::NotFound) => return Ok(None),
                Err(e) => return Err(e.into()),
            }
        }
        Ok(None)
    }

    /// Sleep until `started + login_min_response`.
    pub(crate) async fn pad_response(&self, started: Instant) {
        let floor = self.config.login_min_response;
        if let Some(rest) = floor.checked_sub(started.elapsed()) {
            tokio::time::sleep(rest).await;
        }
    }

    /// Replace a hash that was made with outdated Argon2 parameters by
    /// `new_hash`, of the same password. Best effort: if the account changes at
    /// the same time, the next sign-in does it.
    async fn upgrade_hash(
        &self,
        user: &User,
        new_hash: String,
        proof: Proof,
    ) -> Result<(), ProviderError> {
        let Some(before) = self.store.user(user.id).await? else {
            return Ok(());
        };
        if before.password_hash != user.password_hash {
            return Ok(());
        }
        let after = User {
            password_hash: Some(new_hash),
            ..before.clone()
        };
        match self.save_user(&before, after, proof).await {
            Err(e) if !is_over(&e) => Err(e),
            _ => Ok(()),
        }
    }

    /// Audit a correct password that attackers also know, so administrators
    /// can act on it, and tell the user. A leak can happen after the password was chosen, and
    /// this is the only moment it can be checked. It does not block sign-in,
    /// and neither does an unreadable list: that is audited instead.
    async fn flag_breached_password(
        &self,
        user: &User,
        leak: Option<Leak>,
        visitor: &Visitor,
    ) -> Result<(), ProviderError> {
        let outcome = match self.screen_current_password(user, leak).await {
            // An online list being unreachable is logged where it happens; it
            // would only drown out this log.
            Ok(Screening::NotFound | Screening::Unavailable) => return Ok(()),
            Ok(Screening::Breached) => Outcome::Success,
            Err(_) => Outcome::Failure,
        };
        self.record(
            Event::new(user.id.to_string(), "auth.breached_password", outcome)
                .tenant(user.tenant_id)
                .ip(visitor.ip.clone())
                .detail("mfa_enabled", user.mfa.enabled(self.now())),
        )?;
        if outcome == Outcome::Success {
            self.alert_breached_password(user, visitor).await;
        }
        Ok(())
    }

    /// Handle the username + password step.
    pub async fn submit_password(
        &self,
        form: PasswordForm,
        flow_cookie: Option<&str>,
        visitor: impl Into<Visitor>,
    ) -> Result<LoginOutcome, ProviderError> {
        let visitor = visitor.into();
        let started = Instant::now();
        let (turn, waited) = self.turn(&form, flow_cookie, &visitor).await?;
        let out = match turn {
            Ok(turn) => self.password_step(form, flow_cookie, &visitor, turn).await,
            Err(page) => Ok(page),
        };
        // It takes the same time for everybody, and for names that don't exist.
        // Only the wait is on top of that, which says nothing about either.
        self.pad_response(started + waited).await;
        or_expired(out)
    }

    /// Handle the TOTP / recovery code step.
    pub async fn submit_second_factor(
        &self,
        form: SecondFactorForm,
        flow_cookie: Option<&str>,
        visitor: impl Into<Visitor>,
    ) -> Result<LoginOutcome, ProviderError> {
        let started = Instant::now();
        let out = self
            .second_factor_step(form, flow_cookie, &visitor.into())
            .await;
        self.pad_response(started).await;
        or_expired(out)
    }

    /// Handle the code from an e-mail, or whatever was entered on the page that
    /// doesn't say what is needed.
    pub async fn submit_email_code(
        &self,
        form: EmailCodeForm,
        flow_cookie: Option<&str>,
        visitor: impl Into<Visitor>,
    ) -> Result<LoginOutcome, ProviderError> {
        let started = Instant::now();
        let out = self.code_step(form, flow_cookie, &visitor.into()).await;
        self.pad_response(started).await;
        or_expired(out)
    }

    /// Wait until the password can be checked, and say how long that took. Nothing
    /// is counted before that: whoever is sent away can send the same page again.
    async fn turn(
        &self,
        form: &PasswordForm,
        flow_cookie: Option<&str>,
        visitor: &Visitor,
    ) -> Result<(Result<Turn, LoginOutcome>, Duration), ProviderError> {
        // If there are too many others, nothing was begun.
        let Some(flow) = self.look_at_flow(&form.pending, flow_cookie).await? else {
            let page = LoginOutcome::Failed(MSG_EXPIRED);
            return Ok((Err(page), Duration::ZERO));
        };
        let user = self.user_named(&flow, &form.username).await?;
        let known = user.as_ref().filter(|u| {
            let browser = self.browser(u, visitor);
            browser == Browser::Known
        });
        let asked = Instant::now();
        let turn = self
            .password_turn(known.map(|u| u.id), visitor.ip.as_deref())
            .await;
        let waited = asked.elapsed();
        match turn {
            Ok(turn) => Ok((Ok(turn), waited)),
            Err(Busy) => {
                self.not_checked(Entered {
                    tenant: flow.tenant_id,
                    name: &as_typed(form),
                    is_account: user.is_some(),
                    visitor,
                });
                let client_name = self.client_name(&flow.client_id).await?;
                let page = self.password_form(&flow, client_name, Some(MSG_BUSY))?;
                Ok((Err(page), waited))
            }
        }
    }

    async fn user_named(
        &self,
        flow: &PendingAuthorization,
        name: &str,
    ) -> Result<Option<User>, ProviderError> {
        Ok(match validate::username(name) {
            Ok(name) => self.store.user_by_username(flow.tenant_id, &name).await?,
            Err(_) => None,
        })
    }

    async fn password_step(
        &self,
        form: PasswordForm,
        flow_cookie: Option<&str>,
        visitor: &Visitor,
        turn: Turn,
    ) -> Result<LoginOutcome, ProviderError> {
        let ip = visitor.ip.clone();
        let now = self.now();
        let (pending, challenge) = match self
            .reserve_flow_attempt(&form.pending, flow_cookie, Expect::Password)
            .await?
        {
            Ok(a) => (a.flow, a.challenge),
            Err(msg) => return Ok(LoginOutcome::Failed(msg)),
        };
        let as_typed = as_typed(&form);
        let user = self.user_named(&pending, &form.username).await?;
        let readable = Passwords {
            password: form.password,
            new_password: None,
        };
        let typed = Typed::new(form.sealed, challenge, readable);
        let sent = typed.sent();
        let client_name = self.client_name(&pending.client_id).await?;
        let policy = self.config.lockout;

        let browser = user
            .as_ref()
            .map_or(Browser::New, |u| self.browser(u, visitor));
        let entered = Entered {
            tenant: pending.tenant_id,
            name: &as_typed,
            is_account: user.is_some(),
            visitor,
        };
        let event = |actor: String, outcome| {
            Event::new(actor, "auth.password", outcome)
                .tenant(pending.tenant_id)
                .ip(ip.clone())
                .detail("client_id", &pending.client_id)
                // Readable without a reason may mean that somebody has changed
                // the page on its way to the browser.
                .detail("sent", sent)
                .detail("browser", in_words(browser))
        };
        // Whoever reads the log must not find passwords there, and people type
        // them into the wrong field.
        let named = match &user {
            Some(u) => u.username.clone(),
            None => self.authority.name_of_stranger(form.username.clone())?,
        };
        if browser == Browser::New
            && let Some((reason, message)) = self.closed_to_new_browsers(&typed, visitor)
        {
            // Nobody finds out whether the password is right.
            self.record(event(named, Outcome::Denied).detail("reason", reason))?;
            self.not_checked(entered);
            let page = self.password_form(&pending, client_name, Some(message))?;
            return self.after_failure(&pending, page).await;
        }
        // During an attack, new browsers don't either. Decided now, so that it
        // doesn't depend on what comes out.
        let undisclosed = browser == Browser::New && self.under_attack();
        let found = user.as_ref().map(|u| u.id);

        // Who can't sign in, whatever the password is. The authority says so for
        // accounts that are off: it may be a decoy.
        let (hopeless, user) = match user {
            None => (Some("unknown_user"), None),
            Some(u) => match self
                .store
                .reserve_login_attempt(u.id, browser, now, &policy)
                .await?
            {
                LoginGate::Reserved => (None, Some(u)),
                LoginGate::Locked => (Some("locked"), Some(u)),
                LoginGate::NoSuchUser => (Some("unknown_user"), None),
            },
        };
        let counted = hopeless.is_none();
        if !counted {
            // It takes as long to look for an account that isn't there as to count.
            self.store.count_for_nobody(now).await?;
        }
        // One Argon2 verification either way, so that response timing does not
        // reveal which it was.
        let subject = user.as_ref().filter(|_| counted);
        let flow = &pending.flow_fingerprint;
        let shown = Shown::by(visitor);
        let checked = self.check_password(subject, typed, flow, ip.clone(), shown, turn);
        let checked = checked.await?;

        if matches!(&checked, Err(why) if why == UNREADABLE) {
            // Nobody has guessed anything.
            match subject {
                Some(user) => self.store.release_login_attempt(user.id, browser).await?,
                None => self.store.count_for_nobody(now).await?,
            }
            self.record(event(named, Outcome::Failure).detail("reason", UNREADABLE))?;
            let page = self.password_form(&pending, client_name, Some(MSG_OLD_PAGE))?;
            return self.after_failure(&pending, page).await;
        }
        let checked = match hopeless {
            Some(reason) => Err(reason.to_string()),
            None => checked,
        };

        let (user, checked) = match (user, checked) {
            (Some(user), Ok(checked)) => (user, checked),
            (user, checked) => {
                let actor = match &user {
                    Some(u) => u.id.to_string(),
                    None => named,
                };
                let reason = checked.err().unwrap_or_default();
                self.record(event(actor, Outcome::Failure).detail("reason", &reason))?;
                if let Some(user) = user.as_ref().filter(|_| reason == off::UNUSED_BUT_RIGHT) {
                    self.tell_that_it_is_off(user, visitor).await;
                }
                if let Some(u) = user.filter(|_| counted) {
                    self.has_failed(&u, browser, Wrong::Password, visitor)
                        .await?;
                } else {
                    self.store.count_for_nobody(now).await?;
                }
                if browser == Browser::New {
                    self.wrong_password(entered).await?;
                }
                match reason.as_str() {
                    REPEATED => self.is_attack(Certain::SamePassword).await?,
                    DECOY => self.caught_with_account(ip.as_deref()).await?,
                    // Wrong ones may come from a list of usual names. This one
                    // was left somewhere, and somebody has been there.
                    DECOY_BUT_RIGHT => {
                        self.caught_with_account(ip.as_deref()).await?;
                        self.is_attack(Certain::Decoy).await?;
                    }
                    _ => {}
                }
                if undisclosed {
                    return self
                        .say_nothing(&pending, client_name, found, None, false)
                        .await;
                }
                let page = self.password_form(&pending, client_name, Some(MSG_BAD_CREDENTIALS))?;
                return self.after_failure(&pending, page).await;
            }
        };

        self.record(event(user.id.to_string(), Outcome::Success))?;
        let ticket = checked.ticket;
        let leaked = {
            let (this, user, visitor) = (self.clone(), user.clone(), visitor.clone());
            async move {
                this.flag_breached_password(&user, checked.leak, &visitor)
                    .await
            }
        };
        if undisclosed {
            // Asking somebody else can take a while, and only for a password
            // that is right.
            iams_fault::spawn(async move {
                if let Err(e) = leaked.await {
                    tracing::error!(error = %e, "cannot look up a password");
                }
            });
        } else {
            leaked.await?;
        }
        if let Some(new_hash) = checked.upgraded {
            let proof = Proof::Ticket {
                ticket: ticket.clone(),
                flow: flow.clone(),
            };
            self.upgrade_hash(&user, new_hash, proof).await?;
        }
        let beyond = if user.mfa.enabled(now) || checked.needs_factor {
            Beyond::SecondFactor
        } else if checked.needs_code {
            // The authority goes no further without one.
            Beyond::Code
        } else {
            self.beyond_the_password(&user, browser, undisclosed)
        };
        if browser == Browser::New && beyond != Beyond::Nothing {
            // If they stop here, somebody has a password that isn't theirs.
            let until = pending.expires_at;
            self.watch.got_this_far(user.id, visitor, false, until, now);
        }
        match beyond {
            Beyond::Nothing => {
                self.store
                    .record_login_success(user.id, browser, now)
                    .await?;
                self.finish_sign_in(&pending, &user, ticket, Extra::Nothing, visitor)
                    .await
            }
            Beyond::SecondFactor => {
                // Give the attempt back but keep earlier failures: counters are
                // only reset once *all* factors pass, so a password holder cannot
                // reset them between TOTP guesses.
                self.store.release_login_attempt(user.id, browser).await?;
                if undisclosed {
                    return self
                        .say_nothing(&pending, client_name, found, Some(ticket), false)
                        .await;
                }
                let next = LoginStage::SecondFactor {
                    user_id: user.id,
                    password_at: now,
                    ticket,
                };
                Ok(
                    match self.advance(&pending.id, &pending.stage, next).await? {
                        Some(flow) => self.second_factor_form(&flow, client_name, &user, None),
                        None => LoginOutcome::Failed(MSG_EXPIRED),
                    },
                )
            }
            Beyond::Code => {
                self.store.release_login_attempt(user.id, browser).await?;
                // As it is now: the password may just have got a better hash.
                let Some(user) = self.store.user(user.id).await? else {
                    return Ok(LoginOutcome::Failed(MSG_EXPIRED));
                };
                // From here on, the ticket is good for nothing without the code.
                let account = Box::new(user.clone());
                let sent = match self.authority.mail_code(account, ticket, flow.clone()) {
                    // The owner has just signed everybody out. To say so would
                    // say that the password was right.
                    Err(Refusal::Expired) if undisclosed => {
                        return self
                            .say_nothing(&pending, client_name, found, None, false)
                            .await;
                    }
                    sent => sent?,
                };
                let MailCode { code, ticket } = sent;
                let next = if undisclosed {
                    self.nothing_said(&pending, found, Some(ticket), true)
                } else {
                    LoginStage::EmailCode {
                        user_id: user.id,
                        password_at: now,
                        ticket,
                    }
                };
                let flow = self.advance(&pending.id, &pending.stage, next.clone());
                let Some(flow) = flow.await? else {
                    return Ok(LoginOutcome::Failed(MSG_EXPIRED));
                };
                // Anybody can have the password. Whoever gets the account's mail
                // can go on. If this is another step than the one that was
                // stored, somebody has pressed the button twice: only the first
                // code would be of any use.
                let is_ours = flow.stage == next;
                let kind = AlertKind::SignInCode { code };
                let was_sent = is_ours && self.try_alert(&user, kind, visitor).await;
                if was_sent {
                    let until = pending.expires_at;
                    self.watch.got_this_far(user.id, visitor, true, until, now);
                }
                if undisclosed {
                    // Also if there is no code: that would say that the password
                    // was right.
                    return Ok(self.undisclosed_form(&flow, client_name, None));
                }
                if is_ours && !was_sent {
                    self.store.take_pending(&flow.id).await?;
                    return Ok(LoginOutcome::Failed(MSG_NO_CODE));
                }
                Ok(LoginOutcome::EmailCodeForm {
                    pending_id: flow.id,
                    client_name,
                    error: None,
                })
            }
            Beyond::NoWay => {
                let refused = if self.store.hold_back(user.id, now).await? {
                    Event::new(user.id.to_string(), "auth.held_back", Outcome::Denied)
                        .tenant(user.tenant_id)
                        .ip(ip.clone())
                        .detail("username", &user.username)
                        .detail("client_id", &pending.client_id)
                } else {
                    // Administrators know already.
                    event(user.id.to_string(), Outcome::Denied).detail("reason", "held_back")
                };
                self.record(refused)?;
                if undisclosed {
                    return self
                        .say_nothing(&pending, client_name, found, None, false)
                        .await;
                }
                let page = self.password_form(&pending, client_name, Some(MSG_HELD_BACK))?;
                self.after_failure(&pending, page).await
            }
        }
    }

    /// An attempt has failed: count it, and tell the owner if somebody who has
    /// the password is trying codes. Returns whether nobody can go on for now.
    async fn has_failed(
        &self,
        user: &User,
        browser: Browser,
        wrong: Wrong,
        visitor: &Visitor,
    ) -> Result<bool, ProviderError> {
        let (now, policy) = (self.now(), self.config.lockout);
        let updated = self
            .store
            .fail_login_attempt(user.id, browser, wrong, now, &policy)
            .await?;
        let Some(after) = updated.filter(|u| u.is_locked(browser, now)) else {
            return Ok(false);
        };
        let had_codes = after.is_locked_for_codes(browser, now);
        self.record(
            Event::new(user.id.to_string(), "auth.lockout", Outcome::Denied)
                .tenant(user.tenant_id)
                .ip(visitor.ip.clone())
                .detail("browser", in_words(browser))
                .detail("wrong_codes", had_codes),
        )?;
        if had_codes {
            // Whatever the last one was: a password in between must not keep
            // this a secret.
            self.alert(user, AlertKind::SecondFactorLockout, visitor)
                .await;
            self.watch.got_further(user.id, visitor);
            if browser == Browser::New {
                self.wrong_password(Entered {
                    tenant: user.tenant_id,
                    name: &user.username,
                    is_account: true,
                    visitor,
                })
                .await?;
            }
        }
        Ok(true)
    }

    /// The page that everybody gets for a password in a new browser during an
    /// attack, right or wrong. With a `ticket`, there is a way to go on.
    async fn say_nothing(
        &self,
        flow: &PendingAuthorization,
        client_name: String,
        user_id: Option<UserId>,
        ticket: Option<String>,
        by_mail: bool,
    ) -> Result<LoginOutcome, ProviderError> {
        let next = self.nothing_said(flow, user_id, ticket, by_mail);
        Ok(match self.advance(&flow.id, &flow.stage, next).await? {
            Some(flow) => self.undisclosed_form(&flow, client_name, None),
            None => LoginOutcome::Failed(MSG_EXPIRED),
        })
    }

    fn nothing_said(
        &self,
        flow: &PendingAuthorization,
        user_id: Option<UserId>,
        ticket: Option<String>,
        by_mail: bool,
    ) -> LoginStage {
        LoginStage::Undisclosed {
            user_id,
            password_at: self.now(),
            ticket,
            by_mail,
            tries: flow.attempts,
        }
    }

    pub(crate) fn undisclosed_form(
        &self,
        flow: &PendingAuthorization,
        client_name: String,
        error: Option<&'static str>,
    ) -> LoginOutcome {
        LoginOutcome::UndisclosedForm {
            pending_id: flow.id.clone(),
            client_name,
            error,
            passkey: self.any_passkey_request(flow),
        }
    }

    /// Back to the password, from the page that doesn't say whether it was right.
    pub async fn start_again(
        &self,
        form: AgainForm,
        flow_cookie: Option<&str>,
    ) -> Result<LoginOutcome, ProviderError> {
        let attempt = self
            .reserve_flow_attempt(&form.pending, flow_cookie, Expect::Undisclosed)
            .await?;
        let flow = match attempt {
            Ok(attempt) => attempt.flow,
            Err(msg) => return Ok(LoginOutcome::Failed(msg)),
        };
        if let LoginStage::Undisclosed { tries, .. } = flow.stage
            && tries >= self.config.max_attempts_per_login
        {
            self.store.take_pending(&flow.id).await?;
            return Ok(LoginOutcome::Failed(MSG_TOO_MANY));
        }
        let first = LoginStage::Password;
        let Some(flow) = self.advance(&flow.id, &flow.stage, first).await? else {
            return Ok(LoginOutcome::Failed(MSG_EXPIRED));
        };
        let client_name = self.client_name(&flow.client_id).await?;
        self.password_form(&flow, client_name, None)
    }

    async fn code_step(
        &self,
        form: EmailCodeForm,
        flow_cookie: Option<&str>,
        visitor: &Visitor,
    ) -> Result<LoginOutcome, ProviderError> {
        let pending = match self
            .reserve_flow_attempt(&form.pending, flow_cookie, Expect::EmailCode)
            .await?
        {
            Ok(a) => a.flow,
            Err(msg) => return Ok(LoginOutcome::Failed(msg)),
        };
        match pending.stage.clone() {
            LoginStage::EmailCode {
                user_id,
                password_at,
                ticket,
            } => {
                let after = AfterPassword {
                    user_id,
                    password_at,
                    ticket,
                };
                let checked = self.check_email_code(&pending, after, &form.code, visitor);
                match checked.await? {
                    CodeCheck::Right(right) => self.finish_with(&pending, *right, visitor).await,
                    CodeCheck::Wrong(message) => {
                        let page = LoginOutcome::EmailCodeForm {
                            client_name: self.client_name(&pending.client_id).await?,
                            pending_id: pending.id.clone(),
                            error: Some(message),
                        };
                        self.after_failure(&pending, page).await
                    }
                    CodeCheck::Over(message) => {
                        self.store.take_pending(&pending.id).await?;
                        Ok(LoginOutcome::Failed(message))
                    }
                }
            }
            LoginStage::Undisclosed {
                user_id,
                password_at,
                ticket,
                by_mail,
                ..
            } => {
                let after = user_id.zip(ticket).map(|(user_id, ticket)| AfterPassword {
                    user_id,
                    password_at,
                    ticket,
                });
                let checked = match after {
                    Some(after) if by_mail => {
                        self.check_email_code(&pending, after, &form.code, visitor)
                            .await
                    }
                    Some(after) => {
                        self.check_second_factor(&pending, after, &form.code, visitor)
                            .await
                    }
                    None => {
                        let actor = user_id.map_or("unknown".into(), |id| id.to_string());
                        self.record(
                            Event::new(actor, "auth.code_for_nothing", Outcome::Failure)
                                .tenant(pending.tenant_id)
                                .ip(visitor.ip.clone())
                                .detail("client_id", &pending.client_id),
                        )?;
                        Ok(CodeCheck::Wrong(MSG_BAD_CODE))
                    }
                };
                match checked {
                    Ok(CodeCheck::Right(right)) => {
                        return self.finish_with(&pending, *right, visitor).await;
                    }
                    Ok(_) => {}
                    // The ticket is from before a restart, say. Only a password
                    // that was right has one, so that must not show either.
                    Err(e) if is_over(&e) => {}
                    Err(e) => return Err(e),
                }
                // Whatever was wrong, and also if there is no way to go on.
                let client_name = self.client_name(&pending.client_id).await?;
                let page = self.undisclosed_form(&pending, client_name, Some(MSG_BAD_CODE));
                self.after_failure(&pending, page).await
            }
            _ => Ok(LoginOutcome::Failed(MSG_EXPIRED)),
        }
    }

    async fn finish_with(
        &self,
        pending: &PendingAuthorization,
        right: RightCode,
        visitor: &Visitor,
    ) -> Result<LoginOutcome, ProviderError> {
        let RightCode {
            user,
            ticket,
            extra,
        } = right;
        self.finish_sign_in(pending, &user, ticket, extra, visitor)
            .await
    }

    async fn check_email_code(
        &self,
        pending: &PendingAuthorization,
        after: AfterPassword,
        typed: &Secret,
        visitor: &Visitor,
    ) -> Result<CodeCheck, ProviderError> {
        let now = self.now();
        let user_id = after.user_id;
        // Whoever has the password must not get to try codes without end, by
        // signing in again and again.
        let (policy, new) = (self.config.lockout, Browser::New);
        let gate = self
            .store
            .reserve_login_attempt(user_id, new, now, &policy)
            .await?;
        if gate != LoginGate::Reserved {
            return Ok(CodeCheck::Over(MSG_TOO_MANY));
        }
        let user = self.store.user(user_id).await?;
        let counts = |u: &User| u.is_active() && self.still_counts(u, after.password_at);
        let Some(user) = user.filter(counts) else {
            return Ok(CodeCheck::Over(MSG_EXPIRED));
        };
        let event = |outcome| {
            Event::new(user_id.to_string(), "auth.email_code", outcome)
                .tenant(pending.tenant_id)
                .ip(visitor.ip.clone())
                .detail("client_id", &pending.client_id)
        };
        let digits = typed.chars().filter(char::is_ascii_digit);
        let (code, flow) = (digits.collect(), pending.flow_fingerprint.clone());
        let account = Box::new(user.clone());
        let checked = self
            .authority
            .check_mail_code(account, code, after.ticket, flow);
        let ticket = match wrong_or(checked)? {
            Ok(ticket) => ticket,
            Err(reason) => {
                self.record(event(Outcome::Failure).detail("reason", reason))?;
                let is_locked = self.has_failed(&user, new, Wrong::Code, visitor).await?;
                return Ok(if is_locked {
                    CodeCheck::Over(MSG_TOO_MANY)
                } else {
                    CodeCheck::Wrong(MSG_BAD_EMAIL_CODE)
                });
            }
        };
        self.record(event(Outcome::Success))?;
        self.store.record_login_success(user_id, new, now).await?;
        Ok(CodeCheck::Right(Box::new(RightCode {
            user,
            ticket,
            extra: Extra::EmailCode,
        })))
    }

    async fn second_factor_step(
        &self,
        form: SecondFactorForm,
        flow_cookie: Option<&str>,
        visitor: &Visitor,
    ) -> Result<LoginOutcome, ProviderError> {
        let pending = match self
            .reserve_flow_attempt(&form.pending, flow_cookie, Expect::SecondFactor)
            .await?
        {
            Ok(a) => a.flow,
            Err(msg) => return Ok(LoginOutcome::Failed(msg)),
        };
        let LoginStage::SecondFactor {
            user_id,
            password_at,
            ticket,
        } = pending.stage.clone()
        else {
            return Ok(LoginOutcome::Failed(MSG_EXPIRED));
        };
        let after = AfterPassword {
            user_id,
            password_at,
            ticket,
        };
        let checked = self.check_second_factor(&pending, after, &form.code, visitor);
        match checked.await? {
            CodeCheck::Right(right) => self.finish_with(&pending, *right, visitor).await,
            CodeCheck::Wrong(message) => {
                let Some(user) = self.store.user(user_id).await? else {
                    return Ok(LoginOutcome::Failed(MSG_EXPIRED));
                };
                let client_name = self.client_name(&pending.client_id).await?;
                let page = self.second_factor_form(&pending, client_name, &user, Some(message));
                self.after_failure(&pending, page).await
            }
            CodeCheck::Over(message) => {
                self.store.take_pending(&pending.id).await?;
                Ok(LoginOutcome::Failed(message))
            }
        }
    }

    /// A code from an authenticator app, or a recovery code.
    async fn check_second_factor(
        &self,
        pending: &PendingAuthorization,
        after: AfterPassword,
        code: &Secret,
        visitor: &Visitor,
    ) -> Result<CodeCheck, ProviderError> {
        let ip = visitor.ip.clone();
        let now = self.now();
        let policy = self.config.lockout;
        let user_id = after.user_id;
        let user = self.store.user(user_id).await?;
        let browser = user.map_or(Browser::New, |u| self.browser(&u, visitor));
        match self
            .store
            .reserve_login_attempt(user_id, browser, now, &policy)
            .await?
        {
            LoginGate::Reserved => {}
            LoginGate::Locked => return Ok(CodeCheck::Over(MSG_TOO_MANY)),
            LoginGate::NoSuchUser => return Ok(CodeCheck::Over(MSG_EXPIRED)),
        }
        // Load *after* reserving so the version is current for the write below.
        let user = self.store.user(user_id).await?;
        let counts = |u: &User| {
            u.is_active() && u.mfa.enabled(now) && self.still_counts(u, after.password_at)
        };
        let Some(mut user) = user.filter(counts) else {
            return Ok(CodeCheck::Over(MSG_EXPIRED));
        };
        let before = user.clone();

        let (typed, flow) = (code.to_string(), pending.flow_fingerprint.clone());
        let shown = Shown::by(visitor);
        let (checked, method) = if recovery::looks_like_recovery_code(code) {
            let before = Box::new(user.clone());
            let used = self
                .authority
                .use_recovery_code(before, typed, after.ticket, flow, shown);
            let used = wrong_or(used)?.map(|used| {
                user = *used.user;
                used.ticket
            });
            (used, "recovery_code")
        } else if user.mfa.has_passkey(now) {
            // No downgrade: a phished authenticator-app code must not get
            // around the passkey, whether or not the code is right.
            (Err("passkey_required".into()), "totp")
        } else {
            let account = Box::new(user.clone());
            let ticket = Some(after.ticket);
            let accepted = self
                .authority
                .check_totp(account, typed, ticket, flow, shown);
            let accepted = wrong_or(accepted)?.map(|accepted| {
                if let Some(app) = user.mfa.totp.as_mut() {
                    app.last_used_step = Some(accepted.step);
                }
                accepted.ticket
            });
            (accepted, "totp")
        };

        let event = |outcome| {
            Event::new(user_id.to_string(), "auth.mfa", outcome)
                .tenant(pending.tenant_id)
                .ip(ip.clone())
                .detail("method", method)
                .detail("client_id", &pending.client_id)
        };

        let ticket = match checked {
            Ok(ticket) => ticket,
            Err(reason) => {
                let message = match reason.as_str() {
                    "passkey_required" => MSG_USE_PASSKEY,
                    reason::TOO_NEW => MSG_TOO_NEW,
                    _ => MSG_BAD_CODE,
                };
                self.record(event(Outcome::Failure).detail("reason", reason))?;
                let is_locked = self
                    .has_failed(&user, browser, Wrong::Code, visitor)
                    .await?;
                return Ok(if is_locked {
                    CodeCheck::Over(MSG_TOO_MANY)
                } else {
                    CodeCheck::Wrong(message)
                });
            }
        };

        // Version-checked write of the consumed factor (TOTP step or
        // recovery code) together with the counter reset. If another request
        // used a factor concurrently this write loses, so a code can never be
        // accepted twice.
        let user = match self.save_after_code(&before, user, browser).await {
            Ok(user) => user,
            Err(ProviderError::Store(StoreError::Conflict(_))) => {
                self.record(event(Outcome::Denied).detail("reason", "concurrent_use"))?;
                return Ok(CodeCheck::Over(MSG_EXPIRED));
            }
            Err(e) => return Err(e),
        };
        self.record(event(Outcome::Success))?;
        if method == "recovery_code" {
            self.record(
                Event::new(
                    user_id.to_string(),
                    "mfa.recovery_code_used",
                    Outcome::Success,
                )
                .tenant(pending.tenant_id)
                .ip(ip.clone())
                .detail("remaining", user.mfa.recovery_hashes.len()),
            )?;
        }
        let extra = match method {
            "recovery_code" => Extra::RecoveryCode {
                left: user.mfa.recovery_hashes.len(),
            },
            _ => Extra::Nothing,
        };
        Ok(CodeCheck::Right(Box::new(RightCode {
            user,
            ticket,
            extra,
        })))
    }

    /// Save an account after a code that was right. `before` is what it was like when
    /// that was checked. Strangers who guess at the same moment change how many
    /// tries are left, and that is no reason to turn its owner away. If anything else
    /// is different, somebody may have used the same code.
    async fn save_after_code(
        &self,
        before: &User,
        mut user: User,
        browser: Browser,
    ) -> Result<User, ProviderError> {
        for _ in 0..FLOW_RETRIES {
            user.record_successful_login(browser, self.now());
            match self.save_signed_user(user.clone()).await {
                Err(ProviderError::Store(StoreError::Conflict(_))) => {}
                done => return done,
            }
            let Some(current) = self.store.user(user.id).await? else {
                break;
            };
            user.version = current.version;
            user.attempts = current.attempts.clone();
            user.known_attempts = current.known_attempts.clone();
            let but_for_tries = User {
                version: before.version,
                attempts: before.attempts.clone(),
                known_attempts: before.known_attempts.clone(),
                updated_at: before.updated_at,
                ..current
            };
            if but_for_tries != *before {
                break;
            }
        }
        Err(StoreError::Conflict("user".into()).into())
    }

    /// Every factor has passed, as `ticket` proves. Either go on to the passkey page, or issue a
    /// code: only the request that takes the flow gets one.
    pub(crate) async fn finish_sign_in(
        &self,
        flow: &PendingAuthorization,
        user: &User,
        ticket: String,
        extra: Extra,
        visitor: &Visitor,
    ) -> Result<LoginOutcome, ProviderError> {
        // Before anything else: an intruder may stop at the passkey page.
        let proof = Proof::Ticket {
            ticket: ticket.clone(),
            flow: flow.flow_fingerprint.clone(),
        };
        self.alert_sign_in(user, &proof, extra, visitor).await?;
        // The mail about it may have been deleted by whoever has added it.
        if let Some(counts_from) = user.mfa.waits_until(self.now())
            && (extra == Extra::Passkey || self.is_at_home(user, visitor))
        {
            let next = LoginStage::Notice {
                user_id: user.id,
                auth_time: self.now(),
                ticket,
            };
            let Some(flow) = self.advance(&flow.id, &flow.stage, next).await? else {
                return Ok(LoginOutcome::Failed(MSG_EXPIRED));
            };
            let token = self
                .authority
                .alert_link(user.id, NEW_METHOD_WAITS.into())?;
            return Ok(LoginOutcome::Notice {
                client_name: self.client_name(&flow.client_id).await?,
                pending_id: flow.id,
                username: user.username.clone(),
                added: self.waiting_methods(user),
                counts_from,
                token,
            });
        }
        let with_recovery_code = matches!(extra, Extra::RecoveryCode { .. });
        self.after_sign_in(flow, user, ticket, with_recovery_code, visitor)
            .await
    }

    /// "It was me", on the page about a new way to sign in.
    pub async fn continue_after_notice(
        &self,
        form: ContinueForm,
        flow_cookie: Option<&str>,
        visitor: impl Into<Visitor>,
    ) -> Result<LoginOutcome, ProviderError> {
        let Some(flow) = self.load_flow(&form.pending, flow_cookie).await? else {
            return Ok(LoginOutcome::Failed(MSG_EXPIRED));
        };
        let LoginStage::Notice {
            user_id,
            auth_time,
            ticket,
        } = flow.stage.clone()
        else {
            return Ok(LoginOutcome::Failed(MSG_EXPIRED));
        };
        let Some(user) = self.still_signed_in(user_id, auth_time).await? else {
            self.store.take_pending(&flow.id).await?;
            return Ok(LoginOutcome::Failed(MSG_EXPIRED));
        };
        let visitor = visitor.into();
        let done = self.after_sign_in(&flow, &user, ticket, false, &visitor);
        or_expired(done.await)
    }

    async fn after_sign_in(
        &self,
        flow: &PendingAuthorization,
        user: &User,
        ticket: String,
        with_recovery_code: bool,
        visitor: &Visitor,
    ) -> Result<LoginOutcome, ProviderError> {
        if let Some(required) = self.passkey_offer(user, with_recovery_code) {
            let next = LoginStage::PasskeySetup {
                user_id: user.id,
                auth_time: self.now(),
                required,
                ticket,
            };
            return match self.advance(&flow.id, &flow.stage, next).await? {
                Some(flow) => self.passkey_setup_page(&flow, user, required, None).await,
                None => Ok(LoginOutcome::Failed(MSG_EXPIRED)),
            };
        }
        let Some(taken) = self.store.take_pending(&flow.id).await? else {
            // Another request completed this flow first.
            return Ok(LoginOutcome::Failed(MSG_EXPIRED));
        };
        let browser = flow.flow_fingerprint.clone();
        self.complete(taken, browser, user.id, ticket, visitor)
            .await
    }

    /// Issue an authorization code for a flow the caller has taken, and build
    /// the client redirect. `browser` is the fingerprint of the flow cookie
    /// that has come with the request, not what the store says now.
    pub(crate) async fn complete(
        &self,
        pending: PendingAuthorization,
        browser: String,
        user_id: UserId,
        ticket: String,
        visitor: &Visitor,
    ) -> Result<LoginOutcome, ProviderError> {
        // As it is now, after whatever this sign-in has changed.
        let Some(user) = self.store.user(user_id).await? else {
            return Ok(LoginOutcome::Failed(MSG_EXPIRED));
        };
        let code = random::token();
        let done = self.authority.finish(
            pending.request.clone(),
            ticket,
            browser,
            Box::new(user),
            hash::fingerprint(&code),
            visitor.ip.clone(),
            visitor.managed,
            visitor.session.clone(),
        )?;
        self.hand_over(pending, user_id, code, done).await
    }
}
