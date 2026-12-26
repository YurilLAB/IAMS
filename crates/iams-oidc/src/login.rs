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

use iams_audit::{Event, Outcome};
use iams_core::breached::Screening;
use iams_core::model::{AuthCode, LoginStage, PendingAuthorization, User};
use iams_core::{LoginGate, StoreError, UserId, validate};
use iams_crypto::{Secret, hash, random};
use iams_mfa::recovery;
use serde::Deserialize;

use crate::alert::{AlertKind, Visitor};
use crate::authority::{Leak, Proof, Refusal, Typed, Typing, UNREADABLE, Which};
use crate::passkey::{PasskeyCreation, PasskeyRequest};
use crate::{Provider, ProviderError, redirect_with, wrong_or};

/// Shown when a flow is unknown, expired, or bound to another browser.
pub const MSG_EXPIRED: &str =
    "This sign-in request has expired or is not valid. Go back to the application and start again.";
/// Shown when a flow is abandoned after too many failures.
pub const MSG_TOO_MANY: &str =
    "Too many unsuccessful attempts. Go back to the application and start again.";
/// Deliberately identical for unknown users, wrong passwords, locked and
/// disabled accounts, so the form cannot be used to enumerate accounts.
pub const MSG_BAD_CREDENTIALS: &str = "Incorrect username or password.";
/// The password was encrypted for another page, or this one was used before.
pub const MSG_OLD_PAGE: &str = "This page was out of date. Enter your password again.";
/// Wrong second factor.
pub const MSG_BAD_CODE: &str = "That code is not valid. Try again.";
/// An authenticator-app code on an account that has moved on to passkeys.
pub const MSG_USE_PASSKEY: &str =
    "This account is protected by a passkey. Use your passkey or a recovery code.";

/// The account changed under a sign-in, or it took too long.
pub(crate) fn or_expired(
    outcome: Result<LoginOutcome, ProviderError>,
) -> Result<LoginOutcome, ProviderError> {
    match outcome {
        Err(
            ProviderError::Refused(Refusal::Expired)
            | ProviderError::Store(StoreError::Conflict(_)),
        ) => Ok(LoginOutcome::Failed(MSG_EXPIRED)),
        other => other,
    }
}

/// Retries for optimistic-concurrency conflicts on a single flow.
pub(crate) const FLOW_RETRIES: usize = 8;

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

/// What the HTTP layer should do next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginOutcome {
    /// Done: redirect the browser to the client with a code.
    Redirect(String),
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
    /// Passkey registered; show new recovery codes (once), then continue.
    RecoveryCodes {
        /// Flow handle.
        pending_id: String,
        /// Client display name.
        client_name: String,
        /// Plaintext codes.
        codes: Vec<String>,
    },
    /// The flow is over; show this message.
    Failed(&'static str),
}

/// What was submitted, which decides the stages it is valid in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Expect {
    Password,
    SecondFactor,
    Passkey,
    PasskeySetup,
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
        id: &str,
        flow_cookie: Option<&str>,
    ) -> Result<Option<PendingAuthorization>, ProviderError> {
        let Some(p) = self.store.pending(id).await? else {
            return Ok(None);
        };
        let cookie_ok = flow_cookie.is_some_and(|c| {
            hash::ct_eq(
                hash::fingerprint(c).as_bytes(),
                p.flow_fingerprint.as_bytes(),
            )
        });
        // Sign-ins begun before an update that sealed requests have none.
        if p.expires_at <= self.now() || !cookie_ok || p.request.is_empty() {
            return Ok(None);
        }
        Ok(Some(p))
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
        id: &str,
        flow_cookie: Option<&str>,
        expect: Expect,
    ) -> Result<Result<Attempt, &'static str>, ProviderError> {
        for _ in 0..FLOW_RETRIES {
            let Some(mut p) = self.load_flow(id, flow_cookie).await? else {
                return Ok(Err(MSG_EXPIRED));
            };
            if !expect.valid_in(&p.stage) {
                return Ok(Err(MSG_EXPIRED));
            }
            if p.attempts >= self.config.max_attempts_per_login {
                self.store.take_pending(id).await?;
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
        LoginOutcome::SecondFactorForm {
            pending_id: flow.id.clone(),
            client_name,
            error,
            passkey: self.second_factor_request(flow, user),
            totp: user.mfa.totp_enabled() && !user.mfa.has_passkey(),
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
            p.attempts = 0;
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
    pub(crate) async fn pad_response(&self, started: std::time::Instant) {
        let floor = self.config.login_min_response;
        if let Some(rest) = floor.checked_sub(started.elapsed()) {
            tokio::time::sleep(rest).await;
        }
    }

    /// Replace a hash that was made with outdated Argon2 parameters by
    /// `new_hash`, of the same password. Best effort: a concurrent update simply
    /// skips it.
    async fn upgrade_hash(
        &self,
        user: &User,
        new_hash: String,
        ticket: &str,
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
        let proof = Proof::Ticket(ticket.to_string());
        match self.save_user(&before, after, proof).await {
            Ok(_) | Err(ProviderError::Store(StoreError::Conflict(_))) => Ok(()),
            Err(e) => Err(e),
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
                .detail("mfa_enabled", user.mfa.enabled()),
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
        let started = std::time::Instant::now();
        let out = self.password_step(form, flow_cookie, &visitor.into()).await;
        self.pad_response(started).await;
        or_expired(out)
    }

    /// Handle the TOTP / recovery code step.
    pub async fn submit_second_factor(
        &self,
        form: SecondFactorForm,
        flow_cookie: Option<&str>,
        visitor: impl Into<Visitor>,
    ) -> Result<LoginOutcome, ProviderError> {
        let started = std::time::Instant::now();
        let out = self
            .second_factor_step(form, flow_cookie, &visitor.into())
            .await;
        self.pad_response(started).await;
        or_expired(out)
    }

    async fn password_step(
        &self,
        form: PasswordForm,
        flow_cookie: Option<&str>,
        visitor: &Visitor,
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
        let (sent, typed) = if form.sealed.is_empty() {
            ("readable", Typed::Readable(form.password))
        } else {
            let message = form.sealed;
            ("encrypted", Typed::Encrypted { challenge, message })
        };
        let client_name = self.client_name(&pending.client_id).await?;
        let policy = self.config.lockout;

        let user = match validate::username(&form.username) {
            Ok(u) => self.store.user_by_username(pending.tenant_id, &u).await?,
            Err(_) => None,
        };
        // Who can't sign in, whatever the password is.
        let (hopeless, user) = match user {
            None => (Some("unknown_user"), None),
            Some(u) if !u.is_active() => (Some("disabled"), Some(u)),
            Some(u) => match self.store.reserve_login_attempt(u.id, now, &policy).await? {
                LoginGate::Reserved => (None, Some(u)),
                LoginGate::Locked => (Some("locked"), Some(u)),
                LoginGate::NoSuchUser => (Some("unknown_user"), None),
            },
        };
        let counted = hopeless.is_none();
        // One Argon2 verification either way, so that response timing does not
        // reveal which it was.
        let subject = user.as_ref().filter(|_| counted);
        let flow = &pending.flow_fingerprint;
        let checked = self.check_password(subject, Which::Current, typed, flow);
        let checked = checked.await?;

        let event = |actor: String, outcome| {
            Event::new(actor, "auth.password", outcome)
                .tenant(pending.tenant_id)
                .ip(ip.clone())
                .detail("client_id", &pending.client_id)
                // Readable without a reason may mean that somebody has changed
                // the page on its way to the browser.
                .detail("sent", sent)
        };

        if matches!(&checked, Err(why) if why == UNREADABLE) {
            // Nobody has guessed anything.
            if let Some(user) = subject {
                self.store.release_login_attempt(user.id).await?;
            }
            let actor = form.username.chars().take(64).collect();
            self.record(event(actor, Outcome::Failure).detail("reason", UNREADABLE))?;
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
                    None => form.username.chars().take(64).collect(),
                };
                let reason = checked.err().unwrap_or_default();
                self.record(event(actor, Outcome::Failure).detail("reason", reason))?;
                if let Some(u) = user.filter(|_| counted) {
                    let updated = self.store.fail_login_attempt(u.id, now, &policy).await?;
                    if updated.is_some_and(|u| u.is_locked(now)) {
                        self.record(
                            Event::new(u.id.to_string(), "auth.lockout", Outcome::Denied)
                                .tenant(u.tenant_id)
                                .ip(ip.clone()),
                        )?;
                    }
                }
                let page = self.password_form(&pending, client_name, Some(MSG_BAD_CREDENTIALS))?;
                return self.after_failure(&pending, page).await;
            }
        };

        self.record(event(user.id.to_string(), Outcome::Success))?;
        let ticket = checked.ticket;
        self.flag_breached_password(&user, checked.leak, visitor)
            .await?;
        if let Some(new_hash) = checked.upgraded {
            self.upgrade_hash(&user, new_hash, &ticket).await?;
        }
        if user.mfa.enabled() {
            // Give the attempt back but keep earlier failures: counters are
            // only reset once *all* factors pass, so a password holder cannot
            // reset them between TOTP guesses.
            self.store.release_login_attempt(user.id).await?;
            let next = LoginStage::SecondFactor {
                user_id: user.id,
                password_at: now,
                ticket,
            };
            return Ok(
                match self.advance(&pending.id, &pending.stage, next).await? {
                    Some(flow) => self.second_factor_form(&flow, client_name, &user, None),
                    None => LoginOutcome::Failed(MSG_EXPIRED),
                },
            );
        }
        self.store.record_login_success(user.id, now).await?;
        self.finish_sign_in(&pending, &user, ticket, None, visitor)
            .await
    }

    async fn second_factor_step(
        &self,
        form: SecondFactorForm,
        flow_cookie: Option<&str>,
        visitor: &Visitor,
    ) -> Result<LoginOutcome, ProviderError> {
        let ip = visitor.ip.clone();
        let now = self.now();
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
        let policy = self.config.lockout;
        match self
            .store
            .reserve_login_attempt(user_id, now, &policy)
            .await?
        {
            LoginGate::Reserved => {}
            LoginGate::Locked => {
                self.store.take_pending(&pending.id).await?;
                return Ok(LoginOutcome::Failed(MSG_TOO_MANY));
            }
            LoginGate::NoSuchUser => {
                self.store.take_pending(&pending.id).await?;
                return Ok(LoginOutcome::Failed(MSG_EXPIRED));
            }
        }
        // Load *after* reserving so the version is current for the write below.
        let user = self.store.user(user_id).await?;
        let Some(mut user) = user
            .filter(|u| u.is_active() && u.mfa.enabled() && u.accepts_token_issued_at(password_at))
        else {
            self.store.take_pending(&pending.id).await?;
            return Ok(LoginOutcome::Failed(MSG_EXPIRED));
        };
        let client_name = self.client_name(&pending.client_id).await?;

        let (code, flow) = (form.code.to_string(), pending.flow_fingerprint.clone());
        let (checked, method) = if recovery::looks_like_recovery_code(&form.code) {
            let before = Box::new(user.clone());
            let used = self.authority.use_recovery_code(before, code, ticket, flow);
            let used = wrong_or(used)?.map(|used| {
                user = *used.user;
                used.ticket
            });
            (used, "recovery_code")
        } else if user.mfa.has_passkey() {
            // No downgrade: a phished authenticator-app code must not get
            // around the passkey, whether or not the code is right.
            (Err("passkey_required".into()), "totp")
        } else {
            let account = Box::new(user.clone());
            let accepted = self.authority.check_totp(account, code, Some(ticket), flow);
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
                let message = if reason == "passkey_required" {
                    MSG_USE_PASSKEY
                } else {
                    MSG_BAD_CODE
                };
                self.record(event(Outcome::Failure).detail("reason", reason))?;
                let locked = self
                    .store
                    .fail_login_attempt(user_id, now, &policy)
                    .await?
                    .is_some_and(|u| u.is_locked(now));
                if locked {
                    self.record(
                        Event::new(user_id.to_string(), "auth.lockout", Outcome::Denied)
                            .tenant(pending.tenant_id)
                            .ip(ip.clone()),
                    )?;
                    self.alert(&user, AlertKind::SecondFactorLockout, visitor)
                        .await;
                    self.store.take_pending(&pending.id).await?;
                    return Ok(LoginOutcome::Failed(MSG_TOO_MANY));
                }
                let page = self.second_factor_form(&pending, client_name, &user, Some(message));
                return self.after_failure(&pending, page).await;
            }
        };

        // Version-checked write of the consumed factor (TOTP step or
        // recovery code) together with the counter reset. If another request
        // used a factor concurrently this write loses, so a code can never be
        // accepted twice.
        user.record_successful_login(now);
        let user = match self.save_signed_user(user).await {
            Ok(user) => user,
            Err(ProviderError::Store(StoreError::Conflict(_))) => {
                self.record(event(Outcome::Denied).detail("reason", "concurrent_use"))?;
                return Ok(LoginOutcome::Failed(MSG_EXPIRED));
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
        let codes_left = (method == "recovery_code").then_some(user.mfa.recovery_hashes.len());
        self.finish_sign_in(&pending, &user, ticket, codes_left, visitor)
            .await
    }

    /// Every factor has passed, as `ticket` proves. Either go on to the passkey page, or issue a
    /// code: only the request that takes the flow gets one. If a recovery
    /// code was used, `recovery_codes_left` says how many remain.
    pub(crate) async fn finish_sign_in(
        &self,
        flow: &PendingAuthorization,
        user: &User,
        ticket: String,
        recovery_codes_left: Option<usize>,
        visitor: &Visitor,
    ) -> Result<LoginOutcome, ProviderError> {
        // Before anything else: an intruder may stop at the passkey page.
        self.alert_sign_in(user, recovery_codes_left, visitor)
            .await?;
        if let Some(required) = self.passkey_offer(user, recovery_codes_left.is_some()) {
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
        self.complete(taken, user.id, ticket, visitor.ip.clone())
            .await
    }

    /// Issue an authorization code for a flow the caller has taken, and build
    /// the client redirect.
    pub(crate) async fn complete(
        &self,
        pending: PendingAuthorization,
        user_id: UserId,
        ticket: String,
        ip: Option<String>,
    ) -> Result<LoginOutcome, ProviderError> {
        // As it is now, after whatever this sign-in has changed.
        let Some(user) = self.store.user(user_id).await? else {
            return Ok(LoginOutcome::Failed(MSG_EXPIRED));
        };
        let code = random::token();
        let code_hash = hash::fingerprint(&code);
        let done = self.authority.finish(
            pending.request,
            ticket,
            Box::new(user),
            code_hash.clone(),
            ip,
        )?;
        self.store
            .put_code(AuthCode {
                code_hash,
                client_id: pending.client_id,
                tenant_id: pending.tenant_id,
                user_id,
                redirect_uri: done.redirect_uri.clone(),
                scopes: pending.scopes,
                nonce: pending.nonce,
                code_challenge: pending.code_challenge,
                auth_time: done.auth_time,
                amr: done.amr,
                expires_at: self.now() + self.config.code_ttl,
                used: false,
                grant: done.grant,
            })
            .await?;
        let mut params = vec![("code", code.as_str())];
        if let Some(state) = pending.state.as_deref() {
            params.push(("state", state));
        }
        params.push(("iss", self.config.issuer.as_str()));
        let url = redirect_with(&done.redirect_uri, &params);
        Ok(LoginOutcome::Redirect(url))
    }
}
