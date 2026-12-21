//! Browser sign-in: password step, then (if enrolled) a second factor.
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
use iams_core::model::{AuthCode, LoginStage, PendingAuthorization, User};
use iams_core::{LoginGate, StoreError, UserId, validate};
use iams_crypto::{hash, random};
use iams_mfa::{recovery, totp};
use serde::Deserialize;

use crate::{Provider, ProviderError, redirect_with};

/// Shown when a flow is unknown, expired, or bound to another browser.
pub const MSG_EXPIRED: &str =
    "This sign-in request has expired or is not valid. Go back to the application and start again.";
/// Shown when a flow is abandoned after too many failures.
pub const MSG_TOO_MANY: &str =
    "Too many unsuccessful attempts. Go back to the application and start again.";
/// Deliberately identical for unknown users, wrong passwords, locked and
/// disabled accounts, so the form cannot be used to enumerate accounts.
pub const MSG_BAD_CREDENTIALS: &str = "Incorrect username or password.";
/// Wrong second factor.
pub const MSG_BAD_CODE: &str = "That code is not valid. Try again.";

/// Retries for optimistic-concurrency conflicts on a single flow.
const FLOW_RETRIES: usize = 8;

/// Password form submission.
#[derive(Debug, Clone, Deserialize)]
pub struct PasswordForm {
    /// Flow handle.
    pub pending: String,
    /// Username as typed.
    pub username: String,
    /// Password.
    pub password: String,
}

/// Second-factor form submission.
#[derive(Debug, Clone, Deserialize)]
pub struct SecondFactorForm {
    /// Flow handle.
    pub pending: String,
    /// TOTP code or recovery code.
    pub code: String,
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
    },
    /// Show the second-factor form.
    SecondFactorForm {
        /// Flow handle.
        pending_id: String,
        /// Client display name.
        client_name: String,
        /// Error to display.
        error: Option<&'static str>,
    },
    /// The flow is over; show this message.
    Failed(&'static str),
}

/// Which stage a submission is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expect {
    Password,
    SecondFactor,
}

impl Provider {
    async fn load_flow(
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
        if p.expires_at <= self.now() || !cookie_ok {
            return Ok(None);
        }
        Ok(Some(p))
    }

    async fn client_name(&self, client_id: &str) -> Result<String, ProviderError> {
        Ok(self
            .store
            .client(client_id)
            .await?
            .map_or_else(|| client_id.to_string(), |c| c.name))
    }

    /// Atomically spend one attempt from the flow's budget.
    async fn reserve_flow_attempt(
        &self,
        id: &str,
        flow_cookie: Option<&str>,
        expect: Expect,
    ) -> Result<Result<PendingAuthorization, &'static str>, ProviderError> {
        for _ in 0..FLOW_RETRIES {
            let Some(mut p) = self.load_flow(id, flow_cookie).await? else {
                return Ok(Err(MSG_EXPIRED));
            };
            let stage_ok = matches!(
                (expect, &p.stage),
                (Expect::Password, LoginStage::Password)
                    | (Expect::SecondFactor, LoginStage::SecondFactor { .. })
            );
            if !stage_ok {
                return Ok(Err(MSG_EXPIRED));
            }
            if p.attempts >= self.config.max_attempts_per_login {
                self.store.take_pending(id).await?;
                return Ok(Err(MSG_TOO_MANY));
            }
            p.attempts += 1;
            match self.store.update_pending(p.clone()).await {
                Ok(()) => {
                    p.version += 1;
                    return Ok(Ok(p));
                }
                Err(StoreError::Conflict(_)) => continue,
                Err(StoreError::NotFound) => return Ok(Err(MSG_EXPIRED)),
                Err(e) => return Err(e.into()),
            }
        }
        // Persistent contention on one flow is itself suspicious.
        Ok(Err(MSG_EXPIRED))
    }

    /// After a failed attempt: re-show the form, or end the flow if its
    /// budget is spent.
    async fn after_failure(
        &self,
        pending: &PendingAuthorization,
        rerender: impl FnOnce(String) -> LoginOutcome,
    ) -> Result<LoginOutcome, ProviderError> {
        if pending.attempts >= self.config.max_attempts_per_login {
            self.store.take_pending(&pending.id).await?;
            return Ok(LoginOutcome::Failed(MSG_TOO_MANY));
        }
        Ok(rerender(pending.id.clone()))
    }

    /// Move a flow to the second-factor stage (version-checked, retried).
    async fn advance_to_second_factor(
        &self,
        id: &str,
        user_id: UserId,
    ) -> Result<bool, ProviderError> {
        for _ in 0..FLOW_RETRIES {
            let Some(mut p) = self.store.pending(id).await? else {
                return Ok(false);
            };
            match p.stage {
                LoginStage::SecondFactor { user_id: u } => return Ok(u == user_id),
                LoginStage::Password => {}
            }
            p.stage = LoginStage::SecondFactor { user_id };
            p.attempts = 0;
            match self.store.update_pending(p).await {
                Ok(()) => return Ok(true),
                Err(StoreError::Conflict(_)) => continue,
                Err(StoreError::NotFound) => return Ok(false),
                Err(e) => return Err(e.into()),
            }
        }
        Ok(false)
    }

    /// Sleep until `started + login_min_response`.
    async fn pad_response(&self, started: std::time::Instant) {
        let floor = self.config.login_min_response;
        if let Some(rest) = floor.checked_sub(started.elapsed()) {
            tokio::time::sleep(rest).await;
        }
    }

    /// Re-hash a correct password whose stored hash uses outdated Argon2
    /// parameters. Best effort: a concurrent update simply skips it.
    async fn upgrade_hash_if_needed(
        &self,
        user_id: UserId,
        current: Option<&str>,
        password: &str,
    ) -> Result<(), ProviderError> {
        if !current.is_some_and(|h| self.hasher.needs_rehash(h)) {
            return Ok(());
        }
        let new_hash = self.hash_secret(password).await?;
        let Some(mut user) = self.store.user(user_id).await? else {
            return Ok(());
        };
        if user.password_hash.as_deref() != current {
            return Ok(());
        }
        user.password_hash = Some(new_hash);
        match self.store.update_user(user).await {
            Ok(()) | Err(StoreError::Conflict(_)) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Handle the username + password step.
    pub async fn submit_password(
        &self,
        form: PasswordForm,
        flow_cookie: Option<&str>,
        ip: Option<String>,
    ) -> Result<LoginOutcome, ProviderError> {
        let started = std::time::Instant::now();
        let out = self.password_step(form, flow_cookie, ip).await;
        self.pad_response(started).await;
        out
    }

    /// Handle the TOTP / recovery code step.
    pub async fn submit_second_factor(
        &self,
        form: SecondFactorForm,
        flow_cookie: Option<&str>,
        ip: Option<String>,
    ) -> Result<LoginOutcome, ProviderError> {
        let started = std::time::Instant::now();
        let out = self.second_factor_step(form, flow_cookie, ip).await;
        self.pad_response(started).await;
        out
    }

    async fn password_step(
        &self,
        form: PasswordForm,
        flow_cookie: Option<&str>,
        ip: Option<String>,
    ) -> Result<LoginOutcome, ProviderError> {
        let now = self.now();
        let pending = match self
            .reserve_flow_attempt(&form.pending, flow_cookie, Expect::Password)
            .await?
        {
            Ok(p) => p,
            Err(msg) => return Ok(LoginOutcome::Failed(msg)),
        };
        let client_name = self.client_name(&pending.client_id).await?;
        let policy = self.config.lockout;

        let user = match validate::username(&form.username) {
            Ok(u) => self.store.user_by_username(pending.tenant_id, &u).await?,
            Err(_) => None,
        };
        // Every branch performs exactly one Argon2 verification so response
        // timing does not reveal which branch was taken.
        let (verified, reason, user) = match user {
            None => (
                self.verify_secret(&form.password, None).await,
                "unknown_user",
                None,
            ),
            Some(u) if !u.is_active() => (
                self.verify_secret(&form.password, None).await,
                "disabled",
                Some(u),
            ),
            Some(u) => match self.store.reserve_login_attempt(u.id, now, &policy).await? {
                LoginGate::Reserved => {
                    let ok = self
                        .verify_secret(&form.password, u.password_hash.as_deref())
                        .await;
                    let reason = match (ok, u.password_hash.is_some()) {
                        (true, _) => "ok",
                        (false, true) => "bad_password",
                        (false, false) => "no_password",
                    };
                    (ok, reason, Some(u))
                }
                LoginGate::Locked => (
                    self.verify_secret(&form.password, None).await,
                    "locked",
                    Some(u),
                ),
                LoginGate::NoSuchUser => (
                    self.verify_secret(&form.password, None).await,
                    "unknown_user",
                    None,
                ),
            },
        };

        let event = |actor: String, outcome| {
            Event::new(actor, "auth.password", outcome)
                .tenant(pending.tenant_id)
                .ip(ip.clone())
                .detail("client_id", &pending.client_id)
        };

        let Some(user) = user.clone().filter(|_| verified) else {
            let actor = match &user {
                Some(u) => u.id.to_string(),
                None => form.username.chars().take(64).collect(),
            };
            self.record(event(actor, Outcome::Failure).detail("reason", reason))?;
            if let Some(u) = user.filter(|_| matches!(reason, "bad_password" | "no_password")) {
                let updated = self.store.fail_login_attempt(u.id, now, &policy).await?;
                if updated.is_some_and(|u| u.is_locked(now)) {
                    self.record(
                        Event::new(u.id.to_string(), "auth.lockout", Outcome::Denied)
                            .tenant(u.tenant_id)
                            .ip(ip.clone()),
                    )?;
                }
            }
            return self
                .after_failure(&pending, |pending_id| LoginOutcome::PasswordForm {
                    pending_id,
                    client_name,
                    error: Some(MSG_BAD_CREDENTIALS),
                })
                .await;
        };

        self.record(event(user.id.to_string(), Outcome::Success))?;
        self.upgrade_hash_if_needed(user.id, user.password_hash.as_deref(), &form.password)
            .await?;
        if user.mfa.enabled() {
            // Give the attempt back but keep earlier failures: counters are
            // only reset once *all* factors pass, so a password holder cannot
            // reset them between TOTP guesses.
            self.store.release_login_attempt(user.id).await?;
            if !self.advance_to_second_factor(&pending.id, user.id).await? {
                return Ok(LoginOutcome::Failed(MSG_EXPIRED));
            }
            return Ok(LoginOutcome::SecondFactorForm {
                pending_id: pending.id,
                client_name,
                error: None,
            });
        }
        self.store.record_login_success(user.id, now).await?;
        let Some(taken) = self.store.take_pending(&pending.id).await? else {
            // Another request completed this flow first.
            return Ok(LoginOutcome::Failed(MSG_EXPIRED));
        };
        let url = self.complete(taken, &user, &["pwd"], ip).await?;
        Ok(LoginOutcome::Redirect(url))
    }

    async fn second_factor_step(
        &self,
        form: SecondFactorForm,
        flow_cookie: Option<&str>,
        ip: Option<String>,
    ) -> Result<LoginOutcome, ProviderError> {
        let now = self.now();
        let pending = match self
            .reserve_flow_attempt(&form.pending, flow_cookie, Expect::SecondFactor)
            .await?
        {
            Ok(p) => p,
            Err(msg) => return Ok(LoginOutcome::Failed(msg)),
        };
        let LoginStage::SecondFactor { user_id } = pending.stage else {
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
        let Some(mut user) = user.filter(|u| u.is_active() && u.mfa.enabled()) else {
            self.store.take_pending(&pending.id).await?;
            return Ok(LoginOutcome::Failed(MSG_EXPIRED));
        };
        let client_name = self.client_name(&pending.client_id).await?;

        let (ok, method) = if recovery::looks_like_recovery_code(&form.code) {
            (
                recovery::consume(&mut user.mfa.recovery_hashes, &form.code),
                "recovery_code",
            )
        } else {
            let enrollment = user.mfa.totp.as_mut().ok_or(ProviderError::Seal)?;
            let secret = self
                .seal
                .open(&Self::totp_context(user_id), &enrollment.sealed_secret)
                .map_err(|_| ProviderError::Seal)?;
            match totp::verify(
                &secret,
                &form.code,
                now,
                &self.config.totp,
                enrollment.last_used_step,
            ) {
                Some(step) => {
                    enrollment.last_used_step = Some(step);
                    (true, "totp")
                }
                None => (false, "totp"),
            }
        };

        let event = |outcome| {
            Event::new(user_id.to_string(), "auth.mfa", outcome)
                .tenant(pending.tenant_id)
                .ip(ip.clone())
                .detail("method", method)
                .detail("client_id", &pending.client_id)
        };

        if !ok {
            self.record(event(Outcome::Failure))?;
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
                self.store.take_pending(&pending.id).await?;
                return Ok(LoginOutcome::Failed(MSG_TOO_MANY));
            }
            return self
                .after_failure(&pending, |pending_id| LoginOutcome::SecondFactorForm {
                    pending_id,
                    client_name,
                    error: Some(MSG_BAD_CODE),
                })
                .await;
        }

        // Version-checked write of the consumed factor (TOTP step or
        // recovery code) together with the counter reset. If another request
        // used a factor concurrently this write loses, so a code can never be
        // accepted twice.
        user.record_successful_login(now);
        match self.store.update_user(user.clone()).await {
            Ok(()) => {}
            Err(StoreError::Conflict(_)) => {
                self.record(event(Outcome::Denied).detail("reason", "concurrent_use"))?;
                return Ok(LoginOutcome::Failed(MSG_EXPIRED));
            }
            Err(e) => return Err(e.into()),
        }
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
        let Some(taken) = self.store.take_pending(&pending.id).await? else {
            return Ok(LoginOutcome::Failed(MSG_EXPIRED));
        };
        let amr: &[&str] = if method == "totp" {
            &["pwd", "otp", "mfa"]
        } else {
            &["pwd", "mfa"]
        };
        let url = self.complete(taken, &user, amr, ip).await?;
        Ok(LoginOutcome::Redirect(url))
    }

    /// Issue an authorization code for a flow the caller has taken, and build
    /// the client redirect.
    async fn complete(
        &self,
        pending: PendingAuthorization,
        user: &User,
        amr: &[&str],
        ip: Option<String>,
    ) -> Result<String, ProviderError> {
        let now = self.now();
        let code = random::token();
        let amr: Vec<String> = amr.iter().map(|s| (*s).to_string()).collect();
        self.store
            .put_code(AuthCode {
                code_hash: hash::fingerprint(&code),
                client_id: pending.client_id.clone(),
                tenant_id: pending.tenant_id,
                user_id: user.id,
                redirect_uri: pending.redirect_uri.clone(),
                scopes: pending.scopes.clone(),
                nonce: pending.nonce.clone(),
                code_challenge: pending.code_challenge.clone(),
                auth_time: now,
                amr: amr.clone(),
                expires_at: now + self.config.code_ttl,
                used: false,
            })
            .await?;
        self.record(
            Event::new(user.id.to_string(), "auth.login", Outcome::Success)
                .tenant(pending.tenant_id)
                .ip(ip)
                .detail("client_id", &pending.client_id)
                .detail("amr", amr.join(" ")),
        )?;
        let mut params = vec![("code", code.as_str())];
        if let Some(state) = pending.state.as_deref() {
            params.push(("state", state));
        }
        params.push(("iss", self.config.issuer.as_str()));
        Ok(redirect_with(&pending.redirect_uri, &params))
    }
}
