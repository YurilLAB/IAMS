//! Browser sign-in: password step, then (if enrolled) a second factor.

use iams_audit::{Event, Outcome};
use iams_core::model::{AuthCode, LoginStage, PendingAuthorization, User};
use iams_core::validate;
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

    /// Count a failed attempt against the flow; abandon it at the limit.
    async fn flow_failure(
        &self,
        mut pending: PendingAuthorization,
        rerender: impl FnOnce(String) -> LoginOutcome,
    ) -> Result<LoginOutcome, ProviderError> {
        pending.attempts += 1;
        if pending.attempts >= self.config.max_attempts_per_login {
            self.store.delete_pending(&pending.id).await?;
            return Ok(LoginOutcome::Failed(MSG_TOO_MANY));
        }
        let id = pending.id.clone();
        self.store.put_pending(pending).await?;
        Ok(rerender(id))
    }

    /// Handle the username + password step.
    pub async fn submit_password(
        &self,
        form: PasswordForm,
        flow_cookie: Option<&str>,
        ip: Option<String>,
    ) -> Result<LoginOutcome, ProviderError> {
        let now = self.now();
        let Some(mut pending) = self.load_flow(&form.pending, flow_cookie).await? else {
            return Ok(LoginOutcome::Failed(MSG_EXPIRED));
        };
        if pending.stage != LoginStage::Password {
            return Ok(LoginOutcome::Failed(MSG_EXPIRED));
        }
        let client_name = self.client_name(&pending.client_id).await?;

        let user = match validate::username(&form.username) {
            Ok(u) => self.store.user_by_username(pending.tenant_id, &u).await?,
            Err(_) => None,
        };
        // Every branch performs exactly one Argon2 verification.
        let (verified, reason) = match &user {
            None => (
                self.verify_secret(&form.password, None).await,
                "unknown_user",
            ),
            Some(u) if !u.is_active() => {
                (self.verify_secret(&form.password, None).await, "disabled")
            }
            Some(u) if u.is_locked(now) => {
                (self.verify_secret(&form.password, None).await, "locked")
            }
            Some(u) => match u.password_hash.as_deref() {
                Some(h) => match self.verify_secret(&form.password, Some(h)).await {
                    true => (true, "ok"),
                    false => (false, "bad_password"),
                },
                None => (
                    self.verify_secret(&form.password, None).await,
                    "no_password",
                ),
            },
        };

        let event = |actor: String, outcome| {
            Event::new(actor, "auth.password", outcome)
                .tenant(pending.tenant_id)
                .ip(ip.clone())
                .detail("client_id", &pending.client_id)
        };

        match (verified, user) {
            (true, Some(mut user)) => {
                self.record(event(user.id.to_string(), Outcome::Success))?;
                if user.mfa.enabled() {
                    // Lockout counters are only reset once *all* factors pass,
                    // so a password holder cannot reset them between TOTP guesses.
                    pending.stage = LoginStage::SecondFactor { user_id: user.id };
                    pending.attempts = 0;
                    let pending_id = pending.id.clone();
                    self.store.put_pending(pending).await?;
                    return Ok(LoginOutcome::SecondFactorForm {
                        pending_id,
                        client_name,
                        error: None,
                    });
                }
                user.record_successful_login(now);
                self.store.record_login_success(user.id, now).await?;
                let url = self.complete(pending, &user, &["pwd"], ip).await?;
                Ok(LoginOutcome::Redirect(url))
            }
            (_, user) => {
                let actor = match &user {
                    Some(u) => u.id.to_string(),
                    None => form.username.chars().take(64).collect(),
                };
                self.record(event(actor, Outcome::Failure).detail("reason", reason))?;
                if let Some(u) = user.filter(|_| reason == "bad_password") {
                    let updated = self
                        .store
                        .record_login_failure(u.id, now, &self.config.lockout)
                        .await?;
                    if updated.is_some_and(|u| u.is_locked(now)) {
                        self.record(
                            Event::new(u.id.to_string(), "auth.lockout", Outcome::Denied)
                                .tenant(u.tenant_id)
                                .ip(ip.clone()),
                        )?;
                    }
                }
                self.flow_failure(pending, |pending_id| LoginOutcome::PasswordForm {
                    pending_id,
                    client_name,
                    error: Some(MSG_BAD_CREDENTIALS),
                })
                .await
            }
        }
    }

    /// Handle the TOTP / recovery code step.
    pub async fn submit_second_factor(
        &self,
        form: SecondFactorForm,
        flow_cookie: Option<&str>,
        ip: Option<String>,
    ) -> Result<LoginOutcome, ProviderError> {
        let now = self.now();
        let Some(pending) = self.load_flow(&form.pending, flow_cookie).await? else {
            return Ok(LoginOutcome::Failed(MSG_EXPIRED));
        };
        let LoginStage::SecondFactor { user_id } = pending.stage else {
            return Ok(LoginOutcome::Failed(MSG_EXPIRED));
        };
        let user = self.store.user(user_id).await?;
        let Some(mut user) = user.filter(|u| u.is_active() && u.mfa.enabled()) else {
            self.store.delete_pending(&pending.id).await?;
            return Ok(LoginOutcome::Failed(MSG_EXPIRED));
        };
        if user.is_locked(now) {
            self.store.delete_pending(&pending.id).await?;
            return Ok(LoginOutcome::Failed(MSG_TOO_MANY));
        }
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

        if ok {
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
            // Version-checked write: if another sign-in used a factor
            // concurrently, this one fails rather than undoing its replay
            // protection.
            user.record_successful_login(now);
            self.store.update_user(user.clone()).await?;
            let amr: &[&str] = if method == "totp" {
                &["pwd", "otp", "mfa"]
            } else {
                &["pwd", "mfa"]
            };
            let url = self.complete(pending, &user, amr, ip).await?;
            return Ok(LoginOutcome::Redirect(url));
        }

        self.record(event(Outcome::Failure))?;
        let locked = self
            .store
            .record_login_failure(user_id, now, &self.config.lockout)
            .await?
            .is_some_and(|u| u.is_locked(now));
        if locked {
            self.record(
                Event::new(user_id.to_string(), "auth.lockout", Outcome::Denied)
                    .tenant(pending.tenant_id)
                    .ip(ip.clone()),
            )?;
            self.store.delete_pending(&pending.id).await?;
            return Ok(LoginOutcome::Failed(MSG_TOO_MANY));
        }
        self.flow_failure(pending, |pending_id| LoginOutcome::SecondFactorForm {
            pending_id,
            client_name,
            error: Some(MSG_BAD_CODE),
        })
        .await
    }

    /// Issue an authorization code and build the client redirect.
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
        self.store.delete_pending(&pending.id).await?;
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
