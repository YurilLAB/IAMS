//! Passkeys in the browser sign-in flow.
//!
//! * **Passwordless**: from the first page, with nothing typed.
//! * **Second factor**: after a password, for accounts that have a passkey.
//! * **Registration**: right after signing in, in the same browser flow, so
//!   it needs no extra session and always follows a complete sign-in.
//!
//! Rules:
//!
//! * **One challenge, one attempt.** Every submission replaces the flow's
//!   challenge before the old one is checked, so a captured or replayed
//!   response is useless, however many requests race.
//! * **No downgrade.** Once an account has a passkey, a password plus TOTP
//!   code no longer signs in: both can be phished. A single-use recovery code
//!   is the only fallback, and its use is audited.
//! * **Passkeys ignore the lockout.** They cannot be guessed, so there is
//!   nothing for a lockout to protect, and an attacker who locks an account
//!   by guessing passwords cannot keep its passkey holder out. Nor does a
//!   passwordless sign-in reset the password failure count, which would hand
//!   a password guesser a fresh budget each time the owner signs in.

use iams_audit::{Event, Outcome};
use iams_core::model::{LoginStage, MAX_PASSKEYS, Passkey, PendingAuthorization, User};
use iams_core::{StoreError, UserId, validate};
use iams_crypto::b64;
use iams_mfa::recovery;
use iams_webauthn::{ALGORITHMS, RelyingParty};
use serde::{Deserialize, Serialize};

use crate::alert::{AlertKind, Visitor};
use crate::authority::{PasskeyProof, Proof, Refusal, reason};
use crate::login::{
    Expect, Extra, FLOW_RETRIES, LoginOutcome, MSG_EXPIRED, MSG_TOO_NEW, or_expired, why_off,
};
use crate::{PasskeyPolicy, Provider, ProviderError, wrong_or};

/// Passkey sign-in failed. Deliberately says nothing about why, or whether
/// the passkey is known.
///
/// The same for every reason but [`MSG_TOO_NEW`]. Phones keep offering a passkey that
/// was removed from the account, so it has to say what to do then.
pub const MSG_BAD_PASSKEY: &str = "That passkey didn't work. If it was removed from your account, \
    delete it from this device too and sign in another way.";
/// The page is from before a restart. This one isn't.
pub const MSG_AGAIN: &str = "This page was out of date. Please use your passkey again.";
/// Registration failed.
pub const MSG_SETUP_FAILED: &str = "The passkey could not be registered. Try again.";
/// Tried to skip a mandatory registration.
pub const MSG_SETUP_REQUIRED: &str = "Your organisation requires a passkey to sign in.";

/// Why a passkey was not accepted that may be all right. For the log.
const OLD_PAGE: &str = "old page";

/// "Not now" lasts this long.
const OFFER_SNOOZE_SECS: u64 = 30 * 24 * 60 * 60;
/// Registering a passkey replaces the recovery codes when fewer are left.
const MIN_RECOVERY_CODES: usize = 3;

/// Input for `navigator.credentials.get()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyRequest {
    /// Base64url challenge.
    pub challenge: String,
    /// RP ID.
    pub rp_id: String,
    /// Credentials to choose from; empty lets the user pick an account.
    pub allow_credentials: Vec<CredentialRef>,
}

/// Input for `navigator.credentials.create()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyCreation {
    /// Base64url challenge.
    pub challenge: String,
    /// RP ID.
    pub rp_id: String,
    /// Organisation shown by the authenticator.
    pub rp_name: String,
    /// User handle (base64url of the random user ID, no personal data).
    pub user_id: String,
    /// Username shown by the authenticator.
    pub user_name: String,
    /// Display name shown by the authenticator.
    pub user_display_name: String,
    /// COSE algorithms in preference order.
    pub algorithms: Vec<i64>,
    /// Credentials the user already has, so one device isn't added twice.
    pub exclude_credentials: Vec<CredentialRef>,
}

/// A registered credential, as the browser needs to know it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CredentialRef {
    /// Base64url credential ID.
    pub id: String,
    /// How it can be reached; tells a computer that the passkey is on a
    /// phone, so it can show a QR code instead of asking for a USB key.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub transports: Vec<String>,
}

/// Transports defined by WebAuthn Level 3.
const TRANSPORTS: [&str; 6] = ["usb", "nfc", "ble", "smart-card", "hybrid", "internal"];

/// The transports a browser reported (comma-separated), known ones only.
/// They are unsigned, but only ever go back to browsers as a hint.
fn parse_transports(reported: &str) -> Vec<String> {
    TRANSPORTS
        .iter()
        .filter(|t| reported.split(',').any(|r| r == **t))
        .map(ToString::to_string)
        .collect()
}

/// Passkey sign-in form. Binary fields are base64url.
#[derive(Debug, Clone, Deserialize)]
pub struct PasskeyForm {
    /// Flow handle.
    pub pending: String,
    /// `credential.rawId`
    pub credential_id: String,
    /// `response.clientDataJSON`
    pub client_data: String,
    /// `response.authenticatorData`
    pub authenticator_data: String,
    /// `response.signature`
    pub signature: String,
    /// `response.userHandle`; may be empty after a password.
    #[serde(default)]
    pub user_handle: String,
}

/// Passkey registration form. Binary fields are base64url.
#[derive(Debug, Clone, Deserialize)]
pub struct PasskeySetupForm {
    /// Flow handle.
    pub pending: String,
    /// `response.clientDataJSON`
    pub client_data: String,
    /// `response.attestationObject`
    pub attestation_object: String,
    /// Label for the passkey.
    #[serde(default)]
    pub name: String,
    /// `response.getTransports()`, comma-separated.
    #[serde(default)]
    pub transports: String,
}

/// "Not now" / "Continue" form.
#[derive(Debug, Clone, Deserialize)]
pub struct ContinueForm {
    /// Flow handle.
    pub pending: String,
}

/// A passkey that did not check out.
struct Refused {
    reason: String,
    /// The account it was claimed for, if that account exists here.
    user: Option<UserId>,
}

impl Provider {
    /// This server as a WebAuthn relying party; `None` if the issuer URL
    /// can't have passkeys (an IP address, or plain HTTP).
    pub fn relying_party(&self) -> Option<RelyingParty> {
        RelyingParty::from_issuer(&self.config.issuer)
    }

    /// Request for the first page (any account), if passkeys are in use.
    pub(crate) fn passwordless_request(
        &self,
        flow: &PendingAuthorization,
    ) -> Option<PasskeyRequest> {
        (self.config.passkeys != PasskeyPolicy::Off)
            .then(|| self.passkey_request(flow, Vec::new()))
            .flatten()
    }

    /// Request for a page that doesn't say whose passkey it wants. It is there
    /// for people without one, too, and where nobody can sign in with nothing
    /// else.
    pub(crate) fn any_passkey_request(
        &self,
        flow: &PendingAuthorization,
    ) -> Option<PasskeyRequest> {
        self.passkey_request(flow, Vec::new())
    }

    /// Request for the second-factor page, if `user` has a passkey.
    pub(crate) fn second_factor_request(
        &self,
        flow: &PendingAuthorization,
        user: &User,
    ) -> Option<PasskeyRequest> {
        let now = self.now();
        let ids = credential_refs(user, |p| p.counts_from <= now);
        (!ids.is_empty())
            .then(|| self.passkey_request(flow, ids))
            .flatten()
    }

    fn passkey_request(
        &self,
        flow: &PendingAuthorization,
        allow_credentials: Vec<CredentialRef>,
    ) -> Option<PasskeyRequest> {
        Some(PasskeyRequest {
            challenge: flow.webauthn_challenge.clone(),
            rp_id: self.relying_party()?.id().to_string(),
            allow_credentials,
        })
    }

    /// Whether to show the registration page after this sign-in, and if so
    /// whether it is mandatory.
    pub(crate) fn passkey_offer(&self, user: &User, used_recovery_code: bool) -> Option<bool> {
        let mfa = &user.mfa;
        if self.config.passkeys == PasskeyPolicy::Off
            || mfa.passkeys.len() >= MAX_PASSKEYS
            || self.relying_party().is_none()
        {
            return None;
        }
        // One that doesn't count yet is on its way.
        let has_passkey = !mfa.passkeys.is_empty();
        if !has_passkey && self.config.passkeys == PasskeyPolicy::Require {
            return Some(true);
        }
        let offer = if has_passkey {
            // Someone signing in with a recovery code has probably lost the
            // device their passkey was on.
            mfa.passkey_requested || used_recovery_code
        } else {
            mfa.passkey_requested || self.now() >= mfa.passkey_offer_after
        };
        offer.then_some(false)
    }

    /// The registration page for a flow in [`LoginStage::PasskeySetup`].
    pub(crate) async fn passkey_setup_page(
        &self,
        flow: &PendingAuthorization,
        user: &User,
        required: bool,
        error: Option<&'static str>,
    ) -> Result<LoginOutcome, ProviderError> {
        let (Some(rp), Some(tenant)) = (
            self.relying_party(),
            self.store.tenant(flow.tenant_id).await?,
        ) else {
            return Ok(LoginOutcome::Failed(MSG_EXPIRED));
        };
        Ok(LoginOutcome::PasskeySetup {
            pending_id: flow.id.clone(),
            client_name: self.client_name(&flow.client_id).await?,
            required,
            error,
            creation: Box::new(PasskeyCreation {
                challenge: flow.webauthn_challenge.clone(),
                rp_id: rp.id().to_string(),
                rp_name: tenant.name,
                user_id: b64::encode(user.id.as_bytes()),
                user_name: user.username.clone(),
                user_display_name: user
                    .display_name
                    .clone()
                    .unwrap_or_else(|| user.username.clone()),
                algorithms: ALGORITHMS.to_vec(),
                exclude_credentials: credential_refs(user, |_| true),
            }),
        })
    }

    /// Handle a passkey, either on its own or as a second factor.
    pub async fn submit_passkey(
        &self,
        form: PasskeyForm,
        flow_cookie: Option<&str>,
        visitor: impl Into<Visitor>,
    ) -> Result<LoginOutcome, ProviderError> {
        let started = std::time::Instant::now();
        let out = self.passkey_step(form, flow_cookie, &visitor.into()).await;
        self.pad_response(started).await;
        or_expired(out)
    }

    async fn passkey_step(
        &self,
        form: PasskeyForm,
        flow_cookie: Option<&str>,
        visitor: &Visitor,
    ) -> Result<LoginOutcome, ProviderError> {
        let ip = visitor.ip.clone();
        let attempt = match self
            .reserve_flow_attempt(&form.pending, flow_cookie, Expect::Passkey)
            .await?
        {
            Ok(a) => a,
            Err(msg) => return Ok(LoginOutcome::Failed(msg)),
        };
        let flow = attempt.flow;
        let claimed = b64::decode(&form.user_handle).and_then(|h| UserId::from_slice(&h));
        // Set when a password was already accepted for this account.
        let after_password = match &flow.stage {
            LoginStage::SecondFactor {
                user_id, ticket, ..
            } => Some((*user_id, ticket.clone())),
            // Nobody has been told, so anybody's passkey may come.
            LoginStage::Undisclosed {
                user_id: Some(user_id),
                ticket: Some(ticket),
                ..
            } if claimed == Some(*user_id) => Some((*user_id, ticket.clone())),
            _ => None,
        };
        let client_name = self.client_name(&flow.client_id).await?;
        let event = |actor: String, outcome| {
            Event::new(actor, "auth.passkey", outcome)
                .tenant(flow.tenant_id)
                .ip(ip.clone())
                .detail("client_id", &flow.client_id)
        };

        let (user, passkey, ticket) = match self
            .accept_passkey(
                form,
                attempt.challenge,
                &flow,
                after_password.clone(),
                visitor,
            )
            .await?
        {
            Ok(accepted) => accepted,
            Err(refused) => {
                let actor = refused
                    .user
                    .map_or_else(|| "unknown".to_string(), |u| u.to_string());
                self.record(event(actor, Outcome::Failure).detail("reason", &refused.reason))?;
                let message = if refused.reason == reason::TOO_NEW {
                    MSG_TOO_NEW
                } else {
                    MSG_BAD_PASSKEY
                };
                let page = match after_password {
                    // Always the same there. Otherwise somebody with a passkey
                    // of their own that is new could tell whether the password
                    // was right.
                    _ if matches!(flow.stage, LoginStage::Undisclosed { .. }) => {
                        self.undisclosed_form(&flow, client_name, Some(MSG_BAD_PASSKEY))
                    }
                    Some((id, _)) => match self.store.user(id).await? {
                        Some(u) => self.second_factor_form(&flow, client_name, &u, Some(message)),
                        None => LoginOutcome::Failed(MSG_EXPIRED),
                    },
                    None if refused.reason == OLD_PAGE => {
                        self.password_form(&flow, client_name, Some(MSG_AGAIN))?
                    }
                    None => self.password_form(&flow, client_name, Some(message))?,
                };
                return self.after_failure(&flow, page).await;
            }
        };
        self.record(event(user.id.to_string(), Outcome::Success).detail("name", &passkey.name))?;
        self.finish_sign_in(&flow, &user, ticket, Extra::Passkey, visitor)
            .await
    }

    /// Verify a passkey and record its use. The write is version-checked, so
    /// this also decides races between sign-ins with the same passkey and
    /// notices if the account was disabled or the passkey removed meanwhile.
    async fn accept_passkey(
        &self,
        form: PasskeyForm,
        challenge: String,
        flow: &PendingAuthorization,
        after_password: Option<(UserId, String)>,
        visitor: &Visitor,
    ) -> Result<Result<(User, Passkey, String), Refused>, ProviderError> {
        let refuse = |reason: &str, user| {
            Ok(Err(Refused {
                reason: reason.to_string(),
                user,
            }))
        };
        if after_password.is_none() && self.config.passkeys == PasskeyPolicy::Off {
            return refuse("passwordless_disabled", None);
        }
        // The user handle is not signed. It only says whose key to check the
        // signature with; that key is what proves the claim.
        let claimed = b64::decode(&form.user_handle).and_then(|h| UserId::from_slice(&h));
        let (user_id, password) = match (after_password, claimed) {
            (Some((u, _)), Some(c)) if u != c => return refuse("other_account", Some(u)),
            (Some((u, ticket)), _) => (u, Some(ticket)),
            (None, Some(c)) => (c, None),
            (None, None) => return refuse("no_user_handle", None),
        };
        let mut with_password = password.is_some();
        let load = async || -> Result<Option<User>, ProviderError> {
            let user = self.store.user(user_id).await?;
            Ok(user.filter(|u| u.tenant_id == flow.tenant_id))
        };
        let Some(user) = load().await? else {
            return refuse("unknown_user", None);
        };
        if let Some(why) = why_off(&user) {
            return refuse(why, Some(user_id));
        }
        let proof = PasskeyProof {
            credential_id: form.credential_id.clone(),
            client_data: form.client_data,
            authenticator_data: form.authenticator_data,
            signature: form.signature,
        };
        let check = |password: Option<String>| {
            let (user, flow) = (Box::new(user.clone()), flow.flow_fingerprint.clone());
            let (challenge, proof) = (challenge.clone(), proof.clone());
            self.authority
                .check_passkey(user, challenge, proof, password, flow)
        };
        let mut accepted = check(password);
        // Where nobody is told whether there was a right one, this must not say it
        // either.
        let is_secret = matches!(flow.stage, LoginStage::Undisclosed { .. });
        if is_secret && with_password && matches!(accepted, Err(Refusal::Expired)) {
            // It is from before a restart. The passkey may do by itself, as it
            // would after a wrong one.
            if self.config.passkeys == PasskeyPolicy::Off {
                return refuse(OLD_PAGE, Some(user_id));
            }
            with_password = false;
            accepted = check(None);
        }
        let accepted = match accepted {
            // There has been a restart since then. The next page will do.
            Err(Refusal::Expired) if !with_password => return refuse(OLD_PAGE, Some(user_id)),
            accepted => wrong_or(accepted)?,
        };
        let accepted = match accepted {
            Ok(accepted) => accepted,
            Err(reason) => return refuse(&reason, Some(user_id)),
        };

        let browser = self.browser(&user, visitor);
        let mut user = user;
        for _ in 0..FLOW_RETRIES {
            let mut passkeys = user.mfa.passkeys.iter_mut();
            let Some(passkey) = passkeys.find(|p| p.credential_id == form.credential_id) else {
                return refuse("unknown_passkey", Some(user_id));
            };
            if accepted.sign_count != 0 && accepted.sign_count <= passkey.sign_count {
                // Two sign-ins at once with a counter that only one can have.
                return refuse("counter_went_backwards", Some(user_id));
            }
            passkey.sign_count = accepted.sign_count;
            passkey.last_used_at = Some(self.now());
            let passkey = passkey.clone();
            if with_password {
                user.forgive_failures(browser);
            }
            match self.store.update_user(user.clone()).await {
                Ok(()) => return Ok(Ok((user, passkey, accepted.ticket))),
                Err(StoreError::Conflict(_)) => {}
                Err(StoreError::NotFound) => return refuse("unknown_user", None),
                Err(e) => return Err(e.into()),
            }
            match load().await? {
                Some(u) => match why_off(&u) {
                    None => user = u,
                    Some(why) => return refuse(why, Some(user_id)),
                },
                None => return refuse("unknown_user", None),
            }
        }
        refuse("contention", Some(user_id))
    }

    /// Reload the user of a finished sign-in, unless something since then
    /// (disabled, password changed, signed out everywhere) has undone it.
    pub(crate) async fn still_signed_in(
        &self,
        user_id: UserId,
        auth_time: u64,
    ) -> Result<Option<User>, ProviderError> {
        Ok(self
            .store
            .user(user_id)
            .await?
            .filter(|u| u.is_active() && self.still_counts(u, auth_time)))
    }

    /// Register the passkey the browser just created.
    pub async fn register_passkey(
        &self,
        form: PasskeySetupForm,
        flow_cookie: Option<&str>,
        visitor: impl Into<Visitor>,
    ) -> Result<LoginOutcome, ProviderError> {
        let visitor = visitor.into();
        let ip = visitor.ip.clone();
        let attempt = match self
            .reserve_flow_attempt(&form.pending, flow_cookie, Expect::PasskeySetup)
            .await?
        {
            Ok(a) => a,
            Err(msg) => return Ok(LoginOutcome::Failed(msg)),
        };
        let flow = attempt.flow;
        let LoginStage::PasskeySetup {
            user_id,
            auth_time,
            required,
            ticket,
        } = flow.stage.clone()
        else {
            return Ok(LoginOutcome::Failed(MSG_EXPIRED));
        };
        let event = |outcome| {
            Event::new(user_id.to_string(), "mfa.passkey_registered", outcome)
                .tenant(flow.tenant_id)
                .ip(ip.clone())
        };

        let registered = match (
            self.relying_party(),
            b64::decode(&form.client_data),
            b64::decode(&form.attestation_object),
        ) {
            (Some(rp), Some(client_data), Some(object)) => rp
                .verify_registration(&attempt.challenge, &client_data, &object)
                .map_err(iams_webauthn::Error::code),
            _ => Err("malformed"),
        };
        let now = self.now();
        let name = validate::display_text("name", &form.name).unwrap_or_else(|_| "Passkey".into());

        for _ in 0..FLOW_RETRIES {
            let Some(before) = self.still_signed_in(user_id, auth_time).await? else {
                self.store.take_pending(&flow.id).await?;
                return Ok(LoginOutcome::Failed(MSG_EXPIRED));
            };
            let mut user = before.clone();
            let new = registered.as_ref().map_err(|e| *e).and_then(|r| {
                let id = b64::encode(&r.credential_id);
                if user.mfa.passkeys.iter().any(|p| p.credential_id == id) {
                    Err("already_registered")
                } else if user.mfa.passkeys.len() >= MAX_PASSKEYS {
                    Err("too_many")
                } else {
                    Ok((id, r))
                }
            });
            let (credential_id, r) = match new {
                Ok(v) => v,
                Err(reason) => {
                    self.record(event(Outcome::Failure).detail("reason", reason))?;
                    let page = self
                        .passkey_setup_page(&flow, &user, required, Some(MSG_SETUP_FAILED))
                        .await?;
                    return self.after_failure(&flow, page).await;
                }
            };
            let added = credential_id.clone();
            user.mfa.passkeys.push(Passkey {
                credential_id,
                public_key: b64::encode(&r.public_key),
                name: name.clone(),
                sign_count: r.sign_count,
                synced: r.backup_eligible,
                transports: parse_transports(&form.transports),
                created_at: now,
                last_used_at: None,
                // For the authority to say.
                counts_from: 0,
            });
            user.mfa.passkey_requested = false;
            let codes = (user.mfa.recovery_hashes.len() < MIN_RECOVERY_CODES).then(|| {
                let codes = recovery::generate(recovery::COUNT);
                user.mfa.recovery_hashes = codes.hashes;
                codes.plaintext
            });
            user.updated_at = now;
            let proof = Proof::Ticket {
                ticket: ticket.clone(),
                flow: flow.flow_fingerprint.clone(),
            };
            let user = match self.save_user(&before, user, proof).await {
                Ok(user) => user,
                Err(ProviderError::Store(StoreError::Conflict(_))) => continue,
                Err(e) => return or_expired(Err(e)),
            };
            let mut passkeys = user.mfa.passkeys.iter();
            let added = passkeys.find(|p| p.credential_id == added);
            let counts_from = added.map(|p| p.counts_from).filter(|from| *from > now);
            self.record(
                event(Outcome::Success)
                    .detail("name", &name)
                    .detail("synced", r.backup_eligible)
                    .detail("new_recovery_codes", codes.is_some())
                    .detail("counts_from", counts_from.unwrap_or(now)),
            )?;
            let added = AlertKind::PasskeyAdded {
                name: name.clone(),
                counts_from,
            };
            self.alert(&user, added, &visitor).await;

            if codes.is_none() && counts_from.is_none() {
                return self.complete_setup(&flow, &user, &visitor).await;
            }
            // Say what there is to say once, then let the user continue.
            let done = LoginStage::PasskeySetup {
                user_id,
                auth_time,
                required: false,
                ticket,
            };
            return Ok(match self.advance(&flow.id, &flow.stage, done).await? {
                Some(flow) => LoginOutcome::PasskeyAdded {
                    client_name: self.client_name(&flow.client_id).await?,
                    pending_id: flow.id,
                    codes: codes.unwrap_or_default(),
                    counts_from,
                },
                None => LoginOutcome::Failed(MSG_EXPIRED),
            });
        }
        Ok(LoginOutcome::Failed(MSG_EXPIRED))
    }

    /// "Not now" on the registration page, or "Continue" after it.
    pub async fn continue_after_setup(
        &self,
        form: ContinueForm,
        flow_cookie: Option<&str>,
        visitor: impl Into<Visitor>,
    ) -> Result<LoginOutcome, ProviderError> {
        let visitor = visitor.into();
        let Some(flow) = self.load_flow(&form.pending, flow_cookie).await? else {
            return Ok(LoginOutcome::Failed(MSG_EXPIRED));
        };
        let LoginStage::PasskeySetup {
            user_id,
            auth_time,
            required,
            ..
        } = flow.stage
        else {
            return Ok(LoginOutcome::Failed(MSG_EXPIRED));
        };
        let Some(mut user) = self.still_signed_in(user_id, auth_time).await? else {
            self.store.take_pending(&flow.id).await?;
            return Ok(LoginOutcome::Failed(MSG_EXPIRED));
        };
        if required {
            return self
                .passkey_setup_page(&flow, &user, required, Some(MSG_SETUP_REQUIRED))
                .await;
        }
        if user.mfa.passkeys.is_empty() || user.mfa.passkey_requested {
            user.mfa.passkey_requested = false;
            user.mfa.passkey_offer_after = self.now().saturating_add(OFFER_SNOOZE_SECS);
            match self.store.update_user(user.clone()).await {
                // Best effort: losing a race only means being asked again.
                Ok(()) | Err(StoreError::Conflict(_)) => {}
                Err(e) => return Err(e.into()),
            }
        }
        self.complete_setup(&flow, &user, &visitor).await
    }

    /// Take a flow whose passkey page is done and issue the code. Everything
    /// that matters is read from the record actually taken, so of several
    /// parallel requests one gets a code, and none can skip a mandatory
    /// registration. Only the browser is the one of `flow`, as loaded.
    async fn complete_setup(
        &self,
        flow: &PendingAuthorization,
        user: &User,
        visitor: &Visitor,
    ) -> Result<LoginOutcome, ProviderError> {
        let Some(taken) = self.store.take_pending(&flow.id).await? else {
            return Ok(LoginOutcome::Failed(MSG_EXPIRED));
        };
        match taken.stage.clone() {
            LoginStage::PasskeySetup {
                user_id,
                required,
                ticket,
                ..
            } if user_id == user.id && (!required || !user.mfa.passkeys.is_empty()) => {
                let browser = flow.flow_fingerprint.clone();
                let done = self.complete(taken, browser, user_id, ticket, visitor);
                or_expired(done.await)
            }
            _ => Ok(LoginOutcome::Failed(MSG_EXPIRED)),
        }
    }
}

fn credential_refs(user: &User, which: impl Fn(&Passkey) -> bool) -> Vec<CredentialRef> {
    let passkeys = user.mfa.passkeys.iter();
    passkeys
        .filter(|p| which(p))
        .map(|p| CredentialRef {
            id: p.credential_id.clone(),
            transports: p.transports.clone(),
        })
        .collect()
}
