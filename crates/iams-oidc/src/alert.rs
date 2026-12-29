//! Security alerts, and the "this wasn't me" link they carry.
//!
//! An alert goes to the account's e-mail address when something happens that
//! an intruder would do: a sign-in from a new browser, a recovery code being
//! used, a password or sign-in method changing.
//!
//! What the link can do is split by how much proof there is:
//!
//! * **The link alone signs everyone out.** Being wrong about that costs the
//!   owner one sign-in, so it must be easy.
//! * **Changing the password also takes the account's password**: the current
//!   one, or the one from before a recent change, in case the intruder has
//!   already replaced it. Someone who can only read the victim's mail
//!   therefore can't use an alert to take the account over.
//!
//! Neither one skips the second factor: the owner still signs in normally
//! afterwards. Links are sealed, not stored. They expire after
//! [`LINK_TTL_SECS`], and securing the account kills all earlier ones.

use async_trait::async_trait;
use iams_audit::{Event, Outcome};
use iams_core::model::{Browser, KnownDevice, LinkProofs, OAuthClient, Passkey, User};
use iams_core::policy::PasswordProblem;
use iams_core::{StoreError, TenantId, UserId};
use iams_crypto::{Secret, hash};
use serde::{Deserialize, Serialize};

use crate::authority::{Proof, Refusal, Shown, Typed, UNREADABLE, device_fingerprint};
use crate::discovery::ALERT_PATH;
use crate::login::{Extra, FLOW_RETRIES};
use crate::{Provider, ProviderError, Replacement, SignInAlerts};

/// What mail to the security contacts is called in the audit log.
pub const SECURITY_NOTICE: &str = "security_notice";
/// How long the link in an alert works.
pub const LINK_TTL_SECS: u64 = 7 * 24 * 60 * 60;
/// How long before an alert something can have been added and still be the
/// work of whoever caused it.
const SUSPECT_SECS: u64 = 24 * 3600;
/// Someone whose password has leaked is reminded this often.
const BREACH_REMINDER_SECS: u64 = MONTH_SECS;
const MONTH_SECS: u64 = 30 * DAY;
const DAY: u64 = 24 * 60 * 60;

/// Who is making a request, as far as the server can tell.
#[derive(Debug, Clone, Default)]
pub struct Visitor {
    /// Client address.
    pub ip: Option<String>,
    /// `User-Agent` header. Untrusted: never show it as it is.
    pub user_agent: Option<String>,
    /// Value of the device cookie.
    pub device: Option<String>,
    /// Whether the computer has a certificate of the organisation, as far as the proxy
    /// says.
    pub managed: bool,
    /// What this browser has of an earlier sign-in
    /// ([`NewSession::cookie`](crate::authority::NewSession::cookie)).
    pub session: Option<String>,
    /// Recent proof of the browser key from [`crate::authority::Presence::Shown`].
    pub here: Option<String>,
}

impl From<Option<String>> for Visitor {
    fn from(ip: Option<String>) -> Self {
        Self {
            ip,
            ..Self::default()
        }
    }
}

/// What happened.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AlertKind {
    /// A complete sign-in from a browser not seen before.
    NewSignIn,
    /// The right password in such a browser. This is the rest of it.
    SignInCode {
        /// What to type there.
        #[serde(serialize_with = "crate::authority::typed::as_text")]
        code: Secret,
    },
    /// There is a new account, and its owner has to choose a password.
    Invitation {
        /// For the link.
        #[serde(serialize_with = "crate::authority::typed::as_text")]
        token: Secret,
    },
    /// Somebody has signed in to administrate IAMS, in a browser that the owner has never
    /// confirmed.
    ConfirmBrowser {
        /// For the link.
        #[serde(serialize_with = "crate::authority::typed::as_text")]
        code: Secret,
        /// The page that it leads to, and that has begun the sign-in.
        page: String,
    },
    /// Somebody has done that.
    Joined,
    /// A complete sign-in with a recovery code.
    RecoveryCodeUsed {
        /// Codes left.
        remaining: usize,
    },
    /// The right password, then too many wrong second factors.
    SecondFactorLockout,
    /// The right password in a new browser, and nothing after that.
    StoppedAfterPassword,
    /// Signed in, then too many wrong passwords or codes for a change.
    ProofLockout,
    /// The password is on a list of leaked passwords.
    BreachedPassword,
    /// The password was changed.
    PasswordChanged,
    /// A passkey was added.
    PasskeyAdded {
        /// Its label (chosen by whoever added it).
        name: String,
        /// Unix time, if it doesn't count at once.
        counts_from: Option<u64>,
    },
    /// A passkey was removed.
    PasskeyRemoved {
        /// Its label.
        name: String,
    },
    /// An authenticator app was added.
    TotpEnabled {
        /// Unix time, if it doesn't count at once.
        counts_from: Option<u64>,
    },
    /// The authenticator app was removed.
    TotpDisabled,
    /// New recovery codes replaced the old ones.
    RecoveryCodesReplaced {
        /// Unix time, if they don't count at once.
        counts_from: Option<u64>,
    },
    /// An administrator removed every second factor.
    MfaReset,
    /// An administrator changed the e-mail address. Sent to the old one.
    EmailChanged,
    /// This account, an administrator's, did something with lasting effect.
    AdminAction {
        /// What, in words.
        what: String,
    },
    /// Somebody else used the tokens of this account, an administrator's.
    TokenElsewhere,
    /// Somebody in another network has the code for a program on the owner's
    /// own computer.
    CodeElsewhere {
        /// The application.
        name: String,
        /// They got nothing for it.
        stopped: bool,
    },
    /// An administrator has asked for a reset of every second factor, and
    /// another one has to approve it.
    MfaResetAsked,
    /// The same for another e-mail address.
    EmailChangeAsked {
        /// The new one.
        to: String,
    },
    /// To an administrator: somebody needs their approval.
    ApprovalWanted {
        /// For what, in words.
        what: String,
        /// Who asks.
        by: String,
        /// Unix time.
        until: u64,
    },
    /// Nobody uses the account, so it will be switched off.
    SwitchedOffSoon {
        /// Unix time.
        at: u64,
    },
    /// Nobody has used the account for a long time, so it is off now.
    SwitchedOff,
    /// After that, somebody entered the right password.
    TriedWhileOff,
}

impl AlertKind {
    /// Stable identifier, for links and the audit log.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NewSignIn => "new_sign_in",
            Self::SignInCode { .. } => "sign_in_code",
            Self::Invitation { .. } => "invitation",
            Self::ConfirmBrowser { .. } => "confirm_browser",
            Self::Joined => "joined",
            Self::RecoveryCodeUsed { .. } => RECOVERY_CODE_USED,
            Self::SecondFactorLockout => "second_factor_lockout",
            Self::StoppedAfterPassword => "stopped_after_password",
            Self::ProofLockout => "proof_lockout",
            Self::BreachedPassword => "breached_password",
            Self::PasswordChanged => "password_changed",
            Self::PasskeyAdded { .. } => "passkey_added",
            Self::PasskeyRemoved { .. } => "passkey_removed",
            Self::TotpEnabled { .. } => "totp_enabled",
            Self::TotpDisabled => "totp_disabled",
            Self::RecoveryCodesReplaced { .. } => RECOVERY_CODES_REPLACED,
            Self::MfaReset => "mfa_reset",
            Self::EmailChanged => "email_changed",
            Self::AdminAction { .. } => "admin_action",
            Self::TokenElsewhere => "token_elsewhere",
            Self::CodeElsewhere { .. } => "code_elsewhere",
            Self::MfaResetAsked => MFA_RESET_ASKED,
            Self::EmailChangeAsked { .. } => EMAIL_CHANGE_ASKED,
            Self::ApprovalWanted { .. } => "approval_wanted",
            Self::SwitchedOffSoon { .. } => "switched_off_soon",
            Self::SwitchedOff => "switched_off",
            Self::TriedWhileOff => "tried_while_off",
        }
    }
}

impl AlertKind {
    /// A new way to sign in that doesn't count yet, because the browser was new
    /// to the account.
    fn waits(&self) -> bool {
        matches!(
            self,
            Self::PasskeyAdded {
                counts_from: Some(_),
                ..
            } | Self::TotpEnabled {
                counts_from: Some(_)
            } | Self::RecoveryCodesReplaced {
                counts_from: Some(_)
            }
        )
    }
}

const RECOVERY_CODE_USED: &str = "recovery_code_used";
const RECOVERY_CODES_REPLACED: &str = "recovery_codes_replaced";
const MFA_RESET_ASKED: &str = "mfa_reset_asked";
const EMAIL_CHANGE_ASKED: &str = "email_change_asked";
/// Not an alert, but a page after signing in.
pub(crate) const NEW_METHOD_WAITS: &str = "new_method_waits";

/// An alert ready to be delivered.
#[derive(Clone, Serialize, Deserialize)]
pub struct Alert {
    /// Address to send it to.
    pub to: String,
    /// Account.
    pub user: UserId,
    /// Tenant.
    pub tenant: TenantId,
    /// Username of the account.
    pub username: String,
    /// The tenant's display name.
    pub organisation: String,
    /// What happened.
    pub kind: AlertKind,
    /// When.
    pub at: u64,
    /// From where.
    pub ip: Option<String>,
    /// The owner has signed in from that network before. Only for
    /// [`AlertKind::SignInCode`]: some codes are kept for them.
    pub from_known_network: bool,
    /// With what. Untrusted.
    pub user_agent: Option<String>,
    /// The "this wasn't me" link. A secret: never log it.
    pub link: String,
}

impl std::fmt::Debug for Alert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Alert")
            .field("user", &self.user)
            .field("kind", &self.kind)
            .field("at", &self.at)
            .finish_non_exhaustive()
    }
}

/// Delivers alerts. Must not take long: sign-in waits for this call.
#[async_trait]
pub trait AlertSink: Send + Sync + std::fmt::Debug {
    /// Take an alert for delivery.
    fn deliver(&self, alert: Alert);

    /// The same, if somebody waits for it. Returns whether it is on its way.
    async fn try_deliver(&self, alert: Alert) -> bool {
        self.deliver(alert);
        true
    }
}

/// A link that checked out.
#[derive(Debug, Clone)]
pub struct AlertLink {
    /// The account, freshly loaded.
    pub user: User,
    /// When the event happened.
    pub at: u64,
    code: String,
}

impl AlertLink {
    /// What it is about ([`AlertKind::code`]).
    pub fn code(&self) -> &str {
        &self.code
    }

    /// Whether it is about something that hasn't happened yet, and won't if the
    /// owner objects.
    pub fn is_about_a_request(&self) -> bool {
        [MFA_RESET_ASKED, EMAIL_CHANGE_ASKED].contains(&self.code())
    }

    /// Sign-in methods an intruder may have added.
    pub fn added_methods(&self) -> Vec<SignInMethod> {
        suspects(&self.user, self.at)
    }

    /// Whether the account has a password that can prove who the owner is.
    pub fn has_password(&self) -> bool {
        self.user.password_hash.is_some()
    }
}

/// A second factor on an account, as its owner would recognise it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignInMethod {
    /// What it is, with the name it was given.
    pub name: String,
    /// When it was added.
    pub added_at: u64,
}

/// Whether something that was added at `added_at` and counts from `counts_from`
/// on can be the work of whoever caused the alert. Looks back a while: people open
/// the latest of several alerts, and the first thing an intruder added must not go
/// unmentioned.
pub(crate) fn is_suspect(added_at: u64, counts_from: u64, alert_at: u64) -> bool {
    added_at >= alert_at.saturating_sub(SUSPECT_SECS) || counts_from > alert_at
}

fn suspects(user: &User, at: u64) -> Vec<SignInMethod> {
    let mut only = user.clone();
    only.mfa.passkeys = suspects_among(&user.mfa.passkeys, at);
    let app = only.mfa.totp.take();
    only.mfa.totp = app.filter(|t| is_suspect(t.enrolled_at, t.counts_from, at));
    methods(&only)
}

fn suspects_among(passkeys: &[Passkey], at: u64) -> Vec<Passkey> {
    let all = passkeys.iter();
    let suspects = all.filter(|p| is_suspect(p.created_at, p.counts_from, at));
    suspects.cloned().collect()
}

fn methods(user: &User) -> Vec<SignInMethod> {
    let passkeys = user.mfa.passkeys.iter().map(|p| SignInMethod {
        name: format!("Passkey \u{201c}{}\u{201d}", p.name),
        added_at: p.created_at,
    });
    let totp = user.mfa.totp.iter().map(|t| SignInMethod {
        name: "Authenticator app".into(),
        added_at: t.enrolled_at,
    });
    passkeys.chain(totp).collect()
}

/// Result of trying to secure an account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Secured {
    /// Password changed, everyone signed out.
    Done {
        /// Sign-in methods that were removed.
        removed: Vec<SignInMethod>,
        /// Those that still work.
        kept: Vec<SignInMethod>,
        /// The recovery codes stopped working.
        recovery_codes_voided: bool,
    },
    /// The password given as proof was wrong.
    WrongPassword,
    /// It was right, but the new one won't do.
    Refused(PasswordProblem),
    /// The page was out of date, so nobody could read what was typed into it.
    Unreadable,
    /// Too many wrong passwords.
    Locked,
    /// The link no longer works.
    Expired,
}

impl Provider {
    /// Tell the account's owner that something happened. Never fails: the
    /// event itself is already done and audited.
    pub async fn alert(&self, user: &User, kind: AlertKind, visitor: &Visitor) {
        if kind.waits() {
            self.note_method(user, visitor).await;
        }
        self.try_alert(user, kind, visitor).await;
    }

    /// Notice if one address does that to several accounts.
    async fn note_method(&self, user: &User, visitor: &Visitor) {
        let now = self.now();
        let mark = self.network_mark(user, visitor);
        let is_old =
            |n: &KnownDevice| Some(&n.fingerprint) == mark.as_ref() && n.since + DAY <= now;
        if user.known_networks.iter().any(is_old) {
            return;
        }
        let ip = visitor.ip.as_deref();
        let noticed = self.watch.method_added(user.id, ip, now);
        if let Err(e) = self.note(noticed).await {
            tracing::error!(error = %e, "cannot write down what one address does");
        }
    }

    /// The same, for those who promise a message. Returns whether it is on its
    /// way.
    pub(crate) async fn try_alert(&self, user: &User, kind: AlertKind, visitor: &Visitor) -> bool {
        let (Some(sink), Some(to)) = (&self.alerts, &user.email) else {
            return false;
        };
        let is_code = matches!(kind, AlertKind::SignInCode { .. });
        let mark = is_code.then(|| self.network_mark(user, visitor));
        let from_known_network = mark.flatten().is_some_and(|mark| {
            let mut networks = user.known_networks.iter();
            networks.any(|n| n.fingerprint == mark)
        });
        let organisation = match self.store.tenant(user.tenant_id).await {
            Ok(Some(t)) => t.name,
            _ => "IAMS".into(),
        };
        let at = self.now();
        // An alert without a link that works is better than none.
        let link = self.authority.alert_link(user.id, kind.code().into());
        let token = link.unwrap_or_default();
        sink.try_deliver(Alert {
            to: to.clone(),
            user: user.id,
            tenant: user.tenant_id,
            username: user.username.clone(),
            organisation,
            kind,
            at,
            ip: visitor.ip.clone(),
            from_known_network,
            user_agent: visitor.user_agent.clone(),
            link: format!("{}{ALERT_PATH}?t={token}", self.config.issuer),
        })
        .await
    }

    /// What to remember the visitor's network by. Nothing if that is unknown:
    /// it only makes some things easier.
    fn network_mark(&self, user: &User, visitor: &Visitor) -> Option<String> {
        let (user, address) = (Box::new(user.clone()), visitor.ip.clone()?);
        self.authority.network_mark(user, address).ok()?
    }

    /// Whether `user` has signed in with this browser before.
    pub fn browser(&self, user: &User, visitor: &Visitor) -> Browser {
        let known = visitor.device.as_ref().is_some_and(|cookie| {
            let fingerprint = device_fingerprint(user.id, cookie);
            let mut devices = user.known_devices.iter();
            devices.any(|d| d.fingerprint == fingerprint && self.is_genuine(user, d))
        });
        if known { Browser::Known } else { Browser::New }
    }

    /// Whether `user` has known this browser for so long that a thief would have
    /// been found out.
    pub(crate) fn is_at_home(&self, user: &User, visitor: &Visitor) -> bool {
        let then = self.now().saturating_sub(self.config.new_method_wait);
        visitor.device.as_ref().is_some_and(|cookie| {
            let fingerprint = device_fingerprint(user.id, cookie);
            let mut known = user.known_devices.iter();
            known.any(|d| {
                d.fingerprint == fingerprint && d.since <= then && self.is_genuine(user, d)
            })
        })
    }

    /// What somebody has added to `user` that doesn't count yet.
    pub(crate) fn waiting_methods(&self, user: &User) -> Vec<SignInMethod> {
        let (now, mut only) = (self.now(), user.clone());
        only.mfa.passkeys.retain(|p| p.counts_from > now);
        only.mfa.totp = only.mfa.totp.filter(|t| t.counts_from > now);
        let mut waiting = methods(&only);
        let codes = &user.mfa;
        if codes.codes_count_from > now && !codes.recovery_hashes.is_empty() {
            waiting.push(SignInMethod {
                name: "New recovery codes".into(),
                added_at: codes
                    .codes_count_from
                    .saturating_sub(self.config.new_method_wait),
            });
        }
        waiting
    }

    /// Somebody else may have added it to the account in the store.
    fn is_genuine(&self, user: &User, browser: &KnownDevice) -> bool {
        let (user, browser) = (Box::new(user.clone()), browser.clone());
        let known = self.authority.is_known_browser(user, browser);
        known.unwrap_or(false)
    }

    /// Every factor has passed, as `proof` shows: remember the browser and its
    /// network, and alert the owner if the browser is news.
    pub(crate) async fn alert_sign_in(
        &self,
        user: &User,
        proof: &Proof,
        extra: Extra,
        visitor: &Visitor,
    ) -> Result<(), ProviderError> {
        let known = match &visitor.device {
            Some(cookie) => self.remember(user.id, cookie, proof, visitor).await?,
            None => false,
        };
        self.signed_in(user, !known, visitor);
        let kind = match (extra, self.config.sign_in_alerts) {
            (Extra::RecoveryCode { left }, _) => AlertKind::RecoveryCodeUsed { remaining: left },
            // They have just had mail about it.
            (Extra::EmailCode, _) => return Ok(()),
            (_, SignInAlerts::Every) => AlertKind::NewSignIn,
            (_, SignInAlerts::NewDevice) if !known => AlertKind::NewSignIn,
            _ => return Ok(()),
        };
        self.alert(user, kind, visitor).await;
        Ok(())
    }

    /// Whether this user has signed in with this browser before; remembers it
    /// if not. Losing every race counts as "not known": one alert too many.
    async fn remember(
        &self,
        user: UserId,
        cookie: &str,
        proof: &Proof,
        visitor: &Visitor,
    ) -> Result<bool, ProviderError> {
        let fingerprint = device_fingerprint(user, cookie);
        let now = self.now();
        for _ in 0..FLOW_RETRIES {
            let Some(mut user) = self.store.user(user).await? else {
                return Ok(false);
            };
            let account = user.clone();
            let is_it = |d: &KnownDevice| d.fingerprint == fingerprint;
            let known = user.known_devices.iter().find(|d| is_it(d));
            let known = known.is_some_and(|d| self.is_genuine(&account, d));
            if !known {
                // Those that somebody has added must not push out the others.
                let is_genuine = |d: &KnownDevice| self.is_genuine(&account, d);
                user.known_devices.retain(is_genuine);
            }
            let (_, mut changed) = user.remember_device(&fingerprint, now);
            if let Some(network) = self.network_mark(&account, visitor) {
                changed |= user.remember_network(&network, now).1;
            }
            if !changed {
                return Ok(known);
            }
            if !known {
                let (browser, proof) = (fingerprint.clone(), proof.clone());
                let account = Box::new(account);
                let signed = self.authority.know_browser(account, browser, proof)?;
                let new = user.known_devices.iter_mut().find(|d| is_it(d));
                *new.expect("just added") = signed;
            }
            let before = user.clone();
            user.expire_previous_password(now);
            match self.save_user(&before, user, Proof::Nothing).await {
                Ok(_) => return Ok(known),
                Err(ProviderError::Store(StoreError::Conflict(_))) => {}
                Err(ProviderError::Store(StoreError::NotFound)) => return Ok(false),
                Err(e) => return Err(e),
            }
        }
        Ok(false)
    }

    /// Remember the owner's network after all of them were forgotten: whoever has
    /// the link from an e-mail also gets the codes. This comes second, because a
    /// network is remembered for the account as it is since then. If it doesn't
    /// work, the next sign-in does it.
    async fn remember_network(&self, user: UserId, visitor: &Visitor) {
        let Ok(Some(mut user)) = self.store.user(user).await else {
            return;
        };
        if let Some(network) = self.network_mark(&user, visitor) {
            user.remember_network(&network, self.now());
            self.store.update_user(user).await.ok();
        }
    }

    /// The code for a program on somebody's own computer was used in another
    /// network, where they have never signed in. Once a month is enough for
    /// those who work on another machine all the time.
    pub(crate) async fn tell_that_code_was_elsewhere(
        &self,
        id: UserId,
        client: &OAuthClient,
        visitor: &Visitor,
    ) -> Result<(), ProviderError> {
        self.record(
            Event::new(&client.client_id, "oauth.code_elsewhere", Outcome::Success)
                .tenant(client.tenant_id)
                .target(id)
                .ip(visitor.ip.clone()),
        )?;
        let Some(user) = self.store.user(id).await? else {
            return Ok(());
        };
        let mark = self.network_mark(&user, visitor).unwrap_or_default();
        let is_known = user.known_networks.iter().any(|n| n.fingerprint == mark);
        let (now, once) = (self.now(), format!("code used in {mark} for {id}"));
        if !is_known && self.is_news(&once, now + MONTH_SECS).await {
            let kind = AlertKind::CodeElsewhere {
                name: client.name.clone(),
                stopped: false,
            };
            self.alert(&user, kind, visitor).await;
        }
        Ok(())
    }

    /// Tell the owner, now and then, that attackers know their password.
    pub(crate) async fn alert_breached_password(&self, user: &User, visitor: &Visitor) {
        let again_at = self.now().saturating_add(BREACH_REMINDER_SECS);
        if self.alerts.is_some() && self.screened.remind(user.id, self.now(), again_at) {
            self.alert(user, AlertKind::BreachedPassword, visitor).await;
        }
    }

    /// Check a link. Changes nothing: mail scanners open links on their own.
    pub async fn open_alert_link(&self, token: &str) -> Result<Option<AlertLink>, ProviderError> {
        let claims = match self.authority.open_alert_link(token.to_string()) {
            Ok(claims) => claims,
            Err(Refusal::Wrong(_) | Refusal::Expired) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        Ok(self
            .store
            .user(claims.u)
            .await?
            .filter(|u| u.is_active() && claims.t >= u.alert_links_after)
            .map(|user| AlertLink {
                user,
                at: claims.t,
                code: claims.k,
            }))
    }

    /// "This wasn't me": end every session the account has. Returns the link
    /// again, for the next page, or `None` if it no longer works.
    pub async fn sign_out_from_alert(
        &self,
        token: &str,
        visitor: impl Into<Visitor>,
    ) -> Result<Option<AlertLink>, ProviderError> {
        let visitor = visitor.into();
        for _ in 0..FLOW_RETRIES {
            let Some(link) = self.open_alert_link(token).await? else {
                return Ok(None);
            };
            let mut user = link.user.clone();
            // Includes tokens issued within this very second.
            user.revoke_access_tokens(self.now().saturating_add(1));
            // The intruder's browser and network may be among them. The browser
            // that this comes from stays if it was known: without any, strangers
            // could keep the owner out from now on, just by typing wrong passwords.
            let this = visitor.device.as_ref();
            let this = this.map(|cookie| device_fingerprint(user.id, cookie));
            user.forget_places_but(this.as_deref());
            let proof = Proof::Link {
                token: token.to_string(),
                ticket: None,
            };
            let user = match self.save_user(&link.user, user, proof).await {
                Ok(user) => user,
                Err(ProviderError::Store(StoreError::Conflict(_))) => continue,
                Err(ProviderError::Store(StoreError::NotFound)) => return Ok(None),
                Err(e) => return Err(e),
            };
            let revoked = self.store.revoke_user_tokens(user.id).await?;
            self.record(
                Event::new(
                    user.id.to_string(),
                    "account.alert_sign_out",
                    Outcome::Success,
                )
                .tenant(user.tenant_id)
                .ip(visitor.ip.clone())
                .detail("alert", &link.code)
                .detail("alert_at", link.at)
                .detail("revoked_refresh_tokens", revoked),
            )?;
            self.remember_network(user.id, &visitor).await;
            return Ok(Some(AlertLink { user, ..link }));
        }
        Err(StoreError::Conflict("user".into()).into())
    }

    /// Take the account back: check the password in `typed` (current, or the one
    /// before a recent change), then replace it with the new one in there and end
    /// every session. With `remove_added`, sign-in methods added since the alert
    /// go too.
    pub async fn secure_account(
        &self,
        token: &str,
        typed: Typed,
        remove_added: bool,
        visitor: impl Into<Visitor>,
    ) -> Result<Secured, ProviderError> {
        let visitor = visitor.into();
        let Some(link) = self.open_alert_link(token).await? else {
            return Ok(Secured::Expired);
        };
        if !link.has_password() {
            return Ok(Secured::Expired);
        }
        let (id, now) = (link.user.id, self.now());
        let sent = typed.sent();
        let event = |action: &str, outcome| {
            Event::new(id.to_string(), action, outcome)
                .tenant(link.user.tenant_id)
                .ip(visitor.ip.clone())
                .detail("alert", &link.code)
                .detail("alert_at", link.at)
                .detail("sent", sent)
        };
        let Some(user) = self.reserve_link_proof(id).await? else {
            self.record(event("account.secured", Outcome::Denied).detail("reason", "too_many"))?;
            return Ok(Secured::Locked);
        };
        let shown = Shown::Link(token.to_string());
        let checked = self
            .check_new_password(&user, true, typed, &hash::fingerprint(token), shown)
            .await?;
        let Replacement { ticket, hash } = match checked {
            Ok(replacement) => replacement,
            Err(why) if why == UNREADABLE => {
                self.release_link_proof(id).await?;
                self.record(event("account.secured", Outcome::Failure).detail("reason", why))?;
                return Ok(Secured::Unreadable);
            }
            Err(why) => {
                self.record(event("account.secured", Outcome::Failure).detail("reason", why))?;
                return Ok(Secured::WrongPassword);
            }
        };
        let hash = match hash {
            Ok(hash) => hash,
            Err(problem) => {
                self.release_link_proof(id).await?;
                return Ok(Secured::Refused(problem));
            }
        };
        let proof = (user.password_hash.clone(), user.previous_password.clone());

        for _ in 0..FLOW_RETRIES {
            let Some(before) = self.store.user(id).await? else {
                return Ok(Secured::Expired);
            };
            let mut user = before.clone();
            if (&user.password_hash, &user.previous_password) != (&proof.0, &proof.1)
                || link.at < user.alert_links_after
            {
                // Secured or changed by someone else while we were hashing.
                return Ok(Secured::Expired);
            }
            user.password_hash = Some(hash.clone());
            user.previous_password = None;
            user.forget_places_but(None);
            // Whoever is here has the owner's mail and password, which is what it
            // takes to sign in with a new browser. Without one that is known,
            // strangers could keep them out.
            if let Some(cookie) = &visitor.device {
                user.remember_device(&device_fingerprint(id, cookie), now);
            }
            user.alert_links_after = now;
            user.link_proofs = LinkProofs::default();
            // An intruder guessing passwords must not keep the owner out.
            user.unlock(now);
            user.revoke_access_tokens(now.saturating_add(1));
            let removed = if remove_added {
                let removed = suspects(&user, link.at);
                let keep = |added_at, from| !is_suspect(added_at, from, link.at);
                let passkeys = &mut user.mfa.passkeys;
                passkeys.retain(|p| keep(p.created_at, p.counts_from));
                let app = user.mfa.totp.take();
                user.mfa.totp = app.filter(|t| keep(t.enrolled_at, t.counts_from));
                user.mfa.pending_totp = None;
                removed
            } else {
                Vec::new()
            };
            // Whoever used or replaced a recovery code has the others too,
            // and adding a passkey can hand out new ones.
            let voided = !user.mfa.recovery_hashes.is_empty()
                && (!removed.is_empty()
                    || user.mfa.codes_count_from > link.at
                    || matches!(
                        link.code.as_str(),
                        RECOVERY_CODE_USED | RECOVERY_CODES_REPLACED
                    ));
            if voided {
                user.mfa.recovery_hashes.clear();
            }
            // Offered at the next sign-in, with new recovery codes.
            user.mfa.passkey_requested = voided && user.mfa.enabled(self.now());
            user.mfa.passkey_offer_after = 0;
            let proof = Proof::Link {
                token: token.to_string(),
                ticket: Some(ticket.clone()),
            };
            let user = match self.save_user(&before, user, proof).await {
                Ok(user) => user,
                Err(ProviderError::Store(StoreError::Conflict(_))) => continue,
                Err(ProviderError::Refused(Refusal::Expired)) => return Ok(Secured::Expired),
                Err(e) => return Err(e),
            };
            let revoked = self.store.revoke_user_tokens(id).await?;
            self.record(
                event("account.secured", Outcome::Success)
                    .detail("revoked_refresh_tokens", revoked)
                    .detail("removed_methods", removed.len())
                    .detail("recovery_codes_voided", voided),
            )?;
            self.remember_network(id, &visitor).await;
            self.alert(&user, AlertKind::PasswordChanged, &visitor)
                .await;
            return Ok(Secured::Done {
                removed,
                kept: methods(&user),
                recovery_codes_voided: voided,
            });
        }
        Err(StoreError::Conflict("user".into()).into())
    }

    /// Nobody has guessed anything. If there is no way to say so, one attempt
    /// fewer does no harm.
    async fn release_link_proof(&self, id: UserId) -> Result<(), ProviderError> {
        for _ in 0..FLOW_RETRIES {
            let Some(mut user) = self.store.user(id).await? else {
                break;
            };
            user.release_link_proof();
            match self.store.update_user(user).await {
                Ok(()) => break,
                Err(StoreError::Conflict(_)) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    /// Spend one attempt before checking a password. Returns the user as
    /// loaded with it, or `None` if there are no attempts left.
    async fn reserve_link_proof(&self, id: UserId) -> Result<Option<User>, ProviderError> {
        for _ in 0..FLOW_RETRIES {
            let Some(mut user) = self.store.user(id).await? else {
                return Ok(None);
            };
            if !user.reserve_link_proof(self.now()) {
                return Ok(None);
            }
            match self.store.update_user(user.clone()).await {
                Ok(()) => return Ok(Some(user)),
                Err(StoreError::Conflict(_)) => {}
                Err(e) => return Err(e.into()),
            }
        }
        // Many at once is what guessing looks like.
        Ok(None)
    }
}
