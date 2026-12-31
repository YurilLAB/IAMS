//! Security alerts by e-mail.
//!
//! Sending happens in the background with retries, so a slow mail server
//! never holds up a sign-in, and whether each alert got through is audited.
//! Alerts waiting to be sent are kept in memory only: a crash loses them, but
//! never the audit record of the event itself.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use iams_audit::{AuditLog, Event, Outcome};
use iams_core::{Clock, UserId};
use iams_fault::Mutex;
use iams_oidc::alert::{Alert, AlertKind, AlertSink, SECURITY_NOTICE};
use iams_oidc::discovery::INVITATION_PATH;
use jiff::tz::TimeZone;
use lettre::message::{Mailbox, MultiPart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Tls, TlsParameters};
use lettre::transport::smtp::extension::ClientId;
use lettre::{Address, AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use crate::config::{EmailConfig, SmtpSecurity};
use crate::html::esc;
use crate::when;

type Smtp = AsyncSmtpTransport<Tokio1Executor>;

/// Waits between attempts. Gives up after about 40 minutes.
const RETRIES: [Duration; 5] = [
    Duration::from_secs(5),
    Duration::from_secs(30),
    Duration::from_secs(120),
    Duration::from_secs(600),
    Duration::from_secs(1800),
];
/// Connections to the mail server at once, for each [`Lane`] of alerts.
const CONNECTIONS: usize = 4;
/// Alerts waiting to be sent in each, retries included.
const MAX_WAITING: usize = 1000;
/// Most messages of a kind that can be repeated at will, per account and hour.
/// By then the owner has plenty of links to choose from.
const MAX_REPEATS: u32 = 20;
/// Of the codes, so many are only for networks that the owner has signed in
/// from. Whoever has a stolen password can ask for the others all day.
const KEPT_CODES: u32 = 5;
/// Invitations for one account in an hour. Whoever finds an old one can ask for
/// more of them.
const MOST_INVITATIONS: u32 = 3;

/// Mail set-up problem.
#[derive(Debug, thiserror::Error)]
#[error("email: {0}")]
pub struct MailError(String);

/// Accounts and kinds that other instances can have counted, at most.
const MOST_COUNTED: usize = 100_000;

/// Repeatable alerts sent this hour, by account and kind.
#[derive(Debug, Default)]
struct Repeats {
    hour: u64,
    sent: HashMap<(UserId, String), u32>,
    /// Those that other instances haven't heard of.
    to_tell: HashMap<(UserId, String), u32>,
}

impl Repeats {
    /// Begin again if it is another hour.
    fn at(&mut self, hour: u64) -> &mut Self {
        if self.hour != hour {
            *self = Self {
                hour,
                ..Self::default()
            };
        }
        self
    }
}

#[cfg(test)]
impl Sent {
    pub(crate) fn longest(times: usize) -> Vec<Self> {
        let one = || Self {
            user: UserId::generate(),
            kind: "recovery_codes_replaced".into(),
            hour: u64::from(u32::MAX),
            times: u32::MAX,
        };
        (0..times).map(|_| one()).collect()
    }
}

/// How many alerts of a kind an account got in an hour, from one instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sent {
    user: UserId,
    kind: String,
    /// Since 1970.
    hour: u64,
    times: u32,
}

/// Messages that wait behind each other, and behind no others.
#[derive(Debug)]
struct Lane {
    slots: Semaphore,
    waiting: AtomicUsize,
}

impl Lane {
    fn new(connections: usize) -> Self {
        Self {
            slots: Semaphore::new(connections),
            waiting: AtomicUsize::new(0),
        }
    }
}

#[derive(Debug)]
struct Inner {
    smtp: Smtp,
    from: Mailbox,
    contacts: Vec<Address>,
    zone: TimeZone,
    issuer: String,
    audit: Arc<AuditLog>,
    clock: Arc<dyn Clock>,
    /// People are sitting in front of a page that asks for one.
    codes: Lane,
    /// Whoever makes IAMS send a thousand messages must not hold up the ones
    /// that say so.
    for_contacts: Lane,
    /// Hundreds of new accounts at once are nothing unusual, and must not hold
    /// up warnings.
    invitations: Lane,
    others: Lane,
    /// Repeatable alerts sent to each account in the current hour.
    repeats: Mutex<Repeats>,
}

/// Sends alerts over SMTP.
#[derive(Debug, Clone)]
pub struct Mailer(Arc<Inner>);

fn transport(cfg: &EmailConfig, issuer: &str) -> Result<Smtp, MailError> {
    let fail = |e: lettre::transport::smtp::Error| MailError(e.to_string());
    let tls = match cfg.security {
        SmtpSecurity::None => Tls::None,
        mode => {
            let params = TlsParameters::new_rustls(cfg.smtp_host.clone()).map_err(fail)?;
            if mode == SmtpSecurity::Tls {
                Tls::Wrapper(params)
            } else {
                Tls::Required(params)
            }
        }
    };
    let mut builder = Smtp::builder_dangerous(&cfg.smtp_host)
        .port(cfg.port())
        .tls(tls)
        .timeout(Some(Duration::from_secs(20)));
    if let Some(host) = url::Url::parse(issuer).ok().and_then(|u| {
        // Mail servers distrust clients that introduce themselves as localhost.
        u.host_str().map(str::to_string)
    }) {
        builder = builder.hello_name(ClientId::Domain(host));
    }
    if let Some(user) = &cfg.username {
        let password = std::env::var(&cfg.password_env)
            .map_err(|_| MailError(format!("username is set but ${} is not", cfg.password_env)))?;
        builder = builder.credentials(Credentials::new(user.clone(), password));
    }
    Ok(builder.build())
}

impl Mailer {
    /// Set up from configuration. Must be called on the async runtime.
    pub fn new(
        cfg: &EmailConfig,
        issuer: &str,
        audit: Arc<AuditLog>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, MailError> {
        Ok(Self(Arc::new(Inner {
            smtp: transport(cfg, issuer)?,
            from: cfg
                .from
                .parse()
                .map_err(|_| MailError("from is not a valid address".into()))?,
            contacts: cfg
                .security_contacts
                .iter()
                .map(|a| a.parse())
                .collect::<Result<_, _>>()
                .map_err(|_| MailError("security_contacts has something else".into()))?,
            zone: when::time_zone(&cfg.time_zone)
                .ok_or_else(|| MailError(format!("unknown time zone {}", cfg.time_zone)))?,
            issuer: issuer.to_string(),
            audit,
            clock,
            codes: Lane::new(CONNECTIONS),
            for_contacts: Lane::new(1),
            invitations: Lane::new(1),
            others: Lane::new(CONNECTIONS),
            repeats: Mutex::default(),
        })))
    }

    /// Wait for alerts in flight, up to `limit`. Used at shutdown.
    pub async fn drain(&self, limit: Duration) {
        let finished = async {
            while self.0.waiting() > 0 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        if tokio::time::timeout(limit, finished).await.is_err() {
            tracing::warn!(
                lost = self.0.waiting(),
                "shutting down with alert e-mails unsent"
            );
        }
    }

    /// Take into account what other instances have sent, and get what they
    /// haven't heard of: `most` of it, the rest the next time.
    pub fn swap_counts(&self, elsewhere: Vec<Sent>, most: usize) -> Vec<Sent> {
        self.0.swap_counts(elsewhere, most)
    }

    /// Tell the security contacts something, if there are any. In the
    /// background, like alerts.
    pub fn tell_contacts(&self, subject: &str, text: &str) {
        for contact in &self.0.contacts {
            let message = Message::builder()
                .from(self.0.from.clone())
                .to(Mailbox::new(None, contact.clone()))
                .subject(subject)
                .header(AutoSubmitted)
                .body(text.to_string());
            let message = match message {
                Ok(message) => message,
                Err(e) => {
                    tracing::error!(error = %e, "cannot write to a security contact");
                    continue;
                }
            };
            let inner = self.0.clone();
            inner.for_contacts.waiting.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let lane = &inner.for_contacts;
                let sent = inner.send_message(message, SECURITY_NOTICE, lane);
                let sent = iams_fault::contained(sent).await;
                let sent = sent.unwrap_or_else(|fault| Err((1, fault.to_string())));
                let (outcome, attempts, problem) = match sent {
                    Ok(attempts) => (Outcome::Success, attempts, None),
                    Err((attempts, problem)) => (Outcome::Failure, attempts, Some(problem)),
                };
                let mut event = Event::new("system", "alert.email", outcome)
                    .detail("alert", SECURITY_NOTICE)
                    .detail("attempts", attempts);
                if let Some(problem) = problem {
                    event = event.detail("problem", problem);
                }
                if let Err(e) = inner.audit.record(inner.clock.now(), event) {
                    tracing::error!(error = %e, "cannot audit a security notice");
                }
                lane.waiting.fetch_sub(1, Ordering::SeqCst);
            });
        }
    }

    /// Where this IAMS is.
    pub fn issuer(&self) -> &str {
        &self.0.issuer
    }

    /// For the times in messages.
    pub fn zone(&self) -> &TimeZone {
        &self.0.zone
    }

    /// The time, as messages go by it.
    pub fn now(&self) -> u64 {
        self.0.clock.now()
    }

    /// Whether anybody is told when IAMS is attacked.
    pub fn has_contacts(&self) -> bool {
        !self.0.contacts.is_empty()
    }

    /// Send a test message once, reporting any problem.
    pub async fn send_test(&self, to: &str) -> Result<(), MailError> {
        let text = format!(
            "This is a test from IAMS at {}.\n\nSecurity alerts can reach this address.\n",
            self.0.issuer
        );
        let message = Message::builder()
            .from(self.0.from.clone())
            .to(to
                .parse()
                .map_err(|_| MailError("not a valid address".into()))?)
            .subject("IAMS can send security alerts")
            .body(text)
            .map_err(|e| MailError(e.to_string()))?;
        self.0
            .smtp
            .send(message)
            .await
            .map(|_| ())
            .map_err(|e| MailError(describe_error(&e)))
    }
}

/// lettre's messages hide the interesting part in the source chain.
fn describe_error(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut source = e.source();
    while let Some(s) = source {
        let s_text = s.to_string();
        if !out.contains(&s_text) {
            out = format!("{out}: {s_text}");
        }
        source = s.source();
    }
    out.chars().filter(|c| !c.is_control()).take(300).collect()
}

impl Inner {
    fn record(&self, alert: &Alert, outcome: Outcome, attempts: usize, problem: Option<String>) {
        let mut event = Event::new("system", "alert.email", outcome)
            .tenant(alert.tenant)
            .target(alert.user)
            .detail("alert", alert.kind.code())
            .detail("attempts", attempts);
        if let Some(p) = problem {
            event = event.detail("problem", p);
        }
        if let Err(e) = self.audit.record(self.clock.now(), event) {
            tracing::error!(error = %e, "cannot audit an alert e-mail");
        }
    }

    /// Messages that have not been sent yet.
    fn waiting(&self) -> usize {
        let lanes = [
            &self.codes,
            &self.for_contacts,
            &self.invitations,
            &self.others,
        ];
        let waiting = lanes.map(|lane| lane.waiting.load(Ordering::SeqCst));
        waiting.iter().sum()
    }

    fn lane(&self, alert: &Alert) -> &Lane {
        match alert.kind {
            AlertKind::SignInCode { .. } | AlertKind::ConfirmBrowser { .. } => &self.codes,
            AlertKind::Invitation { .. } => &self.invitations,
            _ => &self.others,
        }
    }

    /// Whether an account already got its fill of an alert that someone can
    /// trigger over and over.
    fn too_many_repeats(&self, alert: &Alert) -> bool {
        if !matches!(
            alert.kind,
            AlertKind::NewSignIn
                | AlertKind::SignInCode { .. }
                | AlertKind::Invitation { .. }
                | AlertKind::ConfirmBrowser { .. }
                | AlertKind::AdminAction { .. }
                | AlertKind::TokenElsewhere
                | AlertKind::CodeElsewhere { .. }
                | AlertKind::MfaResetAsked
                | AlertKind::EmailChangeAsked { .. }
                | AlertKind::ApprovalWanted { .. }
                | AlertKind::TriedWhileOff
        ) {
            return false;
        }
        let hour = self.clock.now() / 3600;
        let mut repeats = self.repeats.lock();
        let repeats = repeats.at(hour);
        // Counted by kind: signing in over and over must not hide what the
        // intruder does next.
        let which = (alert.user, alert.kind.code().to_string());
        let n = repeats.sent.entry(which.clone()).or_default();
        let most = match alert.kind {
            AlertKind::SignInCode { .. } if !alert.from_known_network => MAX_REPEATS - KEPT_CODES,
            AlertKind::Invitation { .. } => MOST_INVITATIONS,
            _ => MAX_REPEATS,
        };
        // Only what is sent counts, or asking in vain would use up the rest.
        let is_too_many = *n >= most;
        if !is_too_many {
            *n += 1;
            *repeats.to_tell.entry(which).or_default() += 1;
        }
        is_too_many
    }

    fn swap_counts(&self, elsewhere: Vec<Sent>, most: usize) -> Vec<Sent> {
        let hour = self.clock.now() / 3600;
        let mut repeats = self.repeats.lock();
        let repeats = repeats.at(hour);
        for sent in elsewhere.into_iter().filter(|sent| sent.hour == hour) {
            if repeats.sent.len() < MOST_COUNTED {
                let n = repeats.sent.entry((sent.user, sent.kind)).or_default();
                *n = n.saturating_add(sent.times);
            }
        }
        let some: Vec<_> = repeats.to_tell.keys().take(most).cloned().collect();
        let told = some.into_iter().filter_map(|which| {
            let ((user, kind), times) = repeats.to_tell.remove_entry(&which)?;
            Some(Sent {
                user,
                kind,
                hour,
                times,
            })
        });
        told.collect()
    }

    fn message(&self, alert: &Alert) -> Result<Message, String> {
        let mail = render(alert, &self.issuer, &self.zone);
        Message::builder()
            .from(self.from.clone())
            .to(Mailbox::new(
                None,
                alert.to.parse().map_err(|_| "unusable address")?,
            ))
            .subject(mail.subject)
            // Nobody wants an out-of-office reply to this.
            .header(AutoSubmitted)
            .multipart(MultiPart::alternative_plain_html(mail.text, mail.html))
            .map_err(|e| e.to_string())
    }

    async fn send(&self, alert: &Alert) {
        let message = match self.message(alert) {
            Ok(m) => m,
            Err(problem) => return self.record(alert, Outcome::Failure, 0, Some(problem)),
        };
        let sent = self.send_message(message, alert.kind.code(), self.lane(alert));
        match sent.await {
            Ok(attempts) => self.record(alert, Outcome::Success, attempts, None),
            Err((attempts, problem)) => {
                self.record(alert, Outcome::Failure, attempts, Some(problem));
            }
        }
    }

    /// Try until it is sent or there is no point. Returns the number of
    /// attempts, and what was wrong.
    async fn send_message(
        &self,
        message: Message,
        what: &str,
        lane: &Lane,
    ) -> Result<usize, (usize, String)> {
        let mut attempt = 0;
        loop {
            let result = {
                let _slot = lane.slots.acquire().await;
                self.smtp.send(message.clone()).await
            };
            let Err(e) = result else {
                return Ok(attempt + 1);
            };
            let problem = describe_error(&e);
            tracing::warn!(%problem, alert = what, "cannot send an alert e-mail");
            match RETRIES.get(attempt) {
                Some(wait) if !e.is_permanent() => tokio::time::sleep(*wait).await,
                _ => return Err((attempt + 1, problem)),
            }
            attempt += 1;
        }
    }
}

/// Who sends the mail: this process, or the one that may talk to a mail server.
#[derive(Debug, Clone)]
pub enum Post {
    /// This one.
    Here(Mailer),
    /// The porter.
    #[cfg(target_os = "linux")]
    Porter(crate::errands::Client),
}

impl Post {
    /// See [`Mailer::drain`].
    pub async fn drain(&self, limit: Duration) {
        match self {
            Self::Here(mailer) => mailer.drain(limit).await,
            #[cfg(target_os = "linux")]
            Self::Porter(porter) => porter.drain(limit).await,
        }
    }

    /// See [`Mailer::swap_counts`].
    pub async fn swap_counts(&self, elsewhere: Vec<Sent>, most: usize) -> Vec<Sent> {
        match self {
            Self::Here(mailer) => mailer.swap_counts(elsewhere, most),
            #[cfg(target_os = "linux")]
            Self::Porter(porter) => porter.swap_counts(elsewhere, most).await,
        }
    }

    /// The mailer, unless another process has it.
    pub fn here(&self) -> Option<&Mailer> {
        match self {
            Self::Here(mailer) => Some(mailer),
            #[cfg(target_os = "linux")]
            Self::Porter(_) => None,
        }
    }
}

#[async_trait]
impl AlertSink for Post {
    fn deliver(&self, alert: Alert) {
        match self {
            Self::Here(mailer) => mailer.deliver(alert),
            #[cfg(target_os = "linux")]
            Self::Porter(porter) => porter.deliver(alert),
        }
    }

    async fn try_deliver(&self, alert: Alert) -> bool {
        match self {
            Self::Here(mailer) => mailer.try_deliver(alert).await,
            #[cfg(target_os = "linux")]
            Self::Porter(porter) => porter.try_deliver(alert).await,
        }
    }
}

#[async_trait]
impl AlertSink for Mailer {
    fn deliver(&self, alert: Alert) {
        self.take(alert);
    }

    async fn try_deliver(&self, alert: Alert) -> bool {
        self.take(alert)
    }
}

impl Mailer {
    /// Take an alert for delivery. Returns whether it is on its way.
    pub fn take(&self, alert: Alert) -> bool {
        let inner = self.0.clone();
        let problem = if inner.lane(&alert).waiting.load(Ordering::SeqCst) >= MAX_WAITING {
            "too many alerts waiting"
        } else if inner.too_many_repeats(&alert) {
            "too many alerts like this one"
        } else {
            inner.lane(&alert).waiting.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                if let Err(fault) = iams_fault::contained(inner.send(&alert)).await {
                    inner.record(&alert, Outcome::Failure, 1, Some(fault.to_string()));
                }
                inner.lane(&alert).waiting.fetch_sub(1, Ordering::SeqCst);
            });
            return true;
        };
        inner.record(&alert, Outcome::Denied, 0, Some(problem.into()));
        false
    }
}

/// `Auto-Submitted: auto-generated` (RFC 3834).
#[derive(Debug, Clone, Copy)]
struct AutoSubmitted;

impl lettre::message::header::Header for AutoSubmitted {
    fn name() -> lettre::message::header::HeaderName {
        lettre::message::header::HeaderName::new_from_ascii_str("Auto-Submitted")
    }
    fn parse(_: &str) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Ok(Self)
    }
    fn display(&self) -> lettre::message::header::HeaderValue {
        lettre::message::header::HeaderValue::new(Self::name(), "auto-generated".into())
    }
}

/// Browser and system in words, from a fixed vocabulary. The header itself is
/// whatever the visitor wants it to be, so it is never quoted.
fn device_name(user_agent: Option<&str>) -> String {
    let ua = user_agent.unwrap_or_default();
    let pick = |options: &[(&str, &'static str)]| {
        options
            .iter()
            .find(|(needle, _)| ua.contains(needle))
            .map(|(_, name)| *name)
    };
    // Most specific first: nearly every browser also claims to be Safari.
    let browser = pick(&[
        ("SamsungBrowser/", "Samsung Internet"),
        ("Edg", "Edge"),
        ("OPR/", "Opera"),
        ("Firefox/", "Firefox"),
        ("FxiOS/", "Firefox"),
        ("CriOS/", "Chrome"),
        ("Chrome/", "Chrome"),
        ("Safari/", "Safari"),
    ]);
    let system = pick(&[
        ("iPhone", "an iPhone"),
        ("iPad", "an iPad"),
        ("Android", "Android"),
        ("CrOS", "a Chromebook"),
        ("Windows", "Windows"),
        ("Mac OS X", "a Mac"),
        ("Linux", "Linux"),
    ]);
    match (browser, system) {
        (Some(b), Some(s)) => format!("{b} on {s}"),
        (Some(b), None) => b.into(),
        (None, Some(s)) => format!("Unknown browser on {s}"),
        (None, None) => "Unknown".into(),
    }
}

struct Rendered {
    subject: String,
    text: String,
    html: String,
}

fn in_new_browser(counts_from: Option<u64>) -> &'static str {
    if counts_from.is_some() {
        ", in a browser that is new to your account or after an alarm in IAMS"
    } else {
        ""
    }
}

/// Subject, what happened, and whether where it came from means anything to
/// the reader (it doesn't when an administrator did it).
fn wording(alert: &Alert) -> (String, String, bool) {
    let org = &alert.organisation;
    let about = |s: &str| format!("{s} your {org} account");
    match &alert.kind {
        AlertKind::NewSignIn => (
            about("New sign-in to"),
            "Your account was just signed in to.".into(),
            true,
        ),
        AlertKind::SignInCode { .. } => (
            format!("Your code to sign in to {org}"),
            "Someone entered your correct password in a browser that has not been used with your \
             account before. If that is you, this code lets you in:"
                .into(),
            true,
        ),
        AlertKind::Invitation { .. } => (
            format!("Your new {org} account"),
            format!(
                "There is an account for you at {org}. Nobody has a password for it yet, not even \
                 whoever created it. Choose one, and it is yours."
            ),
            false,
        ),
        AlertKind::ConfirmBrowser { .. } => (
            format!("Confirm the browser that you administrate {org} with"),
            "Someone has signed in as you to administrate IAMS, in a browser that you have not \
             confirmed yet. If that was you, just now, open the link in the same browser, and you \
             are in."
                .into(),
            true,
        ),
        AlertKind::Joined => (
            about("There is a password for"),
            "Somebody has used the link in your invitation and chosen a password for your \
             account."
                .into(),
            true,
        ),
        AlertKind::RecoveryCodeUsed { remaining } => (
            about("A recovery code was used on"),
            format!(
                "Someone signed in to your account with one of your recovery codes. \
                 That code has stopped working; {remaining} of your codes are left."
            ),
            true,
        ),
        AlertKind::SecondFactorLockout => (
            format!("Someone may know your {org} password"),
            "Someone entered your correct password, then failed the second step too many \
             times. They did not get in, but they know your password."
                .into(),
            true,
        ),
        AlertKind::StoppedAfterPassword => (
            format!("Someone may know your {org} password"),
            "Someone entered your correct password in a browser that has not been used with your \
             account before, and went no further. They did not get in. If that was not you, they \
             know your password."
                .into(),
            true,
        ),
        AlertKind::ProofLockout => (
            format!("Someone is trying to change your {org} account"),
            "Someone who is signed in to your account wanted to change how you sign in, and \
             entered a wrong password or code too many times. Nothing was changed."
                .into(),
            true,
        ),
        AlertKind::BreachedPassword => (
            format!("Your {org} password has been leaked"),
            "The password you use here is on a public list of leaked passwords, so attackers \
             will try it. It may have leaked from another website. Change it here, and \
             everywhere else you use it."
                .into(),
            false,
        ),
        AlertKind::PasswordChanged => (
            about("The password was changed on"),
            "The password of your account was just changed.".into(),
            true,
        ),
        AlertKind::PasskeyAdded { name, counts_from } => (
            about("A passkey was added to"),
            format!(
                "A passkey named \u{201c}{name}\u{201d} was just added{}. {} can sign in to your \
                 account without a password.",
                in_new_browser(*counts_from),
                if counts_from.is_some() {
                    "Once it starts working, it"
                } else {
                    "It"
                },
            ),
            true,
        ),
        AlertKind::PasskeyRemoved { name } => (
            about("A passkey was removed from"),
            format!("The passkey named \u{201c}{name}\u{201d} was just removed."),
            true,
        ),
        AlertKind::TotpEnabled { counts_from } => (
            about("An authenticator app was added to"),
            if counts_from.is_some() {
                format!(
                    "An authenticator app was just added{}. Once it starts working, signing in to \
                     your account takes a code from it.",
                    in_new_browser(*counts_from)
                )
            } else {
                "Signing in to your account now takes a code from an authenticator app.".into()
            },
            true,
        ),
        AlertKind::TotpDisabled => (
            about("The authenticator app was removed from"),
            "Signing in to your account no longer takes a code from an authenticator app.".into(),
            true,
        ),
        AlertKind::RecoveryCodesReplaced { counts_from } => (
            about("New recovery codes for"),
            format!(
                "New recovery codes were just created{}. The old ones have stopped working.",
                in_new_browser(*counts_from)
            ),
            true,
        ),
        AlertKind::MfaReset => (
            about("Two-step verification was reset on"),
            "An administrator removed the passkeys, authenticator app and recovery codes from \
             your account. This is normal if you asked for help signing in. Set up a passkey \
             the next time you do."
                .into(),
            false,
        ),
        AlertKind::EmailChanged => (
            about("The e-mail address was changed on"),
            "The e-mail address of your account was changed by an administrator, or by the \
             system in which your organisation keeps it. Alerts will go to the new address from now \
             on; this is the last one sent here."
                .into(),
            false,
        ),
        AlertKind::AdminAction { what } => (
            format!("Your {org} administrator account made a change"),
            format!("Your account was just used to do this: {what}."),
            true,
        ),
        AlertKind::TokenElsewhere => (
            format!("Your {org} administrator sign-in was used somewhere else"),
            "Someone tried to go on with your administrator sign-in from another network or \
             device, and was stopped. This is normal if you have just moved, for example from \
             the office to your home. If you haven't, it has been stolen."
                .into(),
            true,
        ),
        AlertKind::CodeElsewhere { name, stopped } => (
            format!("Did you finish signing in to {org} on another computer?"),
            format!(
                "You signed in to {name}, which runs on your own computer. But {} in another \
                 network. If somebody has asked you to copy an address that begins with \
                 “localhost” out of your browser, that was a trick{}. This is normal if you use \
                 {name} on another machine, or if a VPN is on.",
                if *stopped {
                    "somebody tried to use that sign-in"
                } else {
                    "it was finished"
                },
                if *stopped {
                    ", and they know how to reach you"
                } else {
                    ", and they are in your account now"
                },
            ),
            true,
        ),
        AlertKind::MfaResetAsked => (
            format!("Did you ask for help signing in to {org}?"),
            "An administrator has been asked to remove the passkeys, authenticator app and \
             recovery codes from your account. Another one has to approve it before anything \
             happens."
                .into(),
            false,
        ),
        AlertKind::EmailChangeAsked { to } => (
            format!("Did you ask for another e-mail address at {org}?"),
            format!(
                "An administrator has been asked to change the e-mail address of your account to \
                 {to}. Another one has to approve it before anything happens."
            ),
            false,
        ),
        AlertKind::ApprovalWanted { what, by, .. } => (
            format!("{by} needs your approval at {org}"),
            format!("{by} asks to {what}. That takes a second administrator, and you can be one."),
            false,
        ),
        AlertKind::SwitchedOffSoon { .. } => (
            format!("Do you still need your {org} account?"),
            "Nobody has used your account for a while. If that doesn't change, it will be \
             switched off, because attackers look for accounts that nobody misses."
                .into(),
            false,
        ),
        AlertKind::SwitchedOff => (
            format!("Your {org} account was switched off"),
            "Nobody has used your account for a long time, so nobody can sign in to it any more. \
             Nothing was deleted."
                .into(),
            false,
        ),
        AlertKind::TriedWhileOff => (
            format!("Someone entered your {org} password"),
            "Someone just entered the correct password of your account. They did not get in, \
             because the account is switched off: nobody had used it for a long time."
                .into(),
            true,
        ),
    }
}

fn render(alert: &Alert, issuer: &str, zone: &TimeZone) -> Rendered {
    let (subject, what, show_origin) = wording(alert);
    let breached = alert.kind == AlertKind::BreachedPassword;
    let mut rows = vec![
        ("Account", alert.username.clone()),
        ("When", when::describe(alert.at, zone)),
    ];
    if let AlertKind::SignInCode { code } = &alert.kind {
        rows.insert(0, ("Code", code.to_string()));
    }
    if show_origin {
        // Applications ask for this one, not browsers.
        if !matches!(alert.kind, AlertKind::ConfirmBrowser { .. }) {
            rows.push(("Device", device_name(alert.user_agent.as_deref())));
        }
        if let Some(ip) = &alert.ip {
            rows.push(("IP address", ip.clone()));
        }
    }
    if let AlertKind::ApprovalWanted { until, .. } = &alert.kind {
        rows[0].0 = "Your account";
        rows.push(("Decide before", when::describe(*until, zone)));
    }
    if let AlertKind::SwitchedOffSoon { at } = &alert.kind {
        rows[1] = ("Switched off on", when::describe(*at, zone));
    }
    let counts_from = match &alert.kind {
        AlertKind::PasskeyAdded { counts_from, .. }
        | AlertKind::TotpEnabled { counts_from }
        | AlertKind::RecoveryCodesReplaced { counts_from } => *counts_from,
        _ => None,
    };
    if let Some(from) = counts_from {
        rows.push(("Starts working", when::describe(from, zone)));
    }
    let (if_you, if_not, button) = if counts_from.is_some() {
        (
            "If you did this yourself, there is nothing to do. Until then, sign in as you did \
             before.",
            "If you didn't, or if somebody on the phone or in a chat told you that this message \
             would come, stop it before then: press the button, sign everyone out, and remove \
             what was added. Support never needs you to add anything while they wait.",
            Some("This wasn't me"),
        )
    } else if breached {
        (
            "",
            "Change it now. Everyone signed in to your account, including you, will be signed out.",
            Some("Change my password"),
        )
    } else if matches!(alert.kind, AlertKind::Invitation { .. }) {
        (
            "",
            "Choose a long one that you don't use anywhere else.",
            Some("Choose my password"),
        )
    } else if matches!(alert.kind, AlertKind::ConfirmBrowser { .. }) {
        (
            "You only do this once for each browser.",
            "If it wasn't you, somebody else has signed in as you. They don't get any further as \
             long as nobody opens this link, so don't, and don't pass it on, whoever asks for it. \
             Sign everyone out of your account now, and change your password.",
            Some("Confirm this browser"),
        )
    } else if alert.kind == AlertKind::Joined {
        (
            "If this was you, there is nothing to do.",
            "If it wasn't you, somebody else has used your invitation, and may be able to read your \
             mail. Sign them out now, and ask an administrator to disable the account.",
            Some("This wasn't me"),
        )
    } else if matches!(alert.kind, AlertKind::ApprovalWanted { .. }) {
        (
            "Before you approve it, ask the person whose account it is, face to face or on a \
             number you already had. Don't go by a call or message that you got: voices, faces \
             and ways of writing can be imitated.",
            "Approve or refuse it with the tool you use to manage accounts. If you do nothing, \
             nothing will change.",
            None,
        )
    } else if matches!(alert.kind, AlertKind::SwitchedOffSoon { .. }) {
        (
            "If you still need it, sign in before then, the way you always do.",
            "If you don't, there is nothing to do.",
            None,
        )
    } else if alert.kind == AlertKind::SwitchedOff {
        (
            "If you still need it, ask an administrator to enable it again.",
            "If you don't, there is nothing to do.",
            None,
        )
    } else if alert.kind == AlertKind::TriedWhileOff {
        (
            "If this was you, ask an administrator to enable the account again.",
            "If it wasn't you, somebody knows your password. Tell an administrator, and change it \
             everywhere else you use it.",
            None,
        )
    } else if matches!(
        alert.kind,
        AlertKind::MfaResetAsked | AlertKind::EmailChangeAsked { .. }
    ) {
        (
            "If you did, there is nothing to do.",
            "If you didn't, somebody pretends to be you. Press the button, and it won't happen: \
             that ends the request and signs everyone out of your account.",
            Some("I didn't ask for this"),
        )
    } else if matches!(alert.kind, AlertKind::SignInCode { .. }) {
        (
            "Only type it into the page that asked for it. Anybody who wants to hear it from you, \
             even if they say they are from support, is trying to break in.",
            "If it wasn't you, somebody knows your password. They can't get in without the code. \
             Change your password now, here and everywhere else you use it.",
            Some("This wasn't me"),
        )
    } else {
        (
            "If this was you, there is nothing to do.",
            "If it wasn't you, sign everyone out of your account now. You can then change your \
             password and remove anything that was added.",
            Some("This wasn't me"),
        )
    };
    let link = match &alert.kind {
        AlertKind::Invitation { token } => format!("{issuer}{INVITATION_PATH}?t={}", &**token),
        // What comes after # stays in the browser.
        AlertKind::ConfirmBrowser { code, page } => format!("{page}#confirm={}", &**code),
        _ => alert.link.clone(),
    };
    let page = match &alert.kind {
        AlertKind::ConfirmBrowser { page, .. } => Some(page),
        _ => None,
    };
    let safety = match button {
        Some(_) if page.is_some() => format!(
            "The link to confirm it works once, for 30 minutes, and only in the browser that has \
             signed in. It only ever opens {}, and the other one {issuer}.",
            page.map_or("", |p| p),
        ),
        Some(_) if matches!(alert.kind, AlertKind::Invitation { .. }) => format!(
            "The link works once, and for 72 hours. If you are too late, it offers you another one. \
             It only ever opens {issuer}. Check that address before you type anything, and don't \
             pass this message on: whoever has the link gets the account. Don't you know {}? Then \
             somebody has mistyped an address, and you can forget about this message.",
            alert.organisation,
        ),
        Some(_) => format!(
            "The link works for 7 days and only ever opens {issuer}. Check that address before \
             you type your password. Nobody from support will ask for your password or a recovery \
             code."
        ),
        None if matches!(alert.kind, AlertKind::ApprovalWanted { .. }) => {
            "There is nothing to click in this message, on purpose: open the tool yourself.".into()
        }
        None => "There is nothing to click in this message, on purpose. One that wants you to \
                 click on something to keep your account is a fake."
            .into(),
    };

    let list: String = rows.iter().map(|(k, v)| format!("{k}: {v}\n")).collect();
    let first = if if_you.is_empty() {
        String::new()
    } else {
        format!("{if_you}\n\n")
    };
    // Whoever confirms something needs the way out as well.
    let way_out = page.map(|_| ("This wasn't me", &alert.link));
    let links = button.map(|b| (b, &link)).into_iter().chain(way_out);
    let for_text: String = links.map(|(b, link)| format!("{b}:\n{link}\n\n")).collect();
    let text = format!(
        "{what}\n\n{list}\n{first}{if_not}\n\n{}{safety}\n",
        for_text
    );

    let cells: String = rows
        .iter()
        .map(|(k, v)| {
            let look = match *k {
                "Code" => "font-size:26px;line-height:1.2;font-weight:700;letter-spacing:2px;",
                _ => "",
            };
            format!(
                "<tr><td style=\"padding:4px 16px 4px 0;color:#475569;white-space:nowrap;vertical-align:top\">{}</td>\
                 <td style=\"{look}padding:4px 0;word-break:break-word\">{}</td></tr>",
                esc(k),
                esc(v)
            )
        })
        .collect();
    let first = if if_you.is_empty() {
        String::new()
    } else {
        format!("<p style=\"margin:0 0 8px\">{if_you}</p>")
    };
    // The same colours as on the pages: red is for warnings.
    let colour = match alert.kind {
        AlertKind::Invitation { .. } | AlertKind::ConfirmBrowser { .. } => "#2563eb",
        _ => "#b91c1c",
    };
    let button = button.map(|b| {
        format!(
            "<a href=\"{}\" style=\"display:block;padding:14px 16px;border-radius:8px;background:{colour};\
             color:#ffffff;font-weight:600;text-align:center;text-decoration:none\">{}</a>",
            esc(&link),
            esc(b)
        )
    });
    let way_out = way_out.map(|(b, link)| {
        format!(
            "<p style=\"margin:16px 0 0;text-align:center\"><a href=\"{}\" \
             style=\"color:#b91c1c\">{b}</a></p>",
            esc(link)
        )
    });
    // Inline styles and tables: what mail apps on phones and desktops agree on.
    let html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>{subject}</title></head>\
         <body style=\"margin:0;padding:0;background:#f1f5f9\">\
         <table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" style=\"background:#f1f5f9\">\
         <tr><td align=\"center\" style=\"padding:24px 12px\">\
         <table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" \
         style=\"max-width:480px;background:#ffffff;border-radius:12px\">\
         <tr><td style=\"padding:28px 24px;font:16px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#0f172a\">\
         <h1 style=\"margin:0 0 12px;font-size:20px;line-height:1.3\">{subject}</h1>\
         <p style=\"margin:0 0 16px\">{what}</p>\
         <table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" style=\"margin:0 0 16px;font-size:15px\">{cells}</table>\
         {first}<p style=\"margin:0 0 20px\">{if_not}</p>\
         {button}{way_out}\
         <p style=\"margin:20px 0 0;font-size:13px;color:#475569\">{safety}</p>\
         </td></tr></table></td></tr></table></body></html>",
        subject = esc(&subject),
        what = esc(&what),
        if_not = esc(if_not),
        button = button.unwrap_or_default(),
        way_out = way_out.unwrap_or_default(),
        safety = esc(&safety),
    );
    Rendered {
        subject,
        text,
        html,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iams_core::TenantId;

    fn alert(kind: AlertKind) -> Alert {
        Alert {
            to: "bob@acme.example".into(),
            user: UserId::generate(),
            tenant: TenantId::generate(),
            username: "bob".into(),
            organisation: "Acme <b>".into(),
            kind,
            at: 1_800_000_000,
            ip: Some("203.0.113.7".into()),
            from_known_network: false,
            user_agent: Some("Mozilla/5.0 (iPhone; <script>) Version/17 Safari/604".into()),
            link: "https://id.example.com/security/alert?t=v1.abc".into(),
        }
    }

    fn all_kinds() -> Vec<AlertKind> {
        let evil = "\"><a href=//evil>x".to_string();
        vec![
            AlertKind::ConfirmBrowser {
                code: "xyz".into(),
                page: "https://admin.example.com/acme".into(),
            },
            AlertKind::NewSignIn,
            AlertKind::SignInCode {
                code: "01234567".into(),
            },
            AlertKind::Invitation {
                token: "v1.xyz".into(),
            },
            AlertKind::Joined,
            AlertKind::RecoveryCodeUsed { remaining: 9 },
            AlertKind::SecondFactorLockout,
            AlertKind::StoppedAfterPassword,
            AlertKind::ProofLockout,
            AlertKind::BreachedPassword,
            AlertKind::PasswordChanged,
            AlertKind::PasskeyAdded {
                name: evil.clone(),
                counts_from: None,
            },
            AlertKind::PasskeyAdded {
                name: evil.clone(),
                counts_from: Some(1_800_086_400),
            },
            AlertKind::PasskeyRemoved { name: evil.clone() },
            AlertKind::TotpEnabled { counts_from: None },
            AlertKind::TotpEnabled {
                counts_from: Some(1_800_086_400),
            },
            AlertKind::TotpDisabled,
            AlertKind::RecoveryCodesReplaced { counts_from: None },
            AlertKind::RecoveryCodesReplaced {
                counts_from: Some(1_800_086_400),
            },
            AlertKind::MfaReset,
            AlertKind::EmailChanged,
            AlertKind::AdminAction { what: evil.clone() },
            AlertKind::TokenElsewhere,
            AlertKind::CodeElsewhere {
                name: evil.clone(),
                stopped: true,
            },
            AlertKind::CodeElsewhere {
                name: evil.clone(),
                stopped: false,
            },
            AlertKind::MfaResetAsked,
            AlertKind::EmailChangeAsked { to: evil.clone() },
            AlertKind::ApprovalWanted {
                what: evil.clone(),
                by: evil,
                until: 1_800_086_400,
            },
            AlertKind::SwitchedOffSoon { at: 1_800_000_000 },
            AlertKind::SwitchedOff,
            AlertKind::TriedWhileOff,
        ]
    }

    #[test]
    fn every_alert_has_the_facts_and_no_link_that_it_doesnt_need() {
        for kind in all_kinds() {
            let a = alert(kind.clone());
            let m = render(&a, "https://id.example.com", &TimeZone::UTC);
            // An approval is the last thing to give by clicking on something, and
            // "click here to keep your account" is what every fake says.
            let links = usize::from(!matches!(
                kind,
                AlertKind::ApprovalWanted { .. }
                    | AlertKind::SwitchedOffSoon { .. }
                    | AlertKind::SwitchedOff
                    | AlertKind::TriedWhileOff
            ));
            assert!(m.subject.contains("Acme"), "{kind:?}");
            let is_to_confirm = matches!(kind, AlertKind::ConfirmBrowser { .. });
            for part in [&m.text, &m.html] {
                assert!(part.contains("15 January 2027 at 8:00 am UTC"), "{kind:?}");
                assert!(part.contains("bob"), "{kind:?}");
                let link = match kind {
                    AlertKind::Invitation { .. } => "https://id.example.com/invitation?t=v1.xyz",
                    _ => &a.link,
                };
                assert_eq!(part.matches(link).count(), links, "{kind:?}");
                assert_eq!(part.matches("t=v1.").count(), links, "{kind:?}");
                let to_confirm = "https://admin.example.com/acme#confirm=xyz";
                let n = part.matches(to_confirm).count();
                assert_eq!(n, usize::from(is_to_confirm), "{kind:?}");
            }
            // Names and headers are other people's input.
            let links = links + usize::from(is_to_confirm);
            assert_eq!(m.html.matches("<a ").count(), links, "{kind:?}");
            assert_eq!(m.html.matches("href=\"").count(), links, "{kind:?}");
            assert!(!m.html.contains("<b>") && !m.html.contains("<script"));
            assert!(!m.text.contains("Mozilla"), "never quote the header");
        }
        let m = render(&alert(AlertKind::NewSignIn), "i", &TimeZone::UTC);
        assert!(m.text.contains("Safari on an iPhone"));
        assert!(m.text.contains("203.0.113.7"));
        assert!(m.text.contains("This wasn't me:\nhttps://"));
        // The administrator's address is none of the user's business.
        let m = render(&alert(AlertKind::MfaReset), "i", &TimeZone::UTC);
        assert!(!m.text.contains("203.0.113.7"));
    }

    #[test]
    fn what_waits_says_until_when_and_warns_of_callers() {
        for kind in all_kinds() {
            let waits = matches!(
                kind,
                AlertKind::PasskeyAdded {
                    counts_from: Some(_),
                    ..
                } | AlertKind::TotpEnabled {
                    counts_from: Some(_)
                } | AlertKind::RecoveryCodesReplaced {
                    counts_from: Some(_)
                }
            );
            let m = render(&alert(kind.clone()), "i", &TimeZone::UTC);
            for part in [&m.text, &m.html] {
                let says = |s: &str| assert_eq!(part.contains(s), waits, "{s}: {kind:?}");
                says("Starts working");
                says("on the phone or in a chat");
                says("in a browser that is new to your account");
            }
            // The day after it was added.
            let when = "16 January 2027 at 8:00 am UTC";
            assert!(!waits || m.text.contains(when), "{}", m.text);
        }
    }

    #[test]
    fn an_invitation_says_what_to_do_and_nothing_about_who_sent_it() {
        let kind = AlertKind::Invitation {
            token: "v1.xyz".into(),
        };
        let m = render(
            &alert(kind.clone()),
            "https://id.example.com",
            &TimeZone::UTC,
        );
        assert_eq!(m.subject, "Your new Acme <b> account");
        assert!(
            m.text
                .contains("Choose my password:\nhttps://id.example.com/invitation?t=v1.xyz\n")
        );
        assert!(m.text.contains("72 hours") && m.text.contains("don't pass this message on"));
        assert!(!m.text.contains("7 days") && !m.text.contains("203.0.113.7"));
        assert!(!format!("{kind:?}").contains("xyz"));
        // Whoever was too late doesn't know the password that somebody has chosen.
        let m = render(&alert(AlertKind::Joined), "i", &TimeZone::UTC);
        assert!(
            m.text
                .contains("ask an administrator to disable the account")
        );
        assert!(!m.text.contains("change your password"));
    }

    #[test]
    fn a_code_is_only_in_the_message_itself() {
        let kind = AlertKind::SignInCode {
            code: "01234567".into(),
        };
        // Subjects are shown on locked phones.
        let m = render(&alert(kind.clone()), "i", &TimeZone::UTC);
        assert!(!m.subject.contains("0123"));
        assert!(m.text.contains("Code: 01234567\n") && m.html.contains(">01234567<"));
        assert!(m.text.contains("trying to break in"));
        // Nor in anything that is printed.
        assert!(!format!("{kind:?}").contains("0123"));
    }

    #[test]
    fn devices() {
        for (ua, name) in [
            (
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
                "Safari on an iPhone",
            ),
            (
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0 Mobile/15E148 Safari/604.1",
                "Chrome on an iPhone",
            ),
            (
                "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
                "Chrome on Android",
            ),
            (
                "Mozilla/5.0 (Linux; Android 14; SM-S921B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/26.0 Chrome/122.0.0.0 Mobile Safari/537.36",
                "Samsung Internet on Android",
            ),
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
                "Edge on Windows",
            ),
            (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:132.0) Gecko/20100101 Firefox/132.0",
                "Firefox on a Mac",
            ),
            ("curl/8.5.0", "Unknown"),
        ] {
            assert_eq!(device_name(Some(ua)), name);
        }
        assert_eq!(device_name(None), "Unknown");
    }

    #[test]
    fn a_line_break_cannot_add_a_header() {
        let mut a = alert(AlertKind::NewSignIn);
        a.organisation = "Acme\r\nBcc: evil@example.com".into();
        let m = render(&a, "i", &TimeZone::UTC);
        let message = Message::builder()
            .from("IAMS <iams@example.com>".parse().unwrap())
            .to("bob@acme.example".parse().unwrap())
            .subject(m.subject)
            .multipart(MultiPart::alternative_plain_html(m.text, m.html))
            .unwrap();
        let raw = String::from_utf8(message.formatted()).unwrap();
        let headers = raw.split("\r\n\r\n").next().unwrap();
        assert!(!headers.lines().any(|l| l.starts_with("Bcc")), "{headers}");
        assert_eq!(message.envelope().to().len(), 1);
    }
}
