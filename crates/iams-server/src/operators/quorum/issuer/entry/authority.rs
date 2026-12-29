//! Two independent streams. One accepts only the login questions below.
//! The other can append a small set of observations from the HTTP side.
use super::*;
use crate::operators::quorum::wire::Frame;
use iams_audit::{AuditError, AuditLog, Event, Outcome, Record, Recorder};
use iams_oidc::authority::{Ask, Authority, LocalAuthority, Refusal, Reply, Which};
use parking_lot::Mutex;
use serde::de::DeserializeOwned;
use std::time::Duration;

/// Others may be asking at the same moment. With the time for an answer, this is less than a
/// request may take.
const TURN: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 10 });

pub(super) struct Channel {
    line: Mutex<Option<Wire>>,
    /// To be told when the line is of no use any more. Whoever went on without it would use up
    /// codes and refresh tokens for nothing.
    lost: Box<dyn Fn() + Send + Sync>,
}

impl std::fmt::Debug for Channel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Channel").finish_non_exhaustive()
    }
}

impl Channel {
    pub(super) fn new(
        socket: UnixStream,
        lost: impl Fn() + Send + Sync + 'static,
    ) -> io::Result<Self> {
        Ok(Self {
            line: Mutex::new(Some(Wire::new(socket)?)),
            lost: Box::new(lost),
        })
    }

    fn exchange<T: Serialize + DeserializeOwned>(
        &self,
        question: &impl Serialize,
        limit: usize,
    ) -> io::Result<T> {
        // Anybody can type something that is too long. That costs them their own request, and
        // nobody else the line.
        let question = Frame::new(question, limit)?;
        // At most one in flight per socket. A timed-out answer can never
        // be mistaken for the next reply, even if the first task exits.
        let mut slot = self
            .line
            .try_lock_for(TURN)
            .ok_or(io::ErrorKind::WouldBlock)?;
        let mut line = slot.take().ok_or_else(invalid)?;
        line.execution();
        let result = line
            .pass_on(&question)
            .and_then(|()| line.receive(MAX))
            .inspect_err(|_| (self.lost)())?;
        *slot = Some(line);
        Ok(result)
    }
}

impl Authority for Channel {
    fn ask(&self, question: Ask) -> Result<Reply, Refusal> {
        self.exchange(&question, MAX)
            .map_err(|_| Refusal::Failed("issuer verifier unavailable".into()))?
    }
}

fn report(action: &str) -> bool {
    matches!(
        action,
        "auth.password"
            | "auth.mfa"
            | "auth.lockout"
            | "auth.held_back"
            | "oauth.client_auth"
            | "oauth.code_replay"
            | "oauth.refresh_reuse"
            | "oauth.refresh_wrong_client"
    )
}

impl Recorder for Channel {
    fn record(&self, event: Event) -> Result<Record, AuditError> {
        // No request body, usernames, credentials or arbitrary details.
        let action = if report(&event.action) {
            event.action.as_str()
        } else {
            "other"
        };
        Ok(self.exchange(&(action, event.outcome), 128)?)
    }
}

fn allowed(view: &Issuance, q: &Ask) -> bool {
    match q {
        Ask::Request {
            client,
            redirect_uri,
            scopes: requested,
            code_challenge,
            flow,
            ..
        } => {
            view.client(client)
                && view
                    .policy
                    .request(redirect_uri, requested, code_challenge, flow)
        }
        // Whether somebody has asked for the application that is a decoy. That is for every
        // name that doesn't exist.
        Ask::DecoyClient {} => true,
        Ask::Challenge { .. } | Ask::TypingKey { .. } | Ask::Stranger { .. } => true,
        Ask::Password {
            user,
            which: Which::Current,
            ..
        } => user.as_ref().is_none_or(|u| view.account(u)),
        Ask::Totp {
            user,
            ticket: Some(_),
            ..
        }
        | Ask::Saved { user }
        | Ask::Finish {
            user,
            session: None,
            managed: false,
            ..
        } => view.account(user),
        Ask::ClientSecret { client, .. } => view.client(client),
        Ask::Decoy { secret, .. } => matches!(
            iams_crypto::issued::carried(secret),
            Some((
                iams_crypto::issued::Kind::RefreshToken | iams_crypto::issued::Kind::ClientSecret,
                _
            ))
        ),
        Ask::Redeem {
            user,
            client,
            sender,
            redirect_uri,
            ..
        } => {
            view.account(user)
                && view.client(client)
                && sha256(redirect_uri.as_bytes()) == view.policy.redirect
                && sender.possession.is_some()
        }
        Ask::Refresh {
            user,
            client,
            sender,
            scopes: requested,
            ..
        } => {
            view.account(user)
                && view.client(client)
                && (requested.is_empty() || Policy::scopes(requested))
                && sender.possession.is_some()
        }
        _ => false,
    }
}

pub(super) fn answer(
    mut line: Wire,
    plan: &Plan,
    view: &Issuance,
    verifier: &LocalAuthority,
    can_go_on: impl Fn() -> bool,
) -> io::Result<()> {
    while let Some(question) = line.accept::<Ask>(MAX)? {
        if !plan.live() {
            return Err(invalid());
        }
        if !allowed(view, &question) {
            verifier.alarm("an unsupported issuer question");
            line.send(
                &Err::<Reply, _>(Refusal::Forbidden("unsupported issuer question".into())),
                MAX,
            )?;
            continue;
        }
        line.execution();
        let reply = verifier.ask(question);
        if !plan.live() {
            return Err(invalid());
        }
        line.send(&reply, MAX)?;
        // Without the orderer or the voters, all that is left is to refuse, and every refusal
        // uses up a code or a refresh token.
        if !can_go_on() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
    }
    Ok(())
}

pub(super) fn record(mut line: Wire, plan: &Plan, log: &AuditLog) -> io::Result<()> {
    while let Some((action, outcome)) = line.accept::<(String, Outcome)>(128)? {
        if !plan.live() || !(report(&action) || action == "other") {
            return Err(invalid());
        }
        // Distinguish an HTTP report from an authority result. In
        // particular it can neither impersonate a signed record nor
        // announce a successful login, token, grant or emergency hold.
        let event =
            Event::new("issuer-http", format!("http.{action}"), outcome).tenant(plan.policy.tenant);
        let record = log
            .record(SystemClock.now(), event)
            .map_err(|_| invalid())?;
        line.send(&record, 2048)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
