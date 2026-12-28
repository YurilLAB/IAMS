//! Invitations: how somebody gets the first password for a new account.
//!
//! An administrator who chooses it has to tell them, and that is where it gets into
//! other hands: a chat, a note, or somebody on the phone who says that they are
//! new. So nobody but the owner ever knows it. They get a link to the address that
//! the administrator has entered, and choose one themselves.
//!
//! The link is good for [`INVITATION_TTL_SECS`], for this address, and for the first
//! password only: once there is one, or any other way to sign in, it does nothing.
//! An old link is good for another one, which goes to the same address. The
//! authority makes the link, and only the process that sends the mail gets to see it.

use iams_audit::{Event, Outcome};
use iams_core::model::User;
use iams_core::policy::PasswordProblem;
use iams_core::{StoreError, UserId};

use crate::alert::{AlertKind, Visitor};
use crate::authority::{Invited, Proof, Refusal, Typed, UNREADABLE};
use crate::{Provider, ProviderError};

/// How long the link in an invitation works.
pub const INVITATION_TTL_SECS: u64 = 72 * 60 * 60;

/// An account that is waiting for its owner, who has just opened the link.
#[derive(Debug, Clone)]
pub struct Invitation {
    /// Whose it is.
    pub user: User,
    /// The link is too old. They can have another one.
    pub is_over: bool,
}

/// What became of a first password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Accepted {
    /// It works from now on.
    Done,
    /// It won't do.
    Refused(PasswordProblem),
    /// The page was open for too long.
    Unreadable,
    /// The link is old, or somebody has used it.
    Expired,
}

/// Somebody else has used it meanwhile, or the address is another one now.
fn is_too_late(e: &ProviderError) -> bool {
    matches!(
        e,
        ProviderError::Refused(Refusal::Expired) | ProviderError::Store(StoreError::Conflict(_))
    )
}

impl Provider {
    /// Send the owner of a new account a link by which they can choose a password.
    /// Returns whether it is on its way.
    pub async fn invite(
        &self,
        user: &User,
        by: Option<UserId>,
        visitor: &Visitor,
    ) -> Result<bool, ProviderError> {
        if self.alerts.is_none() || user.email.is_none() || !user.is_waiting_for_owner() {
            return Ok(false);
        }
        let token = match self.authority.invitation(Box::new(user.clone())) {
            Ok(token) => token.into(),
            // They have come meanwhile.
            Err(Refusal::Expired) => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        let kind = AlertKind::Invitation { token };
        let is_on_its_way = self.try_alert(user, kind, visitor).await;
        let by = by.map_or_else(|| user.id.to_string(), |id| id.to_string());
        let outcome = match is_on_its_way {
            true => Outcome::Success,
            false => Outcome::Failure,
        };
        let event = Event::new(by, "account.invited", outcome)
            .tenant(user.tenant_id)
            .target(user.id)
            .ip(visitor.ip.clone());
        self.record(event)?;
        Ok(is_on_its_way)
    }

    /// What somebody can do who has this link. Nothing if it isn't one, or if the
    /// account isn't waiting for anybody.
    pub async fn open_invitation(&self, token: &str) -> Result<Option<Invitation>, ProviderError> {
        let Invited { user, at, is_over } = match self.authority.open_invitation(token.into()) {
            Ok(invited) => invited,
            Err(Refusal::Wrong(_) | Refusal::Expired) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let user = self.store.user(user).await?;
        let user = user.filter(User::is_waiting_for_owner);
        Ok(user.map(|user| Invitation {
            is_over: is_over || at < user.alert_links_after,
            user,
        }))
    }

    /// Send another link to whoever has an old one: to the address that the account
    /// has now.
    pub async fn invite_again(
        &self,
        token: &str,
        visitor: &Visitor,
    ) -> Result<bool, ProviderError> {
        match self.open_invitation(token).await? {
            Some(invitation) => self.invite(&invitation.user, None, visitor).await,
            None => Ok(false),
        }
    }

    /// Somebody with the link `token` has chosen a password.
    pub async fn accept_invitation(
        &self,
        token: &str,
        typed: Typed,
        visitor: &Visitor,
    ) -> Result<Accepted, ProviderError> {
        let Some(Invitation {
            user,
            is_over: false,
        }) = self.open_invitation(token).await?
        else {
            return Ok(Accepted::Expired);
        };
        let sent = typed.sent();
        let event = |outcome| {
            Event::new(user.id.to_string(), "account.accepted", outcome)
                .tenant(user.tenant_id)
                .ip(visitor.ip.clone())
                .detail("sent", sent)
        };
        let checked = match self.check_first_password(&user, token, typed).await {
            Ok(checked) => checked,
            Err(e) if is_too_late(&e) => return Ok(Accepted::Expired),
            Err(e) => return Err(e),
        };
        let hash = match checked {
            Ok(Ok(hash)) => hash,
            Ok(Err(problem)) => return Ok(Accepted::Refused(problem)),
            Err(why) if why == UNREADABLE => return Ok(Accepted::Unreadable),
            Err(_) => return Ok(Accepted::Expired),
        };
        let mut after = user.clone();
        after.password_hash = Some(hash);
        after.updated_at = self.now();
        let proof = Proof::Invitation {
            token: token.to_string(),
        };
        let user = match self.save_user(&user, after, proof).await {
            Ok(user) => user,
            // Somebody was faster.
            Err(e) if is_too_late(&e) => {
                self.record(event(Outcome::Failure).detail("reason", "too_late"))?;
                return Ok(Accepted::Expired);
            }
            Err(e) => return Err(e),
        };
        self.record(event(Outcome::Success))?;
        self.alert(&user, AlertKind::Joined, visitor).await;
        Ok(Accepted::Done)
    }
}
