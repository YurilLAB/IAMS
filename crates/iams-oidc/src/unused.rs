//! Switches off accounts that nobody uses.
//!
//! The authority says which ones, and doesn't let anybody in to them from that
//! moment on (see [`authority`](crate::authority)). What is left to do here is
//! to write it down where administrators can see it, and to tell people: a week
//! before, while they can still prevent it by signing in, and when it has
//! happened.

use iams_audit::{Event, Outcome};
use iams_core::model::{LastUse, User, UserStatus};
use iams_core::{StoreError, UserId};

use crate::alert::{AlertKind, Visitor};
use crate::authority::Proof;
use crate::login::FLOW_RETRIES;
use crate::{Provider, ProviderError};

/// How long before an account is switched off its owner is told.
pub const WARNING_SECS: u64 = 7 * 24 * 60 * 60;
/// Accounts looked at together.
const AT_ONCE: usize = 50;
/// The clock may be set between question and answer.
const LEEWAY: u64 = 60;
/// Whoever has the password of an account that is off may try again and again.
const TELL_AGAIN_SECS: u64 = 24 * 60 * 60;

/// What [`Provider::switch_off_unused`] has done.
#[derive(Debug, Default)]
pub struct Unused {
    /// Accounts that are off now.
    pub switched_off: Vec<User>,
    /// Those that will be soon, and when.
    pub warned: Vec<(User, u64)>,
}

impl Provider {
    /// Write down that an account is in use. The sign-in doesn't depend on it:
    /// if it doesn't work this time, it will tomorrow.
    pub(crate) async fn note_use(&self, user: UserId, last_use: Option<LastUse>) {
        let Some(last_use) = last_use else {
            return;
        };
        for _ in 0..FLOW_RETRIES {
            let saved = match self.store.user(user).await {
                Ok(Some(mut user)) => {
                    user.last_use = Some(last_use.clone());
                    self.store.update_user(user).await
                }
                Ok(None) => return,
                Err(e) => Err(e),
            };
            match saved {
                Ok(()) => return,
                Err(StoreError::Conflict(_)) => {}
                Err(e) => {
                    tracing::warn!(error = %e, "cannot write down that an account is in use");
                    return;
                }
            }
        }
    }

    /// Somebody has the password of an account that is off because nobody uses
    /// it. The page tells them nothing. If it is the owner, they have to know
    /// what to do, and if it isn't, they have to know as well.
    pub(crate) async fn tell_that_it_is_off(&self, user: &User, visitor: &Visitor) {
        let now = self.now();
        let once = format!("password of an account that is off: {}", user.id);
        if self.alerts.is_some() && self.seen.first_time(&once, now + TELL_AGAIN_SECS, now) {
            self.alert(user, AlertKind::TriedWhileOff, visitor).await;
        }
    }

    /// Switch off the accounts that nobody has used for too long, and warn the
    /// owners of those that are next. To be called now and then.
    pub async fn switch_off_unused(&self) -> Result<Unused, ProviderError> {
        let mut done = Unused::default();
        let (now, unused_after) = (self.now(), self.config.unused_after);
        // Used before this, and it is time for a warning at least.
        let limit = (now + WARNING_SECS + 1).saturating_sub(unused_after);
        if unused_after == 0 || self.authority.counted_since()? >= limit {
            return Ok(done);
        }
        let mut after = None;
        loop {
            let users = self.store.idle_users(limit, after, AT_ONCE).await?;
            let Some(last) = users.last() else {
                return Ok(done);
            };
            after = Some(last.id);
            for user in users {
                match self.look_at_idle(user, now, &mut done).await {
                    // It is being used, or another instance was faster.
                    Err(ProviderError::Store(StoreError::Conflict(_) | StoreError::NotFound)) => {}
                    other => other?,
                }
            }
        }
    }

    async fn look_at_idle(
        &self,
        user: User,
        now: u64,
        done: &mut Unused,
    ) -> Result<(), ProviderError> {
        let Some(at) = self.authority.switched_off_at(Box::new(user.clone()))? else {
            return Ok(());
        };
        let nobody = Visitor::default();
        if at + LEEWAY <= now {
            let mut off = user.clone();
            off.status = UserStatus::Unused;
            off.revoke_access_tokens(now);
            let off = self.save_user(&user, off, Proof::Nothing).await?;
            let revoked = self.store.revoke_user_tokens(off.id).await?;
            self.record(
                Event::new("system", "account.unused", Outcome::Success)
                    .tenant(off.tenant_id)
                    .target(off.id)
                    .detail("username", &off.username)
                    .detail("revoked_refresh_tokens", revoked),
            )?;
            self.alert(&off, AlertKind::SwitchedOff, &nobody).await;
            done.switched_off.push(off);
        } else if at <= now + WARNING_SECS && user.warned_of != at {
            let mut warned = user.clone();
            warned.warned_of = at;
            self.store.update_user(warned.clone()).await?;
            let kind = AlertKind::SwitchedOffSoon { at };
            self.alert(&warned, kind, &nobody).await;
            done.warned.push((warned, at));
        }
        Ok(())
    }
}
