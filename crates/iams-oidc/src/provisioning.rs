//! Accounts that another system looks after: it knows who works there, and says so
//! through SCIM. What it may do is for the authority to decide (see
//! [`crate::authority::sources`]). Here it is done.
//!
//! What counts most is that somebody who leaves is out at once. So a request that
//! says so does at least that, whatever else is wrong with it.

use iams_audit::{Event, Outcome};
use iams_core::model::{Provisioned, Role, User, UserStatus};
use iams_core::validate::{self, InvalidInput};
use iams_core::{StoreError, UserId, rbac};
use iams_crypto::Secret;

use crate::alert::{AlertKind, Visitor};
use crate::authority::{Proof, Refusal, Sender, Source};
use crate::defence::TOO_MANY_LEFT;
use crate::{Provider, ProviderError};

/// Somebody signs in at the same moment, or another instance is faster.
const TRIES: usize = 6;

/// A source that has shown its token.
#[derive(Debug, Clone)]
pub struct Provisioner {
    /// Which one.
    pub source: Source,
    token: Secret,
    visitor: Visitor,
}

/// What a source says about somebody. It leaves out what stays as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Says {
    /// Whether they are there.
    pub active: Option<bool>,
    /// What people read. `Some(None)` for nothing.
    pub display_name: Option<Option<String>>,
    /// Where they get mail.
    pub email: Option<String>,
    /// What the source calls them.
    pub external_id: Option<Option<String>>,
}

/// Why something that a source wants doesn't happen.
#[derive(Debug, thiserror::Error)]
pub enum Problem {
    /// It has no such account.
    #[error("there is no such account, or none of yours")]
    NoSuchUser,
    /// Somebody has the name already.
    #[error(
        "there is an account of this name already. If it is that of the same person, an \
         administrator of IAMS can hand it to you: PUT /admin/v1/users/{0}/provisioned-by"
    )]
    NameTaken(UserId),
    /// Something can't be as it should be.
    #[error(transparent)]
    Invalid(#[from] InvalidInput),
    /// Accounts of this source have addresses somewhere else.
    #[error(
        "accounts from here have their address at one of the email_domains in the configuration of \
         IAMS"
    )]
    AddressElsewhere,
    /// Somebody uses the account already.
    #[error(
        "somebody uses this account already, so only an administrator of IAMS changes its address, \
         unless change_addresses is on in the configuration. That of an administrator never \
         changes this way"
    )]
    AddressKept,
    /// Somebody else has switched it off.
    #[error(
        "it was not you who switched this account off: an administrator of IAMS did, or nobody has \
         used it for a long time. Only an administrator can enable it again"
    )]
    OffForAnotherReason,
    /// Not without somebody who knows what they are doing.
    #[error(
        "this is the account of an administrator of IAMS. Only another one can enable it again"
    )]
    Administrator,
    /// So many people don't leave at once.
    #[error(
        "too many accounts were switched off within an hour (most_disabled_per_hour in the \
         configuration of IAMS); go on in {0} s"
    )]
    TooMany(u64),
    /// Something else.
    #[error(transparent)]
    Provider(#[from] ProviderError),
}

impl From<StoreError> for Problem {
    fn from(e: StoreError) -> Self {
        Self::Provider(e.into())
    }
}

impl From<Refusal> for Problem {
    fn from(e: Refusal) -> Self {
        Self::Provider(e.into())
    }
}

impl Problem {
    /// Whether it may work with the account as it is now.
    fn is_too_late(&self) -> bool {
        matches!(
            self,
            Self::Provider(
                ProviderError::Store(StoreError::Conflict(_))
                    | ProviderError::Refused(Refusal::Expired)
            )
        )
    }
}

/// An account after a request of its source.
#[derive(Debug, Clone)]
pub struct Provided {
    /// As it is now, which may not be all that the source wanted.
    pub user: User,
    /// Its owner gets mail with a link, and chooses a password.
    pub invited: bool,
}

/// What a request comes to.
#[derive(Debug)]
struct Plan {
    after: User,
    /// This part doesn't work, but the rest is worth doing.
    but: Option<Problem>,
}

impl Provider {
    /// The source that has this token, if it is good at this address.
    pub async fn provisioner(
        &self,
        token: Secret,
        visitor: Visitor,
    ) -> Result<Option<Provisioner>, ProviderError> {
        let source = self
            .authority
            .source_of(token.to_string(), visitor.ip.clone())?;
        if source.is_none() {
            let sender = Sender {
                ip: visitor.ip.clone(),
                ..Sender::default()
            };
            self.is_decoy(&token, &sender).await?;
        }
        Ok(source.map(|source| Provisioner {
            source,
            token,
            visitor,
        }))
    }

    /// The account with this ID, if `by` looks after it, to look at.
    pub async fn provisioned(
        &self,
        by: &Provisioner,
        id: UserId,
    ) -> Result<Option<User>, ProviderError> {
        let user = self.in_the_store(by, id).await?;
        user.map(|u| self.as_it_is(u)).transpose()
    }

    /// The same, to change it.
    async fn in_the_store(
        &self,
        by: &Provisioner,
        id: UserId,
    ) -> Result<Option<User>, ProviderError> {
        let user = self.store.user(id).await?;
        Ok(user.filter(|u| by.source.looks_after(u) && !u.for_emergencies))
    }

    /// The account of this name, if `by` looks after it.
    pub async fn provisioned_as(
        &self,
        by: &Provisioner,
        username: &str,
    ) -> Result<Option<User>, ProviderError> {
        // Nobody has a name that isn't one.
        let Ok(username) = validate::username(username) else {
            return Ok(None);
        };
        let tenant = by.source.tenant;
        let user = self.store.user_by_username(tenant, &username).await?;
        let user = user.filter(|u| by.source.looks_after(u) && !u.for_emergencies);
        user.map(|u| self.as_it_is(u)).transpose()
    }

    /// Somebody is new. They choose a password themselves, by a link in a mail.
    pub async fn provide(
        &self,
        by: &Provisioner,
        username: &str,
        says: Says,
    ) -> Result<Provided, Problem> {
        let username = validate::username(username)?;
        let tenant = by.source.tenant;
        let there = self.store.user_by_username(tenant, &username).await?;
        if let Some(user) = there {
            return Err(Problem::NameTaken(user.id));
        }
        let mut user = User::new(tenant, username.clone(), self.now());
        let external_id = says.external_id.flatten();
        let external_id = external_id.map(|id| validate::display_text("externalId", &id));
        let mut theirs = Provisioned::by(&by.source.name, external_id.transpose()?);
        if says.active == Some(false) {
            // They haven't begun yet.
            user.status = UserStatus::Disabled;
            (theirs.has_left, theirs.switched_off) = (true, true);
        }
        user.provisioned = Some(theirs);
        user.display_name = says.display_name.flatten();
        user.display_name = user
            .display_name
            .map(|name| validate::display_text("displayName", &name))
            .transpose()?;
        if let Some(email) = &says.email {
            user.email = Some(by.address(email)?);
        }
        let user = *self
            .authority
            .change_user(None, Box::new(user), by.proof(Vec::new()))?;
        match self.create_signed_user(&user).await {
            // Twice at the same moment.
            Err(ProviderError::Store(StoreError::Conflict(_))) => {
                let there = self.store.user_by_username(tenant, &username).await?;
                return Err(there.map_or(Problem::NoSuchUser, |u| Problem::NameTaken(u.id)));
            }
            done => done?,
        }
        self.record(by.event("provisioning.user_created", &user))?;
        let invited = self.invite(&user, None, &by.visitor).await?;
        Ok(Provided { user, invited })
    }

    /// The source says something new about somebody.
    pub async fn change_provided(
        &self,
        by: &Provisioner,
        id: UserId,
        says: &Says,
    ) -> Result<Provided, Problem> {
        self.change_until_done(by, id, |p, user, roles| p.plan(by, user, says, roles))
            .await
    }

    /// The source has deleted somebody. Nobody can use the account any more. It is
    /// still there, or the next one of that name would be the same person to an
    /// application.
    pub async fn withdraw(&self, by: &Provisioner, id: UserId) -> Result<(), Problem> {
        let done = self.change_until_done(by, id, |p, user, _| {
            let mut after = user.clone();
            p.switch_off(&mut after);
            after.provisioned.as_mut().expect("it is theirs").removed = true;
            Ok(Plan { after, but: None })
        });
        done.await.map(drop)
    }

    async fn change_until_done(
        &self,
        by: &Provisioner,
        id: UserId,
        plan: impl Fn(&Self, &User, &[Role]) -> Result<Plan, Problem>,
    ) -> Result<Provided, Problem> {
        let mut may_switch_off = false;
        let mut tries = 0;
        loop {
            let user = self
                .in_the_store(by, id)
                .await?
                .ok_or(Problem::NoSuchUser)?;
            let roles = self.store.list_roles(user.tenant_id).await?;
            let Plan { after, but } = plan(self, &user, &roles)?;
            let done = self
                .change_once(by, &user, after, roles, &mut may_switch_off)
                .await;
            match done {
                Ok(done) => return but.map_or(Ok(done), Err),
                Err(e) if e.is_too_late() && tries < TRIES => {
                    tries += 1;
                    // The authority may know of a newer version than the store.
                    self.catch_up().await?;
                }
                Err(e) => return Err(e),
            }
        }
    }

    async fn change_once(
        &self,
        by: &Provisioner,
        before: &User,
        after: User,
        roles: Vec<Role>,
        may_switch_off: &mut bool,
    ) -> Result<Provided, Problem> {
        let was = |after: &User| {
            let u = before;
            u.display_name == after.display_name
                && (&u.email, u.status) == (&after.email, after.status)
                && u.provisioned == after.provisioned
        };
        if was(&after) {
            let (user, invited) = (before.clone(), false);
            return Ok(Provided { user, invited });
        }
        let switches_off = before.is_active() && !after.is_active();
        if switches_off && !*may_switch_off {
            self.count_one_off(by).await?;
            *may_switch_off = true;
        }
        let theirs = roles.into_iter().filter(|r| before.roles.contains(&r.id));
        let proof = by.proof(theirs.collect());
        let user = self.save_user(before, after, proof).await?;
        if switches_off {
            self.store.revoke_user_tokens(user.id).await?;
        }
        let has = |u: &User, f: fn(&Provisioned) -> bool| u.provisioned.as_ref().is_some_and(f);
        let what = if has(&user, |p| p.removed) {
            "provisioning.user_removed"
        } else if user.has_left() && !before.has_left() {
            "provisioning.user_disabled"
        } else if before.has_left() && !user.has_left() {
            "provisioning.user_enabled"
        } else {
            "provisioning.user_changed"
        };
        self.record(by.event(what, &user).detail("active", user.is_active()))?;
        if user.email != before.email && !before.has_no_owner_yet() {
            // To the old address: whoever reads that should know.
            self.alert(before, AlertKind::EmailChanged, &by.visitor)
                .await;
        }
        let is_waiting_again =
            user.is_waiting_for_owner() && (!before.is_active() || user.email != before.email);
        let invited = is_waiting_again && self.invite(&user, None, &by.visitor).await?;
        Ok(Provided { user, invited })
    }

    /// One more within the hour, or whoever has the token locks out everybody.
    async fn count_one_off(&self, by: &Provisioner) -> Result<(), Problem> {
        let Source {
            name,
            most_disabled,
            ..
        } = &by.source;
        let budget = format!("switched off by {name}");
        let wait = self
            .store
            .spend(&budget, *most_disabled, 3600, self.now())
            .await?;
        let Some(wait) = wait else {
            return Ok(());
        };
        self.record(
            Event::new("system", TOO_MANY_LEFT, Outcome::Denied)
                .tenant(by.source.tenant)
                .target(name)
                .ip(by.visitor.ip.clone())
                .detail("most", most_disabled),
        )?;
        Err(Problem::TooMany(wait))
    }

    /// What the account should be like, going by what its source `says`.
    fn plan(
        &self,
        by: &Provisioner,
        user: &User,
        says: &Says,
        roles: &[Role],
    ) -> Result<Plan, Problem> {
        let now = self.now();
        let is_admin = user.roles_at(now).any(|id| {
            let role = roles.iter().find(|r| r.id == *id);
            role.is_none_or(rbac::is_for_admins)
        });
        let mut after = user.clone();
        let told = Self::tell(by, says, &mut after, is_admin, now);
        if says.active == Some(false) {
            if told.is_err() {
                after = user.clone();
            }
            self.switch_off(&mut after);
            return Ok(Plan { after, but: None });
        }
        told?;
        let mut but = None;
        if says.active == Some(true) && user.has_left() {
            let theirs = after.provisioned.as_mut().expect("it is theirs");
            let did = std::mem::take(&mut theirs.switched_off);
            theirs.has_left = false;
            if did && !is_admin {
                after.enable(now);
            } else if did {
                but = Some(Problem::Administrator);
            } else {
                but = Some(Problem::OffForAnotherReason);
            }
        }
        Ok(Plan { after, but })
    }

    /// Everything but whether they are there.
    fn tell(
        by: &Provisioner,
        says: &Says,
        after: &mut User,
        is_admin: bool,
        now: u64,
    ) -> Result<(), Problem> {
        if let Some(name) = &says.display_name {
            let name = name.as_deref();
            let name = name.map(|name| validate::display_text("displayName", name));
            after.display_name = name.transpose()?;
        }
        if let (Some(id), Some(theirs)) = (&says.external_id, &mut after.provisioned) {
            let id = id.as_deref();
            let id = id.map(|id| validate::display_text("externalId", id));
            theirs.external_id = id.transpose()?;
        }
        let old = after.email.as_deref().unwrap_or_default();
        let new = says.email.as_deref();
        if let Some(new) = new.filter(|new| !new.trim().eq_ignore_ascii_case(old)) {
            let new = by.address(new)?;
            let is_free = after.has_no_owner_yet() || by.source.changes_addresses;
            if is_admin || !is_free {
                return Err(Problem::AddressKept);
            }
            after.email = Some(new);
            // Links that went to the other one are no good any more.
            after.alert_links_after = now;
        }
        Ok(())
    }

    fn switch_off(&self, after: &mut User) {
        let is_on = after.is_active();
        if is_on {
            after.status = UserStatus::Disabled;
            after.revoke_access_tokens(self.now());
        }
        let theirs = after.provisioned.as_mut().expect("it is theirs");
        theirs.has_left = true;
        theirs.switched_off |= is_on;
    }
}

impl Provisioner {
    fn proof(&self, roles: Vec<Role>) -> Proof {
        Proof::Provisioning {
            token: self.token.to_string(),
            from: self.visitor.ip.clone(),
            roles,
        }
    }

    fn address(&self, email: &str) -> Result<String, Problem> {
        let email = validate::email(email)?;
        match self.source.may_use(&email) {
            true => Ok(email),
            false => Err(Problem::AddressElsewhere),
        }
    }

    fn event(&self, action: &str, user: &User) -> Event {
        Event::new(&self.source.name, action, Outcome::Success)
            .tenant(user.tenant_id)
            .target(user.id)
            .ip(self.visitor.ip.clone())
            .detail("username", &user.username)
    }
}
