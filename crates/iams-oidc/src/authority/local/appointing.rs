//! What takes the approval of operators, see [`appointed`](crate::authority::appointed).

use super::*;
use crate::authority::appointed::{Appointers, Appointing, Appointment, Matter, to_keep};
use crate::defence::ADMINISTRATOR_APPROVED;

/// The operators' approval, for the log.
pub(super) struct Approved {
    by: String,
    request: String,
    signatures: String,
}

impl Approved {
    fn new(by: &[String], request: &str, signatures: &[String]) -> Self {
        Self {
            by: by.join(" "),
            request: request.into(),
            signatures: signatures.join(" "),
        }
    }

    /// That they have approved something about `user`, whoever has handed that in. With this,
    /// anybody can check it who has their public keys.
    fn event(&self, actor: &str, user: &User) -> Event {
        Event::new(actor, ADMINISTRATOR_APPROVED, Outcome::Success)
            .tenant(user.tenant_id)
            .target(user.id)
            .detail("username", &user.username)
            .detail("operators", &self.by)
            .detail("request_text", &self.request)
            .detail("signatures", &self.signatures)
    }
}

/// For the list of what the configuration file has created.
const ID: &str = "ID";

impl LocalAuthority {
    /// Roles for administrators only count if these have approved them.
    #[must_use]
    pub fn with_appointers(self, appointers: Option<Appointers>) -> Self {
        Self { appointers, ..self }
    }

    /// Whose approval it takes to be an administrator, if it takes anybody's.
    pub fn appointers(&self) -> Option<&Appointers> {
        self.appointers.as_ref()
    }

    pub(in crate::authority) fn name_organisation(
        &self,
        tenant: TenantId,
        organisation: String,
        again: bool,
    ) -> Result<(), Refusal> {
        self.is_starting()?;
        if self.appointers.is_some() {
            self.is_the_same(ID, &organisation, tenant, again)?;
        }
        self.organisations.lock().insert(tenant, organisation);
        Ok(())
    }

    /// Nobody signs the names of organisations. Whoever can write to the store could have two
    /// of them change places. `what` goes by the name of this one.
    pub(super) fn is_the_same(
        &self,
        what: &str,
        organisation: &str,
        tenant: TenantId,
        again: bool,
    ) -> Result<(), Refusal> {
        let (id, what) = (tenant.to_string(), format!("{what} of {organisation}"));
        let mut configured = self.configured.lock();
        if !again && configured.last_of(&what).is_some_and(|before| before != id) {
            return Err(Refusal::Failed(format!(
                "{organisation} is another organisation in the store than at the last start; if \
                 that is right, run `iams sign-records --accept`"
            )));
        }
        let noted = configured.note(&what, &id);
        noted.map_err(|e| Refusal::Failed(e.to_string()))
    }

    /// Fails if the organisation of this name was another one at the last start. For commands.
    pub fn is_organisation(&self, name: &str, tenant: TenantId) -> Result<(), Refusal> {
        self.is_the_same(ID, name, tenant, false)
    }

    /// The names of those `approvers` who have approved that `user` has `role`.
    pub fn who_approved(&self, user: &User, role: &Role, approvers: &Appointers) -> Vec<String> {
        let since = self.memory.lock().newest.role_taken_at(user.id, role.id);
        approvers.who_approved(user, role, since)
    }

    /// What people call it.
    fn organisation(&self, tenant: TenantId) -> String {
        let known = self.organisations.lock();
        let known = known.get(&tenant).cloned();
        known.unwrap_or_else(|| format!("(unknown, {tenant})"))
    }

    /// `user` as they can use their account: without the roles for administrators that the
    /// operators haven't approved. Nobody has signed this one.
    pub(super) fn with_what_counts(&self, mut user: User, roles: &[Role]) -> User {
        for role in self.not_approved(&user, roles) {
            user.take_role(role);
        }
        user
    }

    /// The roles for administrators that `user` has, going by `roles`, without the approval
    /// that it takes.
    pub fn not_approved(&self, user: &User, roles: &[Role]) -> Vec<RoleId> {
        let Some(appointers) = &self.appointers else {
            return Vec::new();
        };
        let memory = self.memory.lock();
        let since = |role| memory.newest.role_taken_at(user.id, role);
        let missing = appointers.not_approved(user, roles, since);
        missing.map(|role| role.id).collect()
    }

    /// Whether an administrator can't do this to `user` without the operators: make an
    /// administrator of them, or open the account of one.
    pub(super) fn takes_operators(
        &self,
        user: &User,
        changes: &BTreeSet<Change>,
        caller: &Caller,
    ) -> Result<bool, Refusal> {
        if self.appointers.is_none() {
            return Ok(false);
        }
        let mut opens = false;
        for change in changes {
            match change {
                Change::RoleGiven(id) | Change::RoleLent(id, _) => {
                    let known = caller.roles.iter().find(|r| r.id == *id);
                    let role = known.ok_or_else(|| Refusal::forbidden("hide a role"))?;
                    if rbac::is_for_admins(role) {
                        return Ok(true);
                    }
                }
                change => opens |= change.opens_a_door(),
            }
        }
        let (key, now) = (self.records_key(), self.now());
        Ok(opens && sources::may_be_admin(key, user, &caller.roles, now))
    }

    /// What operators get to see of a change that takes them. `after` is `user` with it.
    pub(super) fn ask_operators(
        &self,
        user: &User,
        after: &User,
        change: &Opening,
        caller: &Caller,
    ) -> Result<String, Refusal> {
        let organisation = self.organisation(user.tenant_id);
        let matter = match change {
            Opening::Role { role, .. } => {
                if user.has_no_owner_yet() {
                    // Whoever gets to the invitation first would be the administrator.
                    return Err(Refusal::Outdated);
                }
                let known = caller.roles.iter().find(|r| r.id == *role);
                let role = known.ok_or_else(|| Refusal::forbidden("hide a role"))?;
                Matter::Administrators(vec![Appointment::of(after, role, &organisation)])
            }
            change => Matter::Account {
                organisation,
                user: user.id,
                username: user.username.clone(),
                change: change.clone(),
            },
        };
        let asked_by = Some(caller.user.username.clone());
        let issuer = &self.rules.read().issuer;
        Ok(Appointing::new(issuer, self.now(), asked_by, matter).text())
    }

    /// Whether enough operators have approved `request`, or whether another administrator
    /// can: `needs` says if it takes the operators, and `is_own` if it is the same one.
    pub(super) fn is_approved(
        &self,
        request: &Asked,
        signatures: &[String],
        needs: bool,
        is_own: bool,
    ) -> Result<(), Refusal> {
        match (&request.for_operators, &self.appointers) {
            (Some(text), Some(appointers)) => {
                let approved = appointers.have_approved(text, signatures);
                let without = |why| Refusal::forbidden(format!("do without the operators: {why}"));
                approved.map(drop).map_err(without)
            }
            (None, _) if !needs && is_own => Err(Refusal::forbidden("have only one administrator")),
            (None, _) if !needs => Ok(()),
            // It was asked for by other rules.
            _ => Err(Refusal::Outdated),
        }
    }

    /// What the operators have signed for this change, if it has taken them. To be asked after
    /// [`Self::is_approved`].
    pub(super) fn approval_of(&self, proof: &Proof) -> Option<(Approved, Appointing)> {
        let Proof::Approval {
            request,
            signatures,
            ..
        } = proof
        else {
            return None;
        };
        let text = self.open::<Asked>(APPROVAL, request)?.for_operators?;
        let by = self.appointers.as_ref()?.have_approved(&text, signatures);
        let approved = Approved::new(&by.ok()?, &text, signatures);
        Some((approved, Appointing::read(&text)?))
    }

    /// Put it on record, before anything comes of it.
    pub(super) fn record_approval(
        &self,
        approved: &Approved,
        actor: &str,
        user: &User,
    ) -> Result<(), Refusal> {
        self.record(approved.event(actor, user))
    }

    /// What `after` keeps of what operators have approved. That isn't for the server to say.
    pub(super) fn appointments(
        before: &User,
        after: &User,
        approval: Option<&(Approved, Appointing)>,
    ) -> BTreeMap<RoleId, String> {
        let mut kept = before.appointments.clone();
        kept.retain(|id, _| after.roles.contains(id));
        if let Some((approved, asked)) = approval {
            let signatures: Vec<_> = approved.signatures.split(' ').map(String::from).collect();
            let of_this = asked.appointments().iter().filter(|a| a.user == after.id);
            let kept_text = to_keep(&approved.request, &signatures);
            kept.extend(of_this.map(|a| (a.role, kept_text.clone())));
        }
        kept
    }

    /// Whether [`Self::appoint`] would do this. Nothing is signed or on record yet: whoever
    /// appoints several people at once has to know about all of them first.
    pub fn can_appoint(
        &self,
        user: &User,
        role: &Role,
        by: (&str, &[String]),
        approvers: &Appointers,
    ) -> Result<(), Refusal> {
        self.appointed(user, role, by, approvers).map(drop)
    }

    /// `user` with what operators have signed, not signed by anybody yet, and who they are.
    fn appointed(
        &self,
        user: &User,
        role: &Role,
        (request, signatures): (&str, &[String]),
        approvers: &Appointers,
    ) -> Result<(User, Vec<String>), Refusal> {
        self.is_starting()?;
        self.genuine_user(user)?;
        self.genuine_role(role)?;
        let by = approvers.have_approved(request, signatures);
        let by = by.map_err(Refusal::Failed)?;
        let mut after = user.clone();
        after
            .appointments
            .insert(role.id, to_keep(request, signatures));
        let since = self.memory.lock().newest.role_taken_at(user.id, role.id);
        if !user.roles.contains(&role.id) || !approvers.have_appointed(&after, role, since) {
            return Err(Refusal::Failed(format!(
                "that isn't what the operators have approved for {}",
                user.username
            )));
        }
        Ok((after, by))
    }

    /// `user` with what operators have signed, for `iams administrators`: those `approvers`
    /// whom the audit log names, whether or not it takes them already. Only before anybody can
    /// reach the server.
    pub fn appoint(
        &self,
        user: &User,
        role: &Role,
        (request, signatures): (&str, &[String]),
        approvers: &Appointers,
    ) -> Result<User, Refusal> {
        let (mut after, by) = self.appointed(user, role, (request, signatures), approvers)?;
        let approved = Approved::new(&by, request, signatures);
        self.record_approval(&approved, "system", user)?;
        self.sign_user(&mut after)?;
        let what = format!("{}{}", records::ROLE_APPROVED, role.id);
        self.log_change("system".into(), &after, &what)?;
        Ok(after)
    }
}
