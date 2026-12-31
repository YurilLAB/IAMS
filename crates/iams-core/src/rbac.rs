//! Role-based access control. Deny by default, tenant-isolated, evaluated
//! against live data on every request (no permissions baked into tokens).

use crate::ids::{RoleId, TenantId};
use crate::model::{FOR_GOOD, Role, User};
use crate::permission::{Permission, builtin};

/// Why access was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    /// The user belongs to a different tenant.
    CrossTenant,
    /// The account is disabled.
    InactiveUser,
    /// No assigned role grants the permission.
    NoGrant,
    /// Wildcards cannot be checked, only granted.
    WildcardRequest,
}

/// Outcome of an access check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Allowed, via this role.
    Allow(RoleId),
    /// Denied.
    Deny(DenyReason),
}

impl Decision {
    /// Whether access is allowed.
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow(_))
    }
}

/// The roles in `roles` that actually apply to `user` within `tenant` at that
/// Unix time. Roles from other tenants, not assigned to the user or at an end by
/// then are ignored, so a confused caller passing the wrong list cannot widen
/// access.
pub fn effective_roles<'a>(
    user: &'a User,
    roles: &'a [Role],
    tenant: TenantId,
    at: u64,
) -> impl Iterator<Item = &'a Role> + 'a {
    roles
        .iter()
        .filter(move |r| r.tenant_id == tenant && user.has_role(r.id, at))
}

/// May `user` perform `required` in `tenant` at that Unix time?
pub fn authorize(
    user: &User,
    roles: &[Role],
    tenant: TenantId,
    required: &Permission,
    at: u64,
) -> Decision {
    if required.is_wildcard() {
        return Decision::Deny(DenyReason::WildcardRequest);
    }
    if user.tenant_id != tenant {
        return Decision::Deny(DenyReason::CrossTenant);
    }
    if !user.is_active() {
        return Decision::Deny(DenyReason::InactiveUser);
    }
    effective_roles(user, roles, tenant, at)
        .find(|r| r.permissions.iter().any(|g| g.grants(required)))
        .map_or(Decision::Deny(DenyReason::NoGrant), |r| {
            Decision::Allow(r.id)
        })
}

/// Privilege-escalation guard: may `user` hand out every permission in
/// `wanted` (by creating a role with them or assigning such a role)?
/// Returns the first permission the user does not hold, if any.
///
/// What counts is whether they still hold it at that Unix time. Whoever has a
/// role until tonight must not be able to give it to somebody for good.
pub fn first_uncovered<'a>(
    user: &User,
    roles: &[Role],
    tenant: TenantId,
    wanted: impl IntoIterator<Item = &'a Permission>,
    at: u64,
) -> Option<&'a Permission> {
    if user.tenant_id != tenant || !user.is_active() {
        return wanted.into_iter().next();
    }
    let held: Vec<&Permission> = effective_roles(user, roles, tenant, at)
        .flat_map(|r| r.permissions.iter())
        .collect();
    wanted
        .into_iter()
        .find(|w| !held.iter().any(|h| h.covers(w)))
}

/// Whether somebody with this role can change anything in IAMS itself, or read
/// what others can't.
pub fn is_for_admins(role: &Role) -> bool {
    for_admins(role).next().is_some()
}

/// The permissions of this role that are about IAMS itself.
pub fn for_admins(role: &Role) -> impl Iterator<Item = &Permission> {
    let all = builtin::ALL.iter().flat_map(|p| Permission::parse(p));
    let all: Vec<_> = all.collect();
    let permissions = role.permissions.iter();
    permissions.filter(move |has| all.iter().any(|p| has.covers(p)))
}

/// May `user` make changes to the account `target`? They must hold every
/// permission that it holds now. If the change opens a door to it and it belongs
/// to an administrator, they must hold them for as long. Otherwise somebody who
/// is an administrator until tonight could go on tomorrow with that account.
/// Returns the first permission that is missing, if any.
pub fn out_of_reach<'a>(
    user: &User,
    roles: &'a [Role],
    target: &User,
    opens_a_door: bool,
    now: u64,
) -> Option<&'a Permission> {
    let tenant = target.tenant_id;
    let theirs = roles
        .iter()
        .filter(|r| r.tenant_id == tenant && target.has_role(r.id, now));
    let mut missing = theirs.flat_map(|role| {
        let at = if opens_a_door && is_for_admins(role) {
            last_second(target.role_ends.get(&role.id).copied())
        } else {
            now
        };
        first_uncovered(user, roles, tenant, &role.permissions, at)
    });
    missing.next()
}

/// When a role that lasts until then still counts.
pub fn last_second(until: Option<u64>) -> u64 {
    until.map_or(FOR_GOOD, |end| end.saturating_sub(1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::UserStatus;
    use std::collections::BTreeSet;

    fn perm(s: &str) -> Permission {
        Permission::parse(s).unwrap()
    }

    fn role(tenant: TenantId, perms: &[&str]) -> Role {
        Role {
            id: RoleId::generate(),
            tenant_id: tenant,
            name: "r".into(),
            description: None,
            permissions: perms.iter().map(|p| perm(p)).collect::<BTreeSet<_>>(),
            created_at: 0,
            card: Default::default(),
        }
    }

    #[test]
    fn deny_by_default_then_allow_via_role() {
        let t = TenantId::generate();
        let mut user = User::new(t, "alice".into(), 0);
        let reader = role(t, &["iams:users:read"]);
        let roles = vec![reader.clone()];
        assert_eq!(
            authorize(&user, &roles, t, &perm("iams:users:read"), 0),
            Decision::Deny(DenyReason::NoGrant)
        );
        user.roles.insert(reader.id);
        assert_eq!(
            authorize(&user, &roles, t, &perm("iams:users:read"), 0),
            Decision::Allow(reader.id)
        );
        assert!(!authorize(&user, &roles, t, &perm("iams:users:write"), 0).is_allowed());
    }

    #[test]
    fn tenant_isolation() {
        let t1 = TenantId::generate();
        let t2 = TenantId::generate();
        let admin_t2 = role(t2, &["*"]);
        let mut user = User::new(t1, "mallory".into(), 0);
        user.roles.insert(admin_t2.id);
        let roles = vec![admin_t2];
        // Role from another tenant does nothing in the user's own tenant...
        assert_eq!(
            authorize(&user, &roles, t1, &perm("iams:users:read"), 0),
            Decision::Deny(DenyReason::NoGrant)
        );
        // ...and the user cannot act inside the other tenant at all.
        assert_eq!(
            authorize(&user, &roles, t2, &perm("iams:users:read"), 0),
            Decision::Deny(DenyReason::CrossTenant)
        );
    }

    #[test]
    fn disabled_users_and_wildcard_checks_are_denied() {
        let t = TenantId::generate();
        let admin = role(t, &["*"]);
        let mut user = User::new(t, "bob".into(), 0);
        user.roles.insert(admin.id);
        let roles = vec![admin];
        assert!(authorize(&user, &roles, t, &perm("iams:users:read"), 0).is_allowed());
        assert_eq!(
            authorize(&user, &roles, t, &perm("iams:*"), 0),
            Decision::Deny(DenyReason::WildcardRequest)
        );
        user.status = UserStatus::Disabled;
        assert_eq!(
            authorize(&user, &roles, t, &perm("iams:users:read"), 0),
            Decision::Deny(DenyReason::InactiveUser)
        );
    }

    #[test]
    fn escalation_guard() {
        let t = TenantId::generate();
        let r = role(t, &["iams:users:*", "iams:roles:write"]);
        let mut user = User::new(t, "carol".into(), 0);
        user.roles.insert(r.id);
        let roles = vec![r];
        let ok = [perm("iams:users:read"), perm("iams:users:*")];
        assert_eq!(first_uncovered(&user, &roles, t, ok.iter(), 0), None);
        let too_much = [perm("iams:users:read"), perm("iams:*")];
        assert_eq!(
            first_uncovered(&user, &roles, t, too_much.iter(), 0),
            Some(&perm("iams:*"))
        );
        assert_eq!(
            first_uncovered(&user, &roles, TenantId::generate(), ok.iter(), 0),
            Some(&ok[0])
        );
    }

    #[test]
    fn a_role_that_has_ended_is_worth_nothing() {
        let t = TenantId::generate();
        let admin = role(t, &["iams:*"]);
        let reader = role(t, &["docs:read"]);
        let roles = [admin.clone(), reader.clone()];
        let write = perm("iams:users:write");
        let mut user = User::new(t, "a".into(), 0);
        user.give_role(admin.id, Some(100));
        user.give_role(reader.id, None);
        let may =
            |user: &User, what: &Permission, at| authorize(user, &roles, t, what, at).is_allowed();
        assert!(may(&user, &write, 99));
        for at in [100, 101, FOR_GOOD] {
            assert!(!may(&user, &write, at), "{at}");
            assert!(may(&user, &perm("docs:read"), at), "{at}");
        }
        assert_eq!(user.roles_at(99).count(), 2);
        assert_eq!(user.roles_at(100).collect::<Vec<_>>(), [&reader.id]);
        // They can hand it on until then, but not for longer.
        let short = |until| {
            let last = last_second(until);
            first_uncovered(&user, &roles, t, &admin.permissions, last).is_some()
        };
        assert!(!short(Some(99)) && !short(Some(100)));
        assert!(short(Some(101)) && short(None));
        assert!(user.take_role(admin.id) && user.role_ends.is_empty());
        assert!(!may(&user, &write, 1));
    }

    /// Otherwise somebody who is an administrator until tonight could go on
    /// tomorrow with the account of one who stays.
    #[test]
    fn nobody_gets_into_the_account_of_an_administrator_who_stays_for_longer() {
        let t = TenantId::generate();
        let admin = role(t, &["iams:*", "docs:*"]);
        let reader = role(t, &["docs:read"]);
        let roles = [admin.clone(), reader.clone()];
        let with = |role: &Role, until| {
            let mut user = User::new(t, "a".into(), 0);
            user.give_role(role.id, until);
            user
        };
        let me = with(&admin, Some(100));
        let far =
            |target: &User, opens: bool| out_of_reach(&me, &roles, target, opens, 50).is_some();
        for (target, opening) in [
            (with(&admin, None), true),
            (with(&admin, Some(101)), true),
            (with(&admin, Some(100)), false),
            (with(&admin, Some(60)), false),
            // It has ended, so that this is an ordinary account.
            (with(&admin, Some(50)), false),
            // Not an administrator.
            (with(&reader, None), false),
        ] {
            assert_eq!(far(&target, true), opening, "{:?}", target.role_ends);
            assert!(!far(&target, false), "closing one is fine");
        }
        let weak = with(&reader, None);
        let strong = with(&admin, Some(60));
        for opens in [true, false] {
            assert!(out_of_reach(&weak, &roles, &strong, opens, 50).is_some());
            assert!(out_of_reach(&weak, &roles, &strong, opens, 60).is_none());
        }
    }
}
