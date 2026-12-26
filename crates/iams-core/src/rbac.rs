//! Role-based access control. Deny by default, tenant-isolated, evaluated
//! against live data on every request (no permissions baked into tokens).

use crate::ids::{RoleId, TenantId};
use crate::model::{Role, User};
use crate::permission::Permission;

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

/// The roles in `roles` that actually apply to `user` within `tenant`.
/// Roles from other tenants or not assigned to the user are ignored, so a
/// confused caller passing the wrong list cannot widen access.
pub fn effective_roles<'a>(
    user: &'a User,
    roles: &'a [Role],
    tenant: TenantId,
) -> impl Iterator<Item = &'a Role> + 'a {
    roles
        .iter()
        .filter(move |r| r.tenant_id == tenant && user.roles.contains(&r.id))
}

/// May `user` perform `required` in `tenant`?
pub fn authorize(user: &User, roles: &[Role], tenant: TenantId, required: &Permission) -> Decision {
    if required.is_wildcard() {
        return Decision::Deny(DenyReason::WildcardRequest);
    }
    if user.tenant_id != tenant {
        return Decision::Deny(DenyReason::CrossTenant);
    }
    if !user.is_active() {
        return Decision::Deny(DenyReason::InactiveUser);
    }
    effective_roles(user, roles, tenant)
        .find(|r| r.permissions.iter().any(|g| g.grants(required)))
        .map_or(Decision::Deny(DenyReason::NoGrant), |r| {
            Decision::Allow(r.id)
        })
}

/// Privilege-escalation guard: may `user` hand out every permission in
/// `wanted` (by creating a role with them or assigning such a role)?
/// Returns the first permission the user does not hold, if any.
pub fn first_uncovered<'a>(
    user: &User,
    roles: &[Role],
    tenant: TenantId,
    wanted: impl IntoIterator<Item = &'a Permission>,
) -> Option<&'a Permission> {
    if user.tenant_id != tenant || !user.is_active() {
        return wanted.into_iter().next();
    }
    let held: Vec<&Permission> = effective_roles(user, roles, tenant)
        .flat_map(|r| r.permissions.iter())
        .collect();
    wanted
        .into_iter()
        .find(|w| !held.iter().any(|h| h.covers(w)))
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
            authorize(&user, &roles, t, &perm("iams:users:read")),
            Decision::Deny(DenyReason::NoGrant)
        );
        user.roles.insert(reader.id);
        assert_eq!(
            authorize(&user, &roles, t, &perm("iams:users:read")),
            Decision::Allow(reader.id)
        );
        assert!(!authorize(&user, &roles, t, &perm("iams:users:write")).is_allowed());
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
            authorize(&user, &roles, t1, &perm("iams:users:read")),
            Decision::Deny(DenyReason::NoGrant)
        );
        // ...and the user cannot act inside the other tenant at all.
        assert_eq!(
            authorize(&user, &roles, t2, &perm("iams:users:read")),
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
        assert!(authorize(&user, &roles, t, &perm("iams:users:read")).is_allowed());
        assert_eq!(
            authorize(&user, &roles, t, &perm("iams:*")),
            Decision::Deny(DenyReason::WildcardRequest)
        );
        user.status = UserStatus::Disabled;
        assert_eq!(
            authorize(&user, &roles, t, &perm("iams:users:read")),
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
        assert_eq!(first_uncovered(&user, &roles, t, ok.iter()), None);
        let too_much = [perm("iams:users:read"), perm("iams:*")];
        assert_eq!(
            first_uncovered(&user, &roles, t, too_much.iter()),
            Some(&perm("iams:*"))
        );
        assert_eq!(
            first_uncovered(&user, &roles, TenantId::generate(), ok.iter()),
            Some(&ok[0])
        );
    }
}
