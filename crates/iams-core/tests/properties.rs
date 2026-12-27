//! Property-based tests for permissions, RBAC and input validation.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;

use iams_core::model::{Browser, Role, User, UserStatus, Wrong};
use iams_core::policy::LockoutPolicy;
use iams_core::{Permission, RoleId, TenantId, rbac, validate};
use proptest::prelude::*;

fn segment() -> impl Strategy<Value = String> {
    "[a-z0-9._-]{1,6}"
}

/// A concrete permission like `a:b:c`.
fn concrete() -> impl Strategy<Value = Permission> {
    prop::collection::vec(segment(), 1..4).prop_map(|s| Permission::parse(&s.join(":")).unwrap())
}

/// A grant: concrete, or a prefix followed by `*`.
fn grant() -> impl Strategy<Value = Permission> {
    prop_oneof![
        concrete(),
        prop::collection::vec(segment(), 0..3).prop_map(|s| {
            let mut p = s.join(":");
            p.push_str(if p.is_empty() { "*" } else { ":*" });
            Permission::parse(&p).unwrap()
        }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn permission_parse_never_panics_and_round_trips(s in ".{0,60}") {
        if let Ok(p) = Permission::parse(&s) {
            prop_assert_eq!(p.as_str(), s.as_str());
            prop_assert_eq!(Permission::parse(p.as_str()).unwrap(), p);
        }
    }

    /// A grant only ever covers permissions under its own prefix.
    #[test]
    fn grants_never_leak_outside_their_prefix(g in grant(), r in concrete()) {
        if g.grants(&r) {
            match g.as_str().strip_suffix('*') {
                Some(prefix) => prop_assert!(r.as_str().starts_with(prefix)),
                None => prop_assert_eq!(&g, &r),
            }
        }
    }

    #[test]
    fn covers_is_transitive(a in grant(), b in grant(), c in grant()) {
        if a.covers(&b) && b.covers(&c) {
            prop_assert!(a.covers(&c), "{a} covers {b} covers {c}");
        }
    }

    #[test]
    fn covers_agrees_with_grants_on_concrete_permissions(g in grant(), r in concrete()) {
        prop_assert_eq!(g.grants(&r), g.covers(&r));
    }

    /// RBAC never allows across tenants, for disabled users, or without a grant.
    #[test]
    fn rbac_denies_unless_a_same_tenant_assigned_role_grants(
        grants in prop::collection::vec(grant(), 0..4),
        required in concrete(),
        same_tenant in any::<bool>(),
        assigned in any::<bool>(),
        active in any::<bool>(),
    ) {
        let home = TenantId::generate();
        let role_tenant = if same_tenant { home } else { TenantId::generate() };
        let role = Role {
            id: RoleId::generate(),
            tenant_id: role_tenant,
            name: "r".into(),
            description: None,
            permissions: grants.iter().cloned().collect::<BTreeSet<_>>(),
            created_at: 0,
            card: Default::default(),
        };
        let mut user = User::new(home, "u".into(), 0);
        if assigned { user.roles.insert(role.id); }
        if !active { user.status = UserStatus::Disabled; }
        let allowed = rbac::authorize(&user, &[role], home, &required, 0).is_allowed();
        let expected = same_tenant && assigned && active && grants.iter().any(|g| g.grants(&required));
        prop_assert_eq!(allowed, expected);
        // And never in a foreign tenant.
        prop_assert!(!rbac::authorize(&user, &[], TenantId::generate(), &required, 0).is_allowed());
    }

    /// However attempts interleave, failures since the last complete sign-in
    /// plus checks in flight never exceed the budget, and a locked account
    /// admits no checks at all.
    #[test]
    fn lockout_budget_is_never_exceeded(ops in prop::collection::vec(0u8..4, 0..80), max in 1u32..6, known: bool) {
        let policy = LockoutPolicy { max_failures: max, lock_secs: 1_000 };
        let mut u = User::new(TenantId::generate(), "u".into(), 0);
        let from = if known { Browser::Known } else { Browser::New };
        let mut outstanding = 0u32;
        let mut failures = 0u32;
        let now = 10;
        for op in ops {
            match op {
                0 => if u.reserve_attempt(from, now, &policy) { outstanding += 1; } else {
                    prop_assert!(u.is_locked(from, now) || failures + outstanding >= max);
                },
                1 if outstanding > 0 => {
                    outstanding -= 1;
                    u.fail_attempt(from, Wrong::Password, now, &policy);
                    failures = if u.is_locked(from, now) { 0 } else { failures + 1 };
                }
                2 if outstanding > 0 => { outstanding -= 1; u.record_successful_login(from, now); failures = 0; }
                3 if outstanding > 0 => { outstanding -= 1; u.release_attempt(from); }
                _ => {}
            }
            let counted = if known { &u.known_attempts } else { &u.attempts };
            prop_assert_eq!(counted.pending_attempts, outstanding);
            prop_assert!(failures + outstanding <= max, "failures {} + in flight {} > budget {}", failures, outstanding, max);
            if u.is_locked(from, now) { prop_assert!(!u.clone().reserve_attempt(from, now, &policy)); }
        }
    }

    #[test]
    fn accepted_redirect_uris_are_canonical_and_safe(s in "(https?|HTTPS|ftp)://[a-zA-Z0-9.:@\\[\\]/%?=&#-]{0,40}") {
        if let Ok(ok) = validate::redirect_uri(&s) {
            let url = url::Url::parse(&ok).unwrap();
            prop_assert_eq!(url.as_str(), ok.as_str());
            prop_assert!(url.fragment().is_none() && url.username().is_empty() && url.password().is_none());
            let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
            prop_assert!(url.scheme() == "https" || (url.scheme() == "http" && loopback));
            prop_assert!(!url.query_pairs().any(|(k, _)| k == "code" || k == "state" || k == "iss"));
        }
    }

    #[test]
    fn usernames_are_idempotent_and_restricted(s in ".{0,70}") {
        if let Ok(u) = validate::username(&s) {
            prop_assert_eq!(validate::username(&u).unwrap(), u.clone());
            prop_assert!(u.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-@".contains(&b)));
            prop_assert!(!u.is_empty() && u.len() <= 64);
        }
    }
}
