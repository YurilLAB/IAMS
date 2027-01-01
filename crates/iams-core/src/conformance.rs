//! Behavioural test suite every [`Store`] backend must pass.
//!
//! Backends call [`run`] with a factory producing a fresh, empty store. The
//! same checks run against `MemoryStore` and `PostgresStore`, which is what
//! guarantees the security-relevant semantics (atomic single use, optimistic
//! concurrency, lockout reservations, tenant constraints) are identical.

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Arc;

use crate::contents::{Contents, NOT_EMPTY, Portable};
use crate::ids::{RoleId, TenantId, UserId};
use crate::model::{
    Attempts, AuthCode, Browser, Card, ChangeRequest, ClientKind, LastUse, LoginStage, OAuthClient,
    Opening, Passkey, PendingAuthorization, RefreshToken, Role, Tenant, TotpEnrollment, User,
    UserStatus, Wrong,
};
use crate::permission::Permission;
use crate::policy::LockoutPolicy;
use crate::store::{
    ENDED_FAMILY_SECS, KEEPER_MESSAGES_KEPT_SECS, KEEPERS_KEPT_SECS, LETTERS_KEPT_SECS, LoginGate,
    MESSAGES_KEPT_SECS, RecordKind, Redemption, Store, StoreError, USED_TOKENS_KEPT,
};

type S = Arc<dyn Store>;

/// Record a completed test condition for a caller that requires it. A
/// normal local run needs no environment or filesystem setup. Several
/// processes may reach the same condition. The CI runner supplies a new
/// private directory per invocation, never a shared or cached directory.
pub fn observed(condition: &'static str) {
    let Some(dir) = std::env::var_os("IAMS_TEST_EVIDENCE") else {
        return;
    };
    assert!(
        !condition.is_empty()
            && condition
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    );
    let file = std::path::Path::new(&dir).join(condition);
    match std::fs::File::create_new(file) {
        Ok(_) => (),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(e) => panic!("cannot record {condition}: {e}"),
    }
}

/// Run every check, each against a fresh store from `make`.
pub async fn run<F, Fut>(make: F)
where
    F: Fn() -> Fut,
    Fut: Future<Output = S>,
{
    tenants(make().await).await;
    users(make().await).await;
    finding_users(make().await).await;
    user_versions(make().await).await;
    user_round_trip(make().await).await;
    idle_users(make().await).await;
    counters(make().await).await;
    wrong_codes(make().await).await;
    held_back(make().await).await;
    roles(make().await).await;
    clients(make().await).await;
    pending(make().await).await;
    codes(make().await).await;
    refresh(make().await).await;
    used_tokens(make().await).await;
    ended_families(make().await).await;
    change_requests(make().await).await;
    used_once(make().await).await;
    budgets(make().await).await;
    messages(make().await).await;
    audit_ends(make().await).await;
    lists_of_records(make().await).await;
    keepers(make().await).await;
    purge(make().await).await;
    concurrently_used_and_spent(make().await).await;
    concurrent_single_use(make().await).await;
    concurrent_end_of_a_family(make().await).await;
    concurrent_reservations(make().await).await;
    concurrently_held_back(make().await).await;
    concurrent_updates(make().await).await;
    make().await.ping().await.unwrap();
}

/// The same for whoever takes everything along. Our role in a database may have few rights, and
/// not be allowed to take accounts away.
pub async fn is_portable<T, F, Fut>(make: F, may_take_away: bool)
where
    T: Store + Portable,
    F: Fn() -> Fut,
    Fut: Future<Output = Arc<T>>,
{
    let (from, to) = (make().await, make().await);
    assert!(from.contents().await.unwrap().is_empty());
    let s: S = from.clone();
    let (acme, globex) = (
        with_tenant(&s, "acme").await,
        with_tenant(&s, "globex").await,
    );
    let mut user = User::new(acme.id, "alice".into(), 1);
    user.password_hash = Some("$argon2id$x".into());
    s.create_user(user.clone()).await.unwrap();
    // Which version it is comes along.
    s.update_user(user.clone()).await.unwrap();
    user.version += 1;
    let namesake = User::new(globex.id, "alice".into(), 2);
    s.create_user(namesake.clone()).await.unwrap();
    let role = Role {
        id: RoleId::generate(),
        tenant_id: acme.id,
        name: "admin".into(),
        description: None,
        permissions: BTreeSet::from([Permission::parse("iams:*").unwrap()]),
        created_at: 1,
        card: Default::default(),
    };
    s.create_role(role.clone()).await.unwrap();
    let client = OAuthClient {
        client_id: "app".into(),
        tenant_id: acme.id,
        name: "App".into(),
        kind: ClientKind::Public,
        redirect_uris: vec!["https://app.example/cb".into()],
        allowed_scopes: BTreeSet::from(["openid".to_string()]),
        backchannel_logout_uri: None,
        networks: Vec::new(),
        post_logout_redirect_uris: Vec::new(),
        own_sign_in: false,
        created_at: 1,
        card: Default::default(),
    };
    s.create_client(client.clone()).await.unwrap();
    let session = rt("token", "family", user.id, acme.id, u64::MAX / 4);
    s.put_refresh(session).await.unwrap();

    let all = from.contents().await.unwrap();
    assert_eq!(all.unreadable, 0);
    assert_eq!((all.tenants.len(), all.users.len()), (2, 2));
    assert!(all.users.contains(&user) && all.users.contains(&namesake));
    assert_eq!(
        (&all.roles[..], &all.clients[..]),
        (&[role][..], &[client][..])
    );

    // All or nothing.
    let refused = [
        Contents {
            users: [&all.users[..], &all.users[..1]].concat(),
            ..all.clone()
        },
        Contents {
            tenants: vec![acme.clone()],
            ..all.clone()
        },
        Contents {
            users: vec![
                user.clone(),
                User {
                    id: UserId::generate(),
                    ..user.clone()
                },
            ],
            ..all.clone()
        },
    ];
    for contents in refused {
        assert!(to.fill(contents).await.is_err());
        assert!(to.contents().await.unwrap().is_empty());
    }
    to.fill(all.clone()).await.unwrap();
    assert_eq!(to.contents().await.unwrap(), all);
    assert_eq!(to.user(user.id).await.unwrap(), Some(user.clone()));
    to.update_user(user).await.unwrap();
    // Nobody who is signed in there is signed in here.
    assert_eq!(to.refresh("token").await.unwrap(), None);
    // Not over something else, however little that is.
    let again = to.fill(all.clone()).await;
    assert_eq!(again, Err(StoreError::Conflict(NOT_EMPTY.into())));
    let used = make().await;
    used.create_tenant(tenant("initech")).await.unwrap();
    assert!(used.fill(all.clone()).await.is_err());
    assert_eq!(used.contents().await.unwrap().tenants.len(), 1);
    is_replaced(&from, all, may_take_away).await;
}

/// Everything at once, in the place of `all`.
async fn is_replaced<T: Store + Portable>(store: &Arc<T>, all: Contents, may_take_away: bool) {
    let acme = all.tenants.iter().find(|t| t.slug == "acme").unwrap();
    let asked = ChangeRequest {
        id: "asked".into(),
        tenant_id: acme.id,
        user_id: all.users[0].id,
        change: Opening::Role {
            role: all.roles[0].id,
            until: None,
        },
        asked_by: UserId::generate(),
        asked_at: 1,
        expires_at: u64::MAX / 4,
        serials: (1, 1),
        sealed: "sealed".into(),
        for_operators: None,
    };
    store.create_change_request(asked).await.unwrap();
    store.give_order("for all", 1).await.unwrap();
    let later = u64::MAX / 4;
    let started = flow("started", acme.id, later);
    store.create_pending(started).await.unwrap();
    store.put_code(code("code", later)).await.unwrap();
    store.tell_instances("said", later).await.unwrap();
    store.tell_keepers("said", later).await.unwrap();
    let mut new = all.clone();
    for user in &mut new.users {
        user.password_hash = Some("anew".into());
    }
    // It has another ID from now on.
    let old = new.users[0].id;
    new.users[0].id = UserId::generate();
    new.roles[0].permissions = BTreeSet::new();
    new.clients[0].name = "Anew".into();
    // Nobody knows one of this name yet.
    let more = User::new(acme.id, "carol".into(), 3);
    new.users.push(more.clone());

    // All or nothing.
    let twice = Contents {
        users: [&new.users[..], std::slice::from_ref(&more)].concat(),
        ..new.clone()
    };
    if store.replace(twice).await.is_err() {
        assert_eq!(store.contents().await.unwrap(), all);
    }
    store.replace(new.clone()).await.unwrap();
    let there = store.contents().await.unwrap();
    let plain = |contents: &Contents| {
        let mut contents = contents.clone();
        contents.users.iter_mut().for_each(|u| u.version = 0);
        contents.users.sort_by_key(|u| u.id);
        contents
    };
    assert_eq!(plain(&there), plain(&new));
    assert_eq!(store.user(old).await.unwrap(), None);
    // Nobody is signed in any more, and nobody waits for anything.
    assert_eq!(store.refresh("token").await.unwrap(), None);
    let waiting = store.list_change_requests(acme.id).await.unwrap();
    assert!(waiting.is_empty());
    assert_eq!(store.pending("started").await.unwrap(), None);
    let redeemed = store.redeem_code("code").await.unwrap();
    assert_eq!(redeemed, Redemption::Missing);
    assert_eq!(store.told_instances(0, 0, 5).await.unwrap(), []);
    assert_eq!(store.told_keepers(0, 5).await.unwrap(), []);
    assert_eq!(store.orders(5).await.unwrap(), ["for all"]);
    // Whoever still has what was there before can't put it back.
    for user in all.users {
        assert!(store.update_user(user).await.is_err());
    }
    for user in there.users {
        store.update_user(user).await.unwrap();
    }
    // What isn't there any more goes.
    let fewer = Contents {
        users: vec![more.clone()],
        roles: Vec::new(),
        clients: Vec::new(),
        ..new
    };
    store.replace(fewer.clone()).await.unwrap();
    let there = store.contents().await.unwrap();
    assert!(there.users.iter().any(|u| u.id == more.id));
    assert_eq!(plain(&there) == plain(&fewer), may_take_away);
}

pub fn tenant(slug: &str) -> Tenant {
    Tenant {
        id: TenantId::generate(),
        slug: slug.into(),
        name: format!("{slug} Pty Ltd"),
        created_at: 1,
    }
}

async fn with_tenant(s: &S, slug: &str) -> Tenant {
    let t = tenant(slug);
    s.create_tenant(t.clone()).await.unwrap();
    t
}

fn code(hash: &str, expires_at: u64) -> AuthCode {
    AuthCode {
        code_hash: hash.into(),
        client_id: "c".into(),
        tenant_id: TenantId::generate(),
        user_id: UserId::generate(),
        redirect_uri: "https://app.example/cb".into(),
        scopes: vec!["openid".into()],
        nonce: Some("n".into()),
        code_challenge: "x".repeat(43),
        auth_time: 5,
        amr: vec!["pwd".into()],
        expires_at,
        used: false,
        grant: String::new(),
    }
}

fn rt(hash: &str, family: &str, user: UserId, tenant: TenantId, expires_at: u64) -> RefreshToken {
    RefreshToken {
        token_hash: hash.into(),
        family_id: family.into(),
        mark: format!("mark of {family}"),
        client_id: "c".into(),
        tenant_id: tenant,
        user_id: user,
        scopes: vec!["openid".into(), "offline_access".into()],
        auth_time: 5,
        amr: vec!["pwd".into()],
        issued_at: 5,
        expires_at,
        consumed: false,
        revoked: false,
        grant: String::new(),
    }
}

fn flow(id: &str, tenant: TenantId, expires_at: u64) -> PendingAuthorization {
    PendingAuthorization {
        id: id.into(),
        flow_fingerprint: "fp".into(),
        client_id: "c".into(),
        tenant_id: tenant,
        redirect_uri: "https://app.example/cb".into(),
        scopes: vec!["openid".into()],
        state: Some("s".into()),
        nonce: None,
        code_challenge: "x".repeat(43),
        stage: LoginStage::Password,
        attempts: 0,
        webauthn_challenge: String::new(),
        expires_at,
        version: 0,
        request: String::new(),
    }
}

async fn tenants(s: S) {
    let t = with_tenant(&s, "acme").await;
    assert!(matches!(
        s.create_tenant(tenant("acme")).await,
        Err(StoreError::Conflict(_))
    ));
    assert_eq!(s.tenant(t.id).await.unwrap(), Some(t.clone()));
    assert_eq!(s.tenant_by_slug("acme").await.unwrap(), Some(t));
    with_tenant(&s, "aardvark").await;
    let all = s.list_tenants().await.unwrap();
    let slugs: Vec<_> = all.iter().map(|t| t.slug.as_str()).collect();
    assert_eq!(slugs, ["aardvark", "acme"]);
    assert_eq!(s.tenant_by_slug("nope").await.unwrap(), None);
    assert_eq!(s.tenant(TenantId::generate()).await.unwrap(), None);
}

async fn users(s: S) {
    let t = with_tenant(&s, "acme").await;
    let t2 = with_tenant(&s, "globex").await;
    s.create_user(User::new(t.id, "zed".into(), 1))
        .await
        .unwrap();
    s.create_user(User::new(t.id, "alice".into(), 1))
        .await
        .unwrap();
    assert!(matches!(
        s.create_user(User::new(t.id, "alice".into(), 1)).await,
        Err(StoreError::Conflict(_))
    ));
    s.create_user(User::new(t2.id, "alice".into(), 1))
        .await
        .unwrap();
    assert!(matches!(
        s.create_user(User::new(TenantId::generate(), "x".into(), 1))
            .await,
        Err(StoreError::Invalid(_))
    ));
    let names: Vec<String> = s
        .list_users(t.id)
        .await
        .unwrap()
        .into_iter()
        .map(|u| u.username)
        .collect();
    assert_eq!(names, ["alice", "zed"]);
    let a = s.user_by_username(t.id, "alice").await.unwrap().unwrap();
    assert_eq!(a.tenant_id, t.id);
    assert_eq!(s.user(a.id).await.unwrap().unwrap().id, a.id);
    assert!(s.user_by_username(t.id, "ALICE").await.unwrap().is_none());
    assert!(s.user(UserId::generate()).await.unwrap().is_none());
}

async fn finding_users(s: S) {
    let (t, t2) = (
        with_tenant(&s, "acme").await,
        with_tenant(&s, "globex").await,
    );
    let new = async |tenant: &Tenant, name: &str, email: Option<&str>, read: Option<&str>| {
        let mut user = User::new(tenant.id, name.into(), 1);
        user.email = email.map(Into::into);
        user.display_name = read.map(Into::into);
        s.create_user(user).await.unwrap();
    };
    new(&t, "zoe", Some("Zoe.Li@acme.example"), Some("Zoe Li")).await;
    new(&t, "a_b", None, Some("100% Alice")).await;
    new(&t, "a-b", None, None).await;
    new(&t, "alice", Some("alice@acme.example"), None).await;
    new(&t, "a.b", None, None).await;
    new(&t2, "alice", Some("alice@globex.example"), None).await;
    let find = async |text: &str, after: Option<&str>, most: usize| {
        let found = s.find_users(t.id, text, after, most).await.unwrap();
        assert!(found.users.iter().all(|u| u.tenant_id == t.id));
        let names: Vec<_> = found.users.into_iter().map(|u| u.username).collect();
        (names.join(" "), found.more_after)
    };
    let all = |names: &str| (names.to_string(), None);
    assert_eq!(find("", None, 9).await, all("a-b a.b a_b alice zoe"));
    assert_eq!(find("", None, 5).await, all("a-b a.b a_b alice zoe"));
    assert_eq!(find("ALICE", None, 9).await, all("a_b alice"));
    assert_eq!(find("zoe.li", None, 9).await, all("zoe"));
    assert_eq!(find("zoe li", None, 9).await, all("zoe"));
    assert_eq!(find("acme", None, 9).await, all("alice zoe"));
    // These would mean something else in a pattern.
    assert_eq!(find("_", None, 9).await, all("a_b"));
    assert_eq!(find("%", None, 9).await, all("a_b"));
    assert_eq!(find("\\", None, 9).await, all(""));
    assert_eq!(find("' OR 1=1 --", None, 9).await, all(""));
    // One part after the other, and nobody is left out or comes twice.
    let (mut after, mut names) = (None, Vec::new());
    loop {
        let (some, more_after) = find("", after.as_deref(), 2).await;
        names.push(some);
        after = more_after;
        if after.is_none() {
            break;
        }
    }
    assert_eq!(names, ["a-b a.b", "a_b alice", "zoe"]);
    assert_eq!(find("", Some("zoe"), 2).await, all(""));
    assert_eq!(find("", Some("b"), 2).await, all("zoe"));
}

async fn user_versions(s: S) {
    let t = with_tenant(&s, "acme").await;
    let u = User::new(t.id, "alice".into(), 1);
    s.create_user(u.clone()).await.unwrap();
    let mut a = s.user(u.id).await.unwrap().unwrap();
    assert_eq!(a.version, 0);
    let stale = a.clone();
    a.status = UserStatus::Disabled;
    s.update_user(a).await.unwrap();
    let after = s.user(u.id).await.unwrap().unwrap();
    assert_eq!(after.version, 1);
    assert_eq!(after.status, UserStatus::Disabled);
    assert!(matches!(
        s.update_user(stale.clone()).await,
        Err(StoreError::Conflict(_))
    ));
    assert!(!s.user(u.id).await.unwrap().unwrap().is_active());
    let mut moved = after.clone();
    moved.tenant_id = TenantId::generate();
    assert!(matches!(
        s.update_user(moved).await,
        Err(StoreError::Invalid(_))
    ));
    let mut renamed = after;
    renamed.username = "mallory".into();
    assert!(matches!(
        s.update_user(renamed).await,
        Err(StoreError::Invalid(_))
    ));
    assert_eq!(
        s.update_user(User::new(t.id, "ghost".into(), 1)).await,
        Err(StoreError::NotFound)
    );
}

async fn user_round_trip(s: S) {
    let t = with_tenant(&s, "acme").await;
    let mut u = User::new(t.id, "alice".into(), 7);
    u.email = Some("alice@acme.example".into());
    u.display_name = Some("Älice \"Q\" O'Neil".into());
    u.password_hash = Some("$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA".into());
    u.roles = BTreeSet::from([RoleId::generate(), RoleId::generate()]);
    u.mfa.totp = Some(TotpEnrollment {
        sealed_secret: "v1.abc".into(),
        last_used_step: Some(42),
        enrolled_at: 9,
        counts_from: 0,
    });
    u.mfa.recovery_hashes = vec!["h1".into(), "h2".into()];
    u.mfa.passkeys = vec![Passkey {
        credential_id: "Y3JlZA".into(),
        public_key: "a2V5".into(),
        name: "Älice's phone".into(),
        sign_count: u32::MAX,
        synced: true,
        transports: vec!["internal".into(), "hybrid".into()],
        created_at: 10,
        last_used_at: Some(11),
        counts_from: 0,
    }];
    u.mfa.passkey_offer_after = 12;
    u.tokens_valid_after = 99;
    u.remember_device("browser", 13);
    u.remember_network("network", 13);
    u.change_password(
        "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$bmV3".into(),
        14,
        true,
    );
    u.alert_links_after = 15;
    u.for_emergencies = true;
    u.enabled_at = 16;
    u.last_use = Some(LastUse {
        at: 17,
        signature: "c2ln".into(),
    });
    u.warned_of = 18;
    u.attempts.wrong_codes = 1;
    u.known_attempts.code_lockouts = 2;
    u.held_back = Some(19);
    u.told_of_password = 20;
    u.browsers_since = 21;
    u.let_in_until = 22;
    s.create_user(u.clone()).await.unwrap();
    assert_eq!(s.user(u.id).await.unwrap().unwrap(), u);
}

async fn idle_users(s: S) {
    let (a, b) = (
        with_tenant(&s, "acme").await,
        with_tenant(&s, "globex").await,
    );
    let mut all = Vec::new();
    let mut add = async |name: &str, change: fn(&mut User)| {
        let tenant = if all.len() % 2 == 0 { a.id } else { b.id };
        let mut u = User::new(tenant, name.into(), 10);
        change(&mut u);
        s.create_user(u.clone()).await.unwrap();
        all.push(u);
    };
    // IAMS doesn't make this ID, but somebody else may.
    add("never", |u| u.id = UserId::from_slice(&[0; 16]).unwrap()).await;
    add("used", |u| u.last_use = last_use(20)).await;
    add("lately", |u| u.last_use = last_use(30)).await;
    add("new", |u| u.created_at = 30).await;
    add("enabled", |u| u.enabled_at = 30).await;
    add("enabled before", |u| u.enabled_at = 29).await;
    add("spare", |u| u.for_emergencies = true).await;
    add("disabled", |u| u.status = UserStatus::Disabled).await;
    add("off", |u| u.status = UserStatus::Unused).await;
    // Whoever writes this into the store has a big number to offer.
    add("made up", |u| u.last_use = last_use(u64::MAX)).await;

    let mut wanted: Vec<UserId> = all
        .iter()
        .filter(|u| u.is_idle_since(30))
        .map(|u| u.id)
        .collect();
    wanted.sort();
    assert_eq!(wanted.len(), 3);
    let ids = async |then, after, most| -> Vec<UserId> {
        let found = s.idle_users(then, after, most).await.unwrap();
        assert!(found.users.iter().all(|(id, u)| *id == u.id));
        let ids: Vec<_> = found.users.into_iter().map(|(id, _)| id).collect();
        assert_eq!(found.last, ids.last().copied());
        ids
    };
    assert_eq!(ids(30, None, 10).await, wanted);
    assert_eq!(ids(30, None, 2).await, wanted[..2]);
    assert_eq!(ids(30, Some(wanted[1]), 2).await, wanted[2..]);
    assert!(ids(30, Some(wanted[2]), 2).await.is_empty());
    assert!(ids(10, None, 10).await.is_empty());
    let found = s.idle_users(30, None, 10).await.unwrap();
    let complete = |(_, u): &(UserId, User)| all.contains(u);
    assert!(found.users.iter().all(complete));
}

fn last_use(at: u64) -> Option<LastUse> {
    Some(LastUse {
        at,
        signature: "c2ln".into(),
    })
}

async fn counters(s: S) {
    let t = with_tenant(&s, "acme").await;
    let u = User::new(t.id, "alice".into(), 1);
    s.create_user(u.clone()).await.unwrap();
    // An admin disables the user; counter writes must never undo that.
    let mut d = s.user(u.id).await.unwrap().unwrap();
    d.status = UserStatus::Disabled;
    s.update_user(d).await.unwrap();

    let p = LockoutPolicy {
        max_failures: 2,
        lock_secs: 60,
    };
    // Each kind of browser has a budget of its own, whatever happens to the
    // other one.
    for from in [Browser::New, Browser::Known] {
        let reserve = async |now| s.reserve_login_attempt(u.id, from, now, &p).await.unwrap();
        let fail = async || {
            let failed = s.fail_login_attempt(u.id, from, Wrong::Password, 11, &p);
            failed.await.unwrap()
        };
        let load = async || s.user(u.id).await.unwrap().unwrap();
        let counted = |user: &User| match from {
            Browser::New => user.attempts.clone(),
            Browser::Known => user.known_attempts.clone(),
        };
        assert_eq!(reserve(10).await, LoginGate::Reserved);
        assert_eq!(reserve(10).await, LoginGate::Reserved);
        assert_eq!(reserve(10).await, LoginGate::Locked);
        assert!(!fail().await.unwrap().is_locked(from, 11));
        let two = fail().await.unwrap();
        assert!(two.is_locked(from, 11));
        assert!(!two.is_active());
        assert_eq!(reserve(20).await, LoginGate::Locked);
        // Lock expires.
        assert_eq!(reserve(72).await, LoginGate::Reserved);
        s.release_login_attempt(u.id, from).await.unwrap();
        assert_eq!(counted(&load().await).pending_attempts, 0);
        assert_eq!(reserve(72).await, LoginGate::Reserved);
        s.record_login_success(u.id, from, 73).await.unwrap();
        let after = load().await;
        assert_eq!(counted(&after), Attempts::default());
        assert!(!after.is_active(), "status survived every counter write");
        // Leave it locked for the other one.
        for _ in 0..2 {
            assert_eq!(reserve(80).await, LoginGate::Reserved);
            fail().await;
        }
        assert!(load().await.is_locked(from, 11));
        let nobody = UserId::generate();
        let gate = s.reserve_login_attempt(nobody, from, 1, &p).await.unwrap();
        assert_eq!(gate, LoginGate::NoSuchUser);
        let failed = s.fail_login_attempt(nobody, from, Wrong::Code, 1, &p);
        let failed = failed.await.unwrap();
        assert!(failed.is_none());
    }
}

/// Whoever tries one code after the other has to wait longer each time.
async fn wrong_codes(s: S) {
    let t = with_tenant(&s, "acme").await;
    let u = User::new(t.id, "alice".into(), 1);
    s.create_user(u.clone()).await.unwrap();
    let p = LockoutPolicy {
        max_failures: 2,
        lock_secs: 60,
    };
    let new = Browser::New;
    let mut now = 10;
    for pause in [60, 60, 60, 3600] {
        let mut last = None;
        for wrong in [Wrong::Code, Wrong::Password] {
            let gate = s.reserve_login_attempt(u.id, new, now, &p);
            assert_eq!(gate.await.unwrap(), LoginGate::Reserved);
            last = s
                .fail_login_attempt(u.id, new, wrong, now, &p)
                .await
                .unwrap();
        }
        let last = last.unwrap();
        assert!(last.is_locked_for_codes(new, now));
        assert_eq!(last.attempts.locked_until, Some(now + pause));
        let stored = s.user(u.id).await.unwrap().unwrap();
        assert_eq!(stored.attempts, last.attempts);
        now += pause;
    }
}

async fn held_back(s: S) {
    let t = with_tenant(&s, "acme").await;
    let u = User::new(t.id, "alice".into(), 1);
    s.create_user(u.clone()).await.unwrap();
    let p = LockoutPolicy::default();
    for (now, is_new) in [(10, true), (11, false)] {
        let gate = s.reserve_login_attempt(u.id, Browser::New, now, &p);
        assert_eq!(gate.await.unwrap(), LoginGate::Reserved);
        assert_eq!(s.hold_back(u.id, now).await.unwrap(), is_new);
        let after = s.user(u.id).await.unwrap().unwrap();
        assert_eq!(after.held_back, Some(10));
        assert_eq!(after.attempts, Attempts::default(), "the attempt is back");
    }
    // Somebody with another new browser says nothing about it. The owner does.
    let held_back = async || s.user(u.id).await.unwrap().unwrap().held_back;
    s.record_login_success(u.id, Browser::New, 12)
        .await
        .unwrap();
    assert_eq!(held_back().await, Some(10));
    s.record_login_success(u.id, Browser::Known, 13)
        .await
        .unwrap();
    assert_eq!(held_back().await, None);
    assert!(!s.hold_back(UserId::generate(), 1).await.unwrap());
}

async fn roles(s: S) {
    let t = with_tenant(&s, "acme").await;
    let t2 = with_tenant(&s, "globex").await;
    let mk = |tenant: TenantId, name: &str| Role {
        id: RoleId::generate(),
        tenant_id: tenant,
        name: name.into(),
        description: Some("d".into()),
        permissions: BTreeSet::from([Permission::parse("iams:users:*").unwrap()]),
        created_at: 1,
        card: Default::default(),
    };
    let admin = mk(t.id, "admin");
    s.create_role(mk(t.id, "viewer")).await.unwrap();
    s.create_role(admin.clone()).await.unwrap();
    assert!(matches!(
        s.create_role(mk(t.id, "admin")).await,
        Err(StoreError::Conflict(_))
    ));
    s.create_role(mk(t2.id, "admin")).await.unwrap();
    assert!(matches!(
        s.create_role(mk(TenantId::generate(), "x")).await,
        Err(StoreError::Invalid(_))
    ));
    let found = s.role_by_name(t.id, "admin").await.unwrap();
    assert_eq!(found, Some(admin.clone()));
    let names: Vec<String> = s
        .list_roles(t.id)
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.name)
        .collect();
    assert_eq!(names, ["admin", "viewer"]);

    let mut changed = admin.clone();
    changed.card.serial = 7;
    s.update_role(changed.clone()).await.unwrap();
    let found = s.role_by_name(t.id, "admin").await.unwrap();
    assert_eq!(found, Some(changed));
    let renamed = Role {
        name: "root".into(),
        ..admin.clone()
    };
    let moved = Role {
        tenant_id: t2.id,
        ..admin
    };
    for refused in [renamed, moved] {
        assert!(matches!(
            s.update_role(refused).await,
            Err(StoreError::Invalid(_))
        ));
    }
    assert_eq!(
        s.update_role(mk(t.id, "ghost")).await,
        Err(StoreError::NotFound)
    );
}

async fn clients(s: S) {
    let t = with_tenant(&s, "acme").await;
    let t2 = with_tenant(&s, "globex").await;
    let mk = |id: &str, tenant: TenantId| OAuthClient {
        client_id: id.into(),
        tenant_id: tenant,
        name: "App".into(),
        kind: ClientKind::Confidential {
            secret_hash: "$argon2id$x".into(),
        },
        redirect_uris: vec!["https://app.example/cb".into()],
        allowed_scopes: BTreeSet::from(["openid".to_string()]),
        backchannel_logout_uri: None,
        networks: Vec::new(),
        post_logout_redirect_uris: Vec::new(),
        own_sign_in: false,
        created_at: 1,
        card: Default::default(),
    };
    let a = mk("app-b", t.id);
    s.create_client(a.clone()).await.unwrap();
    s.create_client(mk("app-a", t.id)).await.unwrap();
    s.create_client(mk("other", t2.id)).await.unwrap();
    assert!(matches!(
        s.create_client(mk("app-b", t.id)).await,
        Err(StoreError::Conflict(_))
    ));
    assert!(matches!(
        s.create_client(mk("x", TenantId::generate())).await,
        Err(StoreError::Invalid(_))
    ));
    assert_eq!(s.client("app-b").await.unwrap(), Some(a.clone()));
    let ids: Vec<String> = s
        .list_clients(t.id)
        .await
        .unwrap()
        .into_iter()
        .map(|c| c.client_id)
        .collect();
    assert_eq!(ids, ["app-a", "app-b"]);
    let mut rotated = a.clone();
    rotated.kind = ClientKind::Public;
    s.update_client(rotated.clone()).await.unwrap();
    assert_eq!(s.client("app-b").await.unwrap(), Some(rotated));
    let mut moved = a;
    moved.tenant_id = t2.id;
    assert!(matches!(
        s.update_client(moved).await,
        Err(StoreError::Invalid(_))
    ));
    assert_eq!(
        s.update_client(mk("ghost", t.id)).await,
        Err(StoreError::NotFound)
    );
}

async fn change_requests(s: S) {
    let (t, other) = (with_tenant(&s, "acme").await, with_tenant(&s, "beta").await);
    let mk = |id: &str, tenant: &Tenant, asked_at, change| ChangeRequest {
        id: id.into(),
        tenant_id: tenant.id,
        user_id: UserId::generate(),
        change,
        asked_by: UserId::generate(),
        asked_at,
        expires_at: asked_at + 100,
        serials: (3, 4),
        sealed: format!("sealed {id}"),
        for_operators: (id == "a").then(|| "iams_request_…".into()),
    };
    let role = RoleId::generate();
    let email = "new@acme.example".to_string();
    let later = mk(
        "a",
        &t,
        20,
        Opening::Role {
            role,
            until: Some(99),
        },
    );
    let first = mk("b", &t, 10, Opening::Email { email });
    let theirs = mk("c", &other, 5, Opening::MfaReset);
    let enable = mk("d", &t, 20, Opening::Enable);
    for r in [&later, &first, &theirs, &enable] {
        s.create_change_request(r.clone()).await.unwrap();
        assert_eq!(s.change_request(&r.id).await.unwrap().as_ref(), Some(r));
    }
    let again = s.create_change_request(mk("a", &t, 30, Opening::Enable));
    assert!(matches!(again.await, Err(StoreError::Conflict(_))));
    let all = s.list_change_requests(t.id).await.unwrap();
    assert_eq!(all, [first, later, enable]);

    // Two at once: one of them has removed it.
    let (x, y) = tokio::join!(s.delete_change_request("a"), s.delete_change_request("a"));
    assert_ne!(x.unwrap(), y.unwrap());
    assert!(!s.delete_change_request("a").await.unwrap());
    assert_eq!(s.change_request("a").await.unwrap(), None);

    assert_eq!(s.purge_expired(110).await.unwrap(), 2);
    let all = s.list_change_requests(t.id).await.unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].id, "d");
}

async fn pending(s: S) {
    let t = TenantId::generate();
    let p = flow("p", t, 100);
    s.create_pending(p.clone()).await.unwrap();
    assert!(matches!(
        s.create_pending(p.clone()).await,
        Err(StoreError::Conflict(_))
    ));
    assert_eq!(s.pending("p").await.unwrap(), Some(p.clone()));
    let mut a = p.clone();
    a.attempts = 1;
    s.update_pending(a).await.unwrap();
    let now = s.pending("p").await.unwrap().unwrap();
    assert_eq!((now.attempts, now.version), (1, 1));
    let mut stale = p.clone();
    stale.stage = LoginStage::SecondFactor {
        user_id: UserId::generate(),
        password_at: 5,
        ticket: String::new(),
    };
    assert!(matches!(
        s.update_pending(stale).await,
        Err(StoreError::Conflict(_))
    ));
    let mut adv = now.clone();
    let uid = UserId::generate();
    adv.stage = LoginStage::SecondFactor {
        user_id: uid,
        password_at: 5,
        ticket: String::new(),
    };
    s.update_pending(adv).await.unwrap();
    let taken = s.take_pending("p").await.unwrap().unwrap();
    assert_eq!(
        taken.stage,
        LoginStage::SecondFactor {
            user_id: uid,
            password_at: 5,
            ticket: String::new(),
        }
    );
    assert_eq!(taken.version, 2);
    assert!(s.take_pending("p").await.unwrap().is_none());
    assert!(s.pending("p").await.unwrap().is_none());
    assert_eq!(s.update_pending(taken).await, Err(StoreError::NotFound));
}

async fn codes(s: S) {
    let c = code("h", 100);
    s.put_code(c.clone()).await.unwrap();
    assert!(matches!(
        s.put_code(c.clone()).await,
        Err(StoreError::Conflict(_))
    ));
    match s.redeem_code("h").await.unwrap() {
        Redemption::Fresh(got) => {
            assert!(got.used);
            assert_eq!(got.nonce, c.nonce);
            assert_eq!(got.code_challenge, c.code_challenge);
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        s.redeem_code("h").await.unwrap(),
        Redemption::Replayed(_)
    ));
    assert_eq!(s.redeem_code("nope").await.unwrap(), Redemption::Missing);
}

async fn refresh(s: S) {
    let (u, u2, t) = (UserId::generate(), UserId::generate(), TenantId::generate());
    for r in [
        rt("a", "fam", u, t, 100),
        rt("b", "fam", u, t, 100),
        rt("c", "other", u, t, 100),
        rt("d", "solo", u2, t, 100),
    ] {
        s.put_refresh(r).await.unwrap();
    }
    assert!(matches!(
        s.put_refresh(rt("a", "x", u, t, 1)).await,
        Err(StoreError::Conflict(_))
    ));
    assert_eq!(s.refresh("a").await.unwrap().unwrap().family_id, "fam");
    assert!(s.refresh("zzz").await.unwrap().is_none());
    match s.consume_refresh("a").await.unwrap() {
        Redemption::Fresh(t) => assert!(t.consumed),
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        s.consume_refresh("a").await.unwrap(),
        Redemption::Replayed(_)
    ));
    // "a" consumed, "b" active: one active token revoked.
    assert_eq!(s.revoke_family("fam", 10).await.unwrap(), 1);
    assert!(s.refresh("b").await.unwrap().unwrap().revoked);
    assert!(matches!(
        s.consume_refresh("b").await.unwrap(),
        Redemption::Replayed(_)
    ));
    assert_eq!(s.revoke_family("fam", 10).await.unwrap(), 0);
    assert_eq!(s.revoke_user_tokens(u).await.unwrap(), 1);
    assert_eq!(s.revoke_user_tokens(u).await.unwrap(), 0);
    assert!(matches!(
        s.consume_refresh("d").await.unwrap(),
        Redemption::Fresh(_)
    ));
    assert_eq!(s.consume_refresh("zzz").await.unwrap(), Redemption::Missing);
}

/// Whoever renews all day leaves only so many behind, and somebody who shows an
/// old one is still found out.
async fn used_tokens(s: S) {
    let (u, t) = (UserId::generate(), TenantId::generate());
    let token = |n: u64| RefreshToken {
        issued_at: 5 + n / 50,
        ..rt(&format!("token {n}"), "fam", u, t, 100)
    };
    let last = USED_TOKENS_KEPT + 30;
    s.put_refresh(rt("another", "other", u, t, 100))
        .await
        .unwrap();
    s.put_refresh(token(0)).await.unwrap();
    for n in 1..=last {
        let used = s.consume_refresh(&format!("token {}", n - 1)).await;
        assert!(matches!(used.unwrap(), Redemption::Fresh(_)), "{n}");
        s.put_refresh(token(n)).await.unwrap();
    }
    for n in 0..last {
        let again = s.consume_refresh(&format!("token {n}")).await.unwrap();
        if n < last - USED_TOKENS_KEPT {
            assert_eq!(again, Redemption::Missing, "{n}");
            continue;
        }
        let Redemption::Replayed(it) = again else {
            panic!("{n}: {again:?}")
        };
        let whose = (&*it.family_id, &*it.client_id, it.tenant_id, it.user_id);
        assert_eq!(whose, ("fam", "c", t, u));
        assert!(it.consumed && !it.revoked && it.expires_at == 100);
    }
    let family = s.family_marked("mark of fam").await.unwrap().unwrap();
    let whose = (&*family.family_id, &*family.client_id, family.user_id);
    assert_eq!(whose, ("fam", "c", u));
    for nobody in ["", "mark of nobody"] {
        assert!(s.family_marked(nobody).await.unwrap().is_none());
    }
    // The one in use is not among them.
    let newest = s.consume_refresh(&format!("token {last}")).await.unwrap();
    assert!(matches!(newest, Redemption::Fresh(_)));
    // Nor is what others use.
    let another = s.consume_refresh("another").await.unwrap();
    assert!(matches!(another, Redemption::Fresh(_)));
}

/// What ends a family also ends what somebody is about to add to it.
async fn ended_families(s: S) {
    let (u, t) = (UserId::generate(), TenantId::generate());
    s.put_refresh(rt("a", "fam", u, t, 100)).await.unwrap();
    s.consume_refresh("a").await.unwrap();
    assert_eq!(s.revoke_family("fam", 10).await.unwrap(), 0);
    let late = s.put_refresh(rt("b", "fam", u, t, 100)).await;
    assert_eq!(late, Err(StoreError::Ended));
    assert!(s.refresh("b").await.unwrap().is_none());
    assert_eq!(s.consume_refresh("b").await.unwrap(), Redemption::Missing);
    // The same if there is nothing yet: a code was used twice at once.
    assert_eq!(s.revoke_family("new", 10).await.unwrap(), 0);
    let late = s.put_refresh(rt("c", "new", u, t, 100)).await;
    assert_eq!(late, Err(StoreError::Ended));
    s.put_refresh(rt("d", "other", u, t, 100)).await.unwrap();
    // Not remembered for ever, but for longer than any request takes.
    s.purge_expired(9 + ENDED_FAMILY_SECS).await.unwrap();
    let late = s.put_refresh(rt("c", "new", u, t, 100)).await;
    assert_eq!(late, Err(StoreError::Ended));
    s.purge_expired(10 + ENDED_FAMILY_SECS).await.unwrap();
    s.put_refresh(rt("c", "new", u, t, 100)).await.unwrap();
}

/// Instances that wait for their keys ask with letters, and get them that way. No server has
/// anything to do with those, so only the stores themselves keep them.
pub async fn keeps_letters(s: &dyn Store) {
    assert!(s.letters(5).await.unwrap().is_empty());
    for n in 1..=3 {
        s.send_letter(&format!("letter {n}"), n).await.unwrap();
    }
    assert_eq!(s.letters(2).await.unwrap(), ["letter 3", "letter 2"]);
    // Whoever wanted those has given up.
    s.send_letter("new", LETTERS_KEPT_SECS + 2).await.unwrap();
    assert_eq!(s.letters(5).await.unwrap(), ["new", "letter 3"]);
}

/// To be called with a store that keeps `most` unfinished sign-ins. A flood of
/// them must not push out other people.
pub async fn too_many_sign_ins(s: Arc<dyn Store>, most: usize) {
    assert!(most >= 100, "it is a matter of hundredths");
    let t = TenantId::generate();
    let step = |user| LoginStage::SecondFactor {
        user_id: user,
        password_at: 5,
        ticket: String::new(),
    };
    // The oldest of all.
    for n in 0..5 {
        for (id, typed) in [("mistyped", true), ("password", false)] {
            let mut p = flow(&format!("{id} {n}"), t, 100);
            s.create_pending(p.clone()).await.unwrap();
            if typed {
                p.attempts = 1;
            } else {
                p.stage = step(UserId::generate());
            }
            s.update_pending(p).await.unwrap();
        }
    }
    for n in 0..most as u64 * 3 {
        let p = flow(&format!("flood {n}"), t, 200 + n);
        s.create_pending(p).await.unwrap();
    }
    let mut kept = 0;
    for n in 0..most as u64 * 3 {
        kept += usize::from(s.pending(&format!("flood {n}")).await.unwrap().is_some());
    }
    assert!(kept <= most + most / 50, "{kept} of the flood");
    assert!(kept >= most / 2, "only {kept} are left");
    let newest = format!("flood {}", most * 3 - 1);
    assert!(s.pending(&newest).await.unwrap().is_some());
    for n in 0..5 {
        for id in ["mistyped", "password"] {
            let theirs = s.pending(&format!("{id} {n}")).await.unwrap();
            assert!(theirs.is_some(), "{id} {n} was pushed out");
        }
    }
    // Somebody types something wrong into every page they open. During an
    // attack, that leads to another page.
    let undisclosed = LoginStage::Undisclosed {
        user_id: None,
        password_at: 5,
        ticket: None,
        by_mail: false,
        tries: 1,
    };
    for (flood, stage) in [("typed", LoginStage::Password), ("in vain", undisclosed)] {
        let reading = format!("reading, {flood}");
        for n in 0..most as u64 * 3 {
            if n == most as u64 {
                s.create_pending(flow(&reading, t, 90_000)).await.unwrap();
            }
            let mut p = flow(&format!("{flood} {n}"), t, 100_000 + n);
            s.create_pending(p.clone()).await.unwrap();
            p.attempts = 1;
            p.stage = stage.clone();
            s.update_pending(p).await.unwrap();
        }
        let new = s.pending(&reading).await.unwrap();
        assert!(new.is_some(), "nobody can sign in any more");
        for n in 0..5 {
            let theirs = s.pending(&format!("password {n}")).await.unwrap();
            assert!(theirs.is_some(), "password {n} was pushed out");
        }
        let mut kept = 0;
        for n in 0..most as u64 * 3 {
            kept += usize::from(s.pending(&format!("{flood} {n}")).await.unwrap().is_some());
        }
        assert!(kept <= most + most / 50, "{kept} of the second flood");
        assert!(kept >= most / 3, "only {kept} are left");
    }
}

async fn used_once(s: S) {
    let first = async |what: &str, purpose: &str, until, now| {
        s.first_time(what, purpose, until, now).await.unwrap()
    };
    assert!(first("a", "", 10, 0).await);
    assert!(!first("a", "", 99, 5).await);
    assert!(!first("a", "", 10, 10).await, "until then, and no longer");
    assert!(first("b", "", 10, 10).await);
    assert!(first("a", "", 20, 11).await);
    // For the same purpose, it can take more than one attempt.
    assert!(first("c", "alice", 10, 0).await);
    assert!(first("c", "alice", 99, 1).await);
    assert!(!first("c", "bob", 10, 1).await);
    assert!(!first("c", "", 10, 1).await);
    // Which doesn't put off when it is over.
    assert!(first("c", "bob", 20, 11).await);
    // Whoever looks after the store has not forgotten anything too early.
    s.purge_expired(20).await.unwrap();
    assert!(!first("c", "", 30, 20).await);
    assert_eq!(s.purge_expired(21).await.unwrap(), 2);
    assert_eq!(s.purge_expired(21).await.unwrap(), 0);
    assert!(first("c", "", 30, 21).await);
}

async fn budgets(s: S) {
    let spend = async |who: &str, now| s.spend(who, 3, 3600, now).await.unwrap();
    for _ in 0..3 {
        assert_eq!(spend("alice", 1000).await, None);
    }
    assert_eq!(spend("alice", 1000).await, Some(1200));
    assert_eq!(spend("alice", 1600).await, Some(600));
    assert_eq!(spend("bob", 1000).await, None, "has one of their own");
    // They come back one by one, and asking for more in vain costs nothing.
    assert_eq!(spend("alice", 2199).await, Some(1));
    assert_eq!(spend("alice", 2200).await, None);
    assert_eq!(spend("alice", 2200).await, Some(1200));
    s.purge_expired(2300).await.unwrap();
    assert_eq!(spend("alice", 2300).await, Some(1100), "not full yet");
    // Never more than there are at once.
    s.purge_expired(1_000_000).await.unwrap();
    for _ in 0..3 {
        assert_eq!(spend("alice", 1_000_000).await, None);
    }
    assert!(spend("alice", 1_000_000).await.is_some());
    // An instance whose clock is behind gets nothing for it.
    assert!(
        spend("alice", 999_000)
            .await
            .is_some_and(|wait| wait > 1200)
    );
    // More than one for each second.
    for _ in 0..7000 / 100 {
        assert_eq!(s.spend("many", 7000, 3600, 5).await.unwrap(), None);
    }
}

async fn messages(s: S) {
    let read = async |after, since, most| {
        let read = s.told_instances(after, since, most).await.unwrap();
        let ids: Vec<_> = read.iter().map(|m| m.id).collect();
        assert!(ids.is_sorted_by(|a, b| a < b), "{ids:?}");
        let bodies = read.into_iter().map(|m| (m.body, m.at));
        (bodies.collect::<Vec<_>>(), ids.last().copied())
    };
    let said = |n: u64| (format!("message {n}"), n);
    assert_eq!(read(0, 0, 10).await, (vec![], None));
    for n in 1..=3 {
        s.tell_instances(&said(n).0, n).await.unwrap();
    }
    let (all, last) = read(0, 0, 10).await;
    assert_eq!(all, [said(1), said(2), said(3)]);
    let last = last.unwrap();
    assert_eq!(read(last, 0, 10).await.0, []);
    assert_eq!(read(last - 1, 0, 10).await.0, [said(3)]);
    assert_eq!(read(0, 2, 10).await.0, [said(2), said(3)]);
    assert_eq!(read(0, 0, 2).await.0, [said(2), said(3)], "the latest");
    s.purge_expired(MESSAGES_KEPT_SECS + 2).await.unwrap();
    assert_eq!(read(0, 0, 10).await.0, [said(3)]);
    s.tell_instances("later", 9).await.unwrap();
    assert!(read(last, 0, 10).await.1.unwrap() > last);
}

async fn audit_ends(s: S) {
    let kept = async || s.audit_ends().await.unwrap();
    assert!(kept().await.is_empty());
    s.keep_audit_end("one", "at 5", 100).await.unwrap();
    s.keep_audit_end("two", "at 7", 101).await.unwrap();
    assert_eq!(kept().await, ["at 7", "at 5"]);
    s.keep_audit_end("one", "at 6", 102).await.unwrap();
    assert_eq!(kept().await, ["at 6", "at 7"]);
    // However long ago.
    s.purge_expired(u64::from(u32::MAX)).await.unwrap();
    assert_eq!(kept().await, ["at 6", "at 7"]);
}

async fn lists_of_records(s: S) {
    let list = async |kind, after: Option<&str>, most| {
        let listed = s.list_records(kind, after, most).await.unwrap();
        assert!(
            listed
                .iter()
                .all(|l| l.signature == format!("nobody {}", l.serial))
        );
        let listed = listed.into_iter().map(|l| (l.id, l.serial));
        listed.collect::<Vec<_>>()
    };
    for kind in RecordKind::ALL {
        assert_eq!(list(kind, None, 10).await, []);
    }
    let (acme, globex) = (
        with_tenant(&s, "acme").await,
        with_tenant(&s, "globex").await,
    );
    let card = |serial| Card {
        serial,
        signature: format!("nobody {serial}"),
        mark: Some(format!("mark {serial}")),
    };
    let mut all = [Vec::new(), Vec::new(), Vec::new()];
    let of = [&acme, &globex, &acme, &globex, &acme];
    for (tenant, (n, serial)) in of.into_iter().zip((10..).enumerate()) {
        let mut user = User {
            card: card(serial),
            ..User::new(tenant.id, format!("user{n}"), 1)
        };
        if n == 0 {
            // IAMS doesn't make this one, but somebody else may.
            user.id = UserId::from_slice(&[0; 16]).unwrap();
        }
        all[0].push((user.id.to_string(), serial));
        let id = user.id;
        s.create_user(user).await.unwrap();
        assert_eq!(s.user(id).await.unwrap().unwrap().card, card(serial));
        let role = Role {
            id: RoleId::generate(),
            tenant_id: tenant.id,
            name: format!("role{n}"),
            description: None,
            permissions: BTreeSet::new(),
            created_at: 1,
            card: card(serial),
        };
        all[1].push((role.id.to_string(), serial));
        s.create_role(role).await.unwrap();
        // A dictionary has them in another order.
        let id = ["b", "a_1", "a-1", "B", "a1"][n];
        let client = OAuthClient {
            client_id: id.into(),
            tenant_id: tenant.id,
            name: "App".into(),
            kind: ClientKind::Public,
            redirect_uris: Vec::new(),
            allowed_scopes: BTreeSet::new(),
            backchannel_logout_uri: None,
            networks: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            own_sign_in: false,
            created_at: 1,
            card: card(serial),
        };
        all[2].push((id.to_string(), serial));
        s.create_client(client).await.unwrap();
    }
    for (kind, mut all) in RecordKind::ALL.into_iter().zip(all) {
        all.sort();
        assert_eq!(list(kind, None, 10).await, all, "{kind}");
        assert_eq!(list(kind, None, 5).await, all);
        assert_eq!(list(kind, None, 2).await, all[..2]);
        assert_eq!(list(kind, Some(&all[1].0), 2).await, all[2..4]);
        assert_eq!(list(kind, Some(&all[3].0), 2).await, all[4..]);
        assert_eq!(list(kind, Some(&all[4].0), 2).await, []);
    }
    let mut first = s.user_by_username(acme.id, "user0").await.unwrap().unwrap();
    first.card = card(99);
    let id = first.id.to_string();
    s.update_user(first).await.unwrap();
    let listed = list(RecordKind::Account, None, 10).await;
    assert!(listed.contains(&(id, 99)));
}

async fn keepers(s: S) {
    let read = async |after, most| {
        let read = s.told_keepers(after, most).await.unwrap();
        let ids: Vec<_> = read.iter().map(|m| m.id).collect();
        assert!(ids.is_sorted_by(|a, b| a < b), "{ids:?}");
        let bodies = read.into_iter().map(|m| (m.body, m.at));
        (bodies.collect::<Vec<_>>(), ids.last().copied())
    };
    let said = |n: u64| (format!("message {n}"), n);
    assert_eq!(read(0, 10).await, (vec![], None));
    for n in 1..=3 {
        s.tell_keepers(&said(n).0, n).await.unwrap();
    }
    s.tell_instances("something else", 4).await.unwrap();
    let (some, last) = read(0, 2).await;
    assert_eq!(some, [said(1), said(2)], "none is left out");
    assert_eq!(read(last.unwrap(), 2).await.0, [said(3)]);
    // Long after messages between servers are gone.
    s.purge_expired(KEEPER_MESSAGES_KEPT_SECS + 2)
        .await
        .unwrap();
    assert_eq!(read(0, 10).await.0, [said(3)]);

    let there = async || {
        let mut there = s.keepers().await.unwrap();
        there.sort();
        there
    };
    assert!(there().await.is_empty());
    s.show_keeper("one", "one at 5", 5).await.unwrap();
    s.show_keeper("two", "two at 6", 6).await.unwrap();
    assert_eq!(there().await, ["one at 5", "two at 6"]);
    s.show_keeper("one", "one at 7", 7).await.unwrap();
    assert_eq!(there().await, ["one at 7", "two at 6"]);
    s.purge_expired(KEEPERS_KEPT_SECS + 6).await.unwrap();
    assert_eq!(there().await, ["one at 7"]);

    assert!(s.orders(5).await.unwrap().is_empty());
    for n in 1..=3 {
        s.give_order(&format!("order {n}"), n).await.unwrap();
    }
    assert_eq!(s.orders(2).await.unwrap(), ["order 3", "order 2"]);
    // An instance may come back after years.
    s.purge_expired(100 * KEEPERS_KEPT_SECS).await.unwrap();
    assert_eq!(s.orders(5).await.unwrap().len(), 3);
}

/// At several instances in the same moment.
async fn concurrently_used_and_spent(s: S) {
    let tasks = (0..32).map(|n| {
        let s = s.clone();
        tokio::spawn(async move {
            let who = if n % 2 == 0 { "alice" } else { "bob" };
            (
                s.first_time("race", "", 100, 10).await.unwrap(),
                s.first_time("for one", who, 100, 10).await.unwrap(),
                s.spend("race", 5, 3600, 10).await.unwrap().is_none(),
            )
        })
    });
    let (mut first, mut for_one, mut spent) = (0, 0, 0);
    for task in tasks.collect::<Vec<_>>() {
        let (a, b, c) = task.await.unwrap();
        first += u32::from(a);
        for_one += u32::from(b);
        spent += u32::from(c);
    }
    assert_eq!((first, for_one, spent), (1, 16, 5));
}

async fn purge(s: S) {
    let (u, t) = (UserId::generate(), TenantId::generate());
    s.put_refresh(rt("old", "f", u, t, 50)).await.unwrap();
    s.put_refresh(rt("new", "f", u, t, 1_000)).await.unwrap();
    s.create_pending(flow("old", t, 60)).await.unwrap();
    s.create_pending(flow("new", t, 1_000)).await.unwrap();
    // Codes are kept 10 minutes past expiry so late replays are still caught.
    s.put_code(code("old", 10)).await.unwrap();
    s.put_code(code("recent", 99)).await.unwrap();
    assert_eq!(s.purge_expired(650).await.unwrap(), 3);
    assert!(s.refresh("old").await.unwrap().is_none());
    assert!(s.refresh("new").await.unwrap().is_some());
    assert!(s.pending("old").await.unwrap().is_none());
    assert!(s.pending("new").await.unwrap().is_some());
    assert_eq!(s.redeem_code("old").await.unwrap(), Redemption::Missing);
    assert!(matches!(
        s.redeem_code("recent").await.unwrap(),
        Redemption::Fresh(_)
    ));
}

async fn concurrent_single_use(s: S) {
    s.put_code(code("race", 100)).await.unwrap();
    let (u, t) = (UserId::generate(), TenantId::generate());
    s.put_refresh(rt("race", "f", u, t, 100)).await.unwrap();
    let mut tasks = Vec::new();
    for _ in 0..32 {
        let s = s.clone();
        tasks.push(tokio::spawn(async move {
            let c = matches!(s.redeem_code("race").await.unwrap(), Redemption::Fresh(_));
            let r = matches!(
                s.consume_refresh("race").await.unwrap(),
                Redemption::Fresh(_)
            );
            (c, r)
        }));
    }
    let (mut codes, mut tokens) = (0, 0);
    for t in tasks {
        let (c, r) = t.await.unwrap();
        codes += usize::from(c);
        tokens += usize::from(r);
    }
    assert_eq!((codes, tokens), (1, 1), "exactly one winner each");
}

/// A thief renews without a pause while the owner's application shows the token
/// from before.
async fn concurrent_end_of_a_family(s: S) {
    let (u, t) = (UserId::generate(), TenantId::generate());
    for round in 0..20 {
        let family = format!("family {round}");
        let first = format!("{round}/0");
        s.put_refresh(rt(&first, &family, u, t, 100)).await.unwrap();
        let thief = tokio::spawn({
            let (s, family) = (s.clone(), family.clone());
            async move {
                for n in 0..10_000 {
                    let used = s.consume_refresh(&format!("{round}/{n}")).await.unwrap();
                    if !matches!(used, Redemption::Fresh(_)) {
                        return format!("{round}/{n}");
                    }
                    tokio::task::yield_now().await;
                    let next = format!("{round}/{}", n + 1);
                    match s.put_refresh(rt(&next, &family, u, t, 100)).await {
                        Ok(()) => {}
                        Err(StoreError::Ended) => return next,
                        Err(e) => panic!("{e}"),
                    }
                }
                panic!("nothing has stopped the thief");
            }
        });
        tokio::time::sleep(std::time::Duration::from_micros(500 * round)).await;
        s.revoke_family(&family, 10).await.unwrap();
        let last = thief.await.unwrap();
        let left = s.consume_refresh(&last).await.unwrap();
        assert!(!matches!(left, Redemption::Fresh(_)), "{left:?}");
        assert_eq!(s.revoke_family(&family, 10).await.unwrap(), 0);
    }
}

async fn concurrent_reservations(s: S) {
    let t = with_tenant(&s, "acme").await;
    let u = User::new(t.id, "alice".into(), 1);
    s.create_user(u.clone()).await.unwrap();
    let p = LockoutPolicy {
        max_failures: 5,
        lock_secs: 60,
    };
    let mut tasks = Vec::new();
    for _ in 0..40 {
        let s = s.clone();
        tasks.push(tokio::spawn(async move {
            let from = Browser::New;
            s.reserve_login_attempt(u.id, from, 10, &p).await.unwrap() == LoginGate::Reserved
        }));
    }
    let mut reserved = 0;
    for t in tasks {
        reserved += usize::from(t.await.unwrap());
    }
    assert_eq!(reserved, 5, "never more checks in flight than the budget");
    let user = s.user(u.id).await.unwrap().unwrap();
    assert_eq!(user.attempts.pending_attempts, 5);
}

/// Administrators hear of it once.
async fn concurrently_held_back(s: S) {
    let t = with_tenant(&s, "acme").await;
    let u = User::new(t.id, "alice".into(), 1);
    s.create_user(u.clone()).await.unwrap();
    let hold_back = |n: u64| {
        let s = s.clone();
        tokio::spawn(async move { s.hold_back(u.id, 10 + n).await.unwrap() })
    };
    let tasks: Vec<_> = (0..16).map(hold_back).collect();
    let mut news = 0;
    for t in tasks {
        news += usize::from(t.await.unwrap());
    }
    assert_eq!(news, 1);
}

async fn concurrent_updates(s: S) {
    let t = with_tenant(&s, "acme").await;
    let u = User::new(t.id, "alice".into(), 1);
    s.create_user(u.clone()).await.unwrap();
    let base = s.user(u.id).await.unwrap().unwrap();
    let mut tasks = Vec::new();
    for i in 0..16 {
        let (s, mut copy) = (s.clone(), base.clone());
        tasks.push(tokio::spawn(async move {
            copy.display_name = Some(format!("writer {i}"));
            s.update_user(copy).await.is_ok()
        }));
    }
    let mut ok = 0;
    for t in tasks {
        ok += usize::from(t.await.unwrap());
    }
    assert_eq!(ok, 1, "exactly one writer with the same version wins");
}
