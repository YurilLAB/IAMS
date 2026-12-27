//! What somebody gets who can change the store, and nothing else.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use common::*;
use iams_core::model::{
    AuthCode, Browser, ChangeRequest, OAuthClient, PendingAuthorization, RefreshToken, Role,
    Tenant, TotpEnrollment, User, UserStatus, Wrong,
};
use iams_core::password::PasswordHasher;
use iams_core::policy::LockoutPolicy;
use iams_core::{IdleUsers, LoginGate, Redemption, RoleId, Store, StoreError, TenantId, UserId};
use iams_crypto::{b64, random};
use iams_mfa::totp;
use iams_oidc::PasskeyPolicy;
use iams_oidc::authority::Proof;
use iams_oidc::authorize::AuthorizeOutcome;
use iams_oidc::introspect::IntrospectRequest;
use iams_oidc::login::{LoginOutcome, SecondFactorForm};
use iams_oidc::passkey::PasskeySetupForm;
use iams_webauthn::testing::Authenticator;
use parking_lot::Mutex;

/// Somebody's browser at the sign-in page.
struct Page {
    id: String,
    cookie: String,
    challenge: String,
}

async fn page(h: &H) -> Page {
    let (_, challenge) = pkce();
    let request = params("web", WEB_REDIRECT, "openid offline_access", &challenge);
    match h.p.authorize(request).await.unwrap() {
        AuthorizeOutcome::Login {
            pending,
            flow_secret,
            passkey,
            ..
        } => Page {
            id: pending.id,
            cookie: flow_secret,
            challenge: passkey.map(|p| p.challenge).unwrap_or_default(),
        },
        other => panic!("{other:?}"),
    }
}

fn count(h: &H, action: &str) -> usize {
    let records = h.audit.records();
    records.iter().filter(|r| r.action == action).count()
}

/// The ticket of somebody who is signing in is in the store, but it is for
/// their browser. Otherwise the passkey would open the account for good.
#[tokio::test]
async fn nobody_registers_a_passkey_with_a_ticket_from_the_store() {
    let mut h = harness().await;
    h.p.config.passkeys = PasskeyPolicy::Offer;
    h.apply_settings();
    // Alice has an authenticator app, too.
    let seed = totp::generate_secret().to_vec();
    let mut alice = h.user.clone();
    alice.mfa.totp = Some(TotpEnrollment {
        sealed_secret: h.sealed_seed(alice.id, &seed),
        last_used_step: None,
        enrolled_at: START,
    });
    h.put_user(alice).await;
    let theirs = page(&h).await;
    password(&h, &theirs.id, &theirs.cookie, PASSWORD).await;
    let code = totp::code_at(&seed, h.p.clock.now(), &totp::TotpConfig::default());
    let form = SecondFactorForm {
        pending: theirs.id.clone(),
        code: code.as_str().into(),
    };
    let done = h.p.submit_second_factor(form, Some(&theirs.cookie), None);
    let done = done.await.unwrap();
    assert!(
        matches!(done, LoginOutcome::PasskeySetup { .. }),
        "{done:?}"
    );

    // From here on, only the store and a browser.
    let seen = h.raw.pending(&theirs.id).await.unwrap().unwrap();
    let mine = page(&h).await;
    let mut row = h.raw.pending(&mine.id).await.unwrap().unwrap();
    row.stage = seen.stage;
    h.raw.update_pending(row).await.unwrap();
    let made = Authenticator::new(ISSUER).create(&mine.challenge);
    let form = PasskeySetupForm {
        pending: mine.id.clone(),
        client_data: b64::encode(made.client_data),
        attestation_object: b64::encode(made.attestation_object),
        name: "Not Alice's".into(),
        transports: String::new(),
    };
    let done = h.p.register_passkey(form, Some(&mine.cookie), None).await;
    assert!(!matches!(done, Ok(LoginOutcome::Redirect(_))), "{done:?}");
    let alice = h.p.store.user(h.user.id).await.unwrap().unwrap();
    assert!(alice.mfa.passkeys.is_empty());
    assert_eq!(count(&h, "system.keeper_alarm"), 1);

    // Alice goes on, in her own browser.
    let form = iams_oidc::passkey::ContinueForm {
        pending: theirs.id.clone(),
    };
    let done = h.p.continue_after_setup(form, Some(&theirs.cookie), None);
    code_from(done.await.unwrap());
}

async fn swapped() -> (H, Arc<Swapped>) {
    let raw = Arc::new(Swapped {
        inner: default_store().await,
        rows: Mutex::default(),
        names: Mutex::default(),
        more: Mutex::default(),
    });
    let h = harness_with_arc(PasswordHasher::insecure_fast_for_tests(), raw.clone()).await;
    (h, raw)
}

async fn boss(h: &H) -> User {
    let mut boss = User::new(h.user.tenant_id, "boss".into(), START);
    boss.email = Some("boss@acme.example".into());
    boss.password_hash = Some(h.p.hasher.hash(&random::token()).unwrap());
    let boss = h.signed(boss);
    h.p.store.create_user(boss.clone()).await.unwrap();
    boss
}

/// The record of her boss is genuine, and not Alice's.
#[tokio::test]
async fn an_account_is_only_itself() {
    let (h, raw) = swapped().await;
    let boss = boss(&h).await;
    let tokens = sign_in_web(&h, "openid profile email offline_access").await;
    let header = format!("Bearer {}", &*tokens.access_token);
    let ask = async |token: &str| {
        let request = IntrospectRequest {
            token: Some(token.into()),
            ..IntrospectRequest::default()
        };
        let said = h.p.introspect(request, web_creds(&h), None).await.unwrap();
        said["active"].as_bool().unwrap()
    };
    let refresh = tokens.refresh_token.as_deref().unwrap();
    assert!(ask(&tokens.access_token).await && ask(refresh).await);
    raw.rows.lock().insert(h.user.id, boss.id);
    let said = h.p.userinfo(Some(header.as_str())).await.unwrap();
    assert!(said.is_err(), "{said:?}");
    assert!(!ask(&tokens.access_token).await && !ask(refresh).await);
    assert!(h.p.store.user(h.user.id).await.unwrap().is_none());
    let refused = h.audit.records();
    let refused = refused.iter().find(|r| r.action == "system.record_refused");
    let refused = refused.unwrap();
    assert_eq!(refused.details["reason"], "in the place of another one");
    assert_eq!(count(&h, "system.record_refused"), 1);
}

/// Whoever looks at a token compares the account with it as well.
#[tokio::test]
async fn a_token_is_for_the_account_that_it_names() {
    let (mut h, raw) = swapped().await;
    let boss = boss(&h).await;
    let tokens = sign_in_web(&h, "openid offline_access").await;
    let header = format!("Bearer {}", &*tokens.access_token);
    // Nothing else checks what comes from this one.
    h.p.store = raw.clone();
    assert!(h.p.userinfo(Some(header.as_str())).await.unwrap().is_ok());
    raw.rows.lock().insert(h.user.id, boss.id);
    let said = h.p.userinfo(Some(header.as_str())).await.unwrap();
    assert!(said.is_err(), "{said:?}");
    for token in [
        &*tokens.access_token,
        tokens.refresh_token.as_deref().unwrap(),
    ] {
        let request = IntrospectRequest {
            token: Some(token.into()),
            ..IntrospectRequest::default()
        };
        let said = h.p.introspect(request, web_creds(&h), None).await.unwrap();
        assert_eq!(said["active"], false);
    }
}

/// Neither is a role or an application, or whoever has the name of somebody
/// else.
#[tokio::test]
async fn a_name_stands_for_one_record() {
    let (h, raw) = swapped().await;
    let tenant = h.user.tenant_id;
    boss(&h).await;
    for name in ["admin", "employee"] {
        let role = Role {
            id: RoleId::generate(),
            tenant_id: tenant,
            name: name.into(),
            description: None,
            permissions: Default::default(),
            created_at: START,
            card: Default::default(),
        };
        let role = ask(&h.setup).sign_role(role, Proof::Setup).unwrap();
        h.p.store.create_role(role).await.unwrap();
    }
    let store = &h.p.store;
    let found = async || {
        (
            store.user_by_username(tenant, "boss").await.unwrap(),
            store.role_by_name(tenant, "employee").await.unwrap(),
            store.client("web").await.unwrap(),
        )
    };
    assert!(matches!(found().await, (Some(_), Some(_), Some(_))));
    for (row, content) in [("boss", "alice"), ("employee", "admin"), ("web", "spa")] {
        raw.names.lock().insert(row.into(), content.into());
    }
    assert!(matches!(found().await, (None, None, None)));
    assert_eq!(count(&h, "system.record_refused"), 3);
}

/// An administrator sees each account once, and as it is now.
#[tokio::test]
async fn copies_are_not_in_lists() {
    let (h, raw) = swapped().await;
    let before = h.user.clone();
    let mut disabled = before.clone();
    disabled.status = UserStatus::Disabled;
    h.clock.advance(1);
    h.put_user(disabled).await;
    let elsewhere = h.signed(User::new(TenantId::generate(), "eve".into(), START));
    *raw.more.lock() = vec![elsewhere, before.clone(), before];
    let list = h.p.store.list_users(h.user.tenant_id).await.unwrap();
    let list: Vec<_> = list.iter().map(|u| (&*u.username, u.status)).collect();
    assert_eq!(list, [("alice", UserStatus::Disabled)]);
    assert_eq!(count(&h, "system.record_refused"), 2, "once each");
}

/// The search goes by ID, a number of accounts at a time.
#[tokio::test]
async fn planted_accounts_do_not_stop_the_search_for_unused_ones() {
    const DAY: u64 = 24 * 60 * 60;
    let (h, raw) = swapped().await;
    for n in 0..130 {
        let mut planted = User::new(h.user.tenant_id, format!("a{n}"), START);
        let id = format!("\"00000000-0000-4000-8000-{n:012}\"");
        planted.id = serde_json::from_str(&id).unwrap();
        // Some are copies of a genuine one.
        if n % 2 == 0 {
            raw.rows.lock().insert(planted.id, h.user.id);
        }
        h.raw.create_user(planted).await.unwrap();
    }
    // IAMS is running all the time.
    for _ in 0..46 {
        h.clock.advance(DAY);
        h.p.authority.notices().unwrap();
    }
    let done = h.p.switch_off_unused().await.unwrap();
    let off: Vec<_> = done.switched_off.iter().map(|u| &u.username).collect();
    assert_eq!(off, ["alice"]);
}

/// A store in which somebody has copied the contents of rows into others.
#[derive(Debug)]
struct Swapped {
    inner: Arc<dyn Store>,
    /// Row, and whose contents it has.
    rows: Mutex<HashMap<UserId, UserId>>,
    /// The same by name, for accounts, roles and applications.
    names: Mutex<HashMap<String, String>>,
    /// What else is in the table of accounts.
    more: Mutex<Vec<User>>,
}

impl Swapped {
    fn name(&self, asked: &str) -> String {
        let names = self.names.lock();
        names.get(asked).map_or(asked, |n| n).to_string()
    }
}

#[async_trait]
impl Store for Swapped {
    async fn create_tenant(&self, tenant: Tenant) -> Result<(), StoreError> {
        self.inner.create_tenant(tenant).await
    }
    async fn tenant(&self, id: TenantId) -> Result<Option<Tenant>, StoreError> {
        self.inner.tenant(id).await
    }
    async fn tenant_by_slug(&self, slug: &str) -> Result<Option<Tenant>, StoreError> {
        self.inner.tenant_by_slug(slug).await
    }
    async fn list_tenants(&self) -> Result<Vec<Tenant>, StoreError> {
        self.inner.list_tenants().await
    }

    async fn create_user(&self, user: User) -> Result<(), StoreError> {
        self.inner.create_user(user).await
    }
    async fn user(&self, id: UserId) -> Result<Option<User>, StoreError> {
        let id = self.rows.lock().get(&id).copied().unwrap_or(id);
        self.inner.user(id).await
    }
    async fn user_by_username(
        &self,
        tenant: TenantId,
        username: &str,
    ) -> Result<Option<User>, StoreError> {
        let username = self.name(username);
        self.inner.user_by_username(tenant, &username).await
    }
    async fn update_user(&self, user: User) -> Result<(), StoreError> {
        self.inner.update_user(user).await
    }
    async fn reserve_login_attempt(
        &self,
        user: UserId,
        from: Browser,
        now: u64,
        policy: &LockoutPolicy,
    ) -> Result<LoginGate, StoreError> {
        self.inner
            .reserve_login_attempt(user, from, now, policy)
            .await
    }
    async fn fail_login_attempt(
        &self,
        user: UserId,
        from: Browser,
        wrong: Wrong,
        now: u64,
        policy: &LockoutPolicy,
    ) -> Result<Option<User>, StoreError> {
        let inner = &self.inner;
        let changed = inner.fail_login_attempt(user, from, wrong, now, policy);
        changed.await
    }
    async fn release_login_attempt(&self, user: UserId, from: Browser) -> Result<(), StoreError> {
        self.inner.release_login_attempt(user, from).await
    }
    async fn hold_back(&self, user: UserId, now: u64) -> Result<bool, StoreError> {
        self.inner.hold_back(user, now).await
    }
    async fn record_login_success(
        &self,
        user: UserId,
        from: Browser,
        now: u64,
    ) -> Result<(), StoreError> {
        self.inner.record_login_success(user, from, now).await
    }
    async fn list_users(&self, tenant: TenantId) -> Result<Vec<User>, StoreError> {
        let mut all = self.more.lock().clone();
        all.extend(self.inner.list_users(tenant).await?);
        Ok(all)
    }
    async fn idle_users(
        &self,
        then: u64,
        after: Option<UserId>,
        most: usize,
    ) -> Result<IdleUsers, StoreError> {
        let mut found = self.inner.idle_users(then, after, most).await?;
        for (id, user) in &mut found.users {
            if let Some(copied) = self.user(*id).await? {
                *user = copied;
            }
        }
        Ok(found)
    }

    async fn create_role(&self, role: Role) -> Result<(), StoreError> {
        self.inner.create_role(role).await
    }
    async fn role_by_name(&self, tenant: TenantId, name: &str) -> Result<Option<Role>, StoreError> {
        self.inner.role_by_name(tenant, &self.name(name)).await
    }
    async fn update_role(&self, role: Role) -> Result<(), StoreError> {
        self.inner.update_role(role).await
    }
    async fn list_roles(&self, tenant: TenantId) -> Result<Vec<Role>, StoreError> {
        self.inner.list_roles(tenant).await
    }

    async fn create_client(&self, client: OAuthClient) -> Result<(), StoreError> {
        self.inner.create_client(client).await
    }
    async fn client(&self, client_id: &str) -> Result<Option<OAuthClient>, StoreError> {
        self.inner.client(&self.name(client_id)).await
    }
    async fn update_client(&self, client: OAuthClient) -> Result<(), StoreError> {
        self.inner.update_client(client).await
    }
    async fn list_clients(&self, tenant: TenantId) -> Result<Vec<OAuthClient>, StoreError> {
        self.inner.list_clients(tenant).await
    }

    async fn create_pending(&self, pending: PendingAuthorization) -> Result<(), StoreError> {
        self.inner.create_pending(pending).await
    }
    async fn pending(&self, id: &str) -> Result<Option<PendingAuthorization>, StoreError> {
        self.inner.pending(id).await
    }
    async fn update_pending(&self, pending: PendingAuthorization) -> Result<(), StoreError> {
        self.inner.update_pending(pending).await
    }
    async fn take_pending(&self, id: &str) -> Result<Option<PendingAuthorization>, StoreError> {
        self.inner.take_pending(id).await
    }

    async fn create_change_request(&self, request: ChangeRequest) -> Result<(), StoreError> {
        self.inner.create_change_request(request).await
    }
    async fn change_request(&self, id: &str) -> Result<Option<ChangeRequest>, StoreError> {
        self.inner.change_request(id).await
    }
    async fn list_change_requests(
        &self,
        tenant: TenantId,
    ) -> Result<Vec<ChangeRequest>, StoreError> {
        self.inner.list_change_requests(tenant).await
    }
    async fn delete_change_request(&self, id: &str) -> Result<bool, StoreError> {
        self.inner.delete_change_request(id).await
    }

    async fn put_code(&self, code: AuthCode) -> Result<(), StoreError> {
        self.inner.put_code(code).await
    }
    async fn redeem_code(&self, code_hash: &str) -> Result<Redemption<AuthCode>, StoreError> {
        self.inner.redeem_code(code_hash).await
    }

    async fn put_refresh(&self, token: RefreshToken) -> Result<(), StoreError> {
        self.inner.put_refresh(token).await
    }
    async fn refresh(&self, token_hash: &str) -> Result<Option<RefreshToken>, StoreError> {
        self.inner.refresh(token_hash).await
    }
    async fn consume_refresh(
        &self,
        token_hash: &str,
    ) -> Result<Redemption<RefreshToken>, StoreError> {
        self.inner.consume_refresh(token_hash).await
    }
    async fn family_marked(&self, mark: &str) -> Result<Option<RefreshToken>, StoreError> {
        self.inner.family_marked(mark).await
    }
    async fn revoke_family(&self, family_id: &str, now: u64) -> Result<usize, StoreError> {
        self.inner.revoke_family(family_id, now).await
    }
    async fn revoke_user_tokens(&self, user: UserId) -> Result<usize, StoreError> {
        self.inner.revoke_user_tokens(user).await
    }

    async fn purge_expired(&self, now: u64) -> Result<usize, StoreError> {
        self.inner.purge_expired(now).await
    }
    async fn ping(&self) -> Result<(), StoreError> {
        self.inner.ping().await
    }
}
