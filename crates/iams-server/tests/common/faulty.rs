//! A store with a bad connection.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use iams_core::model::{
    AuthCode, Browser, ChangeRequest, OAuthClient, PendingAuthorization, RefreshToken, Role,
    Tenant, User, Wrong,
};
use iams_core::policy::LockoutPolicy;
use iams_core::store::{Listed, RecordKind};
use iams_core::{
    FoundUsers, IdleUsers, InstanceMessage, LoginGate, Redemption, Store, StoreError, TenantId,
    UserId,
};

/// What one instance has of the store that all of them use.
#[derive(Debug)]
pub struct Faulty {
    inner: Arc<dyn Store>,
    /// This version comes back once, as if it had been read before the next one was
    /// saved.
    pub late: Mutex<Option<User>>,
    /// None of these arrive.
    pub cut: Mutex<BTreeSet<&'static str>>,
    /// Somebody has taken these out of it.
    pub gone: Mutex<BTreeSet<String>>,
}

impl Faulty {
    pub fn new(inner: Arc<dyn Store>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            late: Mutex::default(),
            cut: Mutex::default(),
            gone: Mutex::default(),
        })
    }

    async fn reach(&self, what: &'static str) -> Result<(), StoreError> {
        if self.cut.lock().unwrap().contains(what) {
            return Err(StoreError::Backend("the connection is broken".into()));
        }
        Ok(())
    }
}

#[async_trait]
impl Store for Faulty {
    async fn create_tenant(&self, tenant: Tenant) -> Result<(), StoreError> {
        self.reach("create_tenant").await?;
        self.inner.create_tenant(tenant).await
    }
    async fn tenant(&self, id: TenantId) -> Result<Option<Tenant>, StoreError> {
        self.reach("tenant").await?;
        self.inner.tenant(id).await
    }
    async fn tenant_by_slug(&self, slug: &str) -> Result<Option<Tenant>, StoreError> {
        self.reach("tenant_by_slug").await?;
        self.inner.tenant_by_slug(slug).await
    }
    async fn list_tenants(&self) -> Result<Vec<Tenant>, StoreError> {
        self.reach("list_tenants").await?;
        self.inner.list_tenants().await
    }
    async fn create_user(&self, user: User) -> Result<(), StoreError> {
        self.reach("create_user").await?;
        self.inner.create_user(user).await
    }
    async fn user(&self, id: UserId) -> Result<Option<User>, StoreError> {
        self.reach("user").await?;
        let late = self.late.lock().unwrap().take_if(|u| u.id == id);
        if late.is_some() {
            return Ok(late);
        }
        self.inner.user(id).await
    }
    async fn user_by_username(
        &self,
        tenant: TenantId,
        username: &str,
    ) -> Result<Option<User>, StoreError> {
        self.reach("user_by_username").await?;
        self.inner.user_by_username(tenant, username).await
    }
    async fn update_user(&self, user: User) -> Result<(), StoreError> {
        self.reach("update_user").await?;
        self.inner.update_user(user).await
    }
    async fn reserve_login_attempt(
        &self,
        user: UserId,
        from: Browser,
        now: u64,
        policy: &LockoutPolicy,
    ) -> Result<LoginGate, StoreError> {
        self.reach("reserve_login_attempt").await?;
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
        self.reach("fail_login_attempt").await?;
        self.inner
            .fail_login_attempt(user, from, wrong, now, policy)
            .await
    }
    async fn release_login_attempt(&self, user: UserId, from: Browser) -> Result<(), StoreError> {
        self.reach("release_login_attempt").await?;
        self.inner.release_login_attempt(user, from).await
    }
    async fn count_for_nobody(&self, now: u64) -> Result<(), StoreError> {
        self.reach("count_for_nobody").await?;
        self.inner.count_for_nobody(now).await
    }
    async fn hold_back(&self, user: UserId, now: u64) -> Result<bool, StoreError> {
        self.reach("hold_back").await?;
        self.inner.hold_back(user, now).await
    }
    async fn record_login_success(
        &self,
        user: UserId,
        from: Browser,
        now: u64,
    ) -> Result<(), StoreError> {
        self.reach("record_login_success").await?;
        self.inner.record_login_success(user, from, now).await
    }
    async fn list_users(&self, tenant: TenantId) -> Result<Vec<User>, StoreError> {
        self.reach("list_users").await?;
        self.inner.list_users(tenant).await
    }
    async fn find_users(
        &self,
        tenant: TenantId,
        text: &str,
        after: Option<&str>,
        most: usize,
    ) -> Result<FoundUsers, StoreError> {
        self.reach("find_users").await?;
        self.inner.find_users(tenant, text, after, most).await
    }
    async fn idle_users(
        &self,
        then: u64,
        after: Option<UserId>,
        most: usize,
    ) -> Result<IdleUsers, StoreError> {
        self.reach("idle_users").await?;
        self.inner.idle_users(then, after, most).await
    }
    async fn list_records(
        &self,
        kind: RecordKind,
        after: Option<&str>,
        most: usize,
    ) -> Result<Vec<Listed>, StoreError> {
        self.reach("list_records").await?;
        let mut listed = self.inner.list_records(kind, after, most).await?;
        listed.retain(|l| !self.gone.lock().unwrap().contains(&l.id));
        Ok(listed)
    }
    async fn create_role(&self, role: Role) -> Result<(), StoreError> {
        self.reach("create_role").await?;
        self.inner.create_role(role).await
    }
    async fn role_by_name(&self, tenant: TenantId, name: &str) -> Result<Option<Role>, StoreError> {
        self.reach("role_by_name").await?;
        self.inner.role_by_name(tenant, name).await
    }
    async fn update_role(&self, role: Role) -> Result<(), StoreError> {
        self.reach("update_role").await?;
        self.inner.update_role(role).await
    }
    async fn list_roles(&self, tenant: TenantId) -> Result<Vec<Role>, StoreError> {
        self.reach("list_roles").await?;
        self.inner.list_roles(tenant).await
    }
    async fn create_client(&self, client: OAuthClient) -> Result<(), StoreError> {
        self.reach("create_client").await?;
        self.inner.create_client(client).await
    }
    async fn client(&self, client_id: &str) -> Result<Option<OAuthClient>, StoreError> {
        self.reach("client").await?;
        self.inner.client(client_id).await
    }
    async fn update_client(&self, client: OAuthClient) -> Result<(), StoreError> {
        self.reach("update_client").await?;
        self.inner.update_client(client).await
    }
    async fn list_clients(&self, tenant: TenantId) -> Result<Vec<OAuthClient>, StoreError> {
        self.reach("list_clients").await?;
        self.inner.list_clients(tenant).await
    }
    async fn create_pending(&self, pending: PendingAuthorization) -> Result<(), StoreError> {
        self.reach("create_pending").await?;
        self.inner.create_pending(pending).await
    }
    async fn pending(&self, id: &str) -> Result<Option<PendingAuthorization>, StoreError> {
        self.reach("pending").await?;
        self.inner.pending(id).await
    }
    async fn update_pending(&self, pending: PendingAuthorization) -> Result<(), StoreError> {
        self.reach("update_pending").await?;
        self.inner.update_pending(pending).await
    }
    async fn take_pending(&self, id: &str) -> Result<Option<PendingAuthorization>, StoreError> {
        self.reach("take_pending").await?;
        self.inner.take_pending(id).await
    }
    async fn put_code(&self, code: AuthCode) -> Result<(), StoreError> {
        self.reach("put_code").await?;
        self.inner.put_code(code).await
    }
    async fn redeem_code(&self, code_hash: &str) -> Result<Redemption<AuthCode>, StoreError> {
        self.reach("redeem_code").await?;
        self.inner.redeem_code(code_hash).await
    }
    async fn put_refresh(&self, token: RefreshToken) -> Result<(), StoreError> {
        self.reach("put_refresh").await?;
        self.inner.put_refresh(token).await
    }
    async fn refresh(&self, token_hash: &str) -> Result<Option<RefreshToken>, StoreError> {
        self.reach("refresh").await?;
        self.inner.refresh(token_hash).await
    }
    async fn family_marked(&self, mark: &str) -> Result<Option<RefreshToken>, StoreError> {
        self.reach("family_marked").await?;
        self.inner.family_marked(mark).await
    }
    async fn consume_refresh(
        &self,
        token_hash: &str,
    ) -> Result<Redemption<RefreshToken>, StoreError> {
        self.reach("consume_refresh").await?;
        self.inner.consume_refresh(token_hash).await
    }
    async fn revoke_family(&self, family_id: &str, now: u64) -> Result<usize, StoreError> {
        self.reach("revoke_family").await?;
        self.inner.revoke_family(family_id, now).await
    }
    async fn revoke_user_tokens(&self, user: UserId) -> Result<usize, StoreError> {
        self.reach("revoke_user_tokens").await?;
        self.inner.revoke_user_tokens(user).await
    }
    async fn create_change_request(&self, request: ChangeRequest) -> Result<(), StoreError> {
        self.reach("create_change_request").await?;
        self.inner.create_change_request(request).await
    }
    async fn change_request(&self, id: &str) -> Result<Option<ChangeRequest>, StoreError> {
        self.reach("change_request").await?;
        self.inner.change_request(id).await
    }
    async fn list_change_requests(
        &self,
        tenant: TenantId,
    ) -> Result<Vec<ChangeRequest>, StoreError> {
        self.reach("list_change_requests").await?;
        self.inner.list_change_requests(tenant).await
    }
    async fn delete_change_request(&self, id: &str) -> Result<bool, StoreError> {
        self.reach("delete_change_request").await?;
        self.inner.delete_change_request(id).await
    }
    async fn first_time(
        &self,
        what: &str,
        purpose: &str,
        until: u64,
        now: u64,
    ) -> Result<bool, StoreError> {
        self.reach("first_time").await?;
        self.inner.first_time(what, purpose, until, now).await
    }
    async fn spend(
        &self,
        budget: &str,
        most: u32,
        secs: u64,
        now: u64,
    ) -> Result<Option<u64>, StoreError> {
        self.reach("spend").await?;
        self.inner.spend(budget, most, secs, now).await
    }
    async fn tell_instances(&self, body: &str, now: u64) -> Result<(), StoreError> {
        self.reach("tell_instances").await?;
        self.inner.tell_instances(body, now).await
    }
    async fn told_instances(
        &self,
        after: i64,
        since: u64,
        most: u32,
    ) -> Result<Vec<InstanceMessage>, StoreError> {
        self.reach("told_instances").await?;
        self.inner.told_instances(after, since, most).await
    }
    async fn keep_audit_end(&self, log: &str, body: &str, now: u64) -> Result<(), StoreError> {
        self.reach("keep_audit_end").await?;
        self.inner.keep_audit_end(log, body, now).await
    }
    async fn audit_ends(&self) -> Result<Vec<String>, StoreError> {
        self.reach("audit_ends").await?;
        self.inner.audit_ends().await
    }
    async fn tell_keepers(&self, body: &str, now: u64) -> Result<(), StoreError> {
        self.reach("tell_keepers").await?;
        self.inner.tell_keepers(body, now).await
    }
    async fn told_keepers(
        &self,
        after: i64,
        most: u32,
    ) -> Result<Vec<InstanceMessage>, StoreError> {
        self.reach("told_keepers").await?;
        self.inner.told_keepers(after, most).await
    }
    async fn give_order(&self, body: &str, now: u64) -> Result<(), StoreError> {
        self.reach("give_order").await?;
        self.inner.give_order(body, now).await
    }

    async fn orders(&self, most: u32) -> Result<Vec<String>, StoreError> {
        self.reach("orders").await?;
        self.inner.orders(most).await
    }

    async fn show_keeper(&self, name: &str, body: &str, now: u64) -> Result<(), StoreError> {
        self.reach("show_keeper").await?;
        self.inner.show_keeper(name, body, now).await
    }
    async fn keepers(&self) -> Result<Vec<String>, StoreError> {
        self.reach("keepers").await?;
        self.inner.keepers().await
    }
    async fn purge_expired(&self, now: u64) -> Result<usize, StoreError> {
        self.reach("purge_expired").await?;
        self.inner.purge_expired(now).await
    }
    async fn ping(&self) -> Result<(), StoreError> {
        self.reach("ping").await?;
        self.inner.ping().await
    }
}
