//! A store in which records only count if the authority has signed them.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use async_trait::async_trait;
use iams_audit::{AuditLog, Event, Outcome};
use iams_core::model::{
    AuthCode, Browser, ChangeRequest, OAuthClient, PendingAuthorization, RefreshToken, Role,
    Tenant, User, Wrong,
};
use iams_core::policy::LockoutPolicy;
use iams_core::{
    Clock, FoundUsers, IdleUsers, InstanceMessage, Listed, LoginGate, RecordKind, Redemption,
    Store, StoreError, TenantId, UserId,
};
use iams_crypto::VerifyingKey;
use iams_fault::Mutex;

use super::records::{Record, check_nobody, is_genuine};
use crate::logout::{SignOuts, may_be_news, news};

/// Records reported in the audit log since the start, at most. Whoever changes
/// a whole database need not fill the disk as well.
const MAX_REPORTED: usize = 1000;

/// Genuine, but not what was asked for.
const MISPLACED: &str = "in the place of another one";

/// Hides accounts, roles and applications that somebody else has written or
/// changed, and refuses to save any.
///
/// Hidden, not an error: a planted account doesn't exist, and a list with one
/// bad entry can still be used. The audit log says which.
#[derive(Debug)]
pub struct GuardedStore {
    inner: Arc<dyn Store>,
    key: VerifyingKey,
    audit: Arc<AuditLog>,
    clock: Arc<dyn Clock>,
    reported: Mutex<HashSet<String>>,
    sign_outs: Option<Arc<dyn SignOuts>>,
}

impl GuardedStore {
    /// `key` belongs to the authority that signs.
    pub fn new(
        inner: Arc<dyn Store>,
        key: VerifyingKey,
        audit: Arc<AuditLog>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            inner,
            key,
            audit,
            clock,
            reported: Mutex::default(),
            sign_outs: None,
        }
    }

    /// Say so whenever somebody is signed out.
    #[must_use]
    pub fn telling(mut self, sign_outs: Option<Arc<dyn SignOuts>>) -> Self {
        self.sign_outs = sign_outs;
        self
    }

    /// `record`, if it is genuine and `is_it` says that it is the one that was
    /// asked for. Somebody else's account is as genuine as anybody's.
    fn genuine<R: Record>(
        &self,
        record: R,
        is_it: impl FnOnce(&R) -> bool,
    ) -> Result<Option<R>, StoreError> {
        let why = if !is_genuine(&self.key, &record) {
            "not signed"
        } else if !is_it(&record) {
            MISPLACED
        } else {
            return Ok(Some(record));
        };
        self.refuse(&record, why)?;
        Ok(None)
    }

    fn refuse(&self, record: &impl Record, why: &'static str) -> Result<(), StoreError> {
        let (kind, id) = record.describe();
        let name = format!("{kind} {id}: {why}");
        let mut reported = self.reported.lock();
        if reported.len() >= MAX_REPORTED || reported.contains(&name) {
            return Ok(());
        }
        // Recorded first: whoever is behind this may be able to stop the log.
        let event = Event::new("system", "system.record_refused", Outcome::Denied)
            .target(&id)
            .detail("kind", kind)
            .detail("reason", why);
        let recorded = self.audit.record(self.clock.now(), event);
        tracing::error!(
            kind,
            id,
            why,
            "a record in the store was not written by IAMS, or not there, and is ignored: someone \
             may have changed the store"
        );
        recorded.map_err(|e| StoreError::Backend(e.to_string()))?;
        reported.insert(name);
        Ok(())
    }

    fn one<R: Record>(
        &self,
        found: Option<R>,
        is_it: impl FnOnce(&R) -> bool,
    ) -> Result<Option<R>, StoreError> {
        found.map_or(Ok(None), |record| self.genuine(record, is_it))
    }

    /// The records of `tenant`, each of them once: the newest version, if there
    /// is a copy of an older one.
    fn all<R: Record>(&self, tenant: TenantId, found: Vec<R>) -> Result<Vec<R>, StoreError> {
        let mut all: Vec<R> = Vec::with_capacity(found.len());
        let mut places = HashMap::new();
        for record in found {
            let Some(mut record) = self.genuine(record, |r| r.tenant() == tenant)? else {
                continue;
            };
            match places.entry(record.describe().1) {
                Entry::Vacant(new) => {
                    new.insert(all.len());
                    all.push(record);
                }
                Entry::Occupied(place) => {
                    let kept = &mut all[*place.get()];
                    if record.card().serial > kept.card().serial {
                        std::mem::swap(kept, &mut record);
                    }
                    self.refuse(&record, MISPLACED)?;
                }
            }
        }
        Ok(all)
    }

    /// Saving an unsigned record would only make it disappear.
    fn may_save(&self, record: &impl Record) -> Result<(), StoreError> {
        if is_genuine(&self.key, record) {
            return Ok(());
        }
        let (kind, id) = record.describe();
        Err(StoreError::Invalid(format!("{kind} {id} is not signed")))
    }
}

#[async_trait]
impl Store for GuardedStore {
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
        self.may_save(&user)?;
        self.inner.create_user(user).await
    }
    async fn user(&self, id: UserId) -> Result<Option<User>, StoreError> {
        self.one(self.inner.user(id).await?, |u| u.id == id)
    }
    async fn user_by_username(
        &self,
        tenant: TenantId,
        username: &str,
    ) -> Result<Option<User>, StoreError> {
        let found = self.inner.user_by_username(tenant, username).await?;
        if found.is_none() {
            check_nobody(&self.key);
        }
        self.one(found, |u| (u.tenant_id, &*u.username) == (tenant, username))
    }
    async fn update_user(&self, user: User) -> Result<(), StoreError> {
        self.may_save(&user)?;
        let now = self.clock.now();
        let Some(sign_outs) = self.sign_outs.as_ref().filter(|_| may_be_news(&user, now)) else {
            return self.inner.update_user(user).await;
        };
        let before = self.inner.user(user.id).await?;
        let before = before.filter(|b| b.id == user.id && is_genuine(&self.key, b));
        self.inner.update_user(user.clone()).await?;
        for what in news(before.as_ref(), &user, now) {
            sign_outs.signed_out(&user, what);
        }
        Ok(())
    }
    // The next ones change nothing that is signed.
    async fn reserve_login_attempt(
        &self,
        user: UserId,
        from: Browser,
        now: u64,
        policy: &LockoutPolicy,
    ) -> Result<LoginGate, StoreError> {
        // Each count takes one look at a signature, whoever it is about, and also if
        // there is nobody.
        check_nobody(&self.key);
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
        let changed = changed.await?;
        self.one(changed, |u| u.id == user)
    }
    async fn release_login_attempt(&self, user: UserId, from: Browser) -> Result<(), StoreError> {
        check_nobody(&self.key);
        self.inner.release_login_attempt(user, from).await
    }
    async fn count_for_nobody(&self, now: u64) -> Result<(), StoreError> {
        check_nobody(&self.key);
        self.inner.count_for_nobody(now).await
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
        self.all(tenant, self.inner.list_users(tenant).await?)
    }
    async fn find_users(
        &self,
        tenant: TenantId,
        text: &str,
        after: Option<&str>,
        most: usize,
    ) -> Result<FoundUsers, StoreError> {
        let found = self.inner.find_users(tenant, text, after, most).await?;
        Ok(FoundUsers {
            users: self.all(tenant, found.users)?,
            ..found
        })
    }
    async fn idle_users(
        &self,
        then: u64,
        after: Option<UserId>,
        most: usize,
    ) -> Result<IdleUsers, StoreError> {
        let mut found = self.inner.idle_users(then, after, most).await?;
        let users = std::mem::take(&mut found.users).into_iter();
        let checked = users.map(|(id, user)| {
            let user = self.genuine(user, |u| u.id == id)?;
            Ok(user.map(|user| (id, user)))
        });
        let users: Result<_, StoreError> = checked.filter_map(Result::transpose).collect();
        found.users = users?;
        // Even if all of them were planted, others may come after them.
        Ok(found)
    }

    async fn create_role(&self, role: Role) -> Result<(), StoreError> {
        self.may_save(&role)?;
        self.inner.create_role(role).await
    }
    async fn role_by_name(&self, tenant: TenantId, name: &str) -> Result<Option<Role>, StoreError> {
        let found = self.inner.role_by_name(tenant, name).await?;
        self.one(found, |r| (r.tenant_id, &*r.name) == (tenant, name))
    }
    async fn update_role(&self, role: Role) -> Result<(), StoreError> {
        self.may_save(&role)?;
        self.inner.update_role(role).await
    }
    async fn list_roles(&self, tenant: TenantId) -> Result<Vec<Role>, StoreError> {
        self.all(tenant, self.inner.list_roles(tenant).await?)
    }

    async fn create_client(&self, client: OAuthClient) -> Result<(), StoreError> {
        self.may_save(&client)?;
        self.inner.create_client(client).await
    }
    async fn client(&self, client_id: &str) -> Result<Option<OAuthClient>, StoreError> {
        let found = self.inner.client(client_id).await?;
        self.one(found, |c| c.client_id == client_id)
    }
    async fn update_client(&self, client: OAuthClient) -> Result<(), StoreError> {
        self.may_save(&client)?;
        self.inner.update_client(client).await
    }
    async fn list_clients(&self, tenant: TenantId) -> Result<Vec<OAuthClient>, StoreError> {
        self.all(tenant, self.inner.list_clients(tenant).await?)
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

    // Whoever asks and approves shows the sealed part to the authority.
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

    async fn first_time(
        &self,
        what: &str,
        purpose: &str,
        until: u64,
        now: u64,
    ) -> Result<bool, StoreError> {
        self.inner.first_time(what, purpose, until, now).await
    }
    async fn spend(
        &self,
        budget: &str,
        most: u32,
        secs: u64,
        now: u64,
    ) -> Result<Option<u64>, StoreError> {
        self.inner.spend(budget, most, secs, now).await
    }
    async fn tell_instances(&self, body: &str, now: u64) -> Result<(), StoreError> {
        self.inner.tell_instances(body, now).await
    }
    async fn keep_audit_end(&self, log: &str, body: &str, now: u64) -> Result<(), StoreError> {
        self.inner.keep_audit_end(log, body, now).await
    }
    async fn audit_ends(&self) -> Result<Vec<String>, StoreError> {
        self.inner.audit_ends().await
    }
    async fn list_records(
        &self,
        kind: RecordKind,
        after: Option<&str>,
        most: usize,
    ) -> Result<Vec<Listed>, StoreError> {
        self.inner.list_records(kind, after, most).await
    }
    async fn tell_keepers(&self, body: &str, now: u64) -> Result<(), StoreError> {
        self.inner.tell_keepers(body, now).await
    }
    async fn told_keepers(
        &self,
        after: i64,
        most: u32,
    ) -> Result<Vec<InstanceMessage>, StoreError> {
        self.inner.told_keepers(after, most).await
    }
    async fn give_order(&self, body: &str, now: u64) -> Result<(), StoreError> {
        self.inner.give_order(body, now).await
    }

    async fn orders(&self, most: u32) -> Result<Vec<String>, StoreError> {
        self.inner.orders(most).await
    }

    async fn show_keeper(&self, name: &str, body: &str, now: u64) -> Result<(), StoreError> {
        self.inner.show_keeper(name, body, now).await
    }
    async fn keepers(&self) -> Result<Vec<String>, StoreError> {
        self.inner.keepers().await
    }
    async fn told_instances(
        &self,
        after: i64,
        since: u64,
        most: u32,
    ) -> Result<Vec<InstanceMessage>, StoreError> {
        self.inner.told_instances(after, since, most).await
    }

    async fn purge_expired(&self, now: u64) -> Result<usize, StoreError> {
        self.inner.purge_expired(now).await
    }
    async fn ping(&self) -> Result<(), StoreError> {
        self.inner.ping().await
    }
    async fn others_here(&self) -> Result<Vec<String>, StoreError> {
        self.inner.others_here().await
    }
}
