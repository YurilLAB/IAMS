//! In-memory [`Store`] with optional durable JSON snapshots.
//!
//! Suitable for development, tests, home labs and small single-node
//! deployments. Durable records (tenants, users, roles, clients, refresh
//! tokens) are written to the snapshot file after every change using an
//! atomic write-then-rename with mode 0600. Short-lived sign-in flows and
//! authorization codes are kept in memory only.
//!
//! A PostgreSQL backend for multi-node deployments is on the roadmap.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};

use crate::ids::{RoleId, TenantId, UserId};
use crate::model::{AuthCode, OAuthClient, PendingAuthorization, RefreshToken, Role, Tenant, User};
use crate::policy::LockoutPolicy;
use crate::store::{Redemption, Store, StoreError};

/// Codes are kept this long past expiry so a late replay is still detected.
const CODE_REPLAY_WINDOW: u64 = 10 * 60;

#[derive(Debug, Default, Serialize, Deserialize)]
struct Durable {
    version: u32,
    tenants: HashMap<TenantId, Tenant>,
    users: HashMap<UserId, User>,
    roles: HashMap<RoleId, Role>,
    clients: HashMap<String, OAuthClient>,
    refresh: HashMap<String, RefreshToken>,
}

#[derive(Debug, Default)]
struct Ephemeral {
    pending: HashMap<String, PendingAuthorization>,
    codes: HashMap<String, AuthCode>,
}

/// In-memory store.
#[derive(Debug, Default)]
pub struct MemoryStore {
    durable: RwLock<Durable>,
    ephemeral: Mutex<Ephemeral>,
    snapshot: Option<PathBuf>,
}

impl MemoryStore {
    /// A purely in-memory store. Everything is lost on restart.
    pub fn new() -> Self {
        Self::default()
    }

    /// A store persisted to `path`, loading existing state if present.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let durable = match fs::read(path) {
            Ok(bytes) => serde_json::from_slice::<Durable>(&bytes)
                .map_err(|e| StoreError::Backend(format!("corrupt snapshot: {e}")))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Durable {
                version: 1,
                ..Durable::default()
            },
            Err(e) => return Err(StoreError::Backend(e.to_string())),
        };
        Ok(Self {
            durable: RwLock::new(durable),
            ephemeral: Mutex::default(),
            snapshot: Some(path.to_path_buf()),
        })
    }

    /// Apply `f` to the durable state and persist it before releasing the lock.
    fn mutate<T>(
        &self,
        f: impl FnOnce(&mut Durable) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let mut d = self.durable.write();
        let out = f(&mut d)?;
        if let Some(path) = &self.snapshot {
            persist(path, &d)?;
        }
        Ok(out)
    }
}

fn persist(path: &Path, d: &Durable) -> Result<(), StoreError> {
    let backend = |e: std::io::Error| StoreError::Backend(format!("snapshot write failed: {e}"));
    let bytes = serde_json::to_vec(d).map_err(|e| StoreError::Backend(e.to_string()))?;
    let tmp = path.with_extension("tmp");
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp).map_err(backend)?;
    f.write_all(&bytes).map_err(backend)?;
    f.sync_all().map_err(backend)?;
    fs::rename(&tmp, path).map_err(backend)?;
    Ok(())
}

#[async_trait]
impl Store for MemoryStore {
    async fn create_tenant(&self, tenant: Tenant) -> Result<(), StoreError> {
        self.mutate(|d| {
            if d.tenants.values().any(|t| t.slug == tenant.slug) {
                return Err(StoreError::Conflict(format!("tenant {}", tenant.slug)));
            }
            d.tenants.insert(tenant.id, tenant);
            Ok(())
        })
    }

    async fn tenant(&self, id: TenantId) -> Result<Option<Tenant>, StoreError> {
        Ok(self.durable.read().tenants.get(&id).cloned())
    }

    async fn tenant_by_slug(&self, slug: &str) -> Result<Option<Tenant>, StoreError> {
        Ok(self
            .durable
            .read()
            .tenants
            .values()
            .find(|t| t.slug == slug)
            .cloned())
    }

    async fn create_user(&self, user: User) -> Result<(), StoreError> {
        self.mutate(|d| {
            if !d.tenants.contains_key(&user.tenant_id) {
                return Err(StoreError::Invalid("unknown tenant".into()));
            }
            if d.users
                .values()
                .any(|u| u.tenant_id == user.tenant_id && u.username == user.username)
            {
                return Err(StoreError::Conflict(format!("user {}", user.username)));
            }
            d.users.insert(user.id, user);
            Ok(())
        })
    }

    async fn user(&self, id: UserId) -> Result<Option<User>, StoreError> {
        Ok(self.durable.read().users.get(&id).cloned())
    }

    async fn user_by_username(
        &self,
        tenant: TenantId,
        username: &str,
    ) -> Result<Option<User>, StoreError> {
        Ok(self
            .durable
            .read()
            .users
            .values()
            .find(|u| u.tenant_id == tenant && u.username == username)
            .cloned())
    }

    async fn update_user(&self, mut user: User) -> Result<(), StoreError> {
        self.mutate(|d| {
            let existing = d.users.get(&user.id).ok_or(StoreError::NotFound)?;
            if existing.tenant_id != user.tenant_id || existing.username != user.username {
                return Err(StoreError::Invalid(
                    "tenant and username are immutable".into(),
                ));
            }
            if existing.version != user.version {
                return Err(StoreError::Conflict(
                    "user was modified concurrently; reload and retry".into(),
                ));
            }
            user.version += 1;
            d.users.insert(user.id, user);
            Ok(())
        })
    }

    async fn record_login_failure(
        &self,
        user: UserId,
        now: u64,
        policy: &LockoutPolicy,
    ) -> Result<Option<User>, StoreError> {
        self.mutate(|d| {
            Ok(d.users.get_mut(&user).map(|u| {
                u.record_failed_login(now, policy);
                u.version += 1;
                u.clone()
            }))
        })
    }

    async fn record_login_success(&self, user: UserId, now: u64) -> Result<(), StoreError> {
        self.mutate(|d| {
            if let Some(u) = d.users.get_mut(&user) {
                u.record_successful_login(now);
                u.version += 1;
            }
            Ok(())
        })
    }

    async fn list_users(&self, tenant: TenantId) -> Result<Vec<User>, StoreError> {
        let mut users: Vec<User> = self
            .durable
            .read()
            .users
            .values()
            .filter(|u| u.tenant_id == tenant)
            .cloned()
            .collect();
        users.sort_by(|a, b| a.username.cmp(&b.username));
        Ok(users)
    }

    async fn create_role(&self, role: Role) -> Result<(), StoreError> {
        self.mutate(|d| {
            if !d.tenants.contains_key(&role.tenant_id) {
                return Err(StoreError::Invalid("unknown tenant".into()));
            }
            if d.roles
                .values()
                .any(|r| r.tenant_id == role.tenant_id && r.name == role.name)
            {
                return Err(StoreError::Conflict(format!("role {}", role.name)));
            }
            d.roles.insert(role.id, role);
            Ok(())
        })
    }

    async fn role_by_name(&self, tenant: TenantId, name: &str) -> Result<Option<Role>, StoreError> {
        Ok(self
            .durable
            .read()
            .roles
            .values()
            .find(|r| r.tenant_id == tenant && r.name == name)
            .cloned())
    }

    async fn list_roles(&self, tenant: TenantId) -> Result<Vec<Role>, StoreError> {
        let mut roles: Vec<Role> = self
            .durable
            .read()
            .roles
            .values()
            .filter(|r| r.tenant_id == tenant)
            .cloned()
            .collect();
        roles.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(roles)
    }

    async fn create_client(&self, client: OAuthClient) -> Result<(), StoreError> {
        self.mutate(|d| {
            if !d.tenants.contains_key(&client.tenant_id) {
                return Err(StoreError::Invalid("unknown tenant".into()));
            }
            if d.clients.contains_key(&client.client_id) {
                return Err(StoreError::Conflict(format!("client {}", client.client_id)));
            }
            d.clients.insert(client.client_id.clone(), client);
            Ok(())
        })
    }

    async fn client(&self, client_id: &str) -> Result<Option<OAuthClient>, StoreError> {
        Ok(self.durable.read().clients.get(client_id).cloned())
    }

    async fn put_pending(&self, pending: PendingAuthorization) -> Result<(), StoreError> {
        self.ephemeral
            .lock()
            .pending
            .insert(pending.id.clone(), pending);
        Ok(())
    }

    async fn pending(&self, id: &str) -> Result<Option<PendingAuthorization>, StoreError> {
        Ok(self.ephemeral.lock().pending.get(id).cloned())
    }

    async fn delete_pending(&self, id: &str) -> Result<(), StoreError> {
        self.ephemeral.lock().pending.remove(id);
        Ok(())
    }

    async fn put_code(&self, code: AuthCode) -> Result<(), StoreError> {
        let mut e = self.ephemeral.lock();
        if e.codes.contains_key(&code.code_hash) {
            return Err(StoreError::Conflict("authorization code".into()));
        }
        e.codes.insert(code.code_hash.clone(), code);
        Ok(())
    }

    async fn redeem_code(&self, code_hash: &str) -> Result<Redemption<AuthCode>, StoreError> {
        let mut e = self.ephemeral.lock();
        Ok(match e.codes.get_mut(code_hash) {
            None => Redemption::Missing,
            Some(c) if c.used => Redemption::Replayed(c.clone()),
            Some(c) => {
                c.used = true;
                Redemption::Fresh(c.clone())
            }
        })
    }

    async fn put_refresh(&self, token: RefreshToken) -> Result<(), StoreError> {
        self.mutate(|d| {
            if d.refresh.contains_key(&token.token_hash) {
                return Err(StoreError::Conflict("refresh token".into()));
            }
            d.refresh.insert(token.token_hash.clone(), token);
            Ok(())
        })
    }

    async fn refresh(&self, token_hash: &str) -> Result<Option<RefreshToken>, StoreError> {
        Ok(self.durable.read().refresh.get(token_hash).cloned())
    }

    async fn consume_refresh(
        &self,
        token_hash: &str,
    ) -> Result<Redemption<RefreshToken>, StoreError> {
        self.mutate(|d| {
            Ok(match d.refresh.get_mut(token_hash) {
                None => Redemption::Missing,
                Some(t) if t.consumed || t.revoked => Redemption::Replayed(t.clone()),
                Some(t) => {
                    t.consumed = true;
                    Redemption::Fresh(t.clone())
                }
            })
        })
    }

    async fn revoke_family(&self, family_id: &str) -> Result<usize, StoreError> {
        self.mutate(|d| {
            let mut n = 0;
            for t in d.refresh.values_mut().filter(|t| t.family_id == family_id) {
                if !t.revoked && !t.consumed {
                    n += 1;
                }
                t.revoked = true;
            }
            Ok(n)
        })
    }

    async fn revoke_user_tokens(&self, user: UserId) -> Result<usize, StoreError> {
        self.mutate(|d| {
            let mut n = 0;
            for t in d.refresh.values_mut().filter(|t| t.user_id == user) {
                if !t.revoked && !t.consumed {
                    n += 1;
                }
                t.revoked = true;
            }
            Ok(n)
        })
    }

    async fn purge_expired(&self, now: u64) -> Result<usize, StoreError> {
        let mut removed = 0;
        {
            let mut e = self.ephemeral.lock();
            let before = e.pending.len() + e.codes.len();
            e.pending.retain(|_, p| p.expires_at > now);
            e.codes
                .retain(|_, c| c.expires_at.saturating_add(CODE_REPLAY_WINDOW) > now);
            removed += before - (e.pending.len() + e.codes.len());
        }
        removed += self.mutate(|d| {
            let before = d.refresh.len();
            d.refresh.retain(|_, t| t.expires_at > now);
            Ok(before - d.refresh.len())
        })?;
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ClientKind, LoginStage};
    use std::collections::BTreeSet;

    fn tenant(slug: &str) -> Tenant {
        Tenant {
            id: TenantId::generate(),
            slug: slug.into(),
            name: slug.into(),
            created_at: 0,
        }
    }

    fn refresh(family: &str, user: UserId, tenant: TenantId, exp: u64) -> RefreshToken {
        RefreshToken {
            token_hash: iams_hash(),
            family_id: family.into(),
            client_id: "c".into(),
            tenant_id: tenant,
            user_id: user,
            scopes: vec![],
            auth_time: 0,
            amr: vec![],
            issued_at: 0,
            expires_at: exp,
            consumed: false,
            revoked: false,
        }
    }

    fn iams_hash() -> String {
        uuid::Uuid::new_v4().to_string()
    }

    #[tokio::test]
    async fn uniqueness_constraints() {
        let s = MemoryStore::new();
        let t = tenant("acme");
        s.create_tenant(t.clone()).await.unwrap();
        assert!(matches!(
            s.create_tenant(tenant("acme")).await,
            Err(StoreError::Conflict(_))
        ));
        s.create_user(User::new(t.id, "alice".into(), 0))
            .await
            .unwrap();
        assert!(matches!(
            s.create_user(User::new(t.id, "alice".into(), 0)).await,
            Err(StoreError::Conflict(_))
        ));
        // Same username in another tenant is fine.
        let t2 = tenant("globex");
        s.create_tenant(t2.clone()).await.unwrap();
        s.create_user(User::new(t2.id, "alice".into(), 0))
            .await
            .unwrap();
        // Users cannot be created in a tenant that does not exist.
        assert!(matches!(
            s.create_user(User::new(TenantId::generate(), "x".into(), 0))
                .await,
            Err(StoreError::Invalid(_))
        ));
        assert_eq!(s.list_users(t.id).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn update_cannot_move_user_between_tenants() {
        let s = MemoryStore::new();
        let t = tenant("acme");
        s.create_tenant(t.clone()).await.unwrap();
        let mut u = User::new(t.id, "alice".into(), 0);
        s.create_user(u.clone()).await.unwrap();
        u.tenant_id = TenantId::generate();
        assert!(matches!(
            s.update_user(u).await,
            Err(StoreError::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn stale_updates_are_rejected() {
        let s = MemoryStore::new();
        let t = tenant("acme");
        s.create_tenant(t.clone()).await.unwrap();
        let u = User::new(t.id, "alice".into(), 0);
        s.create_user(u.clone()).await.unwrap();

        // An admin disables the user...
        let mut admin_copy = s.user(u.id).await.unwrap().unwrap();
        // ...while a slow request still holds an older copy.
        let slow_copy = admin_copy.clone();
        admin_copy.status = crate::model::UserStatus::Disabled;
        s.update_user(admin_copy).await.unwrap();
        assert!(matches!(
            s.update_user(slow_copy).await,
            Err(StoreError::Conflict(_))
        ));
        assert!(!s.user(u.id).await.unwrap().unwrap().is_active());

        // Atomic counter updates never clobber other fields.
        let policy = LockoutPolicy {
            max_failures: 2,
            lock_secs: 60,
        };
        s.record_login_failure(u.id, 10, &policy).await.unwrap();
        let after = s
            .record_login_failure(u.id, 11, &policy)
            .await
            .unwrap()
            .unwrap();
        assert!(after.is_locked(11));
        assert!(!after.is_active());
        s.record_login_success(u.id, 12).await.unwrap();
        let after = s.user(u.id).await.unwrap().unwrap();
        assert!(!after.is_locked(12));
        assert_eq!(after.version, 4);
    }

    #[tokio::test]
    async fn codes_are_single_use() {
        let s = MemoryStore::new();
        let code = AuthCode {
            code_hash: "h".into(),
            client_id: "c".into(),
            tenant_id: TenantId::generate(),
            user_id: UserId::generate(),
            redirect_uri: "https://app/cb".into(),
            scopes: vec![],
            nonce: None,
            code_challenge: "x".into(),
            auth_time: 0,
            amr: vec![],
            expires_at: 100,
            used: false,
        };
        s.put_code(code).await.unwrap();
        assert!(matches!(
            s.redeem_code("h").await.unwrap(),
            Redemption::Fresh(_)
        ));
        assert!(matches!(
            s.redeem_code("h").await.unwrap(),
            Redemption::Replayed(_)
        ));
        assert!(matches!(
            s.redeem_code("nope").await.unwrap(),
            Redemption::Missing
        ));
    }

    #[tokio::test]
    async fn refresh_consumption_and_family_revocation() {
        let s = MemoryStore::new();
        let (u, t) = (UserId::generate(), TenantId::generate());
        let a = refresh("fam", u, t, 100);
        let b = refresh("fam", u, t, 100);
        let other = refresh("other", u, t, 100);
        for r in [&a, &b, &other] {
            s.put_refresh(r.clone()).await.unwrap();
        }
        assert!(matches!(
            s.consume_refresh(&a.token_hash).await.unwrap(),
            Redemption::Fresh(_)
        ));
        assert!(matches!(
            s.consume_refresh(&a.token_hash).await.unwrap(),
            Redemption::Replayed(_)
        ));
        assert_eq!(s.revoke_family("fam").await.unwrap(), 1);
        assert!(matches!(
            s.consume_refresh(&b.token_hash).await.unwrap(),
            Redemption::Replayed(_)
        ));
        assert!(matches!(
            s.consume_refresh(&other.token_hash).await.unwrap(),
            Redemption::Fresh(_)
        ));
    }

    #[tokio::test]
    async fn purge_removes_expired_records() {
        let s = MemoryStore::new();
        let (u, t) = (UserId::generate(), TenantId::generate());
        s.put_refresh(refresh("f", u, t, 50)).await.unwrap();
        s.put_refresh(refresh("f", u, t, 500)).await.unwrap();
        s.put_pending(PendingAuthorization {
            id: "p".into(),
            flow_fingerprint: "f".into(),
            client_id: "c".into(),
            tenant_id: t,
            redirect_uri: "https://app/cb".into(),
            scopes: vec![],
            state: None,
            nonce: None,
            code_challenge: "x".into(),
            stage: LoginStage::Password,
            attempts: 0,
            expires_at: 60,
        })
        .await
        .unwrap();
        assert_eq!(s.purge_expired(100).await.unwrap(), 2);
        assert!(s.pending("p").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn snapshot_round_trip_with_private_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.json");
        let t = tenant("acme");
        let client = OAuthClient {
            client_id: "app".into(),
            tenant_id: t.id,
            name: "App".into(),
            kind: ClientKind::Public,
            redirect_uris: vec!["https://app/cb".into()],
            allowed_scopes: BTreeSet::from(["openid".to_string()]),
            created_at: 0,
        };
        {
            let s = MemoryStore::open(&path).unwrap();
            s.create_tenant(t.clone()).await.unwrap();
            s.create_user(User::new(t.id, "alice".into(), 0))
                .await
                .unwrap();
            s.create_client(client.clone()).await.unwrap();
        }
        let s = MemoryStore::open(&path).unwrap();
        assert_eq!(s.tenant_by_slug("acme").await.unwrap(), Some(t.clone()));
        assert!(s.user_by_username(t.id, "alice").await.unwrap().is_some());
        assert_eq!(s.client("app").await.unwrap(), Some(client));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[tokio::test]
    async fn corrupt_snapshot_is_an_error_not_an_empty_store() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.json");
        fs::write(&path, b"{not json").unwrap();
        assert!(matches!(
            MemoryStore::open(&path),
            Err(StoreError::Backend(_))
        ));
    }
}
