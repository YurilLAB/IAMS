//! In-memory [`Store`] with optional durable JSON snapshots.
//!
//! Suitable for development, tests, home labs and small single-node
//! deployments. Durable records (tenants, users, roles, clients, refresh
//! tokens) are written to the snapshot file after every change using an
//! atomic write-then-rename with mode 0600. Short-lived sign-in flows and
//! authorization codes are kept in memory only.
//!
//! Every change writes everything, so two rules keep that affordable: look
//! first, and don't write if nothing changes, because strangers can ask for
//! that as often as they like; and keep little of what was used.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use iams_fault::{Mutex, RwLock};
use serde::{Deserialize, Serialize};

use crate::contents::{Contents, NOT_EMPTY, Portable};
use crate::ids::{RoleId, TenantId, UserId};
use crate::model::{
    AuthCode, Browser, Card, ChangeRequest, OAuthClient, PendingAuthorization, RefreshToken, Role,
    Tenant, User, Wrong,
};
use crate::policy::LockoutPolicy;
use crate::store::{
    ENDED_FAMILY_SECS, FoundUsers, IdleUsers, InstanceMessage, KEEPER_MESSAGES_KEPT_SECS,
    KEEPERS_KEPT_SECS, LETTERS_KEPT_SECS, Listed, LoginGate, MESSAGES_KEPT_SECS, MOST_AUDIT_ENDS,
    MOST_PENDING, RecordKind, Redemption, Store, StoreError, USED_TOKENS_KEPT, budget_in_ms,
};

/// Codes are kept this long past expiry so a late replay is still detected.
const CODE_REPLAY_WINDOW: u64 = 10 * 60;

/// Things that may happen only once are remembered up to this number. Most of
/// them are requests that carry a signature, and are forgotten after two minutes.
const MOST_USED: usize = 100_000;
/// Nobody but tests reads them here: a file is for one instance.
const MOST_MESSAGES: usize = 10_000;

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct Durable {
    version: u32,
    tenants: HashMap<TenantId, Tenant>,
    users: HashMap<UserId, User>,
    roles: HashMap<RoleId, Role>,
    clients: HashMap<String, OAuthClient>,
    /// Those that nobody has used.
    refresh: HashMap<String, RefreshToken>,
    /// What is left of the others.
    #[serde(default)]
    families: HashMap<String, Family>,
    /// Families that were revoked, and how long to remember that.
    #[serde(default)]
    ended: HashMap<String, u64>,
    #[serde(default)]
    requests: HashMap<String, ChangeRequest>,
}

impl Durable {
    /// Without a file, a failure would leave half of it, so everything is looked at first.
    fn with(contents: Contents) -> Result<Self, StoreError> {
        let mut new = Self::default();
        put_all(contents.tenants, &mut new.tenants, |t| t.id)?;
        put_all(contents.users, &mut new.users, |u| u.id)?;
        put_all(contents.roles, &mut new.roles, |r| r.id)?;
        put_all(contents.clients, &mut new.clients, |c| c.client_id.clone())?;
        let mut names = HashSet::new();
        let users = new
            .users
            .values()
            .map(|u| (u.tenant_id, "user", &u.username));
        let roles = new.roles.values().map(|r| (r.tenant_id, "role", &r.name));
        let clients = new.clients.values();
        let clients = clients.map(|c| (c.tenant_id, "client", &c.client_id));
        for (tenant, kind, name) in users.chain(roles).chain(clients) {
            if !new.tenants.contains_key(&tenant) {
                return Err(StoreError::Invalid("unknown tenant".into()));
            }
            if !names.insert((tenant, kind, name)) {
                return Err(StoreError::Conflict(format!("{kind} {name}")));
            }
        }
        Ok(new)
    }
}

/// A sign-in whose refresh token has been renewed. Just enough to recognise the
/// used ones, and to know whose they were.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Family {
    client_id: String,
    tenant_id: TenantId,
    user_id: UserId,
    /// When the last one of them ends.
    expires_at: u64,
    /// See [`RefreshToken::mark`].
    mark: String,
    /// How many have been used.
    uses: u64,
    /// The last [`USED_TOKENS_KEPT`] of them, with their numbers.
    used: HashMap<String, u64>,
}

impl Durable {
    /// A token has been used.
    fn put_aside(&mut self, token: RefreshToken) {
        let family = self.families.entry(token.family_id);
        let family = family.or_insert_with(|| Family {
            client_id: token.client_id,
            tenant_id: token.tenant_id,
            user_id: token.user_id,
            expires_at: 0,
            mark: String::new(),
            uses: 0,
            used: HashMap::new(),
        });
        family.expires_at = family.expires_at.max(token.expires_at);
        family.mark = token.mark;
        family.uses += 1;
        family.used.insert(token.token_hash, family.uses);
        let uses = family.uses;
        family.used.retain(|_, n| *n + USED_TOKENS_KEPT > uses);
    }

    /// As much as is known of a used token of this family.
    fn remains(&self, token_hash: &str, family_id: &str, family: &Family) -> RefreshToken {
        RefreshToken {
            token_hash: token_hash.into(),
            family_id: family_id.into(),
            mark: family.mark.clone(),
            client_id: family.client_id.clone(),
            tenant_id: family.tenant_id,
            user_id: family.user_id,
            scopes: Vec::new(),
            auth_time: 0,
            amr: Vec::new(),
            issued_at: 0,
            expires_at: family.expires_at,
            consumed: true,
            revoked: self.ended.contains_key(family_id),
            grant: String::new(),
        }
    }

    fn token(&self, token_hash: &str) -> Option<RefreshToken> {
        if let Some(token) = self.refresh.get(token_hash) {
            return Some(token.clone());
        }
        let mut families = self.families.iter();
        let (id, family) = families.find(|(_, f)| f.used.contains_key(token_hash))?;
        Some(self.remains(token_hash, id, family))
    }

    /// Earlier versions kept used tokens like all the others, for weeks.
    fn tidy(&mut self) {
        let (used, unused) = std::mem::take(&mut self.refresh)
            .into_iter()
            .partition::<HashMap<_, _>, _>(|(_, t)| t.consumed);
        self.refresh = unused;
        let mut used: Vec<_> = used.into_values().collect();
        used.sort_by_key(|t| t.issued_at);
        for token in used {
            if token.revoked {
                let until = self.ended.entry(token.family_id.clone()).or_default();
                *until = token.expires_at.max(*until);
            }
            self.put_aside(token);
        }
    }

    fn has_expired(&self, now: u64) -> bool {
        self.refresh.values().any(|t| t.expires_at <= now)
            || self.families.values().any(|f| f.expires_at <= now)
            || self.ended.values().any(|until| *until <= now)
            || self.requests.values().any(|r| r.expires_at <= now)
    }
}

#[derive(Debug, Default)]
struct Ephemeral {
    pending: HashMap<String, PendingAuthorization>,
    codes: HashMap<String, AuthCode>,
    /// What it was for, and until when it matters.
    used: HashMap<String, (String, u64)>,
    /// When each will be full again, in milliseconds.
    budgets: HashMap<String, u64>,
    messages: VecDeque<InstanceMessage>,
    last_message: i64,
    /// By the name of the log. In a file next to the log they would be no use.
    audit_ends: HashMap<String, (u64, String)>,
    keeper_messages: VecDeque<InstanceMessage>,
    /// By name, with what they say and when they did.
    keepers: HashMap<String, (u64, String)>,
    /// What the operators want of all instances. They don't last longer than this either:
    /// nobody else uses this store.
    orders: VecDeque<String>,
    letters: VecDeque<(u64, String)>,
}

impl Ephemeral {
    /// Drop a hundredth of the unfinished sign-ins, so that not every new one
    /// has to look for the oldest.
    fn make_room(&mut self) {
        let mut steps: [Vec<_>; PendingAuthorization::STEPS] = Default::default();
        for (id, p) in &self.pending {
            steps[usize::from(p.progress())].push((p.expires_at, id.clone()));
        }
        steps.sort_by_key(Vec::len);
        let [.., most] = &mut steps;
        most.sort_unstable();
        for (_, id) in most.iter().take(self.pending.len().div_ceil(100)) {
            self.pending.remove(id);
        }
    }
}

/// In-memory store.
#[derive(Debug)]
pub struct MemoryStore {
    durable: RwLock<Durable>,
    ephemeral: Mutex<Ephemeral>,
    snapshot: Option<PathBuf>,
    /// The last time, the file could not be written.
    is_stuck: AtomicBool,
    most_pending: usize,
    /// Simulated latency for durable writes (tests of timing side channels).
    #[cfg(any(test, feature = "test-util"))]
    write_delay: Option<std::time::Duration>,
}

impl Default for MemoryStore {
    fn default() -> Self {
        Self {
            durable: RwLock::default(),
            ephemeral: Mutex::default(),
            snapshot: None,
            is_stuck: AtomicBool::new(false),
            most_pending: MOST_PENDING,
            #[cfg(any(test, feature = "test-util"))]
            write_delay: None,
        }
    }
}

impl MemoryStore {
    /// A purely in-memory store. Everything is lost on restart.
    pub fn new() -> Self {
        Self::default()
    }

    /// A store persisted to `path`, loading existing state if present.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let mut durable = match fs::read(path) {
            Ok(bytes) => serde_json::from_slice::<Durable>(&bytes)
                .map_err(|e| StoreError::Backend(format!("corrupt snapshot: {e}")))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Durable {
                version: 1,
                ..Durable::default()
            },
            Err(e) => return Err(StoreError::Backend(e.to_string())),
        };
        durable.tidy();
        Ok(Self {
            durable: RwLock::new(durable),
            snapshot: Some(path.to_path_buf()),
            ..Self::default()
        })
    }

    /// Keep no more unfinished sign-ins than this. Test builds only.
    #[cfg(any(test, feature = "test-util"))]
    pub fn with_most_pending(mut self, most: usize) -> Self {
        self.most_pending = most;
        self
    }

    /// Make every durable write take at least `delay`, like a remote
    /// database would. Test builds only.
    #[cfg(any(test, feature = "test-util"))]
    pub fn with_write_delay(mut self, delay: std::time::Duration) -> Self {
        self.write_delay = Some(delay);
        self
    }

    /// Apply `f` to the durable state. With a snapshot file the change is
    /// made on a copy, written to disk, and only then swapped in, so a failed
    /// write leaves no trace in memory (all-or-nothing).
    fn mutate<T>(
        &self,
        f: impl FnOnce(&mut Durable) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        #[cfg(any(test, feature = "test-util"))]
        if let Some(delay) = self.write_delay {
            std::thread::sleep(delay);
        }
        let mut d = self.durable.write();
        match &self.snapshot {
            None => f(&mut d),
            Some(path) => {
                let mut next = d.clone();
                let out = f(&mut next)?;
                let written = persist(path, &next);
                self.is_stuck.store(written.is_err(), Ordering::Relaxed);
                written?;
                *d = next;
                Ok(out)
            }
        }
    }

    fn update_counters(
        &self,
        user: UserId,
        f: impl FnOnce(&mut User),
    ) -> Result<Option<User>, StoreError> {
        if !self.durable.read().users.contains_key(&user) {
            return Ok(None);
        }
        self.mutate(|d| {
            Ok(d.users.get_mut(&user).map(|u| {
                f(u);
                u.version += 1;
                u.clone()
            }))
        })
    }
}

fn persist(path: &Path, d: &Durable) -> Result<(), StoreError> {
    // A full disk may have room again in a moment.
    let backend =
        |e: std::io::Error| StoreError::Unavailable(format!("snapshot write failed: {e}"));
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
    // Make the rename itself durable.
    #[cfg(unix)]
    if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(backend)?;
    }
    Ok(())
}

/// Put them in `into`, unless one of them is there twice.
fn put_all<K: std::hash::Hash + Eq, T>(
    all: Vec<T>,
    into: &mut HashMap<K, T>,
    key: impl Fn(&T) -> K,
) -> Result<(), StoreError> {
    for one in all {
        if into.insert(key(&one), one).is_some() {
            return Err(StoreError::Conflict("one of them is there twice".into()));
        }
    }
    Ok(())
}

#[async_trait]
impl Portable for MemoryStore {
    async fn contents(&self) -> Result<Contents, StoreError> {
        let d = self.durable.read();
        let mut all = Contents {
            tenants: d.tenants.values().cloned().collect(),
            users: d.users.values().cloned().collect(),
            roles: d.roles.values().cloned().collect(),
            clients: d.clients.values().cloned().collect(),
            unreadable: 0,
        };
        all.tenants.sort_by_key(|t| t.id);
        all.users.sort_by_key(|u| u.id);
        all.roles.sort_by_key(|r| r.id);
        all.clients.sort_by(|a, b| a.client_id.cmp(&b.client_id));
        Ok(all)
    }

    async fn fill(&self, contents: Contents) -> Result<(), StoreError> {
        let new = Durable::with(contents)?;
        self.mutate(|d| {
            let before = [
                d.tenants.len(),
                d.users.len(),
                d.roles.len(),
                d.clients.len(),
            ];
            if before != [0; 4] {
                return Err(StoreError::Conflict(NOT_EMPTY.into()));
            }
            (d.tenants, d.users) = (new.tenants, new.users);
            (d.roles, d.clients) = (new.roles, new.clients);
            Ok(())
        })
    }

    async fn replace(&self, contents: Contents) -> Result<(), StoreError> {
        let mut new = Durable::with(contents)?;
        self.mutate(|d| {
            let of = |u: &User| (u.tenant_id, u.username.clone());
            let before: HashMap<_, _> = d.users.values().map(|u| (of(u), u.version)).collect();
            for user in new.users.values_mut() {
                // Whoever has read the one from before can't write over this one.
                let there = before.get(&of(user));
                user.version = there.map_or(user.version, |version| version + 1);
            }
            let version = d.version;
            *d = Durable { version, ..new };
            Ok(())
        })?;
        let mut e = self.ephemeral.lock();
        e.pending.clear();
        e.codes.clear();
        e.messages.clear();
        e.keeper_messages.clear();
        e.keepers.clear();
        Ok(())
    }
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

    async fn list_tenants(&self) -> Result<Vec<Tenant>, StoreError> {
        let mut tenants: Vec<Tenant> = self.durable.read().tenants.values().cloned().collect();
        tenants.sort_by(|a, b| a.slug.cmp(&b.slug));
        Ok(tenants)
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

    async fn reserve_login_attempt(
        &self,
        user: UserId,
        from: Browser,
        now: u64,
        policy: &LockoutPolicy,
    ) -> Result<LoginGate, StoreError> {
        // Whoever goes on at a locked account changes nothing.
        match self.durable.read().users.get(&user) {
            None => return Ok(LoginGate::NoSuchUser),
            Some(u) if !u.clone().reserve_attempt(from, now, policy) => {
                return Ok(LoginGate::Locked);
            }
            Some(_) => {}
        }
        self.mutate(|d| {
            let Some(u) = d.users.get_mut(&user) else {
                return Ok(LoginGate::NoSuchUser);
            };
            if u.reserve_attempt(from, now, policy) {
                u.version += 1;
                Ok(LoginGate::Reserved)
            } else {
                Ok(LoginGate::Locked)
            }
        })
    }

    async fn fail_login_attempt(
        &self,
        user: UserId,
        from: Browser,
        wrong: Wrong,
        now: u64,
        policy: &LockoutPolicy,
    ) -> Result<Option<User>, StoreError> {
        self.update_counters(user, |u| u.fail_attempt(from, wrong, now, policy))
    }

    async fn release_login_attempt(&self, user: UserId, from: Browser) -> Result<(), StoreError> {
        self.update_counters(user, |u| u.release_attempt(from))
            .map(|_| ())
    }

    async fn count_for_nobody(&self, _now: u64) -> Result<(), StoreError> {
        // With a file, this writes all of it once more, as any count does.
        self.mutate(|_| Ok(()))
    }

    async fn hold_back(&self, user: UserId, now: u64) -> Result<bool, StoreError> {
        let mut is_new = false;
        self.update_counters(user, |u| is_new = u.hold_back(now))?;
        Ok(is_new)
    }

    async fn record_login_success(
        &self,
        user: UserId,
        from: Browser,
        now: u64,
    ) -> Result<(), StoreError> {
        self.update_counters(user, |u| u.record_successful_login(from, now))
            .map(|_| ())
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

    async fn find_users(
        &self,
        tenant: TenantId,
        text: &str,
        after: Option<&str>,
        most: usize,
    ) -> Result<FoundUsers, StoreError> {
        let text = text.to_lowercase();
        let has = |field: Option<&str>| field.is_some_and(|f| f.to_lowercase().contains(&text));
        let durable = self.durable.read();
        let users = durable.users.values().filter(|u| u.tenant_id == tenant);
        let users = users.filter(|u| after.is_none_or(|after| u.username.as_str() > after));
        let mut found: Vec<&User> = users
            .filter(|u| {
                has(Some(&u.username)) || has(u.email.as_deref()) || has(u.display_name.as_deref())
            })
            .collect();
        found.sort_by(|a, b| a.username.cmp(&b.username));
        let is_all = found.len() <= most;
        found.truncate(most);
        Ok(FoundUsers {
            more_after: found.last().filter(|_| !is_all).map(|u| u.username.clone()),
            users: found.into_iter().cloned().collect(),
        })
    }

    async fn idle_users(
        &self,
        then: u64,
        after: Option<UserId>,
        most: usize,
    ) -> Result<IdleUsers, StoreError> {
        let durable = self.durable.read();
        let idle = durable.users.iter().filter(|(_, u)| u.is_idle_since(then));
        let mut idle: Vec<_> = idle.filter(|(id, _)| Some(**id) > after).collect();
        idle.sort_by_key(|(id, _)| **id);
        idle.truncate(most);
        Ok(IdleUsers {
            last: idle.last().map(|(id, _)| **id),
            users: idle.into_iter().map(|(id, u)| (*id, u.clone())).collect(),
        })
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

    async fn update_role(&self, role: Role) -> Result<(), StoreError> {
        self.mutate(|d| {
            let existing = d.roles.get(&role.id).ok_or(StoreError::NotFound)?;
            if existing.tenant_id != role.tenant_id || existing.name != role.name {
                return Err(StoreError::Invalid("tenant and name are immutable".into()));
            }
            d.roles.insert(role.id, role);
            Ok(())
        })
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

    async fn update_client(&self, client: OAuthClient) -> Result<(), StoreError> {
        self.mutate(|d| {
            let existing = d
                .clients
                .get(&client.client_id)
                .ok_or(StoreError::NotFound)?;
            if existing.tenant_id != client.tenant_id {
                return Err(StoreError::Invalid("tenant is immutable".into()));
            }
            d.clients.insert(client.client_id.clone(), client);
            Ok(())
        })
    }

    async fn list_clients(&self, tenant: TenantId) -> Result<Vec<OAuthClient>, StoreError> {
        let mut clients: Vec<OAuthClient> = self
            .durable
            .read()
            .clients
            .values()
            .filter(|c| c.tenant_id == tenant)
            .cloned()
            .collect();
        clients.sort_by(|a, b| a.client_id.cmp(&b.client_id));
        Ok(clients)
    }

    async fn create_pending(&self, pending: PendingAuthorization) -> Result<(), StoreError> {
        let mut e = self.ephemeral.lock();
        if e.pending.contains_key(&pending.id) {
            return Err(StoreError::Conflict("pending authorization".into()));
        }
        if e.pending.len() >= self.most_pending {
            e.make_room();
        }
        e.pending.insert(pending.id.clone(), pending);
        Ok(())
    }

    async fn pending(&self, id: &str) -> Result<Option<PendingAuthorization>, StoreError> {
        Ok(self.ephemeral.lock().pending.get(id).cloned())
    }

    async fn update_pending(&self, mut pending: PendingAuthorization) -> Result<(), StoreError> {
        let mut e = self.ephemeral.lock();
        let current = e.pending.get(&pending.id).ok_or(StoreError::NotFound)?;
        if current.version != pending.version {
            return Err(StoreError::Conflict(
                "sign-in flow was modified concurrently".into(),
            ));
        }
        pending.version += 1;
        e.pending.insert(pending.id.clone(), pending);
        Ok(())
    }

    async fn take_pending(&self, id: &str) -> Result<Option<PendingAuthorization>, StoreError> {
        Ok(self.ephemeral.lock().pending.remove(id))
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
            if d.ended.contains_key(&token.family_id) {
                return Err(StoreError::Ended);
            }
            if d.refresh.contains_key(&token.token_hash) {
                return Err(StoreError::Conflict("refresh token".into()));
            }
            if let Some(family) = d.families.get_mut(&token.family_id) {
                family.expires_at = family.expires_at.max(token.expires_at);
            }
            d.refresh.insert(token.token_hash.clone(), token);
            Ok(())
        })
    }

    async fn refresh(&self, token_hash: &str) -> Result<Option<RefreshToken>, StoreError> {
        Ok(self.durable.read().token(token_hash))
    }

    async fn family_marked(&self, mark: &str) -> Result<Option<RefreshToken>, StoreError> {
        let d = self.durable.read();
        let is_it = |f: &Family| !mark.is_empty() && f.mark == mark;
        let found = d.families.iter().find(|(_, f)| is_it(f));
        Ok(found.map(|(id, family)| d.remains("", id, family)))
    }

    async fn consume_refresh(
        &self,
        token_hash: &str,
    ) -> Result<Redemption<RefreshToken>, StoreError> {
        let is_good = |t: &RefreshToken| !t.consumed && !t.revoked;
        let used = |d: &Durable| match d.token(token_hash) {
            Some(token) => Redemption::Replayed(token),
            None => Redemption::Missing,
        };
        {
            // Anybody can send one that doesn't exist.
            let d = self.durable.read();
            if !d.refresh.get(token_hash).is_some_and(is_good) {
                return Ok(used(&d));
            }
        }
        self.mutate(|d| {
            if !d.refresh.get(token_hash).is_some_and(is_good) {
                return Ok(used(d));
            }
            let mut token = d.refresh.remove(token_hash).ok_or(StoreError::NotFound)?;
            token.consumed = true;
            d.put_aside(token.clone());
            Ok(Redemption::Fresh(token))
        })
    }

    async fn revoke_family(&self, family_id: &str, now: u64) -> Result<usize, StoreError> {
        let concerns = |t: &RefreshToken| t.family_id == family_id && !t.revoked;
        {
            let d = self.durable.read();
            if d.ended.contains_key(family_id) && !d.refresh.values().any(concerns) {
                return Ok(0);
            }
        }
        self.mutate(|d| {
            let (mut n, mut until) = (0, now.saturating_add(ENDED_FAMILY_SECS));
            for t in d.refresh.values_mut().filter(|t| concerns(t)) {
                t.revoked = true;
                n += 1;
                until = until.max(t.expires_at);
            }
            if let Some(family) = d.families.get(family_id) {
                until = until.max(family.expires_at);
            }
            d.ended.insert(family_id.into(), until);
            Ok(n)
        })
    }

    async fn revoke_user_tokens(&self, user: UserId) -> Result<usize, StoreError> {
        let concerns = |t: &RefreshToken| t.user_id == user && !t.revoked;
        if !self.durable.read().refresh.values().any(concerns) {
            return Ok(0);
        }
        self.mutate(|d| {
            let mut n = 0;
            for t in d.refresh.values_mut().filter(|t| concerns(t)) {
                t.revoked = true;
                n += 1;
            }
            Ok(n)
        })
    }

    async fn create_change_request(&self, request: ChangeRequest) -> Result<(), StoreError> {
        self.mutate(|d| {
            if d.requests.contains_key(&request.id) {
                return Err(StoreError::Conflict("change request".into()));
            }
            d.requests.insert(request.id.clone(), request);
            Ok(())
        })
    }

    async fn change_request(&self, id: &str) -> Result<Option<ChangeRequest>, StoreError> {
        Ok(self.durable.read().requests.get(id).cloned())
    }

    async fn list_change_requests(
        &self,
        tenant: TenantId,
    ) -> Result<Vec<ChangeRequest>, StoreError> {
        let d = self.durable.read();
        let theirs = d.requests.values().filter(|r| r.tenant_id == tenant);
        let mut all: Vec<_> = theirs.cloned().collect();
        all.sort_by(|a, b| (a.asked_at, &a.id).cmp(&(b.asked_at, &b.id)));
        Ok(all)
    }

    async fn delete_change_request(&self, id: &str) -> Result<bool, StoreError> {
        if !self.durable.read().requests.contains_key(id) {
            return Ok(false);
        }
        self.mutate(|d| Ok(d.requests.remove(id).is_some()))
    }

    async fn first_time(
        &self,
        what: &str,
        purpose: &str,
        until: u64,
        now: u64,
    ) -> Result<bool, StoreError> {
        let used = &mut self.ephemeral.lock().used;
        if let Some((before, last)) = used.get(what)
            && now <= *last
        {
            return Ok(before == purpose && !purpose.is_empty());
        }
        if used.len() >= MOST_USED {
            used.retain(|_, (_, last)| now <= *last);
        }
        // What doesn't fit in counts as old.
        if used.len() >= MOST_USED {
            return Ok(false);
        }
        used.insert(what.to_string(), (purpose.to_string(), until));
        Ok(true)
    }

    async fn spend(
        &self,
        budget: &str,
        most: u32,
        secs: u64,
        now: u64,
    ) -> Result<Option<u64>, StoreError> {
        let budgets = &mut self.ephemeral.lock().budgets;
        let (each, whole, now) = budget_in_ms(most, secs, now);
        let full_at = budgets.get(budget).copied().unwrap_or_default().max(now) + each;
        if full_at > now + whole {
            return Ok(Some((full_at - now - whole).div_ceil(1000)));
        }
        budgets.insert(budget.to_string(), full_at);
        Ok(None)
    }

    async fn tell_instances(&self, body: &str, now: u64) -> Result<(), StoreError> {
        let e = &mut *self.ephemeral.lock();
        e.last_message += 1;
        if e.messages.len() >= MOST_MESSAGES {
            e.messages.pop_front();
        }
        e.messages.push_back(InstanceMessage {
            id: e.last_message,
            at: now,
            body: body.to_string(),
        });
        Ok(())
    }

    async fn told_instances(
        &self,
        after: i64,
        since: u64,
        most: u32,
    ) -> Result<Vec<InstanceMessage>, StoreError> {
        let messages = &self.ephemeral.lock().messages;
        let all = messages.iter().rev();
        let new = all.filter(|m| m.id > after && m.at >= since);
        let mut new: Vec<_> = new.take(most as usize).cloned().collect();
        new.reverse();
        Ok(new)
    }

    async fn keep_audit_end(&self, log: &str, body: &str, now: u64) -> Result<(), StoreError> {
        let ends = &mut self.ephemeral.lock().audit_ends;
        ends.insert(log.to_string(), (now, body.to_string()));
        Ok(())
    }

    async fn audit_ends(&self) -> Result<Vec<String>, StoreError> {
        let mut ends: Vec<_> = self.ephemeral.lock().audit_ends.values().cloned().collect();
        ends.sort_by_key(|(at, _)| std::cmp::Reverse(*at));
        ends.truncate(MOST_AUDIT_ENDS as usize);
        Ok(ends.into_iter().map(|(_, body)| body).collect())
    }

    async fn list_records(
        &self,
        kind: RecordKind,
        after: Option<&str>,
        most: usize,
    ) -> Result<Vec<Listed>, StoreError> {
        let durable = self.durable.read();
        let listed = |id: String, card: &Card| Listed {
            id,
            serial: card.serial,
            signature: card.signature.clone(),
        };
        let all: Box<dyn Iterator<Item = Listed>> = match kind {
            RecordKind::Account => {
                let all = durable.users.iter();
                Box::new(all.map(|(id, u)| listed(id.to_string(), &u.card)))
            }
            RecordKind::Role => {
                let all = durable.roles.iter();
                Box::new(all.map(|(id, r)| listed(id.to_string(), &r.card)))
            }
            RecordKind::Application => {
                let all = durable.clients.iter();
                Box::new(all.map(|(id, c)| listed(id.clone(), &c.card)))
            }
        };
        let mut all: Vec<_> = all.filter(|l| Some(&*l.id) > after).collect();
        all.sort_by(|a, b| a.id.cmp(&b.id));
        all.truncate(most);
        Ok(all)
    }

    async fn tell_keepers(&self, body: &str, now: u64) -> Result<(), StoreError> {
        let e = &mut *self.ephemeral.lock();
        e.last_message += 1;
        if e.keeper_messages.len() >= MOST_MESSAGES {
            e.keeper_messages.pop_front();
        }
        e.keeper_messages.push_back(InstanceMessage {
            id: e.last_message,
            at: now,
            body: body.to_string(),
        });
        Ok(())
    }

    async fn told_keepers(
        &self,
        after: i64,
        most: u32,
    ) -> Result<Vec<InstanceMessage>, StoreError> {
        let messages = &self.ephemeral.lock().keeper_messages;
        let new = messages.iter().filter(|m| m.id > after);
        Ok(new.take(most as usize).cloned().collect())
    }

    async fn show_keeper(&self, name: &str, body: &str, now: u64) -> Result<(), StoreError> {
        let keepers = &mut self.ephemeral.lock().keepers;
        keepers.insert(name.to_string(), (now, body.to_string()));
        Ok(())
    }

    async fn keepers(&self) -> Result<Vec<String>, StoreError> {
        let keepers = &self.ephemeral.lock().keepers;
        Ok(keepers.values().map(|(_, body)| body.clone()).collect())
    }

    async fn give_order(&self, body: &str, _now: u64) -> Result<(), StoreError> {
        let orders = &mut self.ephemeral.lock().orders;
        if orders.len() >= MOST_MESSAGES {
            orders.pop_front();
        }
        orders.push_back(body.to_string());
        Ok(())
    }

    async fn orders(&self, most: u32) -> Result<Vec<String>, StoreError> {
        let orders = &self.ephemeral.lock().orders;
        Ok(orders.iter().rev().take(most as usize).cloned().collect())
    }

    async fn send_letter(&self, body: &str, now: u64) -> Result<(), StoreError> {
        let letters = &mut self.ephemeral.lock().letters;
        letters.retain(|(at, _)| at.saturating_add(LETTERS_KEPT_SECS) > now);
        letters.push_back((now, body.to_string()));
        Ok(())
    }

    async fn letters(&self, most: u32) -> Result<Vec<String>, StoreError> {
        let letters = &self.ephemeral.lock().letters;
        let newest = letters.iter().rev().take(most as usize);
        Ok(newest.map(|(_, body)| body.clone()).collect())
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
            let count = |e: &Ephemeral| {
                let messages = e.messages.len() + e.keeper_messages.len() + e.keepers.len();
                e.used.len() + e.budgets.len() + messages
            };
            let before = count(&e);
            e.used.retain(|_, (_, until)| *until >= now);
            e.budgets.retain(|_, full_at| *full_at > now * 1000);
            e.messages
                .retain(|m| m.at.saturating_add(MESSAGES_KEPT_SECS) > now);
            e.keeper_messages
                .retain(|m| m.at.saturating_add(KEEPER_MESSAGES_KEPT_SECS) > now);
            e.keepers
                .retain(|_, (at, _)| at.saturating_add(KEEPERS_KEPT_SECS) > now);
            removed += before - count(&e);
        }
        // Every minute, and there is rarely anything.
        if !self.durable.read().has_expired(now) {
            return Ok(removed);
        }
        removed += self.mutate(|d| {
            let before = d.refresh.len() + d.requests.len();
            d.refresh.retain(|_, t| t.expires_at > now);
            d.families.retain(|_, f| f.expires_at > now);
            d.ended.retain(|_, until| *until > now);
            d.requests.retain(|_, r| r.expires_at > now);
            Ok(before - (d.refresh.len() + d.requests.len()))
        })?;
        Ok(removed)
    }

    async fn ping(&self) -> Result<(), StoreError> {
        // Nobody else may try as long as this says that nothing works.
        match self.is_stuck.load(Ordering::Relaxed) {
            true => self.mutate(|_| Ok(())),
            false => Ok(()),
        }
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
            mark: String::new(),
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
            grant: String::new(),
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
        let gate = |r: Result<LoginGate, StoreError>| r.unwrap();
        assert_eq!(
            gate(
                s.reserve_login_attempt(u.id, Browser::New, 10, &policy)
                    .await
            ),
            LoginGate::Reserved
        );
        assert_eq!(
            gate(
                s.reserve_login_attempt(u.id, Browser::New, 10, &policy)
                    .await
            ),
            LoginGate::Reserved
        );
        assert_eq!(
            gate(
                s.reserve_login_attempt(u.id, Browser::New, 10, &policy)
                    .await
            ),
            LoginGate::Locked
        );
        let after = s
            .fail_login_attempt(u.id, Browser::New, Wrong::Password, 11, &policy)
            .await
            .unwrap()
            .unwrap();
        assert!(
            !after.is_locked(Browser::New, 11),
            "one failure + one check in flight"
        );
        let after = s
            .fail_login_attempt(u.id, Browser::New, Wrong::Password, 11, &policy)
            .await
            .unwrap()
            .unwrap();
        assert!(after.is_locked(Browser::New, 11));
        assert!(
            !after.is_active(),
            "counter writes never clobber the admin's change"
        );
        s.record_login_success(u.id, Browser::New, 12)
            .await
            .unwrap();
        let after = s.user(u.id).await.unwrap().unwrap();
        assert!(!after.is_locked(Browser::New, 12));
        assert_eq!(after.version, 6);
        assert_eq!(
            gate(
                s.reserve_login_attempt(UserId::generate(), Browser::New, 12, &policy)
                    .await
            ),
            LoginGate::NoSuchUser
        );
    }

    #[tokio::test]
    async fn pending_flows_cannot_be_rewound_or_resurrected() {
        let s = MemoryStore::new();
        let p = PendingAuthorization {
            id: "p".into(),
            flow_fingerprint: "f".into(),
            client_id: "c".into(),
            tenant_id: TenantId::generate(),
            redirect_uri: "https://app/cb".into(),
            scopes: vec![],
            state: None,
            nonce: None,
            code_challenge: "x".into(),
            stage: LoginStage::Password,
            attempts: 0,
            webauthn_challenge: String::new(),
            expires_at: 60,
            version: 0,
            request: String::new(),
        };
        s.create_pending(p.clone()).await.unwrap();
        assert!(matches!(
            s.create_pending(p.clone()).await,
            Err(StoreError::Conflict(_))
        ));
        let mut a = p.clone();
        a.attempts = 1;
        s.update_pending(a).await.unwrap();
        // A second writer holding the old version loses.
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
        // Only one taker wins, and a taken flow cannot be written back.
        assert!(s.take_pending("p").await.unwrap().is_some());
        assert!(s.take_pending("p").await.unwrap().is_none());
        let mut late = p;
        late.version = 1;
        assert_eq!(s.update_pending(late).await, Err(StoreError::NotFound));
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
            grant: String::new(),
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
        assert_eq!(s.revoke_family("fam", 10).await.unwrap(), 1);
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
        s.create_pending(PendingAuthorization {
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
            webauthn_challenge: String::new(),
            expires_at: 60,
            version: 0,
            request: String::new(),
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
            backchannel_logout_uri: None,
            networks: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            own_sign_in: false,
            created_at: 0,
            card: Default::default(),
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
    async fn failed_snapshot_write_leaves_no_partial_state() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        fs::create_dir(&sub).unwrap();
        let s = MemoryStore::open(&sub.join("store.json")).unwrap();
        s.create_tenant(tenant("acme")).await.unwrap();
        // The disk goes away: writes must fail *and* leave memory untouched,
        // otherwise callers see an error for a change that is live anyway.
        fs::remove_dir_all(&sub).unwrap();
        assert!(matches!(
            s.create_tenant(tenant("globex")).await,
            Err(StoreError::Unavailable(_))
        ));
        assert!(
            s.tenant_by_slug("globex").await.unwrap().is_none(),
            "a failed write must not be visible"
        );
        // This one has nothing to change, and writes all the same.
        assert!(matches!(
            s.count_for_nobody(0).await,
            Err(StoreError::Unavailable(_))
        ));
        // Whoever asks hears it as well, until it works again. Nobody has to change anything
        // for that.
        for _ in 0..2 {
            assert!(matches!(s.ping().await, Err(StoreError::Unavailable(_))));
        }
        fs::create_dir(&sub).unwrap();
        s.ping().await.unwrap();
        let again = MemoryStore::open(&sub.join("store.json")).unwrap();
        assert!(again.tenant_by_slug("acme").await.unwrap().is_some());
        fs::remove_dir_all(&sub).unwrap();
        s.ping().await.unwrap();
        assert!(!sub.exists(), "nothing is written as long as all is well");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn passes_the_store_conformance_suite() {
        crate::conformance::run(|| async {
            std::sync::Arc::new(MemoryStore::new()) as std::sync::Arc<dyn Store>
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn passes_the_conformance_suite_with_a_snapshot_file() {
        let dir = tempfile::tempdir().unwrap();
        let n = std::sync::atomic::AtomicUsize::new(0);
        crate::conformance::run(|| {
            let path = dir.path().join(format!(
                "s{}.json",
                n.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            ));
            async move {
                std::sync::Arc::new(MemoryStore::open(&path).unwrap()) as std::sync::Arc<dyn Store>
            }
        })
        .await;
    }

    #[tokio::test]
    async fn everything_can_be_taken_along() {
        use std::sync::Arc;

        crate::conformance::is_portable(|| async { Arc::new(MemoryStore::new()) }, true).await;
        let dir = tempfile::tempdir().unwrap();
        let n = std::sync::atomic::AtomicUsize::new(0);
        let make = || {
            let n = n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let path = dir.path().join(format!("p{n}.json"));
            async move { Arc::new(MemoryStore::open(&path).unwrap()) }
        };
        crate::conformance::is_portable(make, true).await;
        let filled = MemoryStore::open(&dir.path().join("p1.json")).unwrap();
        assert_eq!(filled.contents().await.unwrap().users.len(), 2);
    }

    #[tokio::test]
    async fn letters_wait_until_somebody_reads_them() {
        crate::conformance::keeps_letters(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn people_who_are_signing_in_are_not_pushed_out_by_a_flood() {
        let store = MemoryStore::new().with_most_pending(200);
        crate::conformance::too_many_sign_ins(std::sync::Arc::new(store), 200).await;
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
