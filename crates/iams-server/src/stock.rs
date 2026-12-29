//! Tell the key keeper what is in the store.
//!
//! It knows from the audit log what should be there, see
//! [`iams_oidc::authority::StoreList`]. The process that has the store to itself does
//! this. The server has no part in it: somebody who has taken it over could say that
//! nothing is missing.

use std::fmt::Display;
use std::time::{Duration, Instant};

use iams_audit::Bundle;
use iams_core::store::RecordKind;
use iams_core::{Contents, RoleId, Store};
use iams_oidc::authority::{Authority, StoreList};
use iams_oidc::defence::RECORD_OUTDATED;
use serde::Serialize;

/// Whatever somebody has put into the store is noticed after that, if nobody uses it before.
pub const SOONEST: Duration = Duration::from_secs(5 * 60);
/// The same for a store with so much in it that this takes long.
const LATEST: Duration = Duration::from_secs(60 * 60);
/// It isn't at work for more than one part of so many of the time.
const PART: u32 = 200;
/// Records at once. A question to the keeper can't be endless.
const AT_ONCE: usize = 1000;

/// Bytes of records at once, for the same reason.
const MOST_SHOWN: usize = 512 * 1024;

/// Whoever can ask the key keeper of this instance.
pub trait TakesStock {
    /// The store has these. It wants to have a look at some of them.
    fn has(&self, part: StoreList) -> Result<Vec<(RecordKind, String)>, String>;
    /// Here they are.
    fn look_at(&self, shown: Contents) -> Result<(), String>;
}

impl TakesStock for &dyn Authority {
    fn has(&self, part: StoreList) -> Result<Vec<(RecordKind, String)>, String> {
        self.list_store(part).map_err(|e| e.to_string())
    }

    fn look_at(&self, shown: Contents) -> Result<(), String> {
        (**self).look_at(shown).map_err(|e| e.to_string())
    }
}

/// The same again, for as long as IAMS runs. The answer is how long to wait for the next time.
pub async fn take_again(store: &dyn Store, keeper: &impl TakesStock) -> Duration {
    let began = Instant::now();
    if let Err(e) = take(store, keeper).await {
        tracing::error!(error = %e, "cannot say whether the store is complete");
    }
    pause_after(began.elapsed())
}

fn pause_after(took: Duration) -> Duration {
    took.saturating_mul(PART).clamp(SOONEST, LATEST)
}

/// Go through the whole store. If it doesn't answer, there is no complete list, and
/// nothing counts as missing.
pub async fn take(store: &dyn Store, keeper: &impl TakesStock) -> Result<(), String> {
    let mut part = StoreList {
        begins: true,
        ..StoreList::default()
    };
    for kind in RecordKind::ALL {
        let mut after: Option<String> = None;
        loop {
            let some = store.list_records(kind, after.as_deref(), AT_ONCE).await;
            let some = some.map_err(|e| e.to_string())?;
            let is_all = some.len() < AT_ONCE;
            after = some.last().map(|l| l.id.clone());
            part.records = some.into_iter().map(|l| (kind, l)).collect();
            let strange = keeper.has(std::mem::take(&mut part))?;
            show(store, keeper, strange).await?;
            if is_all {
                break;
            }
        }
    }
    let strange = keeper.has(StoreList {
        ends: true,
        ..StoreList::default()
    })?;
    show(store, keeper, strange).await
}

/// Let the keeper have a look at these. For an instance that is new here, that is
/// everything there is, which is more than fits into one question.
async fn show(
    store: &dyn Store,
    keeper: &impl TakesStock,
    strange: Vec<(RecordKind, String)>,
) -> Result<(), String> {
    if strange.is_empty() {
        return Ok(());
    }
    let mut found = load(store, strange).await;
    let mut some = Pile::default();
    for user in found.users.drain(..) {
        if some.is_full_with(&user) {
            keeper.look_at(some.take())?;
        }
        some.add(user, |shown| &mut shown.users);
    }
    for role in found.roles.drain(..) {
        if some.is_full_with(&role) {
            keeper.look_at(some.take())?;
        }
        some.add(role, |shown| &mut shown.roles);
    }
    for client in found.clients.drain(..) {
        if some.is_full_with(&client) {
            keeper.look_at(some.take())?;
        }
        some.add(client, |shown| &mut shown.clients);
    }
    keeper.look_at(some.take())
}

/// As much as fits into one question.
#[derive(Default)]
struct Pile {
    shown: Contents,
    size: usize,
}

fn size(record: &impl Serialize) -> usize {
    serde_json::to_vec(record).map_or(usize::MAX, |json| json.len())
}

impl Pile {
    /// Whether there is something in it already, and no room for this.
    fn is_full_with(&self, record: &impl Serialize) -> bool {
        self.size > 0 && self.size.saturating_add(size(record)) > MOST_SHOWN
    }

    fn add<T: Serialize>(&mut self, record: T, to: fn(&mut Contents) -> &mut Vec<T>) {
        let size = size(&record);
        // The keeper has signed nothing of that length, so it would not count anyway.
        if size <= MOST_SHOWN {
            self.size += size;
            to(&mut self.shown).push(record);
        }
    }

    fn take(&mut self) -> Contents {
        std::mem::take(self).shown
    }
}

/// What `ask` has to say, for the security contacts. If the store has an older version of
/// an account again, that may not be all: then this goes through the store first, so that
/// one mail says it all, and not one more for each account that somebody uses.
pub async fn notices<E: Display>(
    ask: impl Fn() -> Result<Vec<Bundle>, E>,
    store: &dyn Store,
    keeper: &impl TakesStock,
) -> Result<Vec<Bundle>, E> {
    let mut new = ask()?;
    if new.iter().any(|b| b.kind == RECORD_OUTDATED) {
        if let Err(e) = take(store, keeper).await {
            tracing::error!(error = %e, "cannot say whether the store is complete");
        }
        // What was handed out is gone there.
        match ask() {
            Ok(more) => new.extend(more),
            Err(e) => tracing::error!(error = %e, "cannot ask for notices"),
        }
    }
    Ok(new)
}

/// Without what can't be read: somebody else has written that, or it is strange again next
/// time.
async fn load(store: &dyn Store, ids: Vec<(RecordKind, String)>) -> Contents {
    let mut found = Contents::default();
    let mut roles = Vec::new();
    for (kind, id) in ids {
        match kind {
            RecordKind::Account => {
                if let Ok(id) = id.parse()
                    && let Ok(user) = store.user(id).await
                {
                    found.users.extend(user);
                }
            }
            RecordKind::Role => roles.extend(id.parse::<RoleId>().ok()),
            RecordKind::Application => {
                if let Ok(client) = store.client(&id).await {
                    found.clients.extend(client);
                }
            }
        }
    }
    if !roles.is_empty() {
        for tenant in store.list_tenants().await.unwrap_or_default() {
            let all = store.list_roles(tenant.id).await.unwrap_or_default();
            let strange = all.into_iter().filter(|r| roles.contains(&r.id));
            found.roles.extend(strange);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use iams_core::model::{ClientKind, OAuthClient, Role, Tenant, User};
    use iams_core::{MemoryStore, TenantId};
    use parking_lot::Mutex;

    #[test]
    fn a_large_store_has_longer_breaks() {
        let secs = Duration::from_secs;
        for (took, pause) in [
            (secs(0), SOONEST),
            (Duration::from_millis(1500), SOONEST),
            (secs(6), secs(20 * 60)),
            (secs(18), LATEST),
            (Duration::MAX, LATEST),
        ] {
            assert_eq!(pause_after(took), pause);
        }
    }

    /// Wants to see everything.
    #[derive(Default)]
    struct Curious {
        listed: Mutex<Vec<String>>,
        shown: Mutex<Vec<String>>,
        /// How often a list was begun, and how often it ended.
        lists: Mutex<(usize, usize)>,
    }

    impl TakesStock for Curious {
        fn has(&self, part: StoreList) -> Result<Vec<(RecordKind, String)>, String> {
            let mut lists = self.lists.lock();
            lists.0 += usize::from(part.begins);
            lists.1 += usize::from(part.ends);
            assert!(part.records.len() <= AT_ONCE);
            let all = part.records.into_iter().map(|(kind, l)| (kind, l.id));
            let mut all: Vec<_> = all.collect();
            self.listed.lock().extend(all.iter().map(|a| a.1.clone()));
            // Somebody else has written these, or they are gone by now.
            let role = RoleId::generate().to_string();
            all.extend(RecordKind::ALL.map(|kind| (kind, "nothing".into())));
            all.push((RecordKind::Role, role));
            Ok(all)
        }

        fn look_at(&self, shown: Contents) -> Result<(), String> {
            // The real one gets no more than 1 MiB.
            assert!(size(&shown.users) + size(&shown.roles) + size(&shown.clients) < 600 * 1024);
            let users = shown.users.iter().map(|u| u.id.to_string());
            let roles = shown.roles.iter().map(|r| r.id.to_string());
            let clients = shown.clients.iter().map(|c| c.client_id.clone());
            self.shown.lock().extend(users.chain(roles).chain(clients));
            Ok(())
        }
    }

    #[tokio::test]
    async fn everything_is_listed_and_shown() {
        let store = MemoryStore::new();
        let (mut all, mut monsters) = (Vec::new(), Vec::new());
        for name in ["acme", "globex"] {
            let tenant = Tenant {
                id: TenantId::generate(),
                slug: name.into(),
                name: name.into(),
                created_at: 1,
            };
            store.create_tenant(tenant.clone()).await.unwrap();
            for n in 0..AT_ONCE / 2 + 1 {
                let mut user = User::new(tenant.id, format!("user{n}"), 1);
                user.display_name = Some("x".repeat(2000));
                if n == 7 {
                    // Somebody else has written that.
                    user.display_name = Some("x".repeat(2 * MOST_SHOWN));
                    monsters.push(user.id.to_string());
                }
                all.push(user.id.to_string());
                store.create_user(user).await.unwrap();
            }
            let role = Role {
                id: RoleId::generate(),
                tenant_id: tenant.id,
                name: "boss".into(),
                description: None,
                permissions: Default::default(),
                created_at: 1,
                card: Default::default(),
            };
            all.push(role.id.to_string());
            store.create_role(role).await.unwrap();
            let client = OAuthClient {
                client_id: format!("app of {name}"),
                tenant_id: tenant.id,
                name: name.into(),
                kind: ClientKind::Public,
                redirect_uris: Vec::new(),
                allowed_scopes: Default::default(),
                backchannel_logout_uri: None,
                networks: Vec::new(),
                post_logout_redirect_uris: Vec::new(),
                own_sign_in: false,
                created_at: 1,
                card: Default::default(),
            };
            all.push(client.client_id.clone());
            store.create_client(client).await.unwrap();
        }
        all.sort_unstable();
        let keeper = Curious::default();
        take(&store, &keeper).await.unwrap();
        let sorted = |ids: Mutex<Vec<String>>| {
            let mut ids = ids.into_inner();
            ids.sort_unstable();
            ids
        };
        assert_eq!(keeper.lists.into_inner(), (1, 1));
        assert_eq!(sorted(keeper.listed), all);
        all.retain(|id| !monsters.contains(id));
        assert_eq!(sorted(keeper.shown), all);
    }
}
