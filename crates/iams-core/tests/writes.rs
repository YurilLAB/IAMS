//! The store in one file writes everything whenever something changes. So it
//! must not write when nothing does, and must not grow with use.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use iams_core::model::{Browser, ChangeRequest, Opening, RefreshToken, Tenant, User, Wrong};
use iams_core::policy::LockoutPolicy;
use iams_core::store::USED_TOKENS_KEPT;
use iams_core::{LoginGate, MemoryStore, Redemption, Store, TenantId, UserId};
use serde_json::{Value, json};

const NOW: u64 = 1_800_000_000;
const MONTH: u64 = 30 * 24 * 3600;

struct Site {
    _dir: tempfile::TempDir,
    path: PathBuf,
    store: MemoryStore,
    user: User,
}

async fn site() -> Site {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.json");
    let store = MemoryStore::open(&path).unwrap();
    let tenant = Tenant {
        id: TenantId::generate(),
        slug: "acme".into(),
        name: "Acme".into(),
        created_at: NOW,
    };
    let user = User::new(tenant.id, "alice".into(), NOW);
    store.create_tenant(tenant).await.unwrap();
    store.create_user(user.clone()).await.unwrap();
    Site {
        _dir: dir,
        path,
        store,
        user,
    }
}

impl Site {
    fn token(&self, hash: &str, family: &str, issued_at: u64) -> RefreshToken {
        RefreshToken {
            token_hash: hash.into(),
            family_id: family.into(),
            mark: format!("mark of {family}"),
            client_id: "app".into(),
            tenant_id: self.user.tenant_id,
            user_id: self.user.id,
            scopes: vec!["openid".into(), "offline_access".into()],
            auth_time: NOW,
            amr: vec!["pwd".into()],
            issued_at,
            expires_at: NOW + MONTH,
            consumed: false,
            revoked: false,
            grant: "x".repeat(400),
        }
    }

    /// Renew the sign-in `family` that many times.
    async fn renew(&self, family: &str, times: std::ops::Range<u64>) {
        for n in times {
            let old = format!("{family} {n}");
            let used = self.store.consume_refresh(&old).await.unwrap();
            assert!(matches!(used, Redemption::Fresh(_)), "{old}");
            let new = self.token(&format!("{family} {}", n + 1), family, NOW + n);
            self.store.put_refresh(new).await.unwrap();
        }
    }
}

/// Every write makes a new file.
fn written(path: &Path) -> u64 {
    std::fs::metadata(path).unwrap().ino()
}

/// Strangers can ask for most of this as often as they like, and the rest
/// happens every minute.
#[tokio::test]
async fn nothing_is_written_when_nothing_changes() {
    let site = site().await;
    let (s, id) = (&site.store, site.user.id);
    let policy = LockoutPolicy::default();
    s.put_refresh(site.token("a 0", "a", NOW)).await.unwrap();
    site.renew("a", 0..1).await;
    s.put_refresh(site.token("b 0", "b", NOW)).await.unwrap();
    s.revoke_family("b", NOW).await.unwrap();
    for _ in 0..policy.max_failures {
        let gate = s.reserve_login_attempt(id, Browser::New, NOW, &policy);
        assert_eq!(gate.await.unwrap(), LoginGate::Reserved);
        s.fail_login_attempt(id, Browser::New, Wrong::Password, NOW, &policy)
            .await
            .unwrap();
    }
    let before = written(&site.path);

    let made_up = s.consume_refresh("made up").await.unwrap();
    assert_eq!(made_up, Redemption::Missing);
    for (used, revoked) in [("a 0", false), ("b 0", true)] {
        match s.consume_refresh(used).await.unwrap() {
            Redemption::Replayed(t) => assert_eq!(t.revoked, revoked),
            other => panic!("{used}: {other:?}"),
        }
    }
    assert_eq!(s.revoke_family("b", NOW + 1).await.unwrap(), 0);
    let nobody = UserId::generate();
    assert_eq!(s.revoke_user_tokens(nobody).await.unwrap(), 0);
    let locked = s.reserve_login_attempt(id, Browser::New, NOW + 1, &policy);
    assert_eq!(locked.await.unwrap(), LoginGate::Locked);
    let unknown = s.reserve_login_attempt(nobody, Browser::New, NOW, &policy);
    assert_eq!(unknown.await.unwrap(), LoginGate::NoSuchUser);
    assert_eq!(s.purge_expired(NOW + 60).await.unwrap(), 0);
    assert!(!s.delete_change_request("nothing").await.unwrap());
    assert_eq!(written(&site.path), before, "everything was written again");

    // What does change something still gets there.
    assert_eq!(s.revoke_user_tokens(id).await.unwrap(), 1);
    assert_ne!(written(&site.path), before);
}

/// An application that is in use all day must not make every sign-in slower for
/// weeks, whether it does so on purpose or not.
#[tokio::test]
async fn used_refresh_tokens_do_not_pile_up() {
    let site = site().await;
    let size = || std::fs::metadata(&site.path).unwrap().len();
    let first = site.token("a 0", "a", NOW);
    site.store.put_refresh(first).await.unwrap();
    site.renew("a", 0..200).await;
    let after_200 = size();
    site.renew("a", 200..1000).await;
    let after_1000 = size();
    assert!(
        after_1000 < after_200 + 1000 && after_1000 < 10_000,
        "{after_200} bytes after 200 renewals of one sign-in, {after_1000} after 1000"
    );
    // The one before is still recognised when somebody else shows it.
    let again = site.store.consume_refresh("a 999").await.unwrap();
    assert!(matches!(again, Redemption::Replayed(_)));
    // Nothing is left once the last one has expired.
    site.store.revoke_family("a", NOW).await.unwrap();
    site.store.purge_expired(NOW + MONTH).await.unwrap();
    let left: Value = serde_json::from_slice(&std::fs::read(&site.path).unwrap()).unwrap();
    for part in ["refresh", "families", "ended"] {
        assert_eq!(left[part], json!({}), "{part}");
    }
}

/// A file from before used tokens were put aside: everybody stays signed in,
/// and a used token is still found out.
#[tokio::test]
async fn a_file_of_an_earlier_version_goes_on_working() {
    let site = site().await;
    let mut old: Value = serde_json::from_slice(&std::fs::read(&site.path).unwrap()).unwrap();
    let mut add = |hash: String, family: &str, n: u64, consumed: bool, revoked: bool| {
        let mut token = serde_json::to_value(site.token(&hash, family, NOW + n)).unwrap();
        token.as_object_mut().unwrap().remove("mark");
        (token["consumed"], token["revoked"]) = (consumed.into(), revoked.into());
        old["refresh"][hash] = token;
    };
    for n in 0..300 {
        add(format!("a {n}"), "a", n, true, false);
        add(format!("b {n}"), "b", n, true, true);
    }
    add("a 300".into(), "a", 300, false, false);
    add("b 300".into(), "b", 300, false, true);
    for part in ["families", "ended", "requests"] {
        old.as_object_mut().unwrap().remove(part);
    }
    std::fs::write(&site.path, serde_json::to_vec(&old).unwrap()).unwrap();
    let store = MemoryStore::open(&site.path).unwrap();

    for (family, ended) in [("a", false), ("b", true)] {
        for n in 300 - USED_TOKENS_KEPT..300 {
            match store.consume_refresh(&format!("{family} {n}")).await {
                Ok(Redemption::Replayed(t)) => {
                    assert_eq!((&*t.family_id, t.revoked), (family, ended))
                }
                other => panic!("{family} {n}: {other:?}"),
            }
        }
    }
    let theirs = store.consume_refresh("b 300").await.unwrap();
    assert!(matches!(theirs, Redemption::Replayed(t) if t.revoked));
    let Redemption::Fresh(mine) = store.consume_refresh("a 300").await.unwrap() else {
        panic!("signed out by the update");
    };
    assert_eq!(mine.scopes, ["openid", "offline_access"]);
    store
        .put_refresh(site.token("a 301", "a", NOW))
        .await
        .unwrap();
    let size = std::fs::metadata(&site.path).unwrap().len();
    assert!(size < 25_000, "{size} bytes, with nearly 600 used tokens");
    // And once more, now that it has been written.
    drop(store);
    let store = MemoryStore::open(&site.path).unwrap();
    let again = store.consume_refresh("a 300").await.unwrap();
    assert!(matches!(again, Redemption::Replayed(t) if t.family_id == "a" && !t.revoked));
    let next = store.consume_refresh("a 301").await.unwrap();
    assert!(matches!(next, Redemption::Fresh(_)));
}

/// Only what has expired goes, and that includes requests that nobody approved.
#[tokio::test]
async fn what_has_expired_is_still_cleared_away() {
    let site = site().await;
    let request = ChangeRequest {
        id: "r".into(),
        tenant_id: site.user.tenant_id,
        asked_by: site.user.id,
        user_id: UserId::generate(),
        change: Opening::MfaReset,
        asked_at: NOW,
        expires_at: NOW + 60,
        serials: (0, 0),
        sealed: String::new(),
        for_operators: None,
    };
    site.store.create_change_request(request).await.unwrap();
    assert_eq!(site.store.purge_expired(NOW + 59).await.unwrap(), 0);
    assert_eq!(site.store.purge_expired(NOW + 60).await.unwrap(), 1);
    assert!(site.store.change_request("r").await.unwrap().is_none());
}
