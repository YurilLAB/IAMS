//! What was taken away stays away, whatever the database says. Somebody can write to
//! it, has no key, and puts back what was there before: a version of an account that
//! is as genuine as the newest one.

#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::faulty::Faulty;
use common::*;
use iams_audit::Bundle;
use iams_core::model::{Provisioned, RefreshToken, User, UserStatus};
use iams_core::password::PasswordHasher;
use iams_core::{Clock, Store, UserId};
use iams_crypto::hash;
use iams_crypto::issued::Kind;
use iams_oidc::authority::Proof;
use iams_server::others::Others;
use iams_server::stock;
use serde_json::{Value, json};

/// What an application, a system that says who works there, and an administrator get
/// to hear of somebody.
#[derive(Debug, PartialEq, Eq)]
struct Seen {
    /// `/introspect` about the access token and the refresh token.
    introspected: (bool, bool),
    userinfo: StatusCode,
    account: StatusCode,
    /// With their own token.
    accounts: StatusCode,
    /// `/admin/v1/users`, in the list, by searching, and one by one.
    status: [String; 3],
    has_roles: [bool; 3],
    /// SCIM, by name and by ID.
    works_there: [bool; 2],
}

struct Site {
    one: T,
    token: String,
    helen: UserId,
    /// Helen's.
    tokens: Value,
    as_admin: String,
    /// An administrator's.
    admin: String,
    old: User,
}

impl Site {
    /// Helen has a role, belongs to the system that says who works there, and uses an
    /// application.
    async fn new() -> Self {
        let token = Kind::ProvisioningToken.generate();
        let one = setup_with(|mut s| {
            s.sources = vec![source("hr", &token)];
            s
        })
        .await;
        let helen: UserId = user_id(&one, "helen").await.parse().unwrap();
        let mut user = one.raw.user(helen).await.unwrap().unwrap();
        user.provisioned = Some(Provisioned::by("hr", None));
        one.put_user(user).await;
        let tokens = sign_in(&one, "helen", "openid offline_access iams:account").await;
        let as_admin = access(&sign_in(&one, "helen", "openid iams:admin:users").await);
        let admin = access(&sign_in(&one, "admin", "openid iams:admin:users").await);
        let old = one.raw.user(helen).await.unwrap().unwrap();
        one.clock.advance(1);
        Self {
            one,
            token,
            helen,
            tokens,
            as_admin,
            admin,
            old,
        }
    }

    /// The settings of every instance.
    fn source(&self, mut s: iams_server::AppState) -> iams_server::AppState {
        s.sources = vec![source("hr", &self.token)];
        s
    }

    async fn takes(&self, method: Method, path: &str) {
        let token = match path.starts_with("/roles") {
            true => access(&sign_in(&self.one, "admin", "openid iams:admin:roles").await),
            false => self.admin.clone(),
        };
        let path = format!("/admin/v1/users/{}{path}", self.helen);
        let answer = send(&self.one, api(method, &path, &token, None)).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    }

    /// Somebody who can write to the database has kept what was in it. The refresh token
    /// is one that nobody has revoked.
    async fn put_back(&self) {
        let raw = &self.one.raw;
        let now = raw.user(self.helen).await.unwrap().unwrap();
        let mut old = self.old.clone();
        old.version = now.version;
        raw.update_user(old).await.unwrap();
        let token = self.tokens["refresh_token"].as_str().unwrap();
        let token = raw.refresh(&hash::fingerprint(token)).await.unwrap();
        let token = RefreshToken {
            token_hash: hash::fingerprint(&self.refresh_token()),
            family_id: self.refresh_token(),
            revoked: false,
            ..token.unwrap()
        };
        raw.put_refresh(token).await.unwrap();
    }

    fn refresh_token(&self) -> String {
        format!("kept by {}", self.helen)
    }

    async fn seen(&self, t: &T) -> Seen {
        let theirs = access(&self.tokens);
        let is_active = async |token: &str| {
            let headers = [(header::AUTHORIZATION, basic(t))];
            let asked = post_form("/introspect", form(&[("token", token)]), &headers);
            send(t, asked).await.json()["active"].as_bool().unwrap()
        };
        let status = async |path: &str, token: &str| {
            let answer = send(t, api(Method::GET, path, token, None)).await;
            answer.status
        };
        let scim = async |path: String| {
            let request = Request::get(format!("/scim/v2/Users{path}"))
                .header(header::AUTHORIZATION, format!("Bearer {}", self.token));
            let request = from_peer(request.body(Body::empty()).unwrap(), "192.0.2.10");
            send(t, request).await.json()
        };
        let by_name = form(&[("filter", "userName eq \"helen\"")]);
        let by_name = scim(format!("?{by_name}")).await["Resources"][0].take();
        let by_id = scim(format!("/{}", self.helen)).await;
        let list = send(t, api(Method::GET, "/admin/v1/users", &self.admin, None)).await;
        let list = list.json();
        let mut listed = list.as_array().unwrap().iter();
        let listed = listed.find(|u| u["username"] == "helen").unwrap().clone();
        let path = "/admin/v1/users?search=helen";
        let found = send(t, api(Method::GET, path, &self.admin, None)).await;
        let found = found.json()["users"][0].take();
        let path = format!("/admin/v1/users/{}", self.helen);
        let one = send(t, api(Method::GET, &path, &self.admin, None)).await;
        let views = [listed, found, one.json()];
        Seen {
            introspected: (
                is_active(&theirs).await,
                is_active(&self.refresh_token()).await,
            ),
            userinfo: status("/userinfo", &theirs).await,
            account: status("/account/v1/me", &theirs).await,
            accounts: status("/admin/v1/users", &self.as_admin).await,
            status: [0, 1, 2].map(|n| views[n]["status"].as_str().unwrap().into()),
            has_roles: [0, 1, 2].map(|n| !views[n]["roles"].as_array().unwrap().is_empty()),
            works_there: [by_name, by_id].map(|u| u["active"].as_bool().unwrap()),
        }
    }
}

fn all_is_well() -> Seen {
    Seen {
        introspected: (true, true),
        userinfo: StatusCode::OK,
        account: StatusCode::OK,
        accounts: StatusCode::OK,
        status: ["active"; 3].map(Into::into),
        has_roles: [true; 3],
        works_there: [true, true],
    }
}

fn signed_out() -> Seen {
    Seen {
        introspected: (false, false),
        userinfo: StatusCode::UNAUTHORIZED,
        account: StatusCode::UNAUTHORIZED,
        accounts: StatusCode::UNAUTHORIZED,
        ..all_is_well()
    }
}

async fn told(one: &T, two: &T) {
    for (t, others) in [(one, &mut Others::default()), (two, &mut Others::default())] {
        let (keeper, now) = (&*t.state.provider.authority, t.clock.now());
        others.go(&keeper, &*t.raw, vec![], now).await;
    }
}

/// Every way to look at an account, at the instance that changed it, at another one,
/// and after a restart.
async fn stays(site: &Site, expected: &Seen) {
    let one = &site.one;
    let two = another(one, |s| site.source(s));
    let unaware = another(one, |s| site.source(s));
    told(one, &two).await;
    assert_eq!(&site.seen(one).await, expected, "before");
    let restarted = restarted(one, |s| site.source(s));

    site.put_back().await;
    assert_eq!(
        site.seen(&unaware).await,
        all_is_well(),
        "or this test is no use"
    );
    for (t, which) in [(one, "here"), (&two, "elsewhere"), (&restarted, "later")] {
        assert_eq!(&site.seen(t).await, expected, "{which}");
    }
}

#[tokio::test]
async fn a_disabled_account_stays_disabled_whoever_looks_at_it() {
    let site = Site::new().await;
    site.takes(Method::POST, "/disable").await;
    let gone = Seen {
        status: ["disabled"; 3].map(Into::into),
        works_there: [false, false],
        ..signed_out()
    };
    stays(&site, &gone).await;
}

#[tokio::test]
async fn a_token_from_before_signing_out_stays_worthless() {
    let site = Site::new().await;
    let token = access(&site.tokens);
    let path = "/account/v1/sessions/revoke";
    let answer = send(&site.one, api(Method::POST, path, &token, Some(json!({})))).await;
    assert!(answer.status.is_success(), "{}", answer.body);
    stays(&site, &signed_out()).await;
}

#[tokio::test]
async fn a_role_that_was_taken_opens_nothing_any_more() {
    let site = Site::new().await;
    site.takes(Method::DELETE, "/roles/helpdesk").await;
    let taken = Seen {
        introspected: (true, false),
        accounts: StatusCode::FORBIDDEN,
        has_roles: [false; 3],
        ..all_is_well()
    };
    // Whoever has the token has to get another one: the account isn't what the store says.
    let refused = Seen {
        introspected: (true, true),
        has_roles: [false; 3],
        ..signed_out()
    };
    // The one that saved it knows that the store has shown a version from before, and
    // nothing else about it.
    let site_seen = async |t: &T| site.seen(t).await;
    let one = &site.one;
    let two = another(one, |s| site.source(s));
    told(one, &two).await;
    assert_eq!(site_seen(one).await, taken);
    let restarted = restarted(one, |s| site.source(s));
    site.put_back().await;
    let replaced = Seen {
        introspected: (false, false),
        has_roles: [false; 3],
        ..signed_out()
    };
    assert_eq!(site_seen(one).await, replaced);
    for t in [&two, &restarted] {
        assert_eq!(site_seen(t).await, refused);
    }
}

/// Nothing was taken away, only an address was changed. An older version of the account is
/// good for nothing all the same: nobody could tell what else is different.
#[tokio::test]
async fn an_older_version_is_good_for_nothing() {
    let site = Site::new().await;
    let one = &site.one;
    let path = format!("/admin/v1/users/{}/email", site.helen);
    let body = json!({ "email": "helen@new.example" });
    let answer = send(one, api(Method::PUT, &path, &site.admin, Some(body))).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    site.put_back().await;
    // Whoever looks at the account sees what the store has, and there is a record of it.
    assert_eq!(site.seen(one).await, signed_out());
    one.clock.advance(60);
    site.seen(one).await;
    assert_eq!(recorded(one), 1);
}

fn recorded(t: &T) -> usize {
    let records = t.audit.records();
    let action = "system.record_outdated";
    records.iter().filter(|r| r.action == action).count()
}

/// Administrators hear of it, once an hour for each account. Somebody who has read the
/// account a moment before it was saved is not worth a record.
#[tokio::test]
async fn an_older_version_in_the_database_is_on_record() {
    let site = Site::new().await;
    let one = &site.one;
    site.takes(Method::POST, "/disable").await;
    site.put_back().await;
    let look = async || site.seen(one).await;
    look().await;
    assert_eq!(recorded(one), 0, "it may have been read before");
    one.clock.advance(59);
    look().await;
    assert_eq!(recorded(one), 0);
    one.clock.advance(1);
    for _ in 0..3 {
        look().await;
        assert_eq!(recorded(one), 1);
    }
    let records = one.audit.records();
    let record = records
        .iter()
        .find(|r| r.action == "system.record_outdated");
    let record = record.unwrap();
    assert_eq!(record.target, Some(site.helen.to_string()));
    let [serial, had] = ["serial", "had"].map(|d| record.details[d].parse::<u64>().unwrap());
    assert_eq!(serial, site.old.card.serial);
    assert!(had > serial);
    let told = one.state.provider.authority.notices().unwrap();
    assert!(format!("{told:?}").contains("system.record_outdated"));

    // Signing in says so as well, for whoever doesn't look at accounts.
    let flow = start_flow(one, "openid").await;
    let answer = submit_password(one, &flow, "helen", PASSWORD).await;
    assert_ne!(answer.status, StatusCode::SEE_OTHER);
    assert_eq!(recorded(one), 1);
    one.clock.advance(60 * 60);
    let flow = start_flow(one, "openid").await;
    submit_password(one, &flow, "helen", PASSWORD).await;
    assert_eq!(recorded(one), 2);
}

/// What the security contacts hear of now, as the program asks for it.
async fn news(t: &T) -> Vec<Bundle> {
    let keeper = &*t.state.provider.authority;
    stock::notices(|| keeper.notices(), &*t.raw, &keeper)
        .await
        .unwrap()
}

fn kinds(news: &[Bundle]) -> Vec<&str> {
    let mut kinds: Vec<_> = news.iter().map(|b| b.kind.as_str()).collect();
    kinds.sort_unstable();
    kinds
}

async fn takes_stock(t: &T) {
    let keeper = &*t.state.provider.authority;
    stock::take(&*t.raw, &keeper).await.unwrap();
}

/// Somebody puts back an older copy of the database while IAMS is running. One message
/// says all of it, and not one for each account that somebody uses. After a restart, the
/// older versions count, and nobody hears of the same thing again.
#[tokio::test]
async fn an_older_database_is_one_message() {
    const NEW: &str = "a quite different passphrase";
    let one = setup().await;
    let (names, tenant) = (["helen", "ivan", "admin"], one.tenant);
    let hasher = PasswordHasher::insecure_fast_for_tests();
    let user = async |name: &str| {
        let user = one.raw.user_by_username(tenant, name).await.unwrap();
        user.unwrap()
    };
    let mut old = Vec::new();
    for name in names {
        if name == "ivan" {
            let mut user = User::new(tenant, name.into(), 1);
            user.password_hash = Some(hasher.hash(PASSWORD).unwrap());
            let user = ask(&one.setup).change_user(None, Box::new(user), Proof::Setup);
            one.store.create_user(*user.unwrap()).await.unwrap();
        }
        old.push(user(name).await);
    }
    takes_stock(&one).await;
    one.clock.advance(1);
    for name in names {
        let tokens = sign_in(&one, name, "openid iams:account").await;
        let body = json!({ "current_password": PASSWORD, "new_password": NEW });
        let path = "/account/v1/password";
        let change = api(Method::POST, path, &access(&tokens), Some(body));
        let answer = send(&one, change).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    }
    news(&one).await;
    one.clock.advance(60);
    for mut old in old {
        old.version = user(&old.username).await.version;
        one.raw.update_user(old).await.unwrap();
    }
    assert!(news(&one).await.is_empty(), "nobody has looked");

    let enters = async |t: &T, name: &str, password: &str| {
        let flow = start_flow(t, "openid").await;
        let answer = submit_password(t, &flow, name, password).await;
        answer.status == StatusCode::SEE_OTHER
    };
    assert!(!enters(&one, "helen", PASSWORD).await);
    let told = news(&one).await;
    assert_eq!(
        kinds(&told),
        ["system.record_outdated", "system.store_older"]
    );
    let older = told.iter().find(|b| b.kind == "system.store_older");
    let details = &older.unwrap().things[0].record.details;
    assert_eq!(details["changes"], "3");
    assert_eq!(details["counts"], "after a restart");
    // Neither the others nor time make this news again.
    for _ in 0..3 {
        for name in names {
            for password in [PASSWORD, NEW] {
                assert!(!enters(&one, name, password).await);
            }
        }
        takes_stock(&one).await;
        let told = news(&one).await;
        assert!(
            !kinds(&told).iter().any(|k| k.starts_with("system.")),
            "{told:?}"
        );
        one.clock.advance(60 * 60);
    }

    let again = restarted(&one, |s| s);
    takes_stock(&again).await;
    assert!(enters(&again, "ivan", PASSWORD).await);
    assert!(!enters(&again, "ivan", NEW).await);
    assert_eq!(kinds(&news(&again).await), [""; 0]);
}

/// One account is no reason to think that the database is older. It is found all the
/// same, also if nobody uses it, and that is on record once.
#[tokio::test]
async fn one_older_version_is_found_by_itself() {
    let site = Site::new().await;
    let one = &site.one;
    site.takes(Method::POST, "/disable").await;
    site.put_back().await;
    takes_stock(one).await;
    assert_eq!(recorded(one), 0, "it may have been read before");
    for _ in 0..3 {
        one.clock.advance(60 * 60);
        takes_stock(one).await;
        assert_eq!(recorded(one), 1);
    }
    let records = one.audit.records();
    assert!(!records.iter().any(|r| r.action == "system.store_older"));
}

/// Nobody has used these accounts, and no list has had them yet. They are missed all the
/// same, whoever has asked for them.
#[tokio::test]
async fn new_accounts_are_missed() {
    let mut site = Site::new().await;
    let store = Faulty::new(site.one.raw.clone());
    site.one.raw = store.clone();
    let one = another(&site.one, |s| site.source(s));
    takes_stock(&one).await;
    let new = json!({ "username": "erin", "password": PASSWORD });
    let new = api(Method::POST, "/admin/v1/users", &site.admin, Some(new));
    let hired = json!({ "userName": "frank", "active": true });
    let hired = Request::post("/scim/v2/Users")
        .header(header::AUTHORIZATION, format!("Bearer {}", site.token))
        .header(header::CONTENT_TYPE, "application/scim+json")
        .body(Body::from(hired.to_string()));
    for new in [new, from_peer(hired.unwrap(), "192.0.2.10")] {
        let answer = send(&one, new).await;
        assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.body);
        let id = answer.json()["id"].as_str().unwrap().to_string();
        store.gone.lock().unwrap().insert(id.clone());
        one.clock.advance(1);
        takes_stock(&one).await;
        let records = one.audit.records();
        let last = records.last().unwrap();
        assert_eq!(last.action, "system.records_gone");
        assert_eq!(last.details["ids"], id);
    }
}

/// Nobody is turned away because somebody else has just changed the account.
#[tokio::test]
async fn whoever_reads_an_account_a_moment_too_early_goes_on() {
    let mut site = Site::new().await;
    let store = Faulty::new(site.one.raw.clone());
    site.one.raw = store.clone();
    let one = another(&site.one, |s| site.source(s));
    let theirs = access(&site.tokens);
    let is_active = async || {
        let headers = [(header::AUTHORIZATION, basic(&one))];
        let asked = post_form("/introspect", form(&[("token", &theirs)]), &headers);
        let introspected = send(&one, asked).await.json()["active"].as_bool().unwrap();
        *store.late.lock().unwrap() = Some(site.old.clone());
        let me = send(&one, api(Method::GET, "/account/v1/me", &theirs, None)).await;
        (introspected, me.status)
    };
    // An administrator changes the address.
    let path = format!("/admin/v1/users/{}/email", site.helen);
    let body = json!({ "email": "helen@new.example" });
    let answer = send(&one, api(Method::PUT, &path, &site.admin, Some(body))).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    *store.late.lock().unwrap() = Some(site.old.clone());
    assert_eq!(is_active().await, (true, StatusCode::OK));
    assert!(
        store.late.lock().unwrap().is_none(),
        "or nobody has read it"
    );
}

/// The database is out of reach at the very moment. Whoever disables an account hears that
/// it wasn't saved, but from then on it is no good here, and it is saved later.
#[tokio::test]
async fn what_was_not_saved_counts_all_the_same() {
    let mut site = Site::new().await;
    let store = Faulty::new(site.one.raw.clone());
    site.one.raw = store.clone();
    site.one = another(&site.one, |s| site.source(s));
    let path = format!("/admin/v1/users/{}/disable", site.helen);
    store.cut.lock().unwrap().insert("update_user");
    let answer = send(&site.one, api(Method::POST, &path, &site.admin, None)).await;
    assert!(answer.status.is_server_error(), "{}", answer.body);
    let gone = Seen {
        status: ["disabled"; 3].map(Into::into),
        works_there: [false, false],
        ..signed_out()
    };
    assert_eq!(site.seen(&site.one).await, gone);
    store.cut.lock().unwrap().clear();
    site.one.state.provider.catch_up().await.unwrap();
    let saved = store.user(site.helen).await.unwrap().unwrap();
    assert_eq!(saved.status, UserStatus::Disabled);
    assert_eq!(site.seen(&site.one).await, gone);
}

/// The store fails just then. That somebody has used something twice is in the log all the same.
#[tokio::test]
async fn a_replay_is_recorded_even_if_nothing_can_be_revoked() {
    let mut site = Site::new().await;
    let store = Faulty::new(site.one.raw.clone());
    site.one.raw = store.clone();
    let one = another(&site.one, |s| site.source(s));
    let flow = start_flow(&one, "openid offline_access").await;
    let signed_in = submit_password(&one, &flow, "bob", PASSWORD).await;
    let to = signed_in.header(header::LOCATION);
    let tokens = send(&one, exchange_request(&one, &flow, to)).await.json();
    let refresh = tokens["refresh_token"].as_str().unwrap();
    let renewed = try_refresh(&one, refresh, &[]).await;
    assert_eq!(renewed.status, StatusCode::OK);
    store.cut.lock().unwrap().insert("revoke_family");
    let how_many = |action: &str| {
        let records = one.audit.records();
        let found = records.iter().rfind(|r| r.action == action).cloned();
        found.map(|r| r.details["revoked_refresh_tokens"].clone())
    };
    let unknown = Some("unknown, the store has failed".to_string());
    // Whoever has done that must not hear that it is settled.
    let again = try_refresh(&one, refresh, &[]).await;
    assert!(again.status.is_server_error(), "{}", again.body);
    assert_eq!(how_many("oauth.refresh_reuse"), unknown);
    let again = send(&one, exchange_request(&one, &flow, to)).await;
    assert!(again.status.is_server_error(), "{}", again.body);
    assert_eq!(how_many("oauth.code_replay"), unknown);
    store.cut.lock().unwrap().clear();
    let again = try_refresh(&one, refresh, &[]).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);
    assert_eq!(how_many("oauth.refresh_reuse"), Some("1".into()));
}
