//! Attacks as they arrive over HTTP, and what IAMS does about them.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::*;
use iams_audit::Record;
use iams_core::model::{Browser, User, UserStatus};
use iams_core::policy::LockoutPolicy;
use iams_core::{Clock, LoginGate};
use iams_oidc::alert::{Alert, AlertKind, AlertSink};
use iams_oidc::defence::NewBrowserCode;
use iams_server::limits::is_unknown_proxy;
use parking_lot::Mutex;
use serde_json::{Value, json};
use tokio::sync::Semaphore;

const HOME: &str = "203.0.113.9";
const SOMEWHERE: &str = "198.51.100.7";

#[derive(Debug, Default)]
struct Inbox(Mutex<Vec<AlertKind>>);

impl AlertSink for Inbox {
    fn deliver(&self, alert: Alert) {
        self.0.lock().push(alert.kind);
    }
}

fn recorded(t: &T, action: &str) -> Vec<Record> {
    let all = t.audit.records().into_iter();
    all.filter(|r| r.action == action).collect()
}

async fn get_from(t: &T, path: &str, ip: &str) -> Resp {
    let request = Request::get(path).body(Body::empty()).unwrap();
    send(t, from_peer(request, ip)).await
}

async fn sign_in_from(t: &T, user: &str, password: &str, ip: &str) -> Resp {
    let f = start_flow(t, "openid").await;
    let fields = [
        ("pending", f.pending.as_str()),
        ("username", user),
        ("password", password),
    ];
    let request = post_form("/login", form(&fields), &[(header::COOKIE, f.cookie)]);
    send(t, from_peer(request, ip)).await
}

/// Try a client secret at the token endpoint.
async fn use_secret(t: &T, secret: &str, ip: &str) -> Resp {
    let fields = [
        ("grant_type", "refresh_token"),
        ("client_id", "backup-service"),
        ("client_secret", secret),
    ];
    send(t, from_peer(post_form("/token", form(&fields), &[]), ip)).await
}

#[tokio::test]
async fn a_new_browser_takes_a_code_from_an_e_mail() {
    let inbox = Arc::new(Inbox::default());
    let sink = inbox.clone();
    let t = setup_with(|mut s| {
        s.provider.alerts = Some(sink);
        s.provider.config.new_browser_code = NewBrowserCode::Always;
        s
    })
    .await;
    let f = start_flow(&t, "openid").await;
    let page = submit_password(&t, &f, "bob", PASSWORD).await;
    assert_eq!(page.status, StatusCode::OK);
    for part in [
        "Check your e-mail",
        "Acme &lt;Portal&gt;",
        "action=\"/login/code\"",
        "autocomplete=\"one-time-code\"",
        "inputmode=\"numeric\"",
        "nobody from support will ever ask for it",
    ] {
        assert!(page.body.contains(part), "{part}");
    }
    // Not where the code went: they may not know the address.
    assert!(!page.body.contains("bob@") && !page.body.contains("<script"));
    let AlertKind::SignInCode { code } = inbox.0.lock().pop().unwrap() else {
        panic!("no code");
    };
    let code = code.to_string();
    assert!(!page.body.contains(&code));

    let enter = async |pending: &str, code: &str| {
        let fields = form(&[("pending", pending), ("code", code)]);
        let cookie = [(header::COOKIE, f.cookie.clone())];
        send(&t, post_form("/login/code", fields, &cookie)).await
    };
    let wrong = enter(&f.pending, "x\"><script>").await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert!(wrong.body.contains("not the code") && !wrong.body.contains("<script"));
    assert_eq!(
        enter("nothing", &code).await.status,
        StatusCode::BAD_REQUEST
    );
    let done = enter(&f.pending, &code).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.body);
    exchange(&t, &f, done.header(header::LOCATION)).await;
    let r = send(&t, post_form("/login/code", form(&[("code", "1")]), &[])).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "incomplete");
}

/// Browsers are told apart even when nobody gets e-mail.
#[tokio::test]
async fn every_browser_gets_a_cookie() {
    let t = setup().await;
    let query = "response_type=code&client_id=portal&scope=openid&code_challenge_method=S256\
                 &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM\
                 &redirect_uri=http%3A%2F%2Flocalhost%3A9000%2Fcb";
    let r = get_from(&t, &format!("/authorize?{query}"), HOME).await;
    let cookies: Vec<_> = r.headers.get_all(header::SET_COOKIE).iter().collect();
    let device = cookies.iter().map(|c| c.to_str().unwrap());
    let device: Vec<_> = device.filter(|c| c.starts_with("iams_device=")).collect();
    assert_eq!(device.len(), 1, "{cookies:?}");
    assert!(device[0].contains("HttpOnly") && device[0].contains("SameSite=Lax"));
}

#[tokio::test]
async fn looking_for_pages_that_do_not_exist_has_consequences() {
    let t = setup().await;
    // What browsers and search engines ask for by themselves.
    for path in ["/", "/favicon.ico", "/robots.txt", "/apple-touch-icon.png"] {
        assert_eq!(get_from(&t, path, HOME).await.status, StatusCode::NOT_FOUND);
    }
    for n in 0..20 {
        // Also where only administrators have anything to look for.
        let area = ["", "/admin/v1", "/account/v1"][n % 3];
        let r = get_from(&t, &format!("{area}/x{n}.php"), SOMEWHERE).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
        assert!(r.body.is_empty());
        assert_eq!(r.header(header::CACHE_CONTROL), "no-store");
    }
    let paused = recorded(&t, "attack.source_paused");
    assert_eq!(paused.len(), 1);
    assert_eq!(paused[0].source_ip.as_deref(), Some(SOMEWHERE));
    let r = sign_in_from(&t, "bob", PASSWORD, SOMEWHERE).await;
    assert!(
        r.body
            .contains("Too many failed sign-ins came from your network")
    );
    let r = sign_in_from(&t, "bob", PASSWORD, HOME).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn bait_is_only_there_if_wanted_and_leads_back() {
    let t = setup().await;
    let r = get_from(&t, "/.env", SOMEWHERE).await;
    assert_eq!((r.status, r.body.as_str()), (StatusCode::NOT_FOUND, ""));

    let t = setup_with(|mut s| {
        s.bait = true;
        s
    })
    .await;
    let r = get_from(&t, "/.env", SOMEWHERE).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.header(header::CONTENT_TYPE).starts_with("text/plain"));
    let line = |name: &str| {
        let line = r.body.lines().find_map(|l| l.strip_prefix(name));
        line.unwrap().trim_start_matches('=').to_string()
    };
    assert_eq!(line("OIDC_ISSUER"), ISSUER);
    let secret = line("OIDC_CLIENT_SECRET");
    assert!(secret.starts_with("iams_cs_"));
    // Somebody else, or the same person elsewhere, tries it.
    let refused = use_secret(&t, &secret, "192.0.2.77").await;
    let ordinary = use_secret(&t, "hunter2", HOME).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert_eq!(refused.body, ordinary.body);
    let used = recorded(&t, "decoy.used").pop().unwrap();
    assert_eq!(used.source_ip.as_deref(), Some("192.0.2.77"));
    assert_eq!(used.details["left_at"], "handed out to 198.51.100.7");
}

#[tokio::test]
async fn an_administrator_can_set_up_a_decoy_account() {
    let t = setup().await;
    let token = access(&sign_in(&t, "admin", "openid iams:admin:users").await);
    let create = async |name: &str, decoy: Option<Value>| {
        let mut user = json!({ "username": name, "password": "left in an old script 42" });
        if let Some(decoy) = decoy {
            user["decoy"] = decoy;
        }
        send(&t, api(Method::POST, "/admin/v1/users", &token, Some(user))).await
    };
    let decoy = create("svc-backup", Some(json!(true))).await;
    let ordinary = create("carol", None).await;
    assert_eq!(decoy.status, StatusCode::CREATED, "{}", decoy.body);
    // Whoever gets hold of a list of accounts can't tell.
    let fields = |r: &Resp| {
        r.json()
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(fields(&decoy), fields(&ordinary));
    assert!(!decoy.body.contains("decoy"));
    let created = recorded(&t, "admin.user_created");
    assert!(created.iter().all(|r| !format!("{r:?}").contains("decoy")));

    let r = sign_in_from(&t, "carol", "left in an old script 42", HOME).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let r = sign_in_from(&t, "svc-backup", "left in an old script 42", HOME).await;
    assert!(r.body.contains("Incorrect username or password"));
    assert_eq!(recorded(&t, "decoy.used").len(), 1);

    // Nor does a stolen administrator account get away with using it.
    let id = decoy.json()["id"].as_str().unwrap().to_string();
    let path = format!("/admin/v1/users/{id}/disable");
    let r = send(&t, api(Method::POST, &path, &token, None)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let used = recorded(&t, "decoy.used").pop().unwrap();
    assert_eq!(used.details["changed_by"], user_id(&t, "admin").await);
}

/// Behind a proxy that IAMS doesn't know, everybody has the same address.
/// Pausing that would lock everybody out who has a new browser.
#[tokio::test]
async fn an_unknown_proxy_is_not_paused() {
    let t = setup().await;
    let through = async |user: &str, password: &str, proxy: &str| {
        let f = start_flow(&t, "openid").await;
        let fields = [
            ("pending", f.pending.as_str()),
            ("username", user),
            ("password", password),
        ];
        let name = header::HeaderName::from_static("x-forwarded-for");
        let headers = [(header::COOKIE, f.cookie), (name, "192.0.2.1".to_string())];
        send(
            &t,
            from_peer(post_form("/login", form(&fields), &headers), proxy),
        )
        .await
    };
    for n in 0..15 {
        through(&format!("user{n}"), "Summer2026!", "10.0.0.2").await;
    }
    assert!(recorded(&t, "attack.source_paused").is_empty());
    let r = through("bob", PASSWORD, "10.0.0.2").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    // From the internet, that header is only a claim.
    for n in 0..15 {
        through(&format!("guest{n}"), "Summer2026!", SOMEWHERE).await;
    }
    let paused = recorded(&t, "attack.source_paused");
    assert_eq!(paused[0].source_ip.as_deref(), Some(SOMEWHERE));
}

#[test]
fn who_can_be_an_unknown_proxy() {
    let mut forwarded = header::HeaderMap::new();
    forwarded.insert("x-forwarded-for", "192.0.2.1".parse().unwrap());
    let is = |ip: &str, peer: &str, headers: &header::HeaderMap| {
        is_unknown_proxy(ip.parse().unwrap(), peer.parse().unwrap(), headers)
    };
    for internal in [
        "10.0.0.2",
        "192.168.1.1",
        "172.20.0.3",
        "127.0.0.1",
        "fd00::2",
        "::1",
    ] {
        assert!(is(internal, internal, &forwarded), "{internal}");
        assert!(!is(internal, internal, &header::HeaderMap::new()));
    }
    assert!(is("10.0.0.2", "::ffff:10.0.0.2", &forwarded));
    for public in ["203.0.113.9", "2001:db8::1"] {
        assert!(!is(public, public, &forwarded), "{public}");
    }
    // It is trusted, so the address is somebody else's.
    assert!(!is("192.168.1.77", "10.0.0.2", &forwarded));
}

/// Only for the type: the accounts that tests make are ordinary ones.
#[tokio::test]
async fn ordinary_accounts_are_no_decoys() {
    let t = setup().await;
    let decoys = iams_oidc::authority::decoy::Decoys::new(DECOYS.into());
    let all: Vec<User> = t.store.list_users(t.tenant).await.unwrap();
    assert!(all.iter().all(|u| !decoys.is_account(u.id)));
}

/// Every password that somebody tries changes the account. That doesn't get in
/// the way of whoever wants to disable it, just when it is being used.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_account_in_use_can_be_changed_and_disabled() {
    let t = setup().await;
    let admin = access(&sign_in(&t, "admin", "openid iams:admin:users").await);
    let bob = user_id(&t, "bob").await;
    let mut intruders = tokio::task::JoinSet::new();
    let turns = Arc::new(Semaphore::new(0));
    for _ in 0..2 {
        let (store, id, now) = (t.store.clone(), bob.parse().unwrap(), t.clock.now());
        let turns = turns.clone();
        intruders.spawn(async move {
            let policy = LockoutPolicy::default();
            loop {
                turns.acquire().await.unwrap().forget();
                let gate = store.reserve_login_attempt(id, Browser::New, now, &policy);
                assert_eq!(gate.await.unwrap(), LoginGate::Reserved);
                tokio::time::sleep(Duration::from_millis(2)).await;
                let done = store.release_login_attempt(id, Browser::New);
                done.await.unwrap();
            }
        });
    }
    let change = async |method, what: &str, body| {
        // As many as fit into one request, but not without end on a slow machine.
        turns.forget_permits(10);
        turns.add_permits(10);
        let path = format!("/admin/v1/users/{bob}/{what}");
        let r = send(&t, api(method, &path, &admin, body)).await;
        assert!(r.status.is_success(), "{}", r.body);
    };
    for n in 0..20 {
        let email = json!({ "email": format!("bob{n}@acme.example") });
        change(Method::PUT, "email", Some(email)).await;
    }
    change(Method::POST, "disable", None).await;
    assert!(intruders.try_join_next().is_none(), "they are still at it");
    let bob = t.store.user(bob.parse().unwrap()).await.unwrap().unwrap();
    assert_eq!(bob.status, UserStatus::Disabled);
}
