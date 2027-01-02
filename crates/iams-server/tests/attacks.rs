//! Attacks as they arrive over HTTP, and what IAMS does about them.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::*;
use iams_audit::{Outcome, Record};
use iams_core::model::{Browser, User, UserStatus};
use iams_core::policy::LockoutPolicy;
use iams_core::{Clock, LoginGate};
use iams_crypto::b64;
use iams_crypto::hpke::testing::seal;
use iams_mfa::totp::{self, TotpConfig};
use iams_oidc::alert::{Alert, AlertKind, AlertSink};
use iams_oidc::authority::{Refusal, Shown, TOO_MANY, TYPED_PASSWORD, Which};
use iams_oidc::defence::NewBrowserCode;
use iams_oidc::queue::Queues;
use iams_server::limits::is_unknown_proxy;
use parking_lot::Mutex;
use serde_json::{Value, json};
use tokio::sync::Semaphore;

const HOME: &str = "203.0.113.9";
const SOMEWHERE: &str = "198.51.100.7";
const AUTHORIZE: &str = "/authorize?response_type=code&client_id=portal&scope=openid\
    &code_challenge_method=S256&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM\
    &redirect_uri=http%3A%2F%2Flocalhost%3A9000%2Fcb";

#[derive(Debug, Default)]
struct Inbox(Mutex<Vec<AlertKind>>);

impl AlertSink for Inbox {
    fn deliver(&self, alert: Alert) {
        self.0.lock().push(alert.kind);
    }
}

/// Takes no codes.
#[derive(Debug, Default)]
struct NoCodes(Inbox);

#[async_trait::async_trait]
impl AlertSink for NoCodes {
    fn deliver(&self, alert: Alert) {
        self.0.deliver(alert);
    }

    async fn try_deliver(&self, alert: Alert) -> bool {
        let takes_it = !matches!(alert.kind, AlertKind::SignInCode { .. });
        if takes_it {
            self.deliver(alert);
        }
        takes_it
    }
}

/// The links in all alerts.
#[derive(Debug, Default)]
struct Links(Mutex<Vec<String>>);

impl AlertSink for Links {
    fn deliver(&self, alert: Alert) {
        self.0.lock().push(alert.link);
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
    let decoys = iams_oidc::authority::decoy::Decoys::new(DECOYS);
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

// ---------------------------------------------------------------------------
// Whoever hangs up
// ---------------------------------------------------------------------------

const DEVICE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// The form with a password, as a browser with or without a cookie of its own
/// sends it.
async fn login_request(
    t: &T,
    user: &str,
    password: &str,
    ip: &str,
    device: Option<&str>,
) -> Request<Body> {
    let f = start_flow(t, "openid").await;
    let fields = [
        ("pending", f.pending.as_str()),
        ("username", user),
        ("password", password),
    ];
    let cookie = match device {
        Some(d) => format!("{}; iams_device={d}", f.cookie),
        None => f.cookie,
    };
    let request = post_form("/login", form(&fields), &[(header::COOKIE, cookie)]);
    from_peer(request, ip)
}

/// Sends a request and hangs up at once, or after some moments. That is what the
/// server sees when a client closes the connection.
async fn send_and_hang_up(t: &T, request: Request<Body>, after: Duration) {
    let _ = tokio::time::timeout(after, send(t, request)).await;
}

async fn wait_for(what: &str, is_so: impl AsyncFn() -> bool) {
    for _ in 0..500 {
        if is_so().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("nothing came of it: {what}");
}

async fn load(t: &T, name: &str) -> User {
    let user = t.store.user_by_username(t.tenant, name).await.unwrap();
    user.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_password_counts_even_if_nobody_waits_for_the_answer() {
    let t = setup().await;
    for n in 1..=4 {
        let ip = format!("192.0.2.{n}");
        let request = login_request(&t, "bob", "wrong", &ip, None).await;
        send_and_hang_up(&t, request, Duration::from_micros(n * 200)).await;
        let is_counted = async || {
            let user = load(&t, "bob").await;
            let attempts = (user.attempts.failed_logins, user.attempts.pending_attempts);
            attempts == (n as u32, 0) && recorded(&t, "auth.password").len() == n as usize
        };
        wait_for("a wrong password", is_counted).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_codes_count_even_if_nobody_waits_for_the_answer() {
    let t = setup_with(|mut s| {
        s.provider.alerts = Some(Arc::new(Inbox::default()));
        s.provider.config.new_browser_code = NewBrowserCode::Always;
        s
    })
    .await;
    let f = start_flow(&t, "openid").await;
    let page = submit_password(&t, &f, "bob", PASSWORD).await;
    assert!(page.body.contains("Check your e-mail"));
    for n in 1..=3 {
        let fields = form(&[("pending", &f.pending), ("code", "wrong")]);
        let cookie = [(header::COOKIE, f.cookie.clone())];
        let request = post_form("/login/code", fields, &cookie);
        send_and_hang_up(&t, request, Duration::ZERO).await;
        let is_counted = async || load(&t, "bob").await.attempts.wrong_codes == n;
        wait_for("a wrong code", is_counted).await;
    }
}

/// Tries behind the link in an alert count, and a new password is set or not.
#[tokio::test(flavor = "multi_thread")]
async fn nobody_has_to_wait_for_an_alert_page_either() {
    let links: Arc<Links> = Arc::default();
    let t = setup_with(|mut s| {
        s.provider.alerts = Some(links.clone());
        s
    })
    .await;
    let r = sign_in_from(&t, "bob", PASSWORD, "192.0.2.7").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let link = links.0.lock()[0].clone();
    let link = link.split_once("?t=").unwrap().1;
    t.clock.advance(1);
    let secure = |password: &str| {
        let new = "a brand new passphrase";
        let body = form(&[("t", link), ("password", password), ("new_password", new)]);
        post_form("/security/alert/secure", body, &[])
    };
    for n in 1..=3 {
        send_and_hang_up(&t, secure("wrong"), Duration::from_micros(n * 200)).await;
        let is_counted = async || load(&t, "bob").await.link_proofs.count == n as u32;
        wait_for("a wrong password", is_counted).await;
    }
    let before = load(&t, "bob").await.password_hash;
    send_and_hang_up(&t, secure(PASSWORD), Duration::ZERO).await;
    let is_done = async || {
        let done = recorded(&t, "account.secured").into_iter();
        load(&t, "bob").await.password_hash != before
            && done.filter(|r| r.outcome == Outcome::Success).count() == 1
    };
    wait_for("the new password", is_done).await;
}

/// Somebody has a token of the owner, and tries to change the locks with it.
#[tokio::test]
async fn wrong_proofs_with_a_token_are_no_secret() {
    let inbox: Arc<Inbox> = Arc::default();
    let t = setup_with(|mut s| {
        s.provider.alerts = Some(inbox.clone());
        s
    })
    .await;
    let token = access(&sign_in(&t, "bob", "openid iams:account").await);
    inbox.0.lock().clear();
    let change = async || {
        let body = json!({ "current_password": "wrong", "new_password": "a brand new passphrase" });
        let request = api(Method::POST, "/account/v1/password", &token, Some(body));
        send(&t, request).await.status
    };
    let kinds = || -> Vec<_> { inbox.0.lock().iter().map(AlertKind::code).collect() };
    for _ in 0..4 {
        assert_eq!(change().await, StatusCode::BAD_REQUEST);
        assert!(kinds().is_empty(), "everybody is wrong now and then");
    }
    change().await;
    assert_eq!(kinds(), ["proof_lockout"]);
    // The account is locked now, and says so. There is nothing new to tell.
    assert_eq!(change().await, StatusCode::FORBIDDEN);
    assert_eq!(kinds(), ["proof_lockout"]);
}

/// Strangers have had all tries that the key keeper gives them. Whoever is signed
/// in can go on.
#[tokio::test]
async fn whoever_is_signed_in_has_tries_of_their_own() {
    let mut authority = None;
    let t = setup_with(|s| {
        authority = Some(s.provider.authority.clone());
        s
    })
    .await;
    let authority = authority.unwrap();
    let token = access(&sign_in(&t, "bob", "openid iams:account").await);
    let bob = load(&t, "bob").await;
    let guess = |password: &str| {
        let (user, typed) = (Some(Box::new(bob.clone())), password.into());
        let (which, by) = (Which::Current, Shown::Nothing);
        let checked = authority.check_password(user, which, typed, "f".into(), None, by);
        checked.unwrap_err()
    };
    for _ in 0..10 {
        assert_eq!(guess("wrong"), Refusal::Wrong("bad_password".into()));
    }
    assert_eq!(guess(PASSWORD), Refusal::Wrong(TOO_MANY.into()));

    let ask = async |path: &str, body: Value| {
        let path = format!("/account/v1/{path}");
        let r = send(&t, api(Method::POST, &path, &token, Some(body))).await;
        assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.body);
        r.json()
    };
    let seed = ask("mfa/totp/enroll", json!({})).await["secret"].clone();
    let seed = totp::decode_secret(seed.as_str().unwrap()).unwrap();
    for path in ["mfa/totp/confirm", "mfa/totp/disable"] {
        t.clock.advance(30);
        let code = totp::code_at(&seed, t.clock.now(), &TotpConfig::default());
        ask(path, json!({ "code": code })).await;
    }
    let body = json!({ "current_password": PASSWORD, "new_password": "a brand new passphrase" });
    ask("password", body).await;
}

/// Changes are made and reported, or not made. The same for administrators.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_is_on_record_even_if_nobody_waits_for_the_answer() {
    let t = setup().await;
    let token = access(&sign_in(&t, "admin", "openid iams:admin:users").await);
    let bob = user_id(&t, "bob").await;
    let path = format!("/admin/v1/users/{bob}/disable");
    let request = api(Method::POST, &path, &token, None);
    send_and_hang_up(&t, request, Duration::ZERO).await;
    let is_done = async || {
        load(&t, "bob").await.status == UserStatus::Disabled
            && recorded(&t, "admin.user_disabled").len() == 1
    };
    wait_for("the account is off", is_done).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn hanging_up_does_not_lock_the_owner_out_or_raise_a_false_alarm() {
    let t = setup().await;
    let first = login_request(&t, "bob", PASSWORD, HOME, Some(DEVICE)).await;
    assert_eq!(send(&t, first).await.status, StatusCode::SEE_OTHER);
    // Five a minute, from a new address each time, and some of them hang up in
    // the middle of it.
    for minute in 0..6 {
        for n in 0..5 {
            let ip = format!("192.0.2.{}", minute * 5 + n);
            let request = login_request(&t, "bob", "wrong", &ip, None).await;
            send_and_hang_up(&t, request, Duration::from_micros(n * 300)).await;
        }
        let tried = (minute as usize + 1) * 5 + 1;
        let is_over = async || recorded(&t, "auth.password").len() == tried;
        wait_for("all of them", is_over).await;
        t.clock.advance(61);
    }
    let alarms = recorded(&t, "system.keeper_alarm").len();
    assert_eq!(alarms, 0, "nobody has taken the server over");
    let again = login_request(&t, "bob", PASSWORD, HOME, Some(DEVICE)).await;
    let r = send(&t, again).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
}

/// Whoever sends the request writes the beginning of this header. The proxy
/// adds the address that it sees.
#[tokio::test]
async fn one_odd_byte_does_not_hide_an_address() {
    let t = setup_with(|mut s| {
        s.trusted_proxies = vec!["10.0.0.0/8".parse().unwrap()];
        s
    })
    .await;
    for sent in [
        &b"203.0.113.66"[..],
        b"\xe9, 203.0.113.66",
        b"1.2.3.4\xff,\x80,203.0.113.66",
    ] {
        let mut request = login_request(&t, "bob", "wrong", "10.0.0.1", None).await;
        let forwarded = header::HeaderValue::from_bytes(sent).unwrap();
        let name = header::HeaderName::from_static("x-forwarded-for");
        request.headers_mut().insert(name, forwarded);
        send(&t, request).await;
        let last = recorded(&t, "auth.password").pop().unwrap();
        assert_eq!(last.source_ip.as_deref(), Some("203.0.113.66"), "{sent:?}");
    }
}

// ---------------------------------------------------------------------------
// What an attacker gets to see
// ---------------------------------------------------------------------------

/// Everything in an answer, but not what is random in every one of them.
fn shown(r: &Resp) -> String {
    let mut body = r.body.clone();
    for (before, after) in [
        ("name=\"pending\" value=\"", "\""),
        ("data-for=\"", "\""),
        ("challenge&quot;:&quot;", "&quot;"),
        ("name=\"challenge\" value=\"", "\""),
    ] {
        let mut from = 0;
        while let Some(at) = body[from..].find(before) {
            let start = from + at + before.len();
            let end = start + body[start..].find(after).unwrap();
            body.replace_range(start..end, "RANDOM");
            from = start;
        }
    }
    let mut headers: Vec<_> = r.headers.iter().collect();
    headers.sort_by_key(|(name, _)| name.as_str());
    let length = r.header(header::CONTENT_LENGTH).to_string();
    let headers = format!("{headers:?}").replace(&length, "LENGTH");
    format!("{}\n{headers}\n{body}", r.status)
}

/// The sign-in page, and a password as the script on it encrypts it.
async fn open_and_encrypt(t: &T, password: &str) -> (String, String, String) {
    let r = get_from(t, AUTHORIZE, HOME).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let between = |before: &str| {
        let (_, rest) = r.body.split_once(before).unwrap();
        rest.split_once('"').unwrap().0.to_string()
    };
    let key = b64::decode(&between("data-key=\"")).unwrap();
    let challenge = between("data-for=\"");
    let text = json!({ "password": password }).to_string();
    let sealed = seal(&key, TYPED_PASSWORD, challenge.as_bytes(), text.as_bytes());
    (
        hidden_pending(&r.body),
        flow_cookie(&r),
        b64::encode(sealed),
    )
}

/// All answers to a password and what may come after it.
async fn whole_story(t: &T, user: &str, password: &str, ip: &str) -> Vec<String> {
    let (pending, flow, sealed) = open_and_encrypt(t, password).await;
    let mut story = Vec::new();
    let mut post = async |path: &str, fields: &[(&str, &str)]| {
        let mut all = vec![("pending", pending.as_str())];
        all.extend_from_slice(fields);
        let cookie = [(header::COOKIE, flow.clone())];
        let r = send(t, from_peer(post_form(path, form(&all), &cookie), ip)).await;
        story.push(shown(&r));
    };
    post("/login", &[("username", user), ("sealed", &sealed)]).await;
    let passkey = [
        ("credential_id", "AAAA"),
        ("client_data", "AAAA"),
        ("authenticator_data", "AAAA"),
        ("signature", "AAAA"),
        ("user_handle", "AAAA"),
    ];
    post("/login/passkey", &passkey).await;
    for code in ["000000", "00000000", "ABCDE-FGHIJ", "1", "2"] {
        post("/login/code", &[("code", code)]).await;
    }
    post("/login/again", &[]).await;
    story
}

/// Byte for byte, during an attack: whatever the password was, and whatever kind
/// of account that is.
#[tokio::test]
async fn right_and_wrong_look_the_same_during_an_attack() {
    let inbox = Arc::new(Inbox::default());
    all_look_the_same(inbox.clone()).await;
    // Bob gets a code, and hears that somebody has tried others.
    let sent: Vec<_> = inbox.0.lock().iter().map(AlertKind::code).collect();
    assert_eq!(sent, ["sign_in_code", "second_factor_lockout"]);
}

/// Somebody who has the password can use up the codes of the hour before. They
/// must not hear that this time it was no code but the password that was right.
#[tokio::test]
async fn right_and_wrong_look_the_same_without_codes() {
    let inbox = Arc::new(NoCodes::default());
    all_look_the_same(inbox.clone()).await;
    let sent: Vec<_> = inbox.0.0.lock().iter().map(AlertKind::code).collect();
    assert_eq!(sent, ["second_factor_lockout"]);
}

async fn all_look_the_same(sink: Arc<dyn AlertSink>) {
    let t = setup_with(|mut s| {
        s.provider.alerts = Some(sink);
        s.provider.config.new_browser_code = NewBrowserCode::Always;
        s.provider.config.attack_accounts = 5;
        s.provider.config.passkeys = iams_oidc::PasskeyPolicy::Offer;
        s
    })
    .await;
    let ordinary = whole_story(&t, "bob", "wrong", HOME).await;
    assert!(ordinary[0].contains("Incorrect username or password"));
    for n in 0..5 {
        whole_story(&t, &format!("user{n}"), "wrong", &format!("192.0.2.{n}")).await;
    }
    assert_eq!(recorded(&t, "attack.started").len(), 1);
    let mut helen = load(&t, "helen").await;
    helen.email = None;
    t.put_user(helen).await;
    let mut stories = Vec::new();
    for (user, password) in [
        ("nobody", "wrong"),
        ("bob", "wrong"),
        ("bob", PASSWORD),
        ("helen", PASSWORD),
        ("helen", PASSWORD),
        ("helen", "wrong"),
        ("", ""),
    ] {
        let story = whole_story(&t, user, password, HOME).await;
        stories.push((format!("{user} {password}"), story));
    }
    let (_, nobody) = stories[0].clone();
    assert!(
        nobody[0].starts_with("200") && nobody[0].contains("One more step"),
        "{}",
        nobody[0]
    );
    assert!(nobody[1].starts_with("401"));
    for (who, story) in &stories {
        assert_eq!(*story, nobody, "{who}");
    }
    assert_eq!(recorded(&t, "auth.held_back").len(), 1);
    // Bob's was right indeed, and nothing else kept him from going on.
    let bob = load(&t, "bob").await.id.to_string();
    let mut passwords = recorded(&t, "auth.password").into_iter();
    assert!(passwords.any(|r| r.actor == bob && r.outcome == Outcome::Success));
}

/// The same without an attack: for a name that doesn't exist, a wrong password,
/// and right ones that nobody can sign in with.
#[tokio::test]
async fn accounts_that_are_closed_look_like_wrong_passwords() {
    let t = setup().await;
    let token = access(&sign_in(&t, "admin", "openid iams:admin:users").await);
    let helen = user_id(&t, "helen").await;
    let path = format!("/admin/v1/users/{helen}/disable");
    let r = send(&t, api(Method::POST, &path, &token, None)).await;
    assert!(r.status.is_success(), "{}", r.body);
    let nobody = whole_story(&t, "nobody", "wrong", HOME).await;
    assert!(nobody[0].contains("Incorrect username or password"));
    for _ in 0..5 {
        assert_eq!(whole_story(&t, "bob", "wrong", HOME).await, nobody);
    }
    assert!(load(&t, "bob").await.is_locked(Browser::New, START));
    for name in ["bob", "helen"] {
        let story = whole_story(&t, name, PASSWORD, HOME).await;
        assert_eq!(story, nobody, "{name}");
    }
}

/// Those who are told to come back later can do so with the page they have.
#[tokio::test]
async fn a_busy_server_says_when_to_come_back() {
    let mut decoy = String::new();
    let t = setup_with(|mut s| {
        decoy = s.provider.authority.decoy_client().unwrap();
        let one = std::num::NonZeroUsize::MIN;
        s.provider.queues = Arc::new(Queues::new(one, one));
        // So few that the first one is the last.
        s.provider.config.network_tries_per_minute = 1;
        s
    })
    .await;
    let from = "2001:db8::1";
    let r = send(
        &t,
        peer6(login_request(&t, "bob", "wrong", HOME, None).await, from),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = send(
        &t,
        peer6(login_request(&t, "bob", PASSWORD, HOME, None).await, from),
    )
    .await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(r.header(header::RETRY_AFTER), "5");
    assert!(r.body.contains("Try again in a moment") && r.body.contains("action=\"/login\""));
    // The same for applications, with an answer that they understand.
    let ask = async |client: &str| {
        let fields = [
            ("grant_type", "refresh_token"),
            ("refresh_token", "none"),
            ("client_id", client),
            ("client_secret", "wrong"),
        ];
        send(&t, peer6(post_form("/token", form(&fields), &[]), from)).await
    };
    // The one that the bait names is no quicker to answer: its secret seems to
    // be checked, too.
    for client in ["portal", &decoy] {
        let r = ask(client).await;
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{client}");
        assert_eq!(r.header(header::RETRY_AFTER), "5");
        assert_eq!(r.json()["error"], "temporarily_unavailable");
    }
}

fn peer6(request: Request<Body>, ip: &str) -> Request<Body> {
    from_peer(request, &format!("[{ip}]"))
}

/// What the server remembers of a secret saves work, and decides nothing.
#[tokio::test]
async fn a_secret_that_was_replaced_is_no_good_even_if_it_was_used_before() {
    let t = setup().await;
    let ask = async || {
        let fields = [("grant_type", "refresh_token"), ("refresh_token", "none")];
        let headers = [(header::AUTHORIZATION, basic(&t))];
        let r = send(&t, post_form("/token", form(&fields), &headers)).await;
        r.json()["error"].as_str().unwrap().to_string()
    };
    for _ in 0..2 {
        assert_eq!(ask().await, "invalid_grant");
    }
    let old = t.store.client("portal").await.unwrap().unwrap();
    t.clock.advance(1);
    let admin = access(&sign_in(&t, "admin", "openid iams:admin:clients").await);
    let path = "/admin/v1/clients/portal/rotate-secret";
    let r = send(&t, api(Method::POST, path, &admin, None)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(ask().await, "invalid_client");
    // Somebody puts the older record back into the store.
    t.store.update_client(old).await.unwrap();
    assert_eq!(ask().await, "invalid_client");
}

/// An owner without a browser that is known, whose password somebody else has.
#[tokio::test]
async fn an_administrator_sees_and_lifts_what_holds_an_account_back() {
    let t = setup().await;
    let token = access(&sign_in(&t, "admin", "openid iams:admin:users").await);
    let bob = user_id(&t, "bob").await;
    t.store
        .hold_back(bob.parse().unwrap(), START + 5)
        .await
        .unwrap();
    let path = format!("/admin/v1/users/{bob}");
    let view = send(&t, api(Method::GET, &path, &token, None)).await.json();
    assert_eq!(view["held_back_at"], START + 5);
    let unlocked = send(
        &t,
        api(Method::POST, &format!("{path}/unlock"), &token, None),
    )
    .await;
    assert_eq!(unlocked.status, StatusCode::OK, "{}", unlocked.body);
    assert_eq!(unlocked.json()["held_back_at"], Value::Null);
}

/// Two tries in a row, as people make them.
async fn try_twice(t: &T, user: &str, ip: &str) -> [String; 2] {
    let f = start_flow(t, "openid").await;
    let mut answers = Vec::new();
    for password in ["wrong", "wrong, too"] {
        let fields = [
            ("pending", f.pending.as_str()),
            ("username", user),
            ("password", password),
        ];
        let cookie = [(header::COOKIE, f.cookie.clone())];
        let r = send(
            t,
            from_peer(post_form("/login", form(&fields), &cookie), ip),
        )
        .await;
        answers.push(shown(&r));
    }
    answers.try_into().unwrap()
}

#[tokio::test]
async fn a_decoy_account_answers_like_any_other() {
    let t = setup().await;
    let token = access(&sign_in(&t, "admin", "openid iams:admin:users").await);
    let user = json!({
        "username": "svc-backup", "password": "left in an old script 42", "decoy": true
    });
    let made = send(&t, api(Method::POST, "/admin/v1/users", &token, Some(user))).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.body);
    let ordinary = try_twice(&t, "bob", HOME).await;
    let decoy = try_twice(&t, "svc-backup", SOMEWHERE).await;
    assert_eq!(recorded(&t, "decoy.used").len(), 2);
    assert_eq!(decoy, ordinary);
}

/// The bait names an application. Whoever has read the source code asks for it
/// before they use the secret.
#[tokio::test]
async fn the_application_in_the_bait_is_there() {
    let t = setup_with(|mut s| {
        s.bait = true;
        s
    })
    .await;
    let bait = get_from(&t, "/.env", SOMEWHERE).await;
    let named = |body: &str| {
        let mut lines = body.lines();
        let id = lines.find_map(|l| l.strip_prefix("OIDC_CLIENT_ID="));
        id.unwrap().to_string()
    };
    let name = named(&bait.body);
    let again = get_from(&t, "/.env.local", HOME).await;
    assert_eq!(name, named(&again.body), "the same for everybody");
    assert_eq!((name.len(), &name[..2]), (24, "c_"));
    for query in [
        "",
        "&redirect_uri=https%3A%2F%2Fexample.com%2F",
        "&redirect_uri=x&scope=openid&response_type=code",
    ] {
        let ask = async |client: &str| {
            let r = get_from(&t, &format!("/authorize?client_id={client}{query}"), HOME).await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST);
            shown(&r)
        };
        assert_eq!(ask(&name).await, ask("portal").await, "{query}");
        assert_ne!(ask(&name).await, ask("nothing").await, "{query}");
    }
    let ask = async |client: &str, path: &str| {
        let fields = [("client_id", client), ("client_secret", "wrong")];
        let r = send(&t, from_peer(post_form(path, form(&fields), &[]), HOME)).await;
        shown(&r)
    };
    for path in ["/token", "/revoke", "/introspect"] {
        assert_eq!(ask(&name, path).await, ask("portal", path).await);
    }
}

/// The fuzzer goes by this.
#[test]
fn only_what_gets_out_of_its_value_breaks_out_of_a_page() {
    for fine in [
        r#"<input name="a" value="x9=b"><input value='x9='>"#,
        r#"<p class="x9"> x9= "x9= 'x9= &lt;x9&gt;</p>"#,
        r#"<a href="/?a=&quot;x9=&amp;b= x9=">x9</a x9><br/>"#,
        r#"<script>if (a<b) c("'")</script><style>p>a{}</style><p title="x9">"#,
    ] {
        assert!(!breaks_out(fine, "x9"), "{fine}");
    }
    for theirs in [
        r#"<input value=""x9="">"#,
        r#"<input value="a" x9=b>"#,
        r#"<input value=''x9=''>"#,
        r#"<img/x9=1>"#,
        "<p>a</p>\n<br\nx9>",
        "<p>a<x9>",
        r#"<input value="<x9>">"#,
        r#"<script>var a = "x9";</script>"#,
        r#"<style>x9{}</style>"#,
        r#"<script>a</script><p title=""x9=1>"#,
    ] {
        assert!(breaks_out(theirs, "x9"), "{theirs}");
    }
}
