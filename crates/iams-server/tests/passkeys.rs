//! Passkeys over HTTP: forms, pages, the account API and admin reset.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::http::{Method, StatusCode, header};
use common::*;
use iams_core::model::User;
use iams_crypto::b64;
use iams_mfa::totp;
use iams_oidc::PasskeyPolicy;
use iams_webauthn::testing::Authenticator;
use serde_json::{Value, json};

fn now(t: &T) -> u64 {
    iams_core::Clock::now(&*t.clock)
}

async fn setup_passkeys(policy: PasskeyPolicy) -> T {
    setup_with(|mut s| {
        s.provider.config.passkeys = policy;
        s
    })
    .await
}

/// The browser input embedded in a page.
fn options(html: &str) -> Value {
    let marker = "data-options=\"";
    let start = html.find(marker).expect("passkey form") + marker.len();
    let raw = &html[start..start + html[start..].find('"').unwrap()];
    serde_json::from_str(&raw.replace("&quot;", "\"").replace("&#x27;", "'")).unwrap()
}

async fn post(t: &T, f: &Flow, path: &str, fields: &[(&str, &str)]) -> Resp {
    let mut all = vec![("pending", f.pending.as_str())];
    all.extend(fields);
    let cookie = [(header::COOKIE, f.cookie.clone())];
    send(t, post_form(path, form(&all), &cookie)).await
}

async fn register(t: &T, f: &Flow, page: &Resp, a: &Authenticator) -> Resp {
    let c = a.create(options(&page.body)["challenge"].as_str().unwrap());
    post(
        t,
        f,
        "/login/passkey/register",
        &[
            ("client_data", &b64::encode(c.client_data)),
            ("attestation_object", &b64::encode(c.attestation_object)),
            ("name", "Bob's phone"),
            ("transports", "internal,hybrid"),
        ],
    )
    .await
}

async fn use_passkey(t: &T, f: &Flow, page: &str, user: &User, a: &Authenticator) -> Resp {
    let got = a.get(options(page)["challenge"].as_str().unwrap());
    post(
        t,
        f,
        "/login/passkey",
        &[
            ("credential_id", &b64::encode(&a.credential_id)),
            ("client_data", &b64::encode(got.client_data)),
            ("authenticator_data", &b64::encode(got.authenticator_data)),
            ("signature", &b64::encode(got.signature)),
            ("user_handle", &b64::encode(user.id.as_bytes())),
        ],
    )
    .await
}

async fn load(t: &T, name: &str) -> User {
    t.store
        .user_by_username(t.tenant, name)
        .await
        .unwrap()
        .unwrap()
}

const SCOPE: &str = "openid iams:account offline_access";

/// Sign in with a password, declining a passkey if one is offered.
async fn sign_in_declining(t: &T, user: &str, scope: &str) -> String {
    let f = start_flow(t, scope).await;
    let mut r = submit_password(t, &f, user, PASSWORD).await;
    if r.status == StatusCode::OK {
        assert!(r.body.contains("Not now"), "{}", r.body);
        r = post(t, &f, "/login/passkey/continue", &[]).await;
    }
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    access(&exchange(t, &f, r.header(header::LOCATION)).await)
}

/// Register a passkey for `user` through the pages; returns an access token.
async fn enrol(t: &T, user: &str, a: &Authenticator) -> String {
    let f = start_flow(t, SCOPE).await;
    let page = submit_password(t, &f, user, PASSWORD).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let r = register(t, &f, &page, a).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body.matches("<li>").count(), 10, "recovery codes");
    assert_eq!(r.header(header::CACHE_CONTROL), "no-store");
    let r = post(t, &f, "/login/passkey/continue", &[]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert!(r.header(header::SET_COOKIE).contains("Max-Age=0"));
    access(&exchange(t, &f, r.header(header::LOCATION)).await)
}

/// A complete passwordless sign-in.
async fn sign_in_with(t: &T, user: &str, a: &Authenticator) -> Resp {
    let u = load(t, user).await;
    let (f, page) = start_page(t).await;
    use_passkey(t, &f, &page, &u, a).await
}

/// Like `start_flow`, but also returns the page.
async fn start_page(t: &T) -> (Flow, String) {
    let verifier = iams_crypto::random::token();
    let query = form(&[
        ("response_type", "code"),
        ("client_id", "portal"),
        ("redirect_uri", REDIRECT),
        ("scope", SCOPE),
        ("state", "xyz"),
        ("code_challenge", &iams_crypto::hash::pkce_s256(&verifier)),
        ("code_challenge_method", "S256"),
    ]);
    let req = axum::http::Request::get(format!("/authorize?{query}"))
        .body(axum::body::Body::empty())
        .unwrap();
    let r = send(t, req).await;
    let f = Flow {
        pending: hidden_pending(&r.body),
        cookie: flow_cookie(&r),
        verifier,
        page: r.body.clone(),
    };
    (f, r.body)
}

#[tokio::test]
async fn register_and_sign_in_over_http() {
    let t = setup_passkeys(PasskeyPolicy::Offer).await;
    let a = Authenticator::new(ISSUER);
    let token = enrol(&t, "bob", &a).await;

    let list = send(
        &t,
        api(Method::GET, "/account/v1/mfa/passkeys", &token, None),
    )
    .await;
    assert_eq!(list.status, StatusCode::OK);
    let list = list.json();
    assert_eq!(list[0]["name"], "Bob's phone");
    assert_eq!(list[0]["synced"], false);
    assert!(list[0].get("public_key").is_none());
    let me = send(&t, api(Method::GET, "/account/v1/me", &token, None)).await;
    assert_eq!(me.json()["mfa_enabled"], true);
    assert_eq!(me.json()["passkeys"], 1);

    let r = sign_in_with(&t, "bob", &a).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);

    // A stranger's key gets the same page a wrong password would.
    let r = sign_in_with(&t, "bob", &Authenticator::new(ISSUER)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(
        r.body.contains("That passkey didn&#x27;t work"),
        "{}",
        r.body
    );
    assert!(options(&r.body)["challenge"].is_string(), "can try again");
    assert!(iams_audit::verify(&AUDIT_KEY, &t.audit.records()).is_ok());
}

#[tokio::test]
async fn administrators_can_be_made_to_use_a_passkey() {
    let t = setup_with(|mut s| {
        s.provider.config.passkeys = PasskeyPolicy::Offer;
        s.provider.config.admin_requires_passkey = true;
        s
    })
    .await;
    let users = |tok: &str| api(Method::GET, "/admin/v1/users", tok, None);
    let scope = "openid iams:admin:users";
    let typed = sign_in_declining(&t, "helen", scope).await;
    let r = send(&t, users(&typed)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.json()["error"], "passkey_required");

    let a = Authenticator::new(ISSUER);
    enrol(&t, "admin", &a).await;
    let admin = load(&t, "admin").await;
    let f = start_flow(&t, scope).await;
    let page = submit_password(&t, &f, "admin", PASSWORD).await;
    let r = use_passkey(&t, &f, &page.body, &admin, &a).await;
    let tok = access(&exchange(&t, &f, r.header(header::LOCATION)).await);
    let r = send(&t, users(&tok)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

#[tokio::test]
async fn incomplete_passkey_forms_are_rejected() {
    let t = setup_passkeys(PasskeyPolicy::Offer).await;
    let (f, _) = start_page(&t).await;
    for path in ["/login/passkey", "/login/passkey/register"] {
        let r = post(&t, &f, path, &[]).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{path}");
    }
}

#[tokio::test]
async fn passkey_endpoints_are_rate_limited() {
    for path in [
        "/login/passkey",
        "/login/passkey/register",
        "/login/passkey/continue",
        "/login/notice/continue",
    ] {
        let t = setup_with(|s| s.with_rate_limit(60, 3)).await;
        let mut last = StatusCode::OK;
        for _ in 0..4 {
            let req = post_form(path, form(&[("pending", "x")]), &[]);
            last = send(&t, from_peer(req, "203.0.113.5")).await.status;
        }
        assert_eq!(last, StatusCode::TOO_MANY_REQUESTS, "{path}");
    }
}

#[tokio::test]
async fn removing_a_passkey() {
    let t = setup_passkeys(PasskeyPolicy::Offer).await;
    let a = Authenticator::new(ISSUER);
    let token = enrol(&t, "bob", &a).await;
    let path = format!("/account/v1/mfa/passkeys/{}", b64::encode(&a.credential_id));

    // An old (or stolen and later used) token is not enough.
    t.clock.advance(601);
    let r = send(&t, api(Method::DELETE, &path, &token, None)).await;
    assert_ne!(r.status, StatusCode::OK);
    assert!(load(&t, "bob").await.mfa.has_passkey(now(&t)));

    let (f, page) = start_page(&t).await;
    let bob = load(&t, "bob").await;
    let r = use_passkey(&t, &f, &page, &bob, &a).await;
    let token = access(&exchange(&t, &f, r.header(header::LOCATION)).await);

    // Someone else's passkey ID is simply not found.
    let admin = sign_in_declining(&t, "admin", SCOPE).await;
    let r = send(&t, api(Method::DELETE, &path, &admin, None)).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    let r = send(&t, api(Method::DELETE, &path, &token, None)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let bob = load(&t, "bob").await;
    assert!(bob.mfa.is_empty());
    assert!(bob.mfa.recovery_hashes.is_empty(), "no orphaned codes");
    let r = sign_in_with(&t, "bob", &a).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "removed key is dead");
}

#[tokio::test]
async fn a_stale_but_valid_token_cannot_remove_a_passkey() {
    // Refreshing keeps the original sign-in time, so a token can be valid
    // long after the sign-in it came from.
    let t = setup_passkeys(PasskeyPolicy::Offer).await;
    let a = Authenticator::new(ISSUER);
    enrol(&t, "bob", &a).await;
    let bob = load(&t, "bob").await;
    let (f, page) = start_page(&t).await;
    let r = use_passkey(&t, &f, &page, &bob, &a).await;
    let tokens = exchange(&t, &f, r.header(header::LOCATION)).await;
    t.clock.advance(601);
    let tokens = refresh(&t, tokens["refresh_token"].as_str().unwrap()).await;
    let path = format!("/account/v1/mfa/passkeys/{}", b64::encode(&a.credential_id));
    let r = send(&t, api(Method::DELETE, &path, &access(&tokens), None)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.json()["error"], "login_required");
}

#[tokio::test]
async fn the_last_passkey_stays_when_one_is_required() {
    let t = setup_passkeys(PasskeyPolicy::Require).await;
    let a = Authenticator::new(ISSUER);
    let token = enrol(&t, "bob", &a).await;
    let path = format!("/account/v1/mfa/passkeys/{}", b64::encode(&a.credential_id));
    let r = send(&t, api(Method::DELETE, &path, &token, None)).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(load(&t, "bob").await.mfa.has_passkey(now(&t)));
}

#[tokio::test]
async fn requesting_another_passkey() {
    let t = setup_passkeys(PasskeyPolicy::Offer).await;
    let a = Authenticator::new(ISSUER);
    let token = enrol(&t, "bob", &a).await;
    let request = || api(Method::POST, "/account/v1/mfa/passkeys", &token, None);
    assert_eq!(send(&t, request()).await.status, StatusCode::ACCEPTED);
    let page = sign_in_with(&t, "bob", &a).await;
    assert_eq!(page.status, StatusCode::OK);
    let o = options(&page.body);
    assert_eq!(
        o["excludeCredentials"],
        json!([{ "id": b64::encode(&a.credential_id), "transports": ["hybrid", "internal"] }])
    );

    let off = setup_passkeys(PasskeyPolicy::Off).await;
    let token = access(&sign_in(&off, "bob", SCOPE).await);
    let r = send(
        &off,
        api(Method::POST, "/account/v1/mfa/passkeys", &token, None),
    )
    .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn totp_changes_leave_passkeys_alone() {
    // Confirming or disabling TOTP used to replace the whole MFA record.
    let t = setup_passkeys(PasskeyPolicy::Offer).await;
    let a = Authenticator::new(ISSUER);
    let token = enrol(&t, "bob", &a).await;
    let call = async |path: &str, body: Option<Value>| {
        let r = send(&t, api(Method::POST, path, &token, body)).await;
        assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.body);
        r.json()
    };
    let e = call("/account/v1/mfa/totp/enroll", None).await;
    let secret = totp::decode_secret(e["secret"].as_str().unwrap()).unwrap();
    let cfg = totp::TotpConfig::default();
    let code = |at| json!({ "code": totp::code_at(&secret, at, &cfg) });
    call("/account/v1/mfa/totp/confirm", Some(code(START))).await;
    assert_eq!(load(&t, "bob").await.mfa.passkeys.len(), 1);

    t.clock.advance(30);
    call("/account/v1/mfa/totp/disable", Some(code(START + 30))).await;
    let bob = load(&t, "bob").await;
    assert_eq!(bob.mfa.passkeys.len(), 1);
    assert!(bob.mfa.totp.is_none());
    assert_eq!(bob.mfa.recovery_hashes.len(), 10, "still needed");
}

#[tokio::test]
async fn an_admin_mfa_reset_removes_passkeys() {
    let t = setup_passkeys(PasskeyPolicy::Offer).await;
    let a = Authenticator::new(ISSUER);
    enrol(&t, "bob", &a).await;
    let admin = sign_in_declining(&t, "admin", "openid iams:admin:recovery").await;
    let path = format!("/admin/v1/users/{}/mfa/reset", user_id(&t, "bob").await);
    let r = send(&t, api(Method::POST, &path, &admin, None)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["passkeys"], 0);
    let r = sign_in_with(&t, "bob", &a).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

/// What the page and the account API say about a passkey that waits.
#[tokio::test]
async fn a_passkey_from_a_new_browser_waits_and_says_so() {
    let t = setup_passkeys(PasskeyPolicy::Offer).await;
    t.clock.advance(30 * 24 * 60 * 60);
    let a = Authenticator::new(ISSUER);
    let (f, _) = start_page(&t).await;
    let page = submit_password(&t, &f, "bob", PASSWORD).await;
    let added = register(&t, &f, &page, &a).await;
    assert!(added.body.contains("Passkey added"), "{}", added.body);
    assert!(added.body.contains("Your passkey starts working on"));
    assert!(added.body.contains("They start working at the same time."));
    let r = post(&t, &f, "/login/passkey/continue", &[]).await;
    let token = access(&exchange(&t, &f, r.header(header::LOCATION)).await);
    let get = |path: &str| api(Method::GET, path, &token, None);
    let list = send(&t, get("/account/v1/mfa/passkeys")).await.json();
    let tomorrow = now(&t) + 24 * 60 * 60;
    assert_eq!(list[0]["counts_from"], tomorrow);
    let me = send(&t, get("/account/v1/me")).await.json();
    assert_eq!(
        (&me["passkeys"], &me["mfa_enabled"]),
        (&json!(1), &json!(false))
    );

    // It is on the phone, so people will try it.
    let bob = load(&t, "bob").await;
    let (f, page) = start_page(&t).await;
    let r = use_passkey(&t, &f, &page, &bob, &a).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.body.contains("so it doesn&#x27;t work yet"), "{}", r.body);
    t.clock.set(tomorrow);
    let (f, page) = start_page(&t).await;
    let r = use_passkey(&t, &f, &page, &bob, &a).await;
    assert!(r.header(header::LOCATION).contains("code="), "{}", r.body);
}

/// The owner hears about it without any mail.
#[tokio::test]
async fn the_owner_sees_what_was_added_and_can_stop_it_from_there() {
    let t = setup_passkeys(PasskeyPolicy::Offer).await;
    let device = |cookie: &str| (header::COOKIE, format!("iams_device={cookie}"));
    let enter = async |who: &str| {
        let (f, _) = start_page(&t).await;
        let body = form(&[
            ("pending", &f.pending),
            ("username", "bob"),
            ("password", PASSWORD),
        ]);
        let mut cookies = device(who);
        cookies.1 = format!("{}; {}", f.cookie, cookies.1);
        let page = send(&t, post_form("/login", body, &[cookies])).await;
        (f, page)
    };
    let home = "h".repeat(43);
    let (f, page) = enter(&home).await;
    assert!(page.body.contains("Not now"), "{}", page.body);
    post(&t, &f, "/login/passkey/continue", &[]).await;
    t.clock.advance(31 * 24 * 60 * 60);
    let (f, page) = enter(&"t".repeat(43)).await;
    let a = Authenticator::new(ISSUER);
    let r = register(&t, &f, &page, &a).await;
    assert!(r.body.contains("starts working on"), "{}", r.body);

    let (f, page) = enter(&home).await;
    assert!(page.body.contains("Did you add this?"), "{}", page.body);
    assert!(page.body.contains("Bob&#x27;s phone"), "{}", page.body);
    assert_eq!(page.header(header::CACHE_CONTROL), "no-store");
    let r = post(&t, &f, "/login/notice/continue", &[]).await;
    assert!(r.header(header::LOCATION).contains("code="), "{}", r.body);
    let (_, page) = enter(&home).await;
    let token = page.body.split("name=\"t\" value=\"").nth(1).unwrap();
    let token = token.split('"').next().unwrap();
    let body = form(&[("t", token)]);
    let r = send(&t, post_form("/security/alert/sign-out", body, &[])).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("Everyone is signed out"));
    assert!(r.body.contains("Bob&#x27;s phone"), "{}", r.body);
}
