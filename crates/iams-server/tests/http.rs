//! HTTP-level tests: drive the router like a browser and an API client would.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine;
use common::*;
use iams_core::{Clock, ManualClock};
use iams_crypto::{b64, hpke};
use iams_mfa::totp;
use serde_json::json;

/// What people submit stays in the buffer of their connection, so that has to
/// end. (`memory.rs` shows what for.)
#[tokio::test]
async fn a_connection_ends_after_a_submission() {
    let t = setup().await;
    let closes = |r: Resp| r.header(header::CONNECTION) == "close";
    for path in ["/login", "/token", "/account/v1/password", "/nowhere"] {
        let r = send(&t, post_form(path, "password=x".into(), &[])).await;
        assert!(closes(r), "{path}");
        let r = send(&t, Request::get(path).body(Body::empty()).unwrap()).await;
        assert!(!closes(r), "{path}");
    }
}

/// A clock that can have a mistake in it. Everything needs one.
#[derive(Debug)]
struct Stumbles(Arc<ManualClock>, Arc<AtomicBool>);

impl Clock for Stumbles {
    fn now(&self) -> u64 {
        let does = self.1.load(Ordering::SeqCst);
        // Tests go on after any of them. IAMS only does after these.
        assert!(!does || !iams_fault::is_contained(), "on purpose");
        self.0.now()
    }
}

#[tokio::test]
async fn a_request_that_iams_stumbles_over_costs_one_answer() {
    let t = setup().await;
    let does = Arc::new(AtomicBool::new(false));
    let clock = Stumbles(t.clock.clone(), does.clone());
    let t = another(&t, |mut s| {
        s.provider.clock = Arc::new(clock);
        s
    });
    let flow = start_flow(&t, "openid").await;

    does.store(true, Ordering::SeqCst);
    let pending = [("pending", &*flow.pending), ("username", "bob")];
    let login = form(&[pending[0], pending[1], ("password", PASSWORD)]);
    let person = [
        (header::COOKIE, flow.cookie.clone()),
        (header::ACCEPT, "text/html,*/*".into()),
    ];
    let page = send(&t, post_form("/login", login, &person)).await;
    assert_eq!(page.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(page.body.contains("<html"), "{}", page.body);
    let refresh = form(&[
        ("grant_type", "refresh_token"),
        ("client_id", "portal"),
        ("refresh_token", "x"),
    ]);
    let token = send(&t, post_form("/token", refresh, &[])).await;
    assert_eq!(token.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(token.json().is_object());
    for answer in [page, token] {
        assert!(!answer.body.contains("purpose"), "{}", answer.body);
        // What is around the pages is still there.
        assert_eq!(answer.header(header::X_CONTENT_TYPE_OPTIONS), "nosniff");
    }

    does.store(false, Ordering::SeqCst);
    let done = submit_password(&t, &flow, "bob", PASSWORD).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn discovery_jwks_and_security_headers() {
    let t = setup().await;
    let r = send(
        &t,
        Request::get("/.well-known/openid-configuration")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let d = r.json();
    assert_eq!(d["issuer"], ISSUER);
    assert_eq!(d["id_token_signing_alg_values_supported"], json!(["ES256"]));
    assert_eq!(r.header(header::CACHE_CONTROL), "public, max-age=300");
    assert_eq!(r.header(header::X_CONTENT_TYPE_OPTIONS), "nosniff");
    assert_eq!(r.header(header::X_FRAME_OPTIONS), "DENY");
    assert!(
        r.header(header::CONTENT_SECURITY_POLICY)
            .contains("default-src 'none'")
    );
    assert!(
        r.header(header::STRICT_TRANSPORT_SECURITY).is_empty(),
        "no HSTS over http"
    );

    let jwks = send(&t, Request::get("/jwks.json").body(Body::empty()).unwrap())
        .await
        .json();
    assert_eq!(jwks["keys"][0]["kty"], "EC");
    assert!(jwks["keys"][0].get("d").is_none());
}

#[tokio::test]
async fn browser_sign_in_and_userinfo() {
    let t = setup().await;
    let tokens = sign_in(&t, "bob", "openid email offline_access").await;
    assert!(tokens["id_token"].is_string());
    assert!(tokens["refresh_token"].is_string());
    let r = send(&t, api(Method::GET, "/userinfo", &access(&tokens), None)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["email"], "bob@acme.example");

    let r = send(&t, api(Method::GET, "/userinfo", "not-a-token", None)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.header(header::WWW_AUTHENTICATE).contains("invalid_token"));
}

#[tokio::test]
async fn sign_in_pages_fail_safely() {
    let t = setup().await;
    // Unregistered redirect URI: error page, no redirect.
    let r = send(
        &t,
        Request::get(format!(
            "/authorize?{}",
            form(&[
                ("client_id", "portal"),
                ("redirect_uri", "https://evil.example/cb")
            ])
        ))
        .body(Body::empty())
        .unwrap(),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.header(header::LOCATION).is_empty());

    // Duplicate parameters are rejected outright.
    let r = send(
        &t,
        Request::get("/authorize?client_id=portal&client_id=other")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // Form posted without the flow cookie (login CSRF).
    let f = start_flow(&t, "openid").await;
    let r = send(
        &t,
        post_form(
            "/login",
            form(&[
                ("pending", &f.pending),
                ("username", "bob"),
                ("password", PASSWORD),
            ]),
            &[],
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("expired or is not valid"));

    // Wrong password re-renders the form with a generic error.
    let f = start_flow(&t, "openid").await;
    let r = submit_password(&t, &f, "bob", "definitely wrong pw").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.body.contains("Incorrect username or password."));
}

#[tokio::test]
async fn token_endpoint_speaks_oauth_errors() {
    let t = setup().await;
    let bad_basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("portal:wrong")
    );
    let r = send(
        &t,
        post_form(
            "/token",
            form(&[("grant_type", "authorization_code"), ("code", "x")]),
            &[(header::AUTHORIZATION, bad_basic)],
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.json()["error"], "invalid_client");
    assert!(r.header(header::WWW_AUTHENTICATE).starts_with("Basic"));

    let r = send(
        &t,
        post_form(
            "/token",
            form(&[("grant_type", "password"), ("username", "bob")]),
            &[(header::AUTHORIZATION, basic(&t))],
        ),
    )
    .await;
    assert_eq!(r.json()["error"], "unsupported_grant_type");

    let r = send(
        &t,
        Request::post("/token")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.json()["error"], "invalid_request");
}

#[tokio::test]
async fn oversized_bodies_are_refused() {
    let t = setup().await;
    let r = send(
        &t,
        post_form("/token", "a=".to_string() + &"b".repeat(100 * 1024), &[]),
    )
    .await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(r.json()["error"], "invalid_request");
}

#[tokio::test]
async fn admin_api_requires_scope_and_permission() {
    let t = setup().await;
    // Admin token without the iams:admin:users scope.
    let plain = sign_in(&t, "admin", "openid").await;
    let r = send(
        &t,
        api(Method::GET, "/admin/v1/users", &access(&plain), None),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(
        r.header(header::WWW_AUTHENTICATE)
            .contains("insufficient_scope")
    );

    // Right scope, no permission.
    let bob = sign_in(&t, "bob", "openid iams:admin:users").await;
    let r = send(&t, api(Method::GET, "/admin/v1/users", &access(&bob), None)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.json()["error"], "forbidden");

    // Right scope and permission.
    let admin = sign_in(&t, "admin", "openid iams:admin:users").await;
    let r = send(
        &t,
        api(Method::GET, "/admin/v1/users", &access(&admin), None),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let users = r.json();
    assert_eq!(users.as_array().unwrap().len(), 3);
    assert!(
        !r.body.contains("argon2"),
        "hashes must never leave the server"
    );

    assert!(t.audit.records().iter().any(|r| r.action == "authz.denied"));
}

#[tokio::test]
async fn admins_cannot_escalate_beyond_their_own_permissions() {
    let t = setup().await;
    let helen = access(&sign_in(&t, "helen", "openid iams:admin:roles").await);
    let helen_users = access(&sign_in(&t, "helen", "openid iams:admin:users").await);

    let r = send(
        &t,
        api(
            Method::POST,
            "/admin/v1/roles",
            &helen,
            Some(json!({"name": "superuser", "permissions": ["iams:*"]})),
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);

    let users = send(&t, api(Method::GET, "/admin/v1/users", &helen_users, None))
        .await
        .json();
    let bob_id = users
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["username"] == "bob")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let r = send(
        &t,
        api(
            Method::POST,
            &format!("/admin/v1/users/{bob_id}/roles"),
            &helen,
            Some(json!({"role": "iam-admin"})),
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // Within her own permissions, Helen can delegate.
    let r = send(
        &t,
        api(
            Method::POST,
            "/admin/v1/roles",
            &helen,
            Some(json!({"name": "user-reader", "permissions": ["iams:users:read"]})),
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let r = send(
        &t,
        api(
            Method::POST,
            &format!("/admin/v1/users/{bob_id}/roles"),
            &helen,
            Some(json!({"role": "user-reader"})),
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);

    // Bob can now list users (permissions are evaluated live, no new token needed).
    let bob = access(&sign_in(&t, "bob", "openid iams:admin:users").await);
    let r = send(&t, api(Method::GET, "/admin/v1/users", &bob, None)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(
        t.audit
            .records()
            .iter()
            .any(|r| r.action == "authz.escalation_blocked")
    );
}

#[tokio::test]
async fn admin_creates_users_and_clients_with_validation() {
    let t = setup().await;
    let admin = access(&sign_in(&t, "admin", "openid iams:admin:users").await);
    let clients = access(&sign_in(&t, "admin", "openid iams:admin:clients").await);
    let weak = send(
        &t,
        api(
            Method::POST,
            "/admin/v1/users",
            &admin,
            Some(json!({"username": "carol", "password": "short"})),
        ),
    )
    .await;
    assert_eq!(weak.status, StatusCode::BAD_REQUEST);
    let ok = send(
        &t,
        api(
            Method::POST,
            "/admin/v1/users",
            &admin,
            Some(json!({"username": "Carol", "email": "carol@acme.example", "password": PASSWORD})),
        ),
    )
    .await;
    assert_eq!(ok.status, StatusCode::CREATED, "{}", ok.body);
    assert_eq!(ok.json()["username"], "carol");
    let dup = send(
        &t,
        api(
            Method::POST,
            "/admin/v1/users",
            &admin,
            Some(json!({"username": "carol"})),
        ),
    )
    .await;
    assert_eq!(dup.status, StatusCode::CONFLICT);
    // Carol can sign in.
    sign_in(&t, "carol", "openid").await;

    let bad_client = send(
        &t,
        api(
            Method::POST,
            "/admin/v1/clients",
            &clients,
            Some(json!({"name": "x", "redirect_uris": ["http://evil.example/cb"], "scopes": ["openid"]})),
        ),
    )
    .await;
    assert_eq!(bad_client.status, StatusCode::BAD_REQUEST);
    let client = send(
        &t,
        api(
            Method::POST,
            "/admin/v1/clients",
            &clients,
            Some(json!({"name": "Wiki", "redirect_uris": ["https://wiki.acme.example/oidc"], "scopes": ["openid"]})),
        ),
    )
    .await;
    assert_eq!(client.status, StatusCode::CREATED);
    let c = client.json();
    assert!(c["client_id"].as_str().unwrap().starts_with("c_"));
    // Tools that look for leaked secrets can tell what it is.
    let secret = c["client_secret"].as_str().unwrap();
    let found = iams_crypto::issued::at_start(secret.as_bytes());
    assert_eq!(
        found,
        Some((iams_crypto::issued::Kind::ClientSecret, 0..57))
    );
}

#[tokio::test]
async fn disabling_a_user_cuts_off_their_sessions() {
    let t = setup().await;
    let bob = sign_in(&t, "bob", "openid offline_access").await;
    let admin = access(&sign_in(&t, "admin", "openid iams:admin:users").await);
    let bob_id = t
        .store
        .user_by_username(t.tenant, "bob")
        .await
        .unwrap()
        .unwrap()
        .id;
    let r = send(
        &t,
        api(
            Method::POST,
            &format!("/admin/v1/users/{bob_id}/disable"),
            &admin,
            None,
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["status"], "disabled");

    let r = send(&t, api(Method::GET, "/userinfo", &access(&bob), None)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = send(
        &t,
        post_form(
            "/token",
            form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", bob["refresh_token"].as_str().unwrap()),
            ]),
            &[(header::AUTHORIZATION, basic(&t))],
        ),
    )
    .await;
    assert_eq!(r.json()["error"], "invalid_grant");
    // And the sign-in page refuses them with the generic message.
    let f = start_flow(&t, "openid").await;
    assert_eq!(
        submit_password(&t, &f, "bob", PASSWORD).await.status,
        StatusCode::UNAUTHORIZED
    );
    // Admins cannot lock themselves out.
    let admin_id = t
        .store
        .user_by_username(t.tenant, "admin")
        .await
        .unwrap()
        .unwrap()
        .id;
    let r = send(
        &t,
        api(
            Method::POST,
            &format!("/admin/v1/users/{admin_id}/disable"),
            &admin,
            None,
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn totp_enrolment_then_mfa_sign_in() {
    let t = setup().await;
    let token = access(&sign_in(&t, "bob", "openid iams:account").await);

    let enroll = send(
        &t,
        api(Method::POST, "/account/v1/mfa/totp/enroll", &token, None),
    )
    .await;
    assert_eq!(enroll.status, StatusCode::OK, "{}", enroll.body);
    let e = enroll.json();
    assert!(
        e["otpauth_uri"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/Acme:bob?")
    );
    let secret = totp::decode_secret(e["secret"].as_str().unwrap()).unwrap();
    let cfg = totp::TotpConfig::default();

    let wrong = send(
        &t,
        api(
            Method::POST,
            "/account/v1/mfa/totp/confirm",
            &token,
            Some(json!({"code": "000000"})),
        ),
    )
    .await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST);

    let code = totp::code_at(&secret, START, &cfg);
    let confirm = send(
        &t,
        api(
            Method::POST,
            "/account/v1/mfa/totp/confirm",
            &token,
            Some(json!({"code": code})),
        ),
    )
    .await;
    assert_eq!(confirm.status, StatusCode::OK, "{}", confirm.body);
    let recovery = confirm.json()["recovery_codes"].as_array().unwrap().clone();
    assert_eq!(recovery.len(), 10);

    let me = send(&t, api(Method::GET, "/account/v1/me", &token, None))
        .await
        .json();
    assert_eq!(me["mfa_enabled"], true);
    assert!(
        me.get("mfa").is_none(),
        "MFA secrets must never leave the server"
    );

    // Next sign-in requires the second factor.
    t.clock.advance(30);
    let f = start_flow(&t, "openid").await;
    let r = submit_password(&t, &f, "bob", PASSWORD).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("Two-step verification"));
    let r = send(
        &t,
        post_form(
            "/login/mfa",
            form(&[("pending", &f.pending), ("code", "123456")]),
            &[(header::COOKIE, f.cookie.clone())],
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let code = totp::code_at(&secret, START + 30, &cfg);
    let r = send(
        &t,
        post_form(
            "/login/mfa",
            form(&[("pending", &f.pending), ("code", &code)]),
            &[(header::COOKIE, f.cookie.clone())],
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let tokens = exchange(&t, &f, r.header(header::LOCATION)).await;
    assert!(tokens["id_token"].is_string());

    // Recovery code path.
    let f = start_flow(&t, "openid").await;
    submit_password(&t, &f, "bob", PASSWORD).await;
    let r = send(
        &t,
        post_form(
            "/login/mfa",
            form(&[
                ("pending", &f.pending),
                ("code", recovery[0].as_str().unwrap()),
            ]),
            &[(header::COOKIE, f.cookie.clone())],
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);

    // Disabling TOTP needs a fresh valid code.
    t.clock.advance(30);
    let code = totp::code_at(&secret, START + 60, &cfg);
    let r = send(
        &t,
        api(
            Method::POST,
            "/account/v1/mfa/totp/disable",
            &token,
            Some(json!({"code": code})),
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);

    // The whole session is in an intact audit chain.
    let records = t.audit.records();
    assert!(iams_audit::verify(&AUDIT_KEY, &records).is_ok());
    for action in [
        "mfa.totp_enrolled",
        "auth.mfa",
        "mfa.recovery_code_used",
        "mfa.totp_disabled",
    ] {
        assert!(records.iter().any(|r| r.action == action), "{action}");
    }
}

#[tokio::test]
async fn password_change_requires_current_password_and_signs_out_sessions() {
    let t = setup().await;
    let tokens = sign_in(&t, "bob", "openid iams:account offline_access").await;
    let token = access(&tokens);
    let r = send(
        &t,
        api(
            Method::POST,
            "/account/v1/password",
            &token,
            Some(json!({"current_password": "nope nope nope", "new_password": "another sturdy passphrase"})),
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = send(
        &t,
        api(
            Method::POST,
            "/account/v1/password",
            &token,
            Some(
                json!({"current_password": PASSWORD, "new_password": "another sturdy passphrase"}),
            ),
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["revoked_refresh_tokens"], 1);
    let f = start_flow(&t, "openid").await;
    assert_eq!(
        submit_password(&t, &f, "bob", "another sturdy passphrase")
            .await
            .status,
        StatusCode::SEE_OTHER
    );
}

/// The server passes on what an application has encrypted for the key keeper.
#[tokio::test]
async fn passwords_can_be_changed_without_showing_them_to_the_server() {
    const NEW: &str = "another sturdy passphrase";
    let t = setup().await;
    let token = access(&sign_in(&t, "bob", "openid iams:account").await);
    let get = || api(Method::GET, "/account/v1/password", &token, None);
    let post = |body| api(Method::POST, "/account/v1/password", &token, Some(body));
    let r = send(&t, api(Method::GET, "/account/v1/password", "x", None)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    // Everything it takes is in the answer.
    let encrypt = async |old: &str, new: &str| {
        let how = send(&t, get()).await.json();
        let field = |name: &str| how[name].as_str().unwrap().to_string();
        let text = json!({ "password": old, "new_password": new }).to_string();
        let sealed = hpke::testing::seal(
            &b64::decode(&field("public_key")).unwrap(),
            field("info").as_bytes(),
            field("challenge").as_bytes(),
            text.as_bytes(),
        );
        json!({ "challenge": field("challenge"), "sealed": b64::encode(sealed) })
    };
    for (old, new, says) in [
        ("nope nope nope", NEW, "current password is incorrect"),
        (PASSWORD, "short", "at least 12"),
        (PASSWORD, PASSWORD, "been using"),
    ] {
        let r = send(&t, post(encrypt(old, new).await)).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert!(r.body.contains(says), "{}", r.body);
    }
    let bob = async || {
        let bob = t.store.user_by_username(t.tenant, "bob").await;
        bob.unwrap().unwrap()
    };
    let counted = async || {
        let bob = bob().await;
        (
            bob.known_attempts.failed_logins,
            bob.known_attempts.pending_attempts,
        )
    };
    assert_eq!(counted().await, (1, 0), "only the wrong one counts");

    let both = encrypt(PASSWORD, NEW).await;
    let mut mixed = both.clone();
    mixed["challenge"] = encrypt(PASSWORD, NEW).await["challenge"].clone();
    let r = send(&t, post(mixed)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("new challenge"), "{}", r.body);
    let mut extra = both.clone();
    extra["new_password"] = json!(NEW);
    let r = send(&t, post(extra)).await;
    assert!(r.status.is_client_error(), "{}", r.body);
    assert_eq!(counted().await, (1, 0), "nobody has guessed anything");

    let r = send(&t, post(both.clone())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    t.clock.advance(1);
    let f = start_flow(&t, "openid").await;
    let r = submit_password(&t, &f, "bob", NEW).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);

    let records = t.audit.records();
    let mut latest = records.iter().rev();
    let last = latest
        .find(|r| r.action == "account.password_change")
        .unwrap();
    assert_eq!(last.details["sent"], "encrypted");
    let log = format!("{records:?}");
    assert!(!log.contains(NEW) && !log.contains(both["sealed"].as_str().unwrap()));
}
