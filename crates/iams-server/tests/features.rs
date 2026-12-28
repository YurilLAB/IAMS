//! Rate limiting, proxy handling, introspection and the newer admin/account
//! operations, exercised over HTTP.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::*;
use iams_core::model::User;
use iams_crypto::{Algorithm, SigningKey};
use iams_mfa::totp;
use iams_oidc::authority::Proof;
use serde_json::{Value, json};

fn token_probe() -> Request<Body> {
    post_form("/token", form(&[("grant_type", "nope")]), &[])
}

#[tokio::test]
async fn sensitive_endpoints_are_rate_limited_per_client() {
    let t = setup_with(|s| s.with_rate_limit(60, 3)).await;
    for _ in 0..3 {
        let r = send(&t, from_peer(token_probe(), "203.0.113.5")).await;
        assert_ne!(r.status, StatusCode::TOO_MANY_REQUESTS);
    }
    let r = send(&t, from_peer(token_probe(), "203.0.113.5")).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(r.header(header::RETRY_AFTER).parse::<u64>().unwrap() >= 1);
    assert_eq!(r.json()["error"], "rate_limited");
    // Other clients and unlimited endpoints are unaffected.
    assert_ne!(
        send(&t, from_peer(token_probe(), "203.0.113.6"))
            .await
            .status,
        StatusCode::TOO_MANY_REQUESTS
    );
    let jwks = Request::get("/jwks.json").body(Body::empty()).unwrap();
    assert_eq!(
        send(&t, from_peer(jwks, "203.0.113.5")).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn spoofed_forwarded_for_does_not_escape_the_limit() {
    let t = setup_with(|s| s.with_rate_limit(60, 2)).await;
    // A direct client rotating X-Forwarded-For values is still one client.
    for i in 0..2 {
        let mut req = token_probe();
        req.headers_mut().insert(
            "x-forwarded-for",
            format!("198.51.100.{i}").parse().unwrap(),
        );
        assert_ne!(
            send(&t, from_peer(req, "203.0.113.5")).await.status,
            StatusCode::TOO_MANY_REQUESTS
        );
    }
    let mut req = token_probe();
    req.headers_mut()
        .insert("x-forwarded-for", "198.51.100.99".parse().unwrap());
    assert_eq!(
        send(&t, from_peer(req, "203.0.113.5")).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn trusted_proxies_pass_the_real_client_address() {
    let t = setup_with(|s| {
        s.with_rate_limit(60, 1)
            .with_trusted_proxies(vec!["10.0.0.0/8".parse().unwrap()])
    })
    .await;
    let via_proxy = |client: &str| {
        let mut req = token_probe();
        req.headers_mut().insert(
            "x-forwarded-for",
            format!("6.6.6.6, {client}").parse().unwrap(),
        );
        from_peer(req, "10.0.0.2")
    };
    // Two different real clients behind the same proxy get separate budgets...
    assert_ne!(
        send(&t, via_proxy("203.0.113.1")).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_ne!(
        send(&t, via_proxy("203.0.113.2")).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    // ...and the same client is limited even though the left-most (client-
    // written) entry stays constant.
    assert_eq!(
        send(&t, via_proxy("203.0.113.1")).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn introspection_and_readiness_over_http() {
    let t = setup().await;
    let tokens = sign_in(&t, "bob", "openid").await;
    let r = send(
        &t,
        post_form(
            "/introspect",
            form(&[("token", tokens["access_token"].as_str().unwrap())]),
            &[(header::AUTHORIZATION, basic(&t))],
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["active"], true);
    assert_eq!(r.json()["username"], "bob");
    let anonymous = send(&t, post_form("/introspect", form(&[("token", "x")]), &[])).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);

    let d = send(
        &t,
        Request::get("/.well-known/openid-configuration")
            .body(Body::empty())
            .unwrap(),
    )
    .await
    .json();
    assert!(
        d["introspection_endpoint"]
            .as_str()
            .unwrap()
            .ends_with("/introspect")
    );
    let ready = send(&t, Request::get("/readyz").body(Body::empty()).unwrap()).await;
    assert_eq!(ready.status, StatusCode::OK);
}

#[tokio::test]
async fn sign_out_everywhere_revokes_every_session() {
    let t = setup().await;
    let a = sign_in(&t, "bob", "openid iams:account offline_access").await;
    let b = sign_in(&t, "bob", "openid offline_access").await;
    let r = send(
        &t,
        api(
            Method::POST,
            "/account/v1/sessions/revoke",
            &access(&a),
            None,
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["revoked_refresh_tokens"], 2);
    for tokens in [&a, &b] {
        let r = send(&t, api(Method::GET, "/userinfo", &access(tokens), None)).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        let r = send(
            &t,
            post_form(
                "/token",
                form(&[
                    ("grant_type", "refresh_token"),
                    ("refresh_token", tokens["refresh_token"].as_str().unwrap()),
                ]),
                &[(header::AUTHORIZATION, basic(&t))],
            ),
        )
        .await;
        assert_eq!(r.json()["error"], "invalid_grant");
    }
    // Signing in again works (a second later).
    t.clock.advance(1);
    let fresh = sign_in(&t, "bob", "openid").await;
    assert_eq!(
        send(&t, api(Method::GET, "/userinfo", &access(&fresh), None))
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn password_change_kills_existing_access_tokens() {
    let t = setup().await;
    let other_device = sign_in(&t, "bob", "openid").await;
    let me = sign_in(&t, "bob", "openid iams:account").await;
    t.clock.advance(5);
    let r = send(
        &t,
        api(
            Method::POST,
            "/account/v1/password",
            &access(&me),
            Some(json!({"current_password": PASSWORD, "new_password": "brand new sturdy phrase"})),
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let r = send(
        &t,
        api(Method::GET, "/userinfo", &access(&other_device), None),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn admin_unlocks_a_locked_out_user() {
    let t = setup().await;
    for _ in 0..5 {
        let f = start_flow(&t, "openid").await;
        submit_password(&t, &f, "bob", "wrong password guess").await;
    }
    let f = start_flow(&t, "openid").await;
    assert_eq!(
        submit_password(&t, &f, "bob", PASSWORD).await.status,
        StatusCode::UNAUTHORIZED
    );

    let admin = access(&sign_in(&t, "admin", "openid iams:admin:users").await);
    let bob = user_id(&t, "bob").await;
    let detail = send(
        &t,
        api(Method::GET, &format!("/admin/v1/users/{bob}"), &admin, None),
    )
    .await;
    assert_eq!(detail.json()["locked"], true);
    let r = send(
        &t,
        api(
            Method::POST,
            &format!("/admin/v1/users/{bob}/unlock"),
            &admin,
            None,
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["locked"], false);
    sign_in(&t, "bob", "openid").await;
}

#[tokio::test]
async fn an_app_from_a_new_browser_waits_and_the_owner_can_remove_it() {
    let t = setup().await;
    t.clock.advance(30 * 24 * 60 * 60);
    let now = || iams_core::Clock::now(&*t.clock);
    let token = access(&sign_in(&t, "bob", "openid iams:account").await);
    let post = |path: &str, body: serde_json::Value| {
        let path = format!("/account/v1/mfa/{path}");
        api(Method::POST, &path, &token, Some(body))
    };
    let e = send(&t, post("totp/enroll", json!({}))).await.json();
    let secret = totp::decode_secret(e["secret"].as_str().unwrap()).unwrap();
    let code = |at| totp::code_at(&secret, at, &totp::TotpConfig::default());
    let r = send(&t, post("totp/confirm", json!({"code": code(now())}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["counts_from"], now() + 24 * 60 * 60);
    assert!(r.json()["status"].as_str().unwrap().contains("yet"));

    // Nobody is asked for a code, and it is good for nothing.
    sign_in(&t, "bob", "openid").await;
    t.clock.advance(30);
    let r = send(&t, post("recovery-codes", json!({"code": code(now())}))).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    let r = send(&t, post("totp/enroll", json!({}))).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
    // Whoever it belongs to: the owner has another one, or none.
    let r = send(&t, post("totp/disable", json!({"code": "000000"}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let me = api(Method::GET, "/account/v1/me", &token, None);
    let me = send(&t, me).await.json();
    assert_eq!(me["recovery_codes_remaining"], 0);
}

/// Enrol TOTP for `user`; returns the secret and the session token used.
async fn enrol_totp(t: &T, user: &str) -> (Vec<u8>, String) {
    let token = access(&sign_in(t, user, "openid iams:account").await);
    let e = send(
        t,
        api(Method::POST, "/account/v1/mfa/totp/enroll", &token, None),
    )
    .await
    .json();
    let secret = totp::decode_secret(e["secret"].as_str().unwrap()).unwrap();
    let code = totp::code_at(
        &secret,
        iams_core::Clock::now(&*t.clock),
        &totp::TotpConfig::default(),
    );
    let r = send(
        t,
        api(
            Method::POST,
            "/account/v1/mfa/totp/confirm",
            &token,
            Some(json!({"code": code})),
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    (secret, token)
}

#[tokio::test]
async fn helpdesk_mfa_reset_is_guarded() {
    let t = setup().await;
    let (_, bob_session) = enrol_totp(&t, "bob").await;
    let f = start_flow(&t, "openid").await;
    assert!(
        submit_password(&t, &f, "bob", PASSWORD)
            .await
            .body
            .contains("Two-step verification")
    );

    let admin_tokens = sign_in(&t, "admin", "openid iams:admin:recovery offline_access").await;
    let admin = access(&admin_tokens);
    let bob = user_id(&t, "bob").await;
    let admin_id = user_id(&t, "admin").await;

    // Not on yourself.
    let r = send(
        &t,
        api(
            Method::POST,
            &format!("/admin/v1/users/{admin_id}/mfa/reset"),
            &admin,
            None,
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // Helen holds iams:users:* (which covers mfa-reset) but not the admin's
    // permissions: she may not reset the admin's MFA.
    let helen = access(&sign_in(&t, "helen", "openid iams:admin:recovery").await);
    let r = send(
        &t,
        api(
            Method::POST,
            &format!("/admin/v1/users/{admin_id}/mfa/reset"),
            &helen,
            None,
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    // A stale admin session (refreshed long after sign-in) is refused.
    let stale = keep_using(&t, admin_tokens, 3600).await;
    let r = send(
        &t,
        api(
            Method::POST,
            &format!("/admin/v1/users/{bob}/mfa/reset"),
            &access(&stale),
            None,
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.json()["error"], "login_required");
    // A fresh admin sign-in may reset Bob's MFA...
    let admin = access(&sign_in(&t, "admin", "openid iams:admin:recovery").await);
    let r = send(
        &t,
        api(
            Method::POST,
            &format!("/admin/v1/users/{bob}/mfa/reset"),
            &admin,
            None,
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["mfa_enabled"], false);
    // ...which also ends Bob's existing sessions...
    let r = send(&t, api(Method::GET, "/userinfo", &bob_session, None)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // ...and Bob signs in with just his password again.
    t.clock.advance(1);
    sign_in(&t, "bob", "openid").await;
    assert!(
        t.audit
            .records()
            .iter()
            .any(|r| r.action == "admin.mfa_reset")
    );
}

#[tokio::test]
async fn roles_can_be_removed_and_take_effect_immediately() {
    let t = setup().await;
    let helen = access(&sign_in(&t, "helen", "openid iams:admin:users").await);
    assert_eq!(
        send(&t, api(Method::GET, "/admin/v1/users", &helen, None))
            .await
            .status,
        StatusCode::OK
    );
    let admin = access(&sign_in(&t, "admin", "openid iams:admin:roles").await);
    let helen_id = user_id(&t, "helen").await;
    let r = send(
        &t,
        api(
            Method::DELETE,
            &format!("/admin/v1/users/{helen_id}/roles/helpdesk"),
            &admin,
            None,
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(
        send(&t, api(Method::GET, "/admin/v1/users", &helen, None))
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let again = send(
        &t,
        api(
            Method::DELETE,
            &format!("/admin/v1/users/{helen_id}/roles/helpdesk"),
            &admin,
            None,
        ),
    )
    .await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn client_secret_rotation_retires_the_old_secret_immediately() {
    let t = setup().await;
    let admin = access(&sign_in(&t, "admin", "openid iams:admin:clients").await);
    let list = send(&t, api(Method::GET, "/admin/v1/clients", &admin, None)).await;
    assert_eq!(list.status, StatusCode::OK);
    assert!(
        !list.body.contains("argon2"),
        "secret hashes must not be listed"
    );
    let r = send(
        &t,
        api(
            Method::POST,
            "/admin/v1/clients/portal/rotate-secret",
            &admin,
            None,
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let new_secret = r.json()["client_secret"].as_str().unwrap().to_string();

    let probe = |auth: String| {
        post_form(
            "/token",
            form(&[("grant_type", "authorization_code"), ("code", "x")]),
            &[(header::AUTHORIZATION, auth)],
        )
    };
    let old = send(&t, probe(basic(&t))).await;
    assert_eq!(
        old.status,
        StatusCode::UNAUTHORIZED,
        "old secret must stop working"
    );
    let new_basic = format!(
        "Basic {}",
        base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            format!("portal:{new_secret}")
        )
    );
    let new = send(&t, probe(new_basic)).await;
    assert_eq!(
        new.json()["error"],
        "invalid_request",
        "new secret authenticates"
    );
}

#[tokio::test]
async fn an_administrator_says_where_applications_hear_of_sign_outs() {
    let t = setup().await;
    let r = send(
        &t,
        api(Method::GET, "/.well-known/openid-configuration", "x", None),
    )
    .await;
    assert_eq!(r.json()["backchannel_logout_supported"], true);
    assert_eq!(r.json()["backchannel_logout_session_supported"], false);

    let tok = access(&sign_in(&t, "admin", "openid iams:admin:clients").await);
    let create = |uri: &str| {
        let body = json!({
            "name": "Wiki",
            "redirect_uris": ["https://wiki.example/cb", "https://wiki.example:8443/cb"],
            "scopes": ["openid"],
            "backchannel_logout_uri": uri,
        });
        api(Method::POST, "/admin/v1/clients", &tok, Some(body))
    };
    let r = send(&t, create("https://wiki.example/out")).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let id = r.json()["client_id"].as_str().unwrap().to_string();
    let uri = async || {
        let r = send(&t, api(Method::GET, "/admin/v1/clients", &tok, None)).await;
        let all = r.json();
        let all = all.as_array().unwrap().iter();
        let wiki = all.clone().find(|c| c["client_id"] == *id).unwrap();
        wiki["backchannel_logout_uri"].clone()
    };
    assert_eq!(uri().await, "https://wiki.example/out");

    let path = format!("/admin/v1/clients/{id}/backchannel-logout-uri");
    let change = |uri: Value| api(Method::PUT, &path, &tok, Some(json!({ "uri": uri })));
    for (wrong, why) in [
        ("https://evil.example/out", "backchannel_logout_uri"),
        ("https://wiki.example/out#x", "backchannel_logout_uri"),
        ("http://wiki.example/out", "backchannel_logout_uri"),
        ("http://169.254.169.254/", "backchannel_logout_uri"),
        ("https://wiki.example:8443/out", "server.app_ports"),
    ] {
        for request in [create(wrong), change(json!(wrong))] {
            let r = send(&t, request).await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{wrong}");
            assert!(r.body.contains(why), "{wrong}: {}", r.body);
        }
    }
    for body in [json!({}), json!({ "url": "https://wiki.example/x" })] {
        let r = send(&t, api(Method::PUT, &path, &tok, Some(body))).await;
        assert!(r.status.is_client_error(), "{}", r.body);
    }
    assert_eq!(uri().await, "https://wiki.example/out");
    let r = send(&t, change(json!("https://wiki.example/bye?of=iams"))).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.body);
    assert_eq!(uri().await, "https://wiki.example/bye?of=iams");
    let r = send(&t, change(Value::Null)).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.body);
    assert_eq!(uri().await, Value::Null);
    let records = t.audit.records();
    let changed = records
        .iter()
        .filter(|r| r.action == "admin.client_logout_uri_changed");
    let told: Vec<_> = changed.map(|r| r.details["uri"].as_str()).collect();
    assert_eq!(told, ["https://wiki.example/bye?of=iams", "nobody"]);
}

/// From the admin API to a sign-in, as an administrator does it.
#[tokio::test]
async fn an_application_gets_a_key_instead_of_a_secret() {
    let t = setup().await;
    let r = send(
        &t,
        api(Method::GET, "/.well-known/openid-configuration", "x", None),
    )
    .await;
    for name in ["token", "revocation", "introspection"] {
        let has = |what: &str, value: &str| {
            let all = r.json()[format!("{name}_endpoint_auth_{what}_supported")].clone();
            all.as_array().unwrap().iter().any(|v| v == value)
        };
        assert!(has("methods", "private_key_jwt"), "{name}");
        assert!(has("signing_alg_values", "ES256"), "{name}");
    }

    let tok = access(&sign_in(&t, "admin", "openid iams:admin:clients").await);
    let jwk = |alg| SigningKey::generate(alg).verifying_key().jwk().clone();
    let (one, two) = (jwk(Algorithm::ES256), jwk(Algorithm::EdDSA));
    let create = |more: Value| {
        let mut body = json!({
            "name": "Wiki", "redirect_uris": ["https://wiki.example/cb"], "scopes": ["openid"],
        });
        body.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        api(Method::POST, "/admin/v1/clients", &tok, Some(body))
    };
    let client = async |id: &str| {
        let r = send(&t, api(Method::GET, "/admin/v1/clients", &tok, None)).await;
        let all = r.json();
        let mut all = all.as_array().unwrap().iter();
        all.find(|c| c["client_id"] == *id).unwrap().clone()
    };
    let id_of = |r: &Resp| r.json()["client_id"].as_str().unwrap().to_string();

    let r = send(&t, create(json!({ "jwks": { "keys": [one] } }))).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    assert!(r.json().get("client_secret").is_none(), "{}", r.body);
    let id = id_of(&r);
    let wiki = client(&id).await;
    assert_eq!(wiki["token_endpoint_auth_method"], "private_key_jwt");
    assert_eq!(wiki["public"], false);
    assert_eq!(wiki["jwks"]["keys"][0]["x"], one["x"]);
    assert_eq!(
        client("portal").await["token_endpoint_auth_method"],
        "client_secret_basic"
    );

    let mut private = one.clone();
    private["d"] = json!("AAAA");
    for (wrong, why) in [
        (json!({ "keys": [] }), "between 1 and 5"),
        (json!({ "keys": [one, one] }), "between 1 and 5"),
        (json!({ "keys": [private] }), "private part"),
        (
            json!({ "keys": [{ "kty": "oct", "k": "AAAA" }] }),
            "private part",
        ),
        (json!({ "keys": [{ "kty": "EC" }] }), "not a public key"),
        (json!({}), "keys"),
    ] {
        let path = format!("/admin/v1/clients/{id}/jwks");
        for request in [
            create(json!({ "jwks": wrong })),
            api(Method::PUT, &path, &tok, Some(wrong.clone())),
        ] {
            let r = send(&t, request).await;
            assert!(
                r.status.is_client_error() && r.body.contains(why),
                "{wrong}: {}",
                r.body
            );
        }
    }
    let both = json!({ "jwks": { "keys": [one] }, "public": true });
    assert_eq!(send(&t, create(both)).await.status, StatusCode::BAD_REQUEST);
    let r = send(&t, create(json!({ "public": true }))).await;
    let public = id_of(&r);
    let put = |id: &str, keys: Value| {
        let path = format!("/admin/v1/clients/{id}/jwks");
        api(Method::PUT, &path, &tok, Some(json!({ "keys": keys })))
    };
    let r = send(&t, put(&public, json!([one]))).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    let r = send(&t, put("nobody", json!([one]))).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.body);

    // One that has a secret changes over. There is no way back.
    let r = send(&t, create(json!({}))).await;
    let (id, secret) = (id_of(&r), r.json()["client_secret"].clone());
    assert!(secret.as_str().unwrap().starts_with("iams_cs_"));
    let r = send(&t, put(&id, json!([one, two]))).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.body);
    assert_eq!(
        client(&id).await["jwks"]["keys"].as_array().unwrap().len(),
        2
    );
    let path = format!("/admin/v1/clients/{id}/rotate-secret");
    let r = send(&t, api(Method::POST, &path, &tok, None)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_eq!(
        client(&id).await["token_endpoint_auth_method"],
        "private_key_jwt"
    );
    let introspect = |body: &str| {
        let request = Request::post("/introspect")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        request.body(Body::from(body.to_string())).unwrap()
    };
    let old = form(&[
        ("token", "x"),
        ("client_id", &id),
        ("client_secret", secret.as_str().unwrap()),
    ]);
    let r = send(&t, introspect(&old)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.body);

    let records = t.audit.records();
    let replaced = records
        .iter()
        .filter(|r| r.action == "admin.client_keys_replaced");
    assert_eq!(replaced.count(), 1);
}

/// From the admin API to a stolen secret that is no good, as an administrator
/// does it.
#[tokio::test]
async fn an_application_stays_in_its_networks() {
    let t = setup().await;
    let tok = access(&sign_in(&t, "admin", "openid iams:admin:clients").await);
    let create = |more: Value| {
        let mut body = json!({
            "name": "Wiki", "redirect_uris": ["https://wiki.example/cb"], "scopes": ["openid"],
        });
        body.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        api(Method::POST, "/admin/v1/clients", &tok, Some(body))
    };
    let networks = async |id: &str| {
        let r = send(&t, api(Method::GET, "/admin/v1/clients", &tok, None)).await;
        let all = r.json();
        let mut all = all.as_array().unwrap().iter();
        all.find(|c| c["client_id"] == *id).unwrap()["networks"].clone()
    };
    let id_of = |r: &Resp| r.json()["client_id"].as_str().unwrap().to_string();
    let asks = async |id: &str, secret: &str, ip: &str| {
        let body = form(&[("token", "x"), ("client_id", id), ("client_secret", secret)]);
        let request = Request::post("/introspect")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        let request = request.body(Body::from(body)).unwrap();
        send(&t, from_peer(request, ip)).await
    };

    let r = send(
        &t,
        create(json!({ "networks": ["203.0.113.0/24", "203.0.113.0/24"] })),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let id = id_of(&r);
    let secret = r.json()["client_secret"].as_str().unwrap().to_string();
    assert_eq!(networks(&id).await, json!(["203.0.113.0/24"]));
    let fine = asks(&id, &secret, "203.0.113.9").await;
    assert_eq!(fine.status, StatusCode::OK, "{}", fine.body);
    let stolen = asks(&id, &secret, "198.51.100.9").await;
    let wrong = asks(&id, "wrong", "198.51.100.9").await;
    assert_eq!(stolen.status, StatusCode::UNAUTHORIZED);
    assert_eq!((stolen.status, &stolen.body), (wrong.status, &wrong.body));

    let put = |id: &str, body: Value| {
        let path = format!("/admin/v1/clients/{id}/networks");
        api(Method::PUT, &path, &tok, Some(body))
    };
    for (wrong, why) in [
        (json!(["0.0.0.0/0"]), "most of the internet"),
        (
            json!(["203.0.113.9/24"]),
            "write 203.0.113.9 or 203.0.113.0/24",
        ),
        (json!(["wiki.example"]), "invalid IP address"),
        (json!(vec!["192.0.2.1"; 21]), "more than 20"),
        (json!("192.0.2.1"), "networks"),
    ] {
        for request in [
            create(json!({ "networks": wrong })),
            put(&id, json!({ "networks": wrong })),
        ] {
            let r = send(&t, request).await;
            assert!(r.status.is_client_error(), "{wrong}");
            assert!(r.body.contains(why), "{wrong}: {}", r.body);
        }
    }
    // Whoever forgets them means something else.
    let r = send(&t, put(&id, json!({}))).await;
    assert!(r.status.is_client_error(), "{}", r.body);
    assert_eq!(networks(&id).await, json!(["203.0.113.0/24"]));

    let r = send(&t, put(&id, json!({ "networks": ["198.51.100.9"] }))).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.body);
    assert_eq!(networks(&id).await, json!(["198.51.100.9/32"]));
    for (ip, status) in [
        ("198.51.100.9", StatusCode::OK),
        ("203.0.113.9", StatusCode::UNAUTHORIZED),
    ] {
        assert_eq!(asks(&id, &secret, ip).await.status, status, "{ip}");
    }
    let r = send(&t, put(&id, json!({ "networks": [] }))).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.body);
    assert_eq!(
        asks(&id, &secret, "192.0.2.77").await.status,
        StatusCode::OK
    );

    // These are used by the browsers of people.
    let public = json!({ "public": true, "networks": ["192.0.2.1"] });
    assert_eq!(
        send(&t, create(public)).await.status,
        StatusCode::BAD_REQUEST
    );
    let public = id_of(&send(&t, create(json!({ "public": true }))).await);
    let some = json!({ "networks": ["192.0.2.1"] });
    let r = send(&t, put(&public, some.clone())).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    let r = send(&t, put("nobody", some)).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.body);

    let records = t.audit.records();
    let changed = records
        .iter()
        .filter(|r| r.action == "admin.client_networks_changed");
    let told: Vec<_> = changed.map(|r| r.details["networks"].as_str()).collect();
    assert_eq!(told, ["198.51.100.9/32", "everywhere"]);
    let alarms = records
        .iter()
        .filter(|r| r.action == "access.application_elsewhere");
    let from: Vec<_> = alarms.map(|r| r.source_ip.as_deref().unwrap()).collect();
    assert_eq!(from, ["198.51.100.9", "203.0.113.9"]);
}

/// Large organisations don't load everybody to find one person.
#[tokio::test]
async fn administrators_look_for_people_one_page_at_a_time() {
    let t = setup().await;
    let admin = access(&sign_in(&t, "admin", "openid iams:admin:users").await);
    for (name, email, read) in [
        ("a.one", "one@wiki.example", "First Person"),
        ("b.two", "two@wiki.example", "Second Person"),
        ("c.three", "three@shop.example", "Third Person"),
    ] {
        let mut user = User::new(t.tenant, name.into(), 1);
        (user.email, user.display_name) = (Some(email.into()), Some(read.into()));
        let user = ask(&t.setup).change_user(None, Box::new(user), Proof::Setup);
        t.store.create_user(*user.unwrap()).await.unwrap();
    }
    let look = async |query: &str| {
        let uri = format!("/admin/v1/users{query}");
        send(&t, api(Method::GET, &uri, &admin, None)).await
    };
    let names = |users: &Value| -> Vec<String> {
        let users = users.as_array().unwrap().iter();
        users
            .map(|u| u["username"].as_str().unwrap().into())
            .collect()
    };
    // As it always was.
    let all = names(&look("").await.json());
    assert!(all.len() > 3 && all.is_sorted());

    let r = look("?search=WIKI.example").await.json();
    assert_eq!(names(&r["users"]), ["a.one", "b.two"]);
    assert_eq!(r["more_after"], Value::Null);
    let r = look("?search=person&limit=2").await.json();
    assert_eq!(names(&r["users"]), ["a.one", "b.two"]);
    assert_eq!(r["more_after"], "b.two");
    let r = look("?search=person&limit=2&after=b.two").await.json();
    assert_eq!(names(&r["users"]), ["c.three"]);
    assert_eq!(r["more_after"], Value::Null);
    let r = look("?limit=500").await.json();
    assert_eq!(names(&r["users"]), all);
    let r = look("?search=").await.json();
    assert_eq!(names(&r["users"]), all);

    // What an administrator needs to know about somebody else's roles.
    let r = look("?search=admin").await.json();
    let root = &r["users"][0];
    assert_eq!(root["administrator"], true);
    let role = root["roles"][0].as_str().unwrap();
    assert_eq!(root["role_names"][role], "iam-admin");
    let r = look("?search=a.one").await.json();
    assert!(r["users"][0].get("administrator").is_none());
    // It isn't everybody's business.
    let own = access(&sign_in(&t, "bob", "openid iams:account").await);
    let me = send(&t, api(Method::GET, "/account/v1/me", &own, None)).await;
    assert!(me.json().get("role_names").is_none());

    for nonsense in [
        "?limit=0",
        "?limit=501",
        "?limit=many",
        "?limit=-1",
        "?serach=x",
        "?search=%00",
        "?after=a%0ab",
        &format!("?search={}", "x".repeat(255)),
    ] {
        assert_eq!(
            look(nonsense).await.status,
            StatusCode::BAD_REQUEST,
            "{nonsense}"
        );
    }
    let r = send(&t, api(Method::GET, "/admin/v1/users?search=a", &own, None)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}
