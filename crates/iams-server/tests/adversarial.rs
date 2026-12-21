//! Attack-driven HTTP tests: privilege boundaries, stale credentials and
//! input canonicalisation.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::http::{Method, StatusCode, header};
use common::*;
use serde_json::json;

async fn user_id(t: &T, name: &str) -> String {
    t.store
        .user_by_username(t.tenant, name)
        .await
        .unwrap()
        .unwrap()
        .id
        .to_string()
}

async fn refresh(t: &T, refresh_token: &str) -> serde_json::Value {
    let r = send(
        t,
        post_form(
            "/token",
            form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token),
            ]),
            &[(header::AUTHORIZATION, basic(t))],
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    r.json()
}

#[tokio::test]
async fn lower_privileged_admins_cannot_disable_or_enable_their_superiors() {
    let t = setup().await;
    // Helen holds iams:users:* but not iams:* - she must not be able to lock out
    // the tenant administrator, nor re-enable one a superior disabled.
    let helen = access(&sign_in(&t, "helen", "openid iams:admin").await);
    let admin_id = user_id(&t, "admin").await;
    let r = send(
        &t,
        api(
            Method::POST,
            &format!("/admin/v1/users/{admin_id}/disable"),
            &helen,
            None,
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    assert!(!r.body.contains("disabled"));

    let admin = access(&sign_in(&t, "admin", "openid iams:admin").await);
    let helen_id = user_id(&t, "helen").await;
    // The administrator can disable Helen (they cover all her permissions)...
    let r = send(
        &t,
        api(
            Method::POST,
            &format!("/admin/v1/users/{helen_id}/disable"),
            &admin,
            None,
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // ...and Helen's own token is dead immediately.
    let r = send(&t, api(Method::GET, "/admin/v1/users", &helen, None)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn mfa_changes_need_a_recent_sign_in_not_just_a_valid_token() {
    let t = setup().await;
    let tokens = sign_in(&t, "bob", "openid iams:account offline_access").await;
    // An hour later, a token minted from the refresh token still carries the
    // original auth_time. Holding it (e.g. stolen from a device) must not be
    // enough to enrol an attacker-controlled authenticator.
    t.clock.advance(3600);
    let fresh = refresh(&t, tokens["refresh_token"].as_str().unwrap()).await;
    let r = send(
        &t,
        api(
            Method::POST,
            "/account/v1/mfa/totp/enroll",
            &access(&fresh),
            None,
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    assert_eq!(r.json()["error"], "login_required");

    // A real, recent sign-in may enrol.
    let recent = sign_in(&t, "bob", "openid iams:account").await;
    let r = send(
        &t,
        api(
            Method::POST,
            "/account/v1/mfa/totp/enroll",
            &access(&recent),
            None,
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

#[tokio::test]
async fn redirect_uris_must_be_registered_in_canonical_form() {
    let t = setup().await;
    let admin = access(&sign_in(&t, "admin", "openid iams:admin").await);
    for uri in [
        "https://wiki.acme.example/a/../b",
        "https://WIKI.acme.example/cb",
        "https://wiki.acme.example",
        "https://wiki.acme.example:443/cb",
    ] {
        let r = send(
            &t,
            api(
                Method::POST,
                "/admin/v1/clients",
                &admin,
                Some(json!({"name": "Wiki", "redirect_uris": [uri], "scopes": ["openid"]})),
            ),
        )
        .await;
        assert_eq!(
            r.status,
            StatusCode::BAD_REQUEST,
            "{uri} must be rejected: {}",
            r.body
        );
    }
}

#[tokio::test]
async fn redirect_uris_cannot_smuggle_response_parameters() {
    let t = setup().await;
    let admin = access(&sign_in(&t, "admin", "openid iams:admin").await);
    for uri in [
        "https://wiki.acme.example/cb?code=attacker",
        "https://wiki.acme.example/cb?state=x",
        "https://wiki.acme.example/cb?iss=https%3A%2F%2Fevil.example",
        "https://wiki.acme.example/cb?error=access_denied",
    ] {
        let r = send(
            &t,
            api(
                Method::POST,
                "/admin/v1/clients",
                &admin,
                Some(json!({"name": "Wiki", "redirect_uris": [uri], "scopes": ["openid"]})),
            ),
        )
        .await;
        assert_eq!(
            r.status,
            StatusCode::BAD_REQUEST,
            "{uri} must be rejected: {}",
            r.body
        );
    }
    // Ordinary query parameters remain fine.
    let r = send(
        &t,
        api(
            Method::POST,
            "/admin/v1/clients",
            &admin,
            Some(json!({"name": "Wiki", "redirect_uris": ["https://wiki.acme.example/cb?tenant=acme"], "scopes": ["openid"]})),
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
}
