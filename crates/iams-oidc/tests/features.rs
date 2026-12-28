//! Introspection, access-token revocation and password-hash upgrades.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeSet;

use common::*;
use iams_core::TenantId;
use iams_core::model::{ClientKind, OAuthClient, Tenant};
use iams_core::password::PasswordHasher;
use iams_oidc::authority::Proof;
use iams_oidc::bearer::BearerError;
use iams_oidc::introspect::IntrospectRequest;
use iams_oidc::token::{BasicCredentials, TokenError, TokenRequest};

fn introspect_req(token: &str) -> IntrospectRequest {
    IntrospectRequest {
        token: Some(token.into()),
        ..IntrospectRequest::default()
    }
}

async fn add_resource_server(h: &H, tenant: TenantId, id: &str) -> BasicCredentials {
    let secret = iams_crypto::random::token();
    let client = ask(&h.setup).change_client(
        None,
        OAuthClient {
            client_id: id.into(),
            tenant_id: tenant,
            name: id.into(),
            kind: ClientKind::Confidential {
                secret_hash: h.p.hasher.hash(&secret).unwrap(),
            },
            redirect_uris: vec!["https://rs.example/cb".into()],
            allowed_scopes: BTreeSet::new(),
            backchannel_logout_uri: None,
            networks: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            own_sign_in: false,
            created_at: START,
            card: Default::default(),
        },
        Proof::Setup,
    );
    h.p.store.create_client(client.unwrap()).await.unwrap();
    BasicCredentials {
        client_id: id.into(),
        client_secret: secret.into(),
    }
}

#[tokio::test]
async fn introspection_describes_live_access_tokens_to_same_tenant_resource_servers() {
    let h = harness().await;
    let rs = add_resource_server(&h, h.user.tenant_id, "api").await;
    let tokens = sign_in_web(&h, "openid email offline_access").await;
    let v =
        h.p.introspect(introspect_req(&tokens.access_token), Some(rs.clone()), None)
            .await
            .unwrap();
    assert_eq!(v["active"], true);
    assert_eq!(v["username"], "alice");
    assert_eq!(v["client_id"], "web");
    assert_eq!(v["scope"], "openid email offline_access");
    assert_eq!(v["sub"], h.user.id.to_string());

    // Garbage, ID tokens and refresh tokens of other clients are inactive.
    for t in [
        "garbage",
        tokens.id_token.as_deref().unwrap(),
        tokens.refresh_token.as_deref().unwrap(),
    ] {
        let v =
            h.p.introspect(introspect_req(t), Some(rs.clone()), None)
                .await
                .unwrap();
        assert_eq!(v, serde_json::json!({"active": false}), "{t}");
    }
    // The refresh token is described to the client that owns it.
    let v =
        h.p.introspect(
            introspect_req(tokens.refresh_token.as_deref().unwrap()),
            web_creds(&h),
            None,
        )
        .await
        .unwrap();
    assert_eq!(v["active"], true);
    assert_eq!(v["token_type"], "refresh_token");
}

#[tokio::test]
async fn introspection_is_tenant_isolated_and_needs_a_confidential_client() {
    let h = harness().await;
    let other = Tenant {
        id: TenantId::generate(),
        slug: "globex".into(),
        name: "Globex".into(),
        created_at: START,
    };
    h.p.store.create_tenant(other.clone()).await.unwrap();
    let foreign_rs = add_resource_server(&h, other.id, "globex-api").await;
    let tokens = sign_in_web(&h, "openid").await;
    let v =
        h.p.introspect(introspect_req(&tokens.access_token), Some(foreign_rs), None)
            .await
            .unwrap();
    assert_eq!(v["active"], false, "another tenant must learn nothing");

    let public =
        h.p.introspect(
            IntrospectRequest {
                token: Some(tokens.access_token.as_str().into()),
                client_id: Some("spa".into()),
                ..IntrospectRequest::default()
            },
            None,
            None,
        )
        .await;
    assert!(matches!(public, Err(TokenError::OAuth(e)) if e.error == "invalid_client"));
}

#[tokio::test]
async fn revoking_sessions_kills_existing_access_tokens() {
    let h = harness().await;
    let rs = add_resource_server(&h, h.user.tenant_id, "api").await;
    let tokens = sign_in_web(&h, "openid").await;
    let bearer = format!("Bearer {}", tokens.access_token);
    assert!(h.p.userinfo(Some(bearer.as_str())).await.unwrap().is_ok());

    h.clock.advance(5);
    let mut user = h.p.store.user(h.user.id).await.unwrap().unwrap();
    user.revoke_access_tokens(h.p.now());
    h.put_user(user).await;

    assert_eq!(
        h.p.userinfo(Some(bearer.as_str()))
            .await
            .unwrap()
            .unwrap_err(),
        BearerError::Revoked
    );
    let v =
        h.p.introspect(introspect_req(&tokens.access_token), Some(rs), None)
            .await
            .unwrap();
    assert_eq!(v["active"], false);
    // A new sign-in works again.
    let fresh = sign_in_web(&h, "openid").await;
    assert!(
        h.p.userinfo(Some(format!("Bearer {}", fresh.access_token).as_str()))
            .await
            .unwrap()
            .is_ok()
    );
}

#[tokio::test]
async fn introspection_reports_consumed_refresh_tokens_inactive() {
    let h = harness().await;
    let tokens = sign_in_web(&h, "openid offline_access").await;
    let rt = tokens.refresh_token.unwrap();
    h.p.token(
        TokenRequest {
            grant_type: Some("refresh_token".into()),
            refresh_token: Some(rt.as_str().into()),
            ..TokenRequest::default()
        },
        web_creds(&h),
        None,
    )
    .await
    .unwrap();
    let v =
        h.p.introspect(introspect_req(&rt), web_creds(&h), None)
            .await
            .unwrap();
    assert_eq!(v["active"], false);
}

#[tokio::test]
async fn outdated_password_hashes_are_upgraded_at_sign_in() {
    let h = harness().await;
    let old = PasswordHasher::new(128, 2, 1).unwrap();
    let mut user = h.p.store.user(h.user.id).await.unwrap().unwrap();
    user.password_hash = Some(old.hash(PASSWORD).unwrap());
    h.put_user(user).await;

    sign_in_web(&h, "openid").await;
    let stored =
        h.p.store
            .user(h.user.id)
            .await
            .unwrap()
            .unwrap()
            .password_hash
            .unwrap();
    assert!(
        !h.p.hasher.needs_rehash(&stored),
        "hash should now use current parameters"
    );
    assert!(stored.starts_with("$iams$"), "and be sealed: {stored}");
    // And the user can still sign in with the same password.
    sign_in_web(&h, "openid").await;
}
