//! Breached-password screening over HTTP.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;

use axum::http::{Method, StatusCode};
use common::*;
use iams_core::breached::{BreachedPasswords, Near, PasswordScreen, import};
use serde_json::json;

const LEAKED: &str = "sunshine and lollipops";

/// A server screening against a list containing `LEAKED` and `extra`.
async fn setup_screening(extra: &str) -> (T, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("breached.txt");
    let list = format!("{LEAKED}\n{extra}\n");
    let file = std::fs::File::create(&path).unwrap();
    import(list.as_bytes(), list.len() as u64, file).unwrap();
    let t = setup_with(|mut s| {
        s.provider.breached = Some(Arc::new(BreachedPasswords::open(&path).unwrap()));
        s
    })
    .await;
    (t, dir)
}

async fn change(t: &T, token: &str, new: &str) -> Resp {
    let body = json!({"current_password": PASSWORD, "new_password": new});
    send(
        t,
        api(Method::POST, "/account/v1/password", token, Some(body)),
    )
    .await
}

fn events(t: &T, action: &str) -> Vec<String> {
    t.audit
        .records()
        .iter()
        .filter(|r| r.action == action)
        .map(|r| format!("{:?}", r.outcome))
        .collect()
}

#[tokio::test]
async fn leaked_passwords_cannot_be_chosen() {
    let (t, _dir) = setup_screening("").await;
    let token = access(&sign_in(&t, "bob", "openid iams:account").await);
    let r = change(&t, &token, LEAKED).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("data breach"), "{}", r.body);
    // The current password was right, so this is no failed attempt.
    let bob = t.store.user_by_username(t.tenant, "bob").await.unwrap();
    let bob = bob.unwrap();
    assert_eq!(
        (bob.attempts.failed_logins, bob.attempts.pending_attempts),
        (0, 0)
    );

    let admin = access(&sign_in(&t, "admin", "openid iams:admin:users").await);
    let create = |pw: &str| {
        let body = json!({"username": "carol", "password": pw});
        api(Method::POST, "/admin/v1/users", &admin, Some(body))
    };
    let r = send(&t, create(LEAKED)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    let r = send(&t, create("a phrase nobody has leaked")).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);

    let r = change(&t, &token, "another one nobody has leaked").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(events(&t, "auth.breached_password").is_empty());
}

#[tokio::test]
async fn a_password_leaked_later_is_flagged_at_sign_in() {
    let (t, _dir) = setup_screening(PASSWORD).await;
    sign_in(&t, "bob", "openid").await;
    assert_eq!(events(&t, "auth.breached_password"), ["Success"]);
    // Only once the password is known to be right: otherwise the audit log
    // would fill up with whatever attackers try.
    let f = start_flow(&t, "openid").await;
    let r = submit_password(&t, &f, "bob", LEAKED).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(events(&t, "auth.breached_password").len(), 1);
}

#[tokio::test]
async fn an_unreadable_list_blocks_changes_but_not_sign_in() {
    let (t, dir) = setup_screening("").await;
    drop(dir);
    let token = access(&sign_in(&t, "bob", "openid iams:account").await);
    assert_eq!(events(&t, "auth.breached_password"), ["Failure"]);
    let r = change(&t, &token, "a phrase nobody has leaked").await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!r.body.contains("breached.txt"), "no paths: {}", r.body);
}

/// An online list that is down.
#[derive(Debug)]
struct Down;

impl PasswordScreen for Down {
    fn near(&self, _: u32) -> std::io::Result<Option<Near>> {
        Ok(None)
    }
}

#[tokio::test]
async fn an_outage_of_the_online_list_stops_nobody() {
    let t = setup_with(|mut s| {
        s.provider.breached = Some(Arc::new(Down));
        s
    })
    .await;
    let token = access(&sign_in(&t, "bob", "openid iams:account").await);
    let r = change(&t, &token, "a phrase nobody has leaked").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // The built-in rules still apply.
    let r = change(&t, &token, "password1234").await;
    assert_ne!(r.status, StatusCode::OK);
    assert!(events(&t, "auth.breached_password").is_empty());
}
