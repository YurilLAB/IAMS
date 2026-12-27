//! Accounts that nobody uses, as administrators see them.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::*;
use iams_audit::Record;
use iams_core::Clock;
use iams_core::model::{User, UserStatus};
use iams_crypto::Algorithm;
use iams_crypto::dpop::testing::App;
use iams_oidc::alert::{Alert, AlertKind, AlertSink};
use parking_lot::Mutex;
use serde_json::{Value, json};

#[derive(Debug, Default)]
struct Inbox(Mutex<Vec<Alert>>);

impl AlertSink for Inbox {
    fn deliver(&self, alert: Alert) {
        self.0.lock().push(alert);
    }
}

impl Inbox {
    /// What administrators have been told about their own account.
    fn reports(&self) -> Vec<String> {
        let all = std::mem::take(&mut *self.0.lock()).into_iter();
        all.filter_map(|a| match a.kind {
            AlertKind::AdminAction { what } => Some(format!("{}: {what}", a.username)),
            _ => None,
        })
        .collect()
    }
}

async fn site(approval: bool) -> (T, Arc<Inbox>) {
    let inbox = Arc::new(Inbox::default());
    let sink = inbox.clone();
    let t = setup_with(|mut s| {
        s.provider.config.admin_requires_approval = approval;
        s.provider.alerts = Some(sink);
        s
    })
    .await;
    (t, inbox)
}

async fn user(t: &T, name: &str) -> User {
    let found = t.store.user_by_username(t.tenant, name).await;
    found.unwrap().unwrap()
}

async fn token(t: &T, user: &str) -> String {
    access(&sign_in(t, user, "openid iams:admin:users").await)
}

async fn call(t: &T, method: Method, path: &str, token: &str, body: Option<Value>) -> Resp {
    send(t, api(method, &format!("/admin/v1{path}"), token, body)).await
}

fn recorded(t: &T, action: &str) -> Vec<Record> {
    let all = t.audit.records().into_iter();
    all.filter(|r| r.action == action).collect()
}

async fn switch_off(t: &T, name: &str) -> String {
    let mut user = user(t, name).await;
    user.status = UserStatus::Unused;
    let id = user.id.to_string();
    t.put_user(user).await;
    id
}

#[tokio::test]
async fn administrators_see_who_uses_their_account() {
    let (t, _) = site(false).await;
    let bob = switch_off(&t, "bob").await;
    let admin = token(&t, "admin").await;
    let users = call(&t, Method::GET, "/users", &admin, None).await.json();
    let seen = |name: &str| {
        let all = users.as_array().unwrap();
        let one = all.iter().find(|u| u["username"] == name).unwrap();
        let of = |what: &str| one[what].clone();
        (of("status"), of("last_used_at"), of("for_emergencies"))
    };
    assert_eq!(seen("admin"), (json!("active"), json!(START), json!(false)));
    assert_eq!(seen("bob"), (json!("unused"), Value::Null, json!(false)));

    // Bob comes back from a long journey.
    let path = format!("/users/{bob}/enable");
    let r = call(&t, Method::POST, &path, &admin, None).await;
    assert_eq!(
        (r.status, &r.json()["status"]),
        (StatusCode::OK, &json!("active"))
    );
    assert_eq!(user(&t, "bob").await.enabled_at, START);
    sign_in(&t, "bob", "openid").await;
    let path = format!("/users/{bob}");
    let r = call(&t, Method::GET, &path, &admin, None).await;
    assert_eq!(r.json()["last_used_at"], START);

    // Somebody else has left. Nobody can enable it by mistake any more.
    let helen = switch_off(&t, "helen").await;
    let path = format!("/users/{helen}/disable");
    let r = call(&t, Method::POST, &path, &admin, None).await;
    assert_eq!(r.json()["status"], "disabled");
}

/// An intruder with one administrator's sign-in can't revive the account of
/// somebody who has left.
#[tokio::test]
async fn enabling_one_takes_two_administrators_if_they_want_it_so() {
    let (t, _) = site(true).await;
    let bob = switch_off(&t, "bob").await;
    let (helen, admin) = (token(&t, "helen").await, token(&t, "admin").await);
    let path = format!("/users/{bob}/enable");
    let r = call(&t, Method::POST, &path, &helen, None).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.body);
    assert_eq!(user(&t, "bob").await.status, UserStatus::Unused);
    let id = r.json()["request"]["id"].as_str().unwrap().to_string();
    let path = format!("/approvals/{id}/approve");
    let r = call(&t, Method::POST, &path, &admin, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(user(&t, "bob").await.is_active());
    assert!(recorded(&t, "system.keeper_alarm").is_empty());
}

#[tokio::test]
async fn an_account_can_be_kept_for_emergencies() {
    let (t, inbox) = site(true).await;
    let helen = token(&t, "helen").await;
    let path = format!("/users/{}/for-emergencies", user_id(&t, "bob").await);
    let put = async |path: &str, body: Value| {
        let r = call(&t, Method::PUT, path, &helen, Some(body)).await;
        (r.status, r.json())
    };
    inbox.reports();
    for (keep, reported) in [
        (
            true,
            "helen: marked as kept for emergencies, so that it stays on when nobody uses it, the account bob",
        ),
        (
            false,
            "helen: stopped keeping for emergencies the account bob",
        ),
    ] {
        for expected in [vec![reported.to_string()], vec![]] {
            let (status, body) = put(&path, json!({"for_emergencies": keep})).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["for_emergencies"], keep);
            assert_eq!(inbox.reports(), expected, "once");
        }
        assert_eq!(user(&t, "bob").await.for_emergencies, keep);
    }
    assert_eq!(recorded(&t, "admin.user_for_emergencies").len(), 2);

    for wrong in [json!({}), json!({"for_emergencies": "yes"}), json!([])] {
        assert_eq!(put(&path, wrong).await.0, StatusCode::BAD_REQUEST);
    }
    // The help desk can't reach up.
    let above = format!("/users/{}/for-emergencies", user_id(&t, "admin").await);
    let (status, _) = put(&above, json!({"for_emergencies": true})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Bob has no say in it at all.
    let bob = token(&t, "bob").await;
    let body = Some(json!({"for_emergencies": true}));
    let r = call(&t, Method::PUT, &path, &bob, body).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(recorded(&t, "system.keeper_alarm").is_empty());

    // A new one, and one that only looks like it.
    for decoy in [false, true] {
        let body = json!({
            "username": format!("break-glass-{decoy}"), "password": "a long one for the safe",
            "for_emergencies": true, "decoy": decoy,
        });
        let r = call(&t, Method::POST, "/users", &helen, Some(body)).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
        assert_eq!(r.json()["for_emergencies"], true);
    }
}

/// An application with a key signs the address, which says what it is about.
#[tokio::test]
async fn that_can_be_signed() {
    let (t, _) = site(false).await;
    let app = App::new(Algorithm::ES256);
    let signed = |method: Method, path: &str, token: Option<&str>, mut request: Request<Body>| {
        let url = format!("{ISSUER}{path}");
        let proof = app.proof(method.as_str(), &url, token, t.clock.now());
        let headers = request.headers_mut();
        headers.insert("dpop", proof.parse().unwrap());
        if let Some(token) = token {
            let value = format!("DPoP {token}").parse().unwrap();
            headers.insert(header::AUTHORIZATION, value);
        }
        request
    };
    let f = start_flow(&t, "openid iams:admin:users").await;
    let r = submit_password(&t, &f, "admin", PASSWORD).await;
    let request = exchange_request(&t, &f, r.header(header::LOCATION));
    let r = send(&t, signed(Method::POST, "/token", None, request)).await;
    let admin = access(&r.json());
    let path = format!(
        "/admin/v1/users/{}/for-emergencies",
        user_id(&t, "bob").await
    );
    let request = api(
        Method::PUT,
        &path,
        &admin,
        Some(json!({"for_emergencies": true})),
    );
    let r = send(&t, signed(Method::PUT, &path, Some(&admin), request)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(recorded(&t, "system.keeper_alarm").is_empty());
}
