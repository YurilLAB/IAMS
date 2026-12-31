//! Changes that take two administrators: somebody who can imitate a voice, or
//! has the account of one of them, doesn't get far.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::*;
use iams_audit::Record;
use iams_core::model::{ChangeRequest, Opening, Tenant, TotpEnrollment, User};
use iams_core::{Clock, TenantId, UserId};
use iams_crypto::Algorithm;
use iams_crypto::dpop::testing::App;
use iams_crypto::operator::OperatorSecret;
use iams_oidc::alert::{Alert, AlertKind, AlertSink};
use iams_oidc::authority::appointed::{Appointers, Appointing, Appointment, Matter};
use iams_oidc::authority::{Proof, Refusal};
use iams_server::operators;
use iams_server::when::describe;
use jiff::tz::TimeZone;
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
    /// Who has got what since the last time, without mail about sign-ins.
    fn take(&self) -> Vec<(String, AlertKind)> {
        let all = std::mem::take(&mut *self.0.lock()).into_iter();
        all.filter(|a| a.kind != AlertKind::NewSignIn)
            .map(|a| (a.username, a.kind))
            .collect()
    }
}

/// Bob has an authenticator app. `helen` is from the help desk, `admin` may do
/// everything.
async fn site() -> (T, Arc<Inbox>) {
    let inbox = Arc::new(Inbox::default());
    let sink = inbox.clone();
    let t = setup_with(|mut s| {
        s.provider.config.admin_requires_approval = true;
        s.provider.alerts = Some(sink);
        s
    })
    .await;
    let mut bob = user(&t, "bob").await;
    bob.mfa.totp = Some(TotpEnrollment {
        sealed_secret: "seed".into(),
        last_used_step: None,
        enrolled_at: START,
        counts_from: 0,
    });
    t.put_user(bob).await;
    (t, inbox)
}

async fn user(t: &T, name: &str) -> User {
    let found = t.store.user_by_username(t.tenant, name).await;
    found.unwrap().unwrap()
}

async fn token(t: &T, user: &str, area: &str) -> String {
    access(&sign_in(t, user, &format!("openid iams:admin:{area}")).await)
}

async fn call(t: &T, method: Method, path: &str, token: &str, body: Option<Value>) -> Resp {
    send(t, api(method, &format!("/admin/v1{path}"), token, body)).await
}

async fn list(t: &T, token: &str) -> Vec<Value> {
    let r = call(t, Method::GET, "/approvals", token, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    r.json().as_array().unwrap().clone()
}

async fn decide(t: &T, id: &str, what: &str, token: &str) -> Resp {
    let path = format!("/approvals/{id}/{what}");
    call(t, Method::POST, &path, token, None).await
}

/// Ask for a change. Returns the ID of the request.
async fn ask(t: &T, method: Method, path: &str, token: &str, body: Option<Value>) -> String {
    let r = call(t, method, path, token, body).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{path}: {}", r.body);
    assert_eq!(r.json()["approval_required"], true);
    r.json()["request"]["id"].as_str().unwrap().to_string()
}

async fn ask_for_reset(t: &T, name: &str, token: &str) -> String {
    let path = format!("/users/{}/mfa/reset", user_id(t, name).await);
    ask(t, Method::POST, &path, token, None).await
}

fn recorded(t: &T, action: &str) -> Vec<Record> {
    let all = t.audit.records().into_iter();
    all.filter(|r| r.action == action).collect()
}

fn did(what: &str) -> AlertKind {
    AlertKind::AdminAction { what: what.into() }
}

#[tokio::test]
async fn a_reset_takes_somebody_who_asks_and_somebody_who_approves() {
    let (t, inbox) = site().await;
    let (helen, admin) = (
        token(&t, "helen", "recovery").await,
        token(&t, "admin", "recovery").await,
    );
    inbox.take();
    let id = ask_for_reset(&t, "bob", &helen).await;
    let bob = user(&t, "bob").await;
    assert!(bob.mfa.totp.is_some(), "nothing has happened yet");
    assert!(recorded(&t, "admin.mfa_reset").is_empty());
    let what = "reset two-step verification for bob";
    let day = START + 24 * 3600;
    assert_eq!(
        inbox.take(),
        [
            ("bob".into(), AlertKind::MfaResetAsked),
            ("helen".into(), did(&format!("asked to {what}"))),
            (
                "admin".into(),
                AlertKind::ApprovalWanted {
                    what: what.into(),
                    by: "helen".into(),
                    until: day
                }
            ),
        ]
    );

    // Both see it, and only one can approve it.
    for (tok, yours) in [(&helen, true), (&admin, false)] {
        let all = list(&t, tok).await;
        assert_eq!(all.len(), 1);
        let r = &all[0];
        assert_eq!(r["id"], id);
        assert_eq!(
            (&r["type"], &r["description"]),
            (&json!("mfa_reset"), &json!(what))
        );
        assert_eq!(
            (&r["username"], &r["asked_by"]),
            (&json!("bob"), &json!("helen"))
        );
        assert_eq!(
            (&r["yours"], &r["expires_at"]),
            (&json!(yours), &json!(day))
        );
        assert!(r.get("sealed").is_none());
    }
    let r = decide(&t, &id, "approve", &helen).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.json()["error"], "another_administrator_required");
    let r = decide(&t, &id, "approve", &admin).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["mfa_enabled"], false);
    assert!(user(&t, "bob").await.mfa.is_empty());
    assert_eq!(
        inbox.take(),
        [
            ("bob".into(), AlertKind::MfaReset),
            (
                "helen".into(),
                did(&format!("asked to {what}, which admin has approved"))
            ),
            (
                "admin".into(),
                did(&format!("{what}, which helen had asked for"))
            ),
        ]
    );
    let done = recorded(&t, "admin.mfa_reset");
    assert_eq!(done.len(), 1);
    assert_eq!(done[0].actor, user_id(&t, "admin").await);
    assert_eq!(done[0].details["asked_by"], user_id(&t, "helen").await);

    // Once.
    assert!(list(&t, &admin).await.is_empty());
    let r = decide(&t, &id, "approve", &admin).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(recorded(&t, "system.keeper_alarm").len(), 0);
}

#[tokio::test]
async fn every_door_takes_two() {
    let (t, inbox) = site().await;
    let mut tokens = Vec::new();
    for area in ["users", "roles", "recovery"] {
        tokens.push((
            token(&t, "helen", area).await,
            token(&t, "admin", area).await,
        ));
    }
    let [users, roles, recovery] = &tokens[..] else {
        unreachable!()
    };
    let path = format!("/users/{}", user_id(&t, "bob").await);
    let r = call(&t, Method::POST, &format!("{path}/disable"), &users.0, None).await;
    assert_eq!(r.status, StatusCode::OK, "closing one doesn't");
    inbox.take();

    let mail = Some(json!({"email": "bob@evil.example"}));
    let role = Some(json!({"role": "helpdesk"}));
    let before = user(&t, "bob").await;
    let enable = ask(&t, Method::POST, &format!("{path}/enable"), &users.0, None).await;
    let email = ask(&t, Method::PUT, &format!("{path}/email"), &users.0, mail).await;
    let role = ask(&t, Method::POST, &format!("{path}/roles"), &roles.0, role).await;
    assert_eq!(user(&t, "bob").await, before);
    let told = inbox.take();
    let to = "bob@evil.example".to_string();
    assert!(told.contains(&("bob".into(), AlertKind::EmailChangeAsked { to })));

    // Each belongs to one area.
    let ids = |all: Vec<Value>| -> Vec<Value> { all.iter().map(|r| r["id"].clone()).collect() };
    let in_users = ids(list(&t, &users.1).await);
    assert_eq!(in_users.len(), 2);
    assert!(in_users.contains(&json!(enable)) && in_users.contains(&json!(email)));
    assert_eq!(ids(list(&t, &roles.1).await), [role.as_str()]);
    assert!(list(&t, &recovery.1).await.is_empty());
    for what in ["approve", "refuse"] {
        for (id, wrong) in [
            (&enable, &roles.1),
            (&email, &recovery.1),
            (&role, &users.1),
        ] {
            let r = decide(&t, id, what, wrong).await;
            assert_eq!(r.status, StatusCode::FORBIDDEN);
            assert_eq!(r.json()["error"], "insufficient_scope");
        }
    }

    // One change, and what was asked for before it is about another account.
    let r = decide(&t, &role, "approve", &roles.1).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(user(&t, "bob").await.roles.len(), 1);
    let r = decide(&t, &email, "approve", &users.1).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.json()["error"], "outdated");
    assert!(list(&t, &users.1).await.is_empty());

    for (what, method, body) in [
        ("enable", Method::POST, None),
        (
            "email",
            Method::PUT,
            Some(json!({"email": "robert@acme.example"})),
        ),
    ] {
        let id = ask(&t, method, &format!("{path}/{what}"), &users.1, body).await;
        // Either of them can be the first one.
        let r = decide(&t, &id, "approve", &users.0).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    }
    let bob = user(&t, "bob").await;
    assert!(bob.is_active());
    assert_eq!(bob.email.as_deref(), Some("robert@acme.example"));

    // What makes no difference needs no approval, and taking a role away
    // doesn't either.
    let r = call(&t, Method::POST, &format!("{path}/enable"), &users.0, None).await;
    assert_eq!(r.status, StatusCode::OK);
    let path = format!("{path}/roles/helpdesk");
    let r = call(&t, Method::DELETE, &path, &roles.0, None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(recorded(&t, "system.keeper_alarm").len(), 0);
}

#[tokio::test]
async fn the_owner_can_stop_it_with_one_button() {
    let (t, inbox) = site().await;
    let helen = token(&t, "helen", "recovery").await;
    let admin = token(&t, "admin", "recovery").await;
    let id = ask_for_reset(&t, "bob", &helen).await;
    let link = {
        let all = inbox.0.lock();
        let asked = all.iter().find(|a| a.kind == AlertKind::MfaResetAsked);
        asked.unwrap().link.split_once("?t=").unwrap().1.to_string()
    };
    t.clock.advance(5);
    // Mail scanners look at it, too.
    let page = Request::get(format!("/security/alert?t={link}"));
    let r = send(&t, page.body(Body::empty()).unwrap()).await;
    assert!(r.body.contains("Did you ask for this?"), "{}", r.body);
    assert_eq!(list(&t, &admin).await.len(), 1);
    let stop = post_form("/security/alert/sign-out", form(&[("t", &link)]), &[]);
    let r = send(&t, stop).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("won't happen"), "{}", r.body);

    let r = decide(&t, &id, "approve", &admin).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
    assert!(user(&t, "bob").await.mfa.totp.is_some());
    assert!(list(&t, &admin).await.is_empty());
}

#[tokio::test]
async fn a_request_can_be_refused_or_withdrawn() {
    let (t, _) = site().await;
    let helen = token(&t, "helen", "recovery").await;
    let admin = token(&t, "admin", "recovery").await;
    for (who, action) in [
        (&admin, "admin.approval_refused"),
        (&helen, "admin.approval_withdrawn"),
    ] {
        let id = ask_for_reset(&t, "bob", &helen).await;
        let r = decide(&t, &id, "refuse", who).await;
        assert_eq!(r.status, StatusCode::NO_CONTENT);
        assert_eq!(recorded(&t, action).len(), 1);
        for what in ["approve", "refuse"] {
            let r = decide(&t, &id, what, &admin).await;
            assert_eq!(r.status, StatusCode::NOT_FOUND);
        }
    }
    assert!(user(&t, "bob").await.mfa.totp.is_some());

    // Nobody decides in time.
    ask_for_reset(&t, "bob", &helen).await;
    t.clock.advance(24 * 3600);
    let admin = token(&t, "admin", "recovery").await;
    assert!(list(&t, &admin).await.is_empty());
    assert!(
        t.store
            .list_change_requests(t.tenant)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn approving_takes_as_much_as_doing_it() {
    let (t, inbox) = site().await;
    let admin = token(&t, "admin", "roles").await;
    let path = format!("/users/{}/roles", user_id(&t, "bob").await);
    let body = Some(json!({"role": "iam-admin"}));
    let r = call(&t, Method::POST, &path, &admin, body).await;
    assert_eq!(r.status, StatusCode::ACCEPTED);
    // Nobody but the administrator could do that, and so nobody is asked.
    assert_eq!(r.json()["approvers"], 0);
    let wanted = |(_, k): &(String, AlertKind)| matches!(k, AlertKind::ApprovalWanted { .. });
    assert!(!inbox.take().iter().any(wanted));
    let id = r.json()["request"]["id"].as_str().unwrap().to_string();
    let helen = token(&t, "helen", "roles").await;
    let r = decide(&t, &id, "approve", &helen).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(recorded(&t, "authz.escalation_blocked").len(), 1);

    // Nor does the help desk decide about its superiors.
    let mut second = user(&t, "bob").await;
    second.roles = user(&t, "admin").await.roles;
    t.put_user(second).await;
    let mut superior = user(&t, "admin").await;
    superior.mfa.recovery_hashes = vec!["code".into()];
    t.put_user(superior).await;
    let bob = {
        // Without the app, which nobody has the seed of.
        let mut bob = user(&t, "bob").await;
        bob.mfa = Default::default();
        t.put_user(bob).await;
        token(&t, "bob", "recovery").await
    };
    let id = ask_for_reset(&t, "admin", &bob).await;
    let recovery = token(&t, "helen", "recovery").await;
    let r = decide(&t, &id, "approve", &recovery).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(recorded(&t, "authz.target_out_of_reach").len(), 1);

    for nobody in ["", "nonsense", &recovery[..recovery.len() - 2]] {
        for (method, path) in [
            (Method::GET, "/approvals".to_string()),
            (Method::POST, format!("/approvals/{id}/approve")),
            (Method::POST, format!("/approvals/{id}/refuse")),
        ] {
            let r = call(&t, method, &path, nobody, None).await;
            assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{path}");
        }
    }

    // An earlier sign-in can look, and has to be renewed to approve.
    let scope = "openid offline_access iams:admin:recovery";
    let tokens = sign_in(&t, "admin", scope).await;
    let tokens = access(&keep_using(&t, tokens, 1200).await);
    let id = {
        let bob = token(&t, "bob", "recovery").await;
        ask_for_reset(&t, "admin", &bob).await
    };
    assert_eq!(list(&t, &tokens).await.len(), 2);
    let r = decide(&t, &id, "approve", &tokens).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.json()["error"], "login_required");
    // Not even now: nobody resets their own second factor, or has it reset with
    // their own approval.
    let own = token(&t, "admin", "recovery").await;
    let r = decide(&t, &id, "approve", &own).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
}

/// Nobody has a reason to ask for anything about an account that is a decoy.
#[tokio::test]
async fn asking_about_a_decoy_raises_the_alarm() {
    let (t, _) = site().await;
    let users = token(&t, "helen", "users").await;
    let body = json!({"username": "backup-admin", "email": "b@acme.example", "decoy": true});
    let r = call(&t, Method::POST, "/users", &users, Some(body)).await;
    let id = r.json()["id"].as_str().unwrap().to_string();
    let body = Some(json!({"email": "mallory@evil.example"}));
    let path = format!("/users/{id}/email");
    ask(&t, Method::PUT, &path, &users, body).await;
    let used = recorded(&t, "decoy.used");
    assert_eq!(used.len(), 1);
    assert_eq!(used[0].details["changed_by"], user_id(&t, "helen").await);
}

/// An application with a key signs the address, which names the request.
#[tokio::test]
async fn an_approval_can_be_signed() {
    let (t, _) = site().await;
    let app = App::new(Algorithm::ES256);
    let signed = |method: Method, path: &str, token: Option<&str>, mut request: Request<Body>| {
        let url = format!("{ISSUER}{path}");
        let proof = app.proof(method.as_str(), &url, token, t.clock.now());
        let headers = request.headers_mut();
        headers.insert("dpop", proof.parse().unwrap());
        if let Some(token) = token {
            headers.insert(
                header::AUTHORIZATION,
                format!("DPoP {token}").parse().unwrap(),
            );
        }
        request
    };
    let helen = token(&t, "helen", "recovery").await;
    let id = ask_for_reset(&t, "bob", &helen).await;
    let f = start_flow(&t, "openid iams:admin:recovery").await;
    let r = submit_password(&t, &f, "admin", PASSWORD).await;
    let request = exchange_request(&t, &f, r.header(header::LOCATION));
    let r = send(&t, signed(Method::POST, "/token", None, request)).await;
    let admin = access(&r.json());
    let send_signed = async |method: Method, path: &str| {
        let request = api(method.clone(), path, &admin, None);
        send(&t, signed(method, path, Some(&admin), request)).await
    };
    let r = send_signed(Method::GET, "/admin/v1/approvals").await;
    assert_eq!(r.json().as_array().unwrap().len(), 1, "{}", r.body);
    let path = format!("/admin/v1/approvals/{id}/approve");
    // Without a proof for exactly this.
    let r = send(&t, api(Method::POST, &path, &admin, None)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = send_signed(Method::POST, &path).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(recorded(&t, "system.keeper_alarm").len(), 0);
}

#[tokio::test]
async fn a_request_stays_in_its_organisation() {
    let (t, _) = site().await;
    let other = Tenant {
        id: TenantId::generate(),
        slug: "other".into(),
        name: "Other".into(),
        created_at: START,
    };
    t.store.create_tenant(other.clone()).await.unwrap();
    let theirs = ChangeRequest {
        id: "theirs".into(),
        tenant_id: other.id,
        user_id: UserId::generate(),
        change: Opening::MfaReset,
        asked_by: UserId::generate(),
        asked_at: START,
        expires_at: START + 1000,
        serials: (1, 1),
        sealed: "v1.x".into(),
        for_operators: None,
    };
    t.store.create_change_request(theirs).await.unwrap();
    let admin = token(&t, "admin", "recovery").await;
    assert!(list(&t, &admin).await.is_empty());
    for what in ["approve", "refuse"] {
        let r = decide(&t, "theirs", what, &admin).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
    }
    assert!(t.store.change_request("theirs").await.unwrap().is_some());
}

/// Somebody who can write to the database makes it look harmless.
#[tokio::test]
async fn a_request_that_was_changed_in_the_store_does_nothing() {
    let (t, _) = site().await;
    let (helen, admin) = (
        token(&t, "helen", "roles").await,
        token(&t, "admin", "roles").await,
    );
    let mallory = {
        let path = "/users";
        let users = token(&t, "helen", "users").await;
        let body = Some(json!({"username": "mallory"}));
        let r = call(&t, Method::POST, path, &users, body).await;
        r.json()["id"].as_str().unwrap().to_string()
    };
    let body = Some(json!({"role": "helpdesk"}));
    let path = format!("/users/{}/roles", user_id(&t, "bob").await);
    let id = ask(&t, Method::POST, &path, &helen, body).await;
    let mut request = t.store.change_request(&id).await.unwrap().unwrap();
    t.store.delete_change_request(&id).await.unwrap();
    let account = t
        .store
        .user(mallory.parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    request.user_id = account.id;
    request.serials.0 = account.card.serial;
    t.store.create_change_request(request).await.unwrap();
    let r = decide(&t, &id, "approve", &admin).await;
    assert!(!r.status.is_success(), "{}", r.body);
    assert!(user(&t, "mallory").await.roles.is_empty());
    assert!(user(&t, "bob").await.roles.is_empty());
    assert_eq!(recorded(&t, "system.keeper_alarm").len(), 1);
}

/// The server has tried something that it never does by itself. What administrators
/// hear after that, and that no request is lost.
#[tokio::test]
async fn an_alarm_holds_it_up_and_loses_nothing() {
    let t = setup_with(|mut s| {
        s.provider.config.admin_requires_approval = true;
        s.provider.config.alarm_hold = 4 * 3600;
        s
    })
    .await;
    let helen = token(&t, "helen", "users").await;
    let admin = token(&t, "admin", "users").await;
    let body = json!({ "email": "bob@mail.example" });
    let path = format!("/users/{}/email", user_id(&t, "bob").await);
    let id = ask(&t, Method::PUT, &path, &helen, Some(body)).await;
    let eve = User::new(t.tenant, "eve".into(), START);
    let authority = &t.state.provider.authority;
    let made = authority.change_user(None, Box::new(eve), Proof::Nothing);
    assert!(matches!(made, Err(Refusal::Forbidden(_))), "{made:?}");

    let until = describe(START + 4 * 3600, &TimeZone::UTC);
    let on_hold = |r: Resp| {
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
        assert_eq!(r.json()["error"], "on_hold");
        let message = r.json()["message"].as_str().unwrap().to_string();
        assert!(message.contains(&until), "{message}");
    };
    on_hold(decide(&t, &id, "approve", &admin).await);
    let new = json!({ "username": "carol", "email": "carol@acme.example" });
    on_hold(call(&t, Method::POST, "/users", &admin, Some(new.clone())).await);
    assert_eq!(recorded(&t, "authz.on_hold").len(), 2);
    assert_eq!(recorded(&t, "system.keeper_alarm").len(), 1);

    // Asking and disabling are possible all the time.
    let disable = format!("/users/{}/disable", user_id(&t, "helen").await);
    let r = call(&t, Method::POST, &disable, &admin, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let enable = format!("/users/{}/enable", user_id(&t, "helen").await);
    let r = call(&t, Method::POST, &enable, &admin, None).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.body);

    t.clock.advance(4 * 3600);
    let admin = token(&t, "admin", "users").await;
    let r = call(&t, Method::POST, "/users", &admin, Some(new)).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
}

#[tokio::test]
async fn two_who_approve_at_once_change_it_once() {
    let (t, _) = site().await;
    let helen = token(&t, "helen", "recovery").await;
    let admin = token(&t, "admin", "recovery").await;
    let again = token(&t, "admin", "recovery").await;
    let id = ask_for_reset(&t, "bob", &helen).await;
    let (a, b) = tokio::join!(
        decide(&t, &id, "approve", &admin),
        decide(&t, &id, "approve", &again)
    );
    let ok = [&a, &b]
        .iter()
        .filter(|r| r.status == StatusCode::OK)
        .count();
    assert_eq!(ok, 1, "{} {}", a.body, b.body);
    assert_eq!(recorded(&t, "admin.mfa_reset").len(), 1);
}

#[tokio::test]
async fn an_approved_role_ends_when_it_was_asked_to() {
    let (t, inbox) = site().await;
    let helen = token(&t, "helen", "roles").await;
    let path = format!("/users/{}/roles", user_id(&t, "bob").await);
    let role = |hours: u32| Some(json!({ "role": "helpdesk", "hours": hours }));
    let short = ask(&t, Method::POST, &path, &helen, role(1)).await;
    let id = ask(&t, Method::POST, &path, &helen, role(8)).await;
    let what = "give bob the role helpdesk for up to 8 hours";
    let told = inbox.take();
    assert!(told.contains(&("helen".into(), did(&format!("asked to {what}")))));
    t.clock.advance(3600);
    let admin = token(&t, "admin", "roles").await;
    let all = list(&t, &admin).await;
    let of = |id: &str| all.iter().find(|r| r["id"] == *id).unwrap();
    assert_eq!(of(&id)["until"], START + 8 * 3600);
    assert_eq!(
        of(&id)["description"],
        "give bob the role helpdesk for up to 7 hours"
    );
    // This one would have ended by now.
    let r = decide(&t, &short, "approve", &admin).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
    let r = decide(&t, &id, "approve", &admin).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let role = r.json()["roles"][0].as_str().unwrap().to_string();
    assert_eq!(r.json()["role_ends"][role], START + 8 * 3600);
    let done = recorded(&t, "admin.role_assigned");
    assert_eq!(done[0].details["until"], (START + 8 * 3600).to_string());
    assert_eq!(recorded(&t, "system.keeper_alarm").len(), 0);
}

/// Five people with keys on computers of their own. It takes three of them to make an
/// administrator, and to get into the account of one.
struct Operators(Vec<OperatorSecret>);

impl Operators {
    fn new() -> Self {
        Self((0..5).map(|_| OperatorSecret::generate()).collect())
    }

    fn appointers(&self) -> Appointers {
        Appointers::new(
            self.0.iter().map(OperatorSecret::public).collect(),
            3,
            ISSUER,
        )
    }

    /// What these send back.
    fn approve(&self, who: &[usize], request: &str) -> Vec<String> {
        let each = who.iter().map(|i| &self.0[*i]);
        let each = each.map(|key| operators::approve(request, key, START).unwrap());
        each.collect()
    }

    /// They approve that `name` has the role that they have, for `iams administrators`.
    async fn appoint(&self, t: &T, name: &str) {
        let user = user(t, name).await;
        let roles = t.store.list_roles(t.tenant).await.unwrap();
        let role = roles.iter().find(|r| user.roles.contains(&r.id)).unwrap();
        let matter = Matter::Administrators(vec![Appointment::of(&user, role, "acme")]);
        let text = Appointing::new(ISSUER, START, None, matter).text();
        let each = self.0[..3].iter();
        let signatures: Vec<_> = each.map(|key| key.sign_by_name(text.as_bytes())).collect();
        let by = (&*text, &*signatures);
        let after = t.setup.appoint(&user, role, by, &self.appointers());
        t.store.update_user(after.unwrap()).await.unwrap();
    }
}

/// The same people as in [`site`]. The operators have approved `admin`, and not `helen`.
async fn with_operators() -> (T, Arc<Inbox>, Operators) {
    let (t, inbox) = site().await;
    let five = Operators::new();
    five.appoint(&t, "admin").await;
    let mut config = t.state.provider.config.clone();
    config.appointers = Some(five.appointers());
    config.admin_requires_approval = false;
    // Whoever signs in with the password alone in these tests.
    let mut bob = user(&t, "bob").await;
    bob.mfa.totp = None;
    t.put_user(bob).await;
    let sink = inbox.clone();
    let t = restarted_as(&t, config, |mut s| {
        s.provider.alerts = Some(sink);
        s
    });
    (t, inbox, five)
}

async fn hand_in(t: &T, id: &str, token: &str, approvals: &[String]) -> Resp {
    let path = format!("/approvals/{id}/approve");
    let body = json!({ "approvals": approvals });
    call(t, Method::POST, &path, token, Some(body)).await
}

#[tokio::test]
async fn an_administrator_takes_operators_on_other_computers() {
    let (t, inbox, five) = with_operators().await;
    let admin = token(&t, "admin", "roles").await;
    let path = format!("/users/{}/roles", user_id(&t, "bob").await);
    let body = json!({ "role": "helpdesk" });
    let give = async || call(&t, Method::POST, &path, &admin, Some(body.clone())).await;
    let r = give().await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.body);
    let told = r.json();
    let request = &told["request"];
    let theirs = &request["for_operators"];
    assert_eq!(told["approval_required"], true);
    assert!(
        told["note"]
            .as_str()
            .unwrap()
            .contains("iams operator approve")
    );
    assert_eq!(theirs["needed"], 3);
    let mut names: Vec<_> = five.0.iter().map(|o| o.public().name()).collect();
    names.sort();
    let mut shown: Vec<_> = theirs["operators"].as_array().unwrap().clone();
    shown.sort_by_key(ToString::to_string);
    assert_eq!(shown, names);
    let (id, text) = (
        request["id"].as_str().unwrap(),
        theirs["request"].as_str().unwrap(),
    );
    assert_eq!(list(&t, &admin).await, std::slice::from_ref(request));
    // It fits into a line of a terminal.
    assert!(text.len() < 1500, "{}", text.len());
    let says = operators::describe(text, START, &TimeZone::UTC).unwrap();
    for part in [
        "The administrator \"admin\" of \"http://localhost:8080\"",
        "\"acme/bob\", with the e-mail address \"bob@acme.example\", is an administrator for good",
        "the role \"helpdesk\" allows iams:roles:assign, iams:roles:read, iams:roles:write, iams:users:*",
        "to the person it is about",
    ] {
        assert!(says.contains(part), "{part}: {says}");
    }

    // Nothing comes of anything else.
    let other = give().await.json();
    let other = other["request"]["for_operators"]["request"]
        .as_str()
        .unwrap()
        .to_string();
    let good = five.approve(&[0, 2, 4], text);
    let mut mixed = good.clone();
    mixed.extend(five.approve(&[1], &other));
    let stranger = operators::approve(text, &OperatorSecret::generate(), START).unwrap();
    let mut foreign = good[..2].to_vec();
    foreign.push(stranger);
    let twice = vec![good[0].clone(), good[1].clone(), good[1].clone()];
    let many = vec![good[0].clone(); 21];
    // Whoever misspells it hears of that, and not that somebody else has to approve it.
    let path_of_this = format!("/approvals/{id}/approve");
    let misspelt = Some(json!({ "approval": good }));
    let r = call(&t, Method::POST, &path_of_this, &admin, misspelt).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(r.body.contains("unknown field `approval`"), "{}", r.body);
    for (why, approvals) in [
        ("0 of 3 operators have approved", Vec::new()),
        ("2 of 3 operators have approved", good[..2].to_vec()),
        ("2 of 3 operators have approved", twice),
        ("no operator here", foreign),
        ("another request", mixed),
        ("this is no approval", vec!["iams_approval_x".into()]),
        ("aren't so many", many),
    ] {
        let r = hand_in(&t, id, &admin, &approvals).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
        assert_eq!(r.json()["error"], "operators_required");
        let said = r.json()["message"].as_str().unwrap().to_string();
        assert!(said.contains(why), "{why}: {said}");
    }
    let path = format!("/approvals/{id}/approve");
    let wrong = Some(json!({ "approval": good }));
    let r = call(&t, Method::POST, &path, &admin, wrong).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_eq!(
        decide(&t, id, "approve", &admin).await.status,
        StatusCode::BAD_REQUEST
    );
    assert!(user(&t, "bob").await.roles.is_empty());
    assert!(
        recorded(&t, "system.keeper_alarm").is_empty(),
        "the server has checked it"
    );

    // Whoever has asked may hand it in.
    inbox.take();
    let r = hand_in(&t, id, &admin, &good).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let bob = user(&t, "bob").await;
    assert_eq!((bob.roles.len(), bob.appointments.len()), (1, 1));
    let made = recorded(&t, "system.administrator_approved");
    assert_eq!(made.last().unwrap().details["username"], "bob");
    assert_eq!(
        recorded(&t, "access.administrator_added")
            .last()
            .unwrap()
            .details["operators"],
        "3"
    );
    let told: Vec<_> = inbox.take();
    let told = format!("{told:?}");
    assert!(told.contains("which 3 operators have approved"), "{told}");
    // Bob can do what somebody from the help desk does.
    let theirs = token(&t, "bob", "users").await;
    let r = call(&t, Method::GET, "/users", &theirs, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let r = hand_in(&t, id, &admin, &good).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "once: {}", r.body);

    // A role that is about something else takes nobody.
    let new = json!({"name": "reader", "permissions": []});
    let r = call(&t, Method::POST, "/roles", &admin, Some(new)).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let path = format!("/users/{}/roles", bob.id);
    let body = json!({ "role": "reader" });
    let r = call(&t, Method::POST, &path, &admin, Some(body)).await;
    assert!(
        r.status.is_success() && r.status != StatusCode::ACCEPTED,
        "{}",
        r.body
    );
}

/// Whoever has the role without them can sign in, and gets nothing.
#[tokio::test]
async fn without_the_operators_a_role_is_only_a_name() {
    let (t, _, five) = with_operators().await;
    let helen = token(&t, "helen", "users").await;
    for (method, path, body) in [
        (Method::GET, "/users", None),
        (Method::GET, "/approvals", None),
        (Method::POST, "/users", Some(json!({"username": "eve"}))),
    ] {
        let r = call(&t, method, path, &helen, body).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}: {}", r.body);
        assert_eq!(r.json()["error"], "operators_required", "{path}");
    }
    let found = recorded(&t, "access.administrator_not_approved");
    assert_eq!(found[0].details["username"], "helen");
    assert_eq!(found[0].details["roles"], "helpdesk");
    assert!(recorded(&t, "system.keeper_alarm").is_empty());

    // Hers is still the account of an administrator, or would be again at once.
    let admin = token(&t, "admin", "users").await;
    let path = |id: String| format!("/users/{id}/email");
    let (of_helen, of_bob) = (
        path(user_id(&t, "helen").await),
        path(user_id(&t, "bob").await),
    );
    let email = json!({ "email": "new@acme.example" });
    let r = call(&t, Method::PUT, &of_bob, &admin, Some(email)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let email = json!({ "email": "newer@acme.example" });
    let r = call(&t, Method::PUT, &of_helen, &admin, Some(email)).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.body);
    let request = &r.json()["request"];
    let text = request["for_operators"]["request"].as_str().unwrap();
    let says = operators::describe(text, START, &TimeZone::UTC).unwrap();
    let expected = "alerts for the administrator \"acme/helen\" go to \"newer@acme.example\"";
    assert!(says.contains(expected), "{says}");
    let id = request["id"].as_str().unwrap();
    let r = hand_in(&t, id, &admin, &five.approve(&[1, 2, 3], text)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let helen = user(&t, "helen").await;
    assert_eq!(helen.email.as_deref(), Some("newer@acme.example"));
    assert!(
        helen.appointments.is_empty(),
        "that was about something else"
    );
}

#[tokio::test]
async fn whoever_is_invited_becomes_an_administrator_later() {
    let (t, _, _) = with_operators().await;
    let new = User::new(t.tenant, "new".into(), START);
    let new = common::ask(&t.setup).change_user(None, Box::new(new), Proof::Setup);
    let new = *new.unwrap();
    t.store.create_user(new.clone()).await.unwrap();
    let admin = token(&t, "admin", "roles").await;
    let path = format!("/users/{}/roles", new.id);
    let body = json!({ "role": "helpdesk" });
    let r = call(&t, Method::POST, &path, &admin, Some(body)).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
    assert_eq!(r.json()["error"], "no_owner_yet");
    assert!(recorded(&t, "system.keeper_alarm").is_empty());
}

/// Requests from before the settings were changed.
#[tokio::test]
async fn a_request_waits_for_those_whom_it_was_for() {
    let (t, _) = site().await;
    let five = Operators::new();
    five.appoint(&t, "admin").await;
    five.appoint(&t, "helen").await;
    let admin = token(&t, "admin", "recovery").await;
    let of_two = ask_for_reset(&t, "bob", &admin).await;
    let mut config = t.state.provider.config.clone();
    config.appointers = Some(five.appointers());
    let t = restarted_as(&t, config.clone(), |s| s);
    let admin = token(&t, "admin", "recovery").await;
    // Bob is no administrator, so two of them are still enough for him.
    let helen = token(&t, "helen", "recovery").await;
    let nobody = Matter::Administrators(Vec::new());
    let other = Appointing::new(ISSUER, START, None, nobody).text();
    let r = hand_in(&t, &of_two, &helen, &five.approve(&[0], &other)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(r.body.contains("no operators"), "{}", r.body);
    let r = decide(&t, &of_two, "approve", &helen).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);

    let mut asked = user(&t, "helen").await;
    asked.mfa.totp = Some(TotpEnrollment {
        sealed_secret: "seed".into(),
        last_used_step: None,
        enrolled_at: START,
        counts_from: 0,
    });
    t.put_user(asked).await;
    let id = ask_for_reset(&t, "helen", &admin).await;
    let text = list(&t, &admin).await[0]["for_operators"]["request"].clone();
    let approvals = five.approve(&[0, 1, 2], text.as_str().unwrap());
    config.appointers = None;
    let t = restarted_as(&t, config, |s| s);
    let admin = token(&t, "admin", "recovery").await;
    let r = hand_in(&t, &id, &admin, &approvals).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
    assert_eq!(r.json()["error"], "outdated");
}
