//! An alarm of the key keeper says that somebody may have taken over the server. So no
//! administrator can set one off through a server that is still itself: not by saving
//! something twice, not by writing an address in another way, and not by coming a second
//! too late.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{HeaderName, Method, Request, StatusCode, header};
use common::*;
use iams_core::Clock;
use iams_core::model::{OAuthClient, TotpEnrollment, User};
use iams_crypto::dpop::testing::App;
use iams_crypto::{Algorithm, b64};
use serde_json::{Value, json};

const DPOP: HeaderName = HeaderName::from_static("dpop");

fn alarms(t: &T) -> Vec<String> {
    let records = t.audit.records();
    let alarms = records.iter().filter(|r| r.action == "system.keeper_alarm");
    alarms.map(|r| r.details["tried_to"].clone()).collect()
}

/// Somebody at an application, which may have a key that its tokens go with.
struct At<'a> {
    t: &'a T,
    app: Option<App>,
    token: String,
}

impl<'a> At<'a> {
    async fn new(t: &'a T, has_key: bool, user: &str, scope: &str) -> Self {
        let app = has_key.then(|| App::new(Algorithm::ES256));
        let f = start_flow(t, scope).await;
        let r = submit_password(t, &f, user, PASSWORD).await;
        let mut request = exchange_request(t, &f, r.header(header::LOCATION));
        if let Some(app) = &app {
            let proof = app.proof("POST", &format!("{ISSUER}/token"), None, t.clock.now());
            request.headers_mut().insert(DPOP, proof.parse().unwrap());
        }
        let r = send(t, request).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        let token = access(&r.json());
        Self { t, app, token }
    }

    fn request(&self, method: Method, path: &str, body: Option<Value>) -> Request<Body> {
        let mut request = api(method.clone(), path, &self.token, body);
        if let Some(app) = &self.app {
            let (url, now) = (format!("{ISSUER}{path}"), self.t.clock.now());
            let proof = app.proof(method.as_str(), &url, Some(&self.token), now);
            let headers = request.headers_mut();
            headers.insert(DPOP, proof.parse().unwrap());
            let token = format!("DPoP {}", self.token);
            headers.insert(header::AUTHORIZATION, token.parse().unwrap());
        }
        request
    }

    async fn call(&self, method: Method, path: &str, body: Option<Value>) -> Resp {
        send(self.t, self.request(method, path, body)).await
    }
}

async fn user(t: &T, name: &str) -> User {
    let user = t.store.user_by_username(t.tenant, name).await;
    user.unwrap().unwrap()
}

/// An application that opens nothing here.
async fn add_wiki(t: &T) {
    let portal = t.store.client("portal").await.unwrap().unwrap();
    let wiki = OAuthClient {
        client_id: "wiki".into(),
        name: "Wiki".into(),
        allowed_scopes: ["openid".to_string()].into(),
        // Each is sealed for its own application.
        kind: iams_core::model::ClientKind::Confidential {
            secret_hash: t.state.provider.hasher.hash(&t.secret).unwrap(),
        },
        ..portal
    };
    t.add_client(wiki).await;
}

#[tokio::test]
async fn an_application_that_is_saved_again_as_it_was() {
    let t = setup().await;
    add_wiki(&t).await;
    let key = App::new(Algorithm::ES256).jwk().clone();
    // Afterwards, the application that they use has another secret.
    let scope = "openid iams:admin:clients";
    let ordinary = At::new(&t, false, "admin", scope).await;
    let bound = At::new(&t, true, "admin", scope).await;
    for admin in [ordinary, bound] {
        for (what, body) in [
            ("networks", json!({ "networks": ["203.0.113.0/24"] })),
            (
                "post-logout-redirect-uris",
                json!({ "uris": ["https://wiki.example/bye"] }),
            ),
            ("backchannel-logout-uri", json!({ "uri": null })),
            ("own-sign-in", json!({ "required": true })),
            ("jwks", json!({ "keys": [key] })),
        ] {
            for client in ["wiki", "portal"] {
                for n in 0..3 {
                    let path = format!("/admin/v1/clients/{client}/{what}");
                    let r = admin.call(Method::PUT, &path, Some(body.clone())).await;
                    assert_eq!(r.status, StatusCode::NO_CONTENT, "{path} {n}: {}", r.body);
                    assert_eq!(alarms(&t), [""; 0], "{path} {n}");
                }
            }
        }
    }
    let wiki = t.store.client("wiki").await.unwrap().unwrap();
    assert_eq!(wiki.networks, ["203.0.113.0/24"]);
    assert!(wiki.own_sign_in);
}

/// `%2D` is `-` for every server, and so it is for the key keeper, which compares the
/// address that the application has signed.
#[tokio::test]
async fn an_address_that_is_written_in_another_way() {
    let t = setup().await;
    let bob = user_id(&t, "bob").await;
    let odd = bob.replace('-', "%2D").replace('a', "%61");
    assert_ne!(odd, bob);
    let users = At::new(&t, true, "admin", "openid iams:admin:users").await;
    let path = format!("/admin/v1/users/{odd}/disable");
    let r = users.call(Method::POST, &path, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let path = format!("/admin/v1/users/{odd}/enable");
    let r = users.call(Method::POST, &path, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);

    let roles = At::new(&t, true, "admin", "openid iams:admin:roles").await;
    let path = format!("/admin/v1/users/{odd}/roles");
    let helpdesk = Some(json!({ "role": "helpdesk" }));
    let r = roles.call(Method::POST, &path, helpdesk).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let path = format!("/admin/v1/users/{odd}/roles/help%64esk");
    let r = roles.call(Method::DELETE, &path, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(user(&t, "bob").await.roles.is_empty());
    assert_eq!(alarms(&t), [""; 0]);
}

/// The server lets nobody make more changes than the settings say, and the key keeper
/// counts them again, up to twice as many. One change is one, whatever it takes to be
/// allowed.
#[tokio::test]
async fn as_many_changes_as_the_server_allows() {
    let t = setup_with(|mut s| {
        s.admin_budget = Some(6);
        s
    });
    let t = t.await;
    let path = "/admin/v1/clients/portal/own-sign-in";
    let mut done = 0;
    // All that there are at once, and then every one as soon as there is one more.
    while t.clock.now() < START + 59 * 60 {
        let admin = At::new(&t, false, "admin", "openid iams:admin:clients").await;
        let body = json!({ "required": done % 2 == 0 });
        let r = admin.call(Method::PUT, path, Some(body)).await;
        match r.status {
            StatusCode::NO_CONTENT => done += 1,
            StatusCode::TOO_MANY_REQUESTS => t.clock.advance(60),
            other => panic!("{other}: {}", r.body),
        }
    }
    assert!((8..=12).contains(&done), "{done}");
    assert_eq!(alarms(&t), [""; 0]);
}

/// The server looks first, and the key keeper a moment later. Whenever in between a role
/// ends that somebody has for a while, they are told to sign in again at most.
#[tokio::test]
async fn a_role_that_ends_while_it_is_being_used() {
    let mut too_late = [0; 3];
    for before in 0..20 {
        let t = setup().await;
        add_wiki(&t).await;
        let mut helen = user(&t, "helen").await;
        let admin_role = *user(&t, "admin").await.roles.first().unwrap();
        let end = START + 200;
        helen.give_role(admin_role, Some(end));
        t.put_user(helen).await;
        let mut bob = user(&t, "bob").await;
        bob.give_role(admin_role, None);
        t.put_user(bob.clone()).await;
        let all = [
            (
                "openid iams:admin:clients",
                Method::PUT,
                "/admin/v1/clients/wiki/own-sign-in".to_string(),
                Some(json!({ "required": true })),
            ),
            (
                "openid iams:admin:roles",
                Method::POST,
                "/admin/v1/roles".to_string(),
                Some(json!({ "name": "wiki", "permissions": ["iams:clients:read"] })),
            ),
            (
                "openid iams:admin:users",
                Method::POST,
                format!("/admin/v1/users/{}/disable", bob.id),
                None,
            ),
        ];
        for (n, (scope, method, path, body)) in all.into_iter().enumerate() {
            t.clock.set(START + 10);
            let helen = At::new(&t, false, "helen", scope).await;
            t.clock.set(end - before);
            t.clock.tick(1);
            let r = helen.call(method, &path, body).await;
            t.clock.tick(0);
            assert_eq!(alarms(&t), [""; 0], "{before} {path}: {}", r.body);
            assert!(!r.status.is_server_error(), "{path}: {}", r.body);
            too_late[n] += u32::from(r.body.contains("login_required"));
        }
    }
    assert!(too_late.iter().all(|n| *n > 0), "{too_late:?}");
}

/// Somebody creates a role and gives it to an account, while another administrator, who
/// has read the roles before that, wants to change something about it.
#[tokio::test]
async fn a_role_that_is_newer_than_the_list_of_them() {
    let t = setup().await;
    let mut bob = user(&t, "bob").await;
    bob.give_role(iams_core::RoleId::generate(), None);
    t.put_user(bob.clone()).await;
    let path = format!("/admin/v1/users/{}", bob.id);
    let admin = At::new(&t, true, "admin", "openid iams:admin:users").await;
    let recovery = At::new(&t, true, "admin", "openid iams:admin:recovery").await;
    for (at, change) in [(&admin, "disable"), (&recovery, "mfa/reset")] {
        let r = at
            .call(Method::POST, &format!("{path}/{change}"), None)
            .await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
        assert_eq!(r.json()["error"], "unknown_role");
    }
    assert_eq!(alarms(&t), [""; 0]);
    let now = user(&t, "bob").await;
    assert!(now.is_active());
}

/// The server has found an administrator, and a moment later the porter, which has the
/// store, does not. It would take a list for the wish of an intruder.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_administrator_whom_the_porter_does_not_find() {
    use iams_server::errands::{Bytes, Client, Errands, result, serve};

    struct Strict;

    #[async_trait::async_trait]
    impl Errands for Strict {
        async fn run(&self, name: &str, _: &[u8]) -> Option<Bytes> {
            assert_eq!(name, "show");
            result(&false)
        }
    }

    let (server, porter) = tokio::net::UnixStream::pair().unwrap();
    tokio::spawn(serve(porter, Arc::new(Strict)));
    let t = setup_with(|mut s| {
        s.porter = Some(Client::new(server, |_| ()));
        s
    });
    let t = t.await;
    for (name, expected) in [
        ("admin", StatusCode::CONFLICT),
        // For everybody else, nothing is new about that.
        ("bob", StatusCode::FORBIDDEN),
    ] {
        let at = At::new(&t, false, name, "openid iams:admin:users").await;
        let r = at.call(Method::GET, "/admin/v1/users", None).await;
        assert_eq!(r.status, expected, "{name}: {}", r.body);
    }
}

/// Whoever finds an authenticator app that somebody else has added needs no code to
/// remove it, until it counts.
#[tokio::test]
async fn an_app_that_begins_to_count_while_it_is_being_removed() {
    let mut removed = 0;
    for before in 0..25 {
        let t = setup().await;
        let bob = At::new(&t, true, "bob", "openid iams:account").await;
        let mut account = user(&t, "bob").await;
        let from = START + 100;
        let seed = b64::encode([1; 20]);
        account.mfa.totp = Some(TotpEnrollment {
            sealed_secret: t
                .state
                .provider
                .authority
                .seal_totp(account.id, seed)
                .unwrap(),
            last_used_step: None,
            enrolled_at: START,
            counts_from: from,
        });
        t.put_user(account).await;
        t.clock.set(from - before);
        let path = "/account/v1/mfa/totp/disable";
        let request = bob.request(Method::POST, path, Some(json!({ "code": "000000" })));
        t.clock.tick(1);
        let r = send(&t, request).await;
        t.clock.tick(0);
        assert_eq!(alarms(&t), [""; 0], "{before}: {}", r.body);
        assert!(!r.status.is_server_error(), "{}", r.body);
        removed += u32::from(r.status == StatusCode::OK);
    }
    assert!((1..25).contains(&removed), "{removed}");
}
