//! What somebody gets who has stolen a token, for example from a log, a
//! backup or a browser: a genuine one, but neither the application's key nor a
//! place in the administrator's network.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{HeaderName, HeaderValue, Method, Request, StatusCode, header};
use common::*;
use iams_core::Clock;
use iams_crypto::dpop::testing::App;
use iams_crypto::hash::fingerprint;
use iams_crypto::issued::{Kind, at_start};
use iams_crypto::{Algorithm, b64};
use iams_oidc::alert::{Alert, AlertKind, AlertSink};
use iams_oidc::{LocalhostCodes, ProviderConfig, SameNetwork};
use serde_json::{Value, json};

const DPOP: HeaderName = HeaderName::from_static("dpop");
const OFFICE: &str = "203.0.113.7";
const SAME_OFFICE: &str = "203.0.113.200";
const ELSEWHERE: &str = "198.51.100.1";
const USERS: &str = "/admin/v1/users";

#[derive(Debug, Default)]
struct Inbox(Mutex<Vec<Alert>>);

impl AlertSink for Inbox {
    fn deliver(&self, alert: Alert) {
        self.0.lock().unwrap().push(alert);
    }
}

impl Inbox {
    /// How many times somebody was told that their token is somewhere else.
    fn elsewhere(&self) -> usize {
        let alerts = self.0.lock().unwrap();
        let about = |a: &&Alert| a.kind == AlertKind::TokenElsewhere;
        alerts.iter().filter(about).count()
    }
}

async fn setup_config(change: impl FnOnce(&mut ProviderConfig)) -> (T, Arc<Inbox>) {
    let inbox = Arc::new(Inbox::default());
    let sink = inbox.clone();
    let t = setup_with(|mut s| {
        change(&mut s.provider.config);
        s.provider.alerts = Some(sink);
        s
    });
    (t.await, inbox)
}

fn url(path: &str) -> String {
    format!("{ISSUER}{path}")
}

fn with(mut req: Request<Body>, name: HeaderName, value: &str) -> Request<Body> {
    let value = HeaderValue::from_str(value).unwrap();
    req.headers_mut().append(name, value);
    req
}

/// Sign in and have the application ask for its tokens like this.
async fn tokens(
    t: &T,
    user: &str,
    scope: &str,
    ask: impl FnOnce(Request<Body>) -> Request<Body>,
) -> Resp {
    let f = start_flow(t, scope).await;
    let r = submit_password(t, &f, user, PASSWORD).await;
    let request = exchange_request(t, &f, r.header(header::LOCATION));
    send(t, ask(request)).await
}

/// Tokens that go with the key of `app`.
async fn bound(t: &T, app: &App, user: &str, scope: &str) -> Value {
    let proof = app.proof("POST", &url("/token"), None, t.clock.now());
    let r = tokens(t, user, scope, |r| with(r, DPOP, &proof)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["token_type"], "DPoP");
    r.json()
}

async fn from_office(t: &T, scope: &str) -> Value {
    let r = tokens(t, "admin", scope, |r| from_peer(r, OFFICE)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["token_type"], "Bearer");
    r.json()
}

/// A call the way an application with a key makes it.
fn call(token: &str, proof: &str, path: &str) -> Request<Body> {
    let req = Request::get(path).header(header::AUTHORIZATION, format!("DPoP {token}"));
    with(req.body(Body::empty()).unwrap(), DPOP, proof)
}

fn refused(t: &T) -> usize {
    let records = t.audit.records();
    let about = |r: &&iams_audit::Record| r.action == "oauth.token_refused";
    records.iter().filter(about).count()
}

#[tokio::test]
async fn a_token_that_goes_with_a_key_is_useless_without_it() {
    let (t, inbox) = setup_config(|_| {}).await;
    for alg in [Algorithm::ES256, Algorithm::EdDSA] {
        let (app, thief) = (App::new(alg), App::new(alg));
        for (scope, path) in [
            ("openid", "/userinfo"),
            ("openid iams:account", "/account/v1/me"),
            ("openid iams:admin:users", USERS),
        ] {
            let before = refused(&t);
            let token = access(&bound(&t, &app, "admin", scope).await);
            let now = t.clock.now();
            let good = || app.proof("GET", &url(path), Some(&token), now);
            let proof = good();
            let r = send(&t, call(&token, &proof, path)).await;
            assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.body);

            let other_token = access(&bound(&t, &app, "bob", "openid").await);
            let mut attempts = vec![
                ("no proof", api(Method::GET, path, &token, None)),
                ("the same proof again", call(&token, &proof, path)),
                ("garbage", call(&token, "x.y.z", path)),
                (
                    "two proofs",
                    with(call(&token, &good(), path), DPOP, &good()),
                ),
                (
                    "as an ordinary token",
                    with(api(Method::GET, path, &token, None), DPOP, &good()),
                ),
            ];
            for (what, proof) in [
                (
                    "another key",
                    thief.proof("GET", &url(path), Some(&token), now),
                ),
                (
                    "for another token",
                    app.proof("GET", &url(path), Some(&other_token), now),
                ),
                ("for no token", app.proof("GET", &url(path), None, now)),
                (
                    "for another method",
                    app.proof("POST", &url(path), Some(&token), now),
                ),
                (
                    "for another address",
                    app.proof("GET", &url("/jwks.json"), Some(&token), now),
                ),
                (
                    "for another server",
                    app.proof(
                        "GET",
                        &format!("https://evil.example{path}"),
                        Some(&token),
                        now,
                    ),
                ),
                (
                    "an old one",
                    app.proof("GET", &url(path), Some(&token), now - 61),
                ),
            ] {
                attempts.push((what, call(&token, &proof, path)));
            }
            let count = attempts.len();
            for (what, attempt) in attempts {
                let r = send(&t, attempt).await;
                assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{path}: {what}");
                assert_eq!(r.json()["error"], "invalid_dpop_proof", "{what}");
                let challenge = r.header(header::WWW_AUTHENTICATE);
                assert!(challenge.starts_with("DPoP "), "{challenge}");
                assert!(challenge.contains("ES256"), "{challenge}");
            }
            assert_eq!(refused(&t) - before, count, "each is on record");
        }
    }
    // The administrator hears of it once per token.
    assert_eq!(inbox.elsewhere(), 2);
    // Nothing of use to the next thief is in the audit log.
    let log = serde_json::to_vec(&*t.audit.records()).unwrap();
    assert_eq!(iams_server::find::search(&log[..], 0).unwrap(), []);
    // Claiming to have a key doesn't make a token better.
    let ordinary = access(&sign_in(&t, "admin", "openid").await);
    let app = App::new(Algorithm::ES256);
    let proof = app.proof("GET", &url("/userinfo"), Some(&ordinary), t.clock.now());
    let r = send(&t, call(&ordinary, &proof, "/userinfo")).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn so_is_a_refresh_token() {
    let (t, inbox) = setup_config(|_| {}).await;
    let (app, thief) = (App::new(Algorithm::ES256), App::new(Algorithm::ES256));
    let proof = |app: &App| app.proof("POST", &url("/token"), None, t.clock.now());
    let first = bound(&t, &app, "bob", "openid offline_access").await;
    let token = |v: &Value| v["refresh_token"].as_str().unwrap().to_string();
    // Tools that look for leaked secrets can tell what it is.
    let found = at_start(token(&first).as_bytes()).map(|f| f.0);
    assert_eq!(found, Some(Kind::RefreshToken));

    let r = try_refresh(&t, &token(&first), &[(DPOP, proof(&app))]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["token_type"], "DPoP");
    // A clock that is wrong costs nobody their sign-in.
    let second = r.json();
    let wrong = app.proof("POST", &url("/token"), None, t.clock.now() - 90);
    let r = try_refresh(&t, &token(&second), &[(DPOP, wrong)]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.json()["error"], "invalid_dpop_proof");
    let r = try_refresh(&t, &token(&second), &[(DPOP, proof(&app))]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);

    // Someone else has it. That ends it for everyone.
    for headers in [vec![], vec![(DPOP, proof(&thief))]] {
        let latest = bound(&t, &app, "bob", "openid offline_access").await;
        let r = try_refresh(&t, &token(&latest), &headers).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert_eq!(r.json()["error"], "invalid_grant");
        let id = fingerprint(&token(&latest));
        let stored = t.store.refresh(&id).await.unwrap().unwrap();
        assert!(stored.revoked);
        let r = try_refresh(&t, &token(&latest), &[(DPOP, proof(&app))]).await;
        assert_eq!(r.json()["error"], "invalid_grant");
    }
    let records = t.audit.records();
    let denied = records.iter().filter(|r| {
        r.action == "oauth.token" && r.details.get("reason").is_some_and(|w| w == "another key")
    });
    assert_eq!(denied.count(), 2);
    assert_eq!(inbox.elsewhere(), 0, "only administrators hear of it");
    let scope = "openid offline_access iams:admin:users";
    let latest = bound(&t, &app, "admin", scope).await;
    try_refresh(&t, &token(&latest), &[(DPOP, proof(&thief))]).await;
    assert_eq!(inbox.elsewhere(), 1);
}

#[tokio::test]
async fn an_administrators_token_stays_in_its_network() {
    let (t, inbox) = setup_config(|_| {}).await;
    let scope = "openid offline_access iams:admin:users";
    let admin = from_office(&t, scope).await;
    let list = |token: &str, peer: &str| from_peer(api(Method::GET, USERS, token, None), peer);
    let token = access(&admin);
    for peer in [OFFICE, SAME_OFFICE] {
        assert_eq!(send(&t, list(&token, peer)).await.status, StatusCode::OK);
    }
    for _ in 0..3 {
        let r = send(&t, list(&token, ELSEWHERE)).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        assert_eq!(r.json()["error"], "invalid_token");
    }
    assert_eq!(refused(&t), 3);
    assert_eq!(inbox.elsewhere(), 1, "told once, with a way to stop it");
    // It isn't renewed there either, and that is the end of it.
    let refresh_from = |token: &str, peer: &str| {
        let form = form(&[("grant_type", "refresh_token"), ("refresh_token", token)]);
        let headers = [(header::AUTHORIZATION, basic(&t))];
        from_peer(post_form("/token", form, &headers), peer)
    };
    let next = send(
        &t,
        refresh_from(admin["refresh_token"].as_str().unwrap(), SAME_OFFICE),
    );
    let next = next.await.json();
    let latest = next["refresh_token"].as_str().unwrap();
    let r = send(&t, refresh_from(latest, ELSEWHERE)).await;
    assert_eq!(r.json()["error"], "invalid_grant");
    assert_eq!(inbox.elsewhere(), 2);
    let r = send(&t, refresh_from(latest, OFFICE)).await;
    assert_eq!(r.json()["error"], "invalid_grant");

    // People who are not administrators may move about.
    let bob = tokens(&t, "bob", "openid offline_access", |r| from_peer(r, OFFICE));
    let bob = bob.await.json();
    let userinfo = api(Method::GET, "/userinfo", &access(&bob), None);
    let r = send(&t, from_peer(userinfo, ELSEWHERE)).await;
    assert_eq!(r.status, StatusCode::OK);
    let token = bob["refresh_token"].as_str().unwrap();
    let r = send(&t, refresh_from(token, ELSEWHERE)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

#[tokio::test]
async fn the_network_check_can_be_relaxed() {
    for (setting, access_ok, refresh_ok) in [
        (SameNetwork::Always, false, false),
        (SameNetwork::ToRefresh, true, false),
        (SameNetwork::Off, true, true),
    ] {
        let (t, _) = setup_config(|c| c.admin_same_network = setting).await;
        let admin = from_office(&t, "openid offline_access iams:admin:users").await;
        // Other services see the token, too.
        let claims = b64::decode(access(&admin).split('.').nth(1).unwrap()).unwrap();
        let claims: Value = serde_json::from_slice(&claims).unwrap();
        let tells_network = claims.get("net").is_some();
        assert_eq!(tells_network, setting != SameNetwork::Off);
        let list = api(Method::GET, USERS, &access(&admin), None);
        let r = send(&t, from_peer(list, ELSEWHERE)).await;
        assert_eq!(r.status.is_success(), access_ok, "{setting:?}");
        let token = admin["refresh_token"].as_str().unwrap();
        let form = form(&[("grant_type", "refresh_token"), ("refresh_token", token)]);
        let request = post_form("/token", form, &[(header::AUTHORIZATION, basic(&t))]);
        let r = send(&t, from_peer(request, ELSEWHERE)).await;
        assert_eq!(r.status.is_success(), refresh_ok, "{setting:?}");
    }
}

/// Somebody has talked an administrator into copying the address that their
/// browser ended up at. The tool that it was for runs on their own computer.
#[tokio::test]
async fn a_copied_code_does_not_open_the_admin_api() {
    let sign_in = async |t: &T, user: &str, scope: &str, from: &str| {
        let f = start_flow(t, scope).await;
        let login = [
            ("pending", f.pending.as_str()),
            ("username", user),
            ("password", PASSWORD),
        ];
        let login = post_form(
            "/login",
            form(&login),
            &[(header::COOKIE, f.cookie.clone())],
        );
        let r = send(t, from_peer(login, OFFICE)).await;
        let request = exchange_request(t, &f, r.header(header::LOCATION));
        send(t, from_peer(request, from)).await
    };
    let (t, inbox) = setup_config(|_| {}).await;
    let stopped = |inbox: &Inbox, wanted: bool| {
        let alerts = inbox.0.lock().unwrap();
        let about = |a: &&Alert| matches!(a.kind, AlertKind::CodeElsewhere { stopped, .. } if stopped == wanted);
        alerts.iter().filter(about).count()
    };
    let area = "openid iams:admin:users";
    let r = sign_in(&t, "admin", area, SAME_OFFICE).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let r = sign_in(&t, "admin", area, ELSEWHERE).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_eq!(r.json()["error"], "invalid_grant");
    assert_eq!((stopped(&inbox, true), stopped(&inbox, false)), (1, 0));
    // For everything else, it is up to the settings.
    let r = sign_in(&t, "admin", "openid", ELSEWHERE).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!((stopped(&inbox, true), stopped(&inbox, false)), (1, 1));
    // Not even if nothing is to happen otherwise.
    let anywhere = |c: &mut ProviderConfig| c.localhost_codes = LocalhostCodes::Anywhere;
    let (t, _) = setup_config(anywhere).await;
    let r = sign_in(&t, "admin", area, ELSEWHERE).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    // Unless administrators may use their tokens anywhere, too.
    let (t, inbox) = setup_config(|c| c.admin_same_network = SameNetwork::Off).await;
    let r = sign_in(&t, "admin", area, ELSEWHERE).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!((stopped(&inbox, true), stopped(&inbox, false)), (0, 1));
}

#[tokio::test]
async fn an_administrator_who_walks_away_is_signed_out() {
    let (t, _) = setup_config(|_| {}).await;
    let refresh_token = |v: &Value| v["refresh_token"].as_str().unwrap().to_string();
    let admin = sign_in(&t, "admin", "openid offline_access iams:admin:users").await;
    let bob = sign_in(&t, "bob", "openid offline_access").await;
    t.clock.advance(15 * 60 - 1);
    let admin = refresh(&t, &refresh_token(&admin)).await;
    t.clock.advance(15 * 60);
    let r = try_refresh(&t, &refresh_token(&admin), &[]).await;
    assert_eq!(r.json()["error"], "invalid_grant");
    refresh(&t, &refresh_token(&bob)).await;

    // Access tokens that last longer than that must still be renewable.
    let (t, _) = setup_config(|c| c.access_token_ttl = 3600).await;
    let admin = sign_in(&t, "admin", "openid offline_access iams:admin:users").await;
    t.clock.advance(3600);
    refresh(&t, &refresh_token(&admin)).await;
}

#[tokio::test]
async fn administrators_can_be_made_to_use_an_application_with_a_key() {
    let (t, _) = setup_config(|c| c.admin_requires_dpop = true).await;
    let r = tokens(&t, "admin", "openid iams:admin:users", |r| r).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.json()["error"], "invalid_dpop_proof");
    sign_in(&t, "admin", "openid iams:account").await;

    let app = App::new(Algorithm::ES256);
    let token = access(&bound(&t, &app, "admin", "openid iams:admin:users").await);
    let body = json!({ "username": "zoe" });
    let proof = app.proof("POST", &url(USERS), Some(&token), t.clock.now());
    let create = api(Method::POST, USERS, &token, Some(body));
    let (mut parts, body) = create.into_parts();
    let value = HeaderValue::from_str(&format!("DPoP {token}")).unwrap();
    parts.headers.insert(header::AUTHORIZATION, value);
    let r = send(&t, with(Request::from_parts(parts, body), DPOP, &proof)).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
}

#[tokio::test]
async fn others_can_check_whose_key_it_is() {
    let (t, _) = setup_config(|_| {}).await;
    let app = App::new(Algorithm::EdDSA);
    let introspect = |token: &str| {
        let form = form(&[("token", token)]);
        post_form("/introspect", form, &[(header::AUTHORIZATION, basic(&t))])
    };
    let token = access(&bound(&t, &app, "bob", "openid").await);
    let r = send(&t, introspect(&token)).await.json();
    assert_eq!(r["token_type"], "DPoP");
    assert_eq!(r["cnf"]["jkt"], app.0.kid());
    let token = access(&sign_in(&t, "bob", "openid").await);
    let r = send(&t, introspect(&token)).await.json();
    assert_eq!(r["token_type"], "Bearer");
    assert!(r.get("cnf").is_none());

    let discovery = Request::get("/.well-known/openid-configuration");
    let r = send(&t, discovery.body(Body::empty()).unwrap()).await;
    let algorithms = &r.json()["dpop_signing_alg_values_supported"];
    assert_eq!(*algorithms, json!(["ES256", "EdDSA", "Ed25519"]));
}
