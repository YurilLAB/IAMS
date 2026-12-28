//! The walls inside IAMS: what someone who gets hold of one part (a token, a
//! password, an administrator's account) can and cannot reach.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::*;
use iams_core::Clock;
use iams_core::model::{ClientKind, OAuthClient, Role};
use iams_core::{Permission, RoleId};
use iams_crypto::dpop::testing::App;
use iams_crypto::{Algorithm, hash, random};
use iams_oidc::alert::{Alert, AlertKind, AlertSink};
use iams_oidc::authority::Proof;
use iams_server::AppState;
use serde_json::{Value, json};

const AREAS: [&str; 4] = ["users", "recovery", "roles", "clients"];

/// Every admin endpoint with the area it belongs to.
fn endpoints(id: &str) -> Vec<(&'static str, Method, String, Option<Value>)> {
    let u = |rest: &str| format!("/admin/v1/users/{id}{rest}");
    let post = Method::POST;
    vec![
        ("users", Method::GET, "/admin/v1/users".into(), None),
        ("users", Method::GET, u(""), None),
        (
            "users",
            post.clone(),
            "/admin/v1/users".into(),
            Some(json!({"username": "eve"})),
        ),
        ("users", post.clone(), u("/unlock"), None),
        (
            "users",
            Method::PUT,
            u("/email"),
            Some(json!({"email": "x@acme.example"})),
        ),
        ("recovery", post.clone(), u("/mfa/reset"), None),
        ("roles", Method::GET, "/admin/v1/roles".into(), None),
        (
            "roles",
            post.clone(),
            "/admin/v1/roles".into(),
            Some(json!({"name": "r", "permissions": []})),
        ),
        (
            "roles",
            post.clone(),
            u("/roles"),
            Some(json!({"role": "helpdesk"})),
        ),
        ("roles", Method::DELETE, u("/roles/helpdesk"), None),
        ("clients", Method::GET, "/admin/v1/clients".into(), None),
        (
            "clients",
            post.clone(),
            "/admin/v1/clients".into(),
            Some(
                json!({"name": "x", "redirect_uris": ["https://x.example/cb"], "scopes": ["openid"]}),
            ),
        ),
        (
            "clients",
            post.clone(),
            "/admin/v1/clients/portal/rotate-secret".into(),
            None,
        ),
        (
            "clients",
            Method::PUT,
            "/admin/v1/clients/portal/backchannel-logout-uri".into(),
            Some(json!({"uri": null})),
        ),
        (
            "clients",
            Method::PUT,
            "/admin/v1/clients/portal/jwks".into(),
            Some(json!({"keys": [{"kty": "OKP", "crv": "Ed25519",
                "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]})),
        ),
        (
            "users",
            Method::PUT,
            u("/provisioned-by"),
            Some(json!({"source": "hr", "external_id": "7"})),
        ),
        ("users", post.clone(), u("/disable"), None),
        ("users", post, u("/enable"), None),
        ("users", Method::DELETE, u("/provisioned-by"), None),
    ]
}

fn with_a_source(mut s: AppState) -> AppState {
    s.sources = vec![source("hr", "nobody has it")];
    s
}

async fn token(t: &T, user: &str, area: &str) -> String {
    access(&sign_in(t, user, &format!("openid iams:admin:{area}")).await)
}

#[tokio::test]
async fn a_token_opens_one_area_and_nothing_else() {
    let t = setup_with(with_a_source).await;
    let bob = user_id(&t, "bob").await;
    for area in AREAS {
        let tok = token(&t, "admin", area).await;
        for (belongs_to, method, path, body) in endpoints(&bob) {
            let r = send(&t, api(method.clone(), &path, &tok, body)).await;
            if belongs_to == area {
                assert!(r.status.is_success(), "{area}: {method} {path}: {}", r.body);
            } else {
                assert_eq!(r.status, StatusCode::FORBIDDEN, "{area}: {method} {path}");
                assert_eq!(r.json()["error"], "insufficient_scope");
            }
            let is_replaced = path.contains("rotate-secret") || path.contains("jwks");
            if is_replaced && r.status.is_success() {
                // Later sign-ins go through the same client.
                restore_secret(&t).await;
            }
        }
        let r = send(&t, api(Method::GET, "/account/v1/me", &tok, None)).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{area}: account API");
    }
    let own = access(&sign_in(&t, "admin", "openid iams:account").await);
    for (_, method, path, body) in endpoints(&bob) {
        let r = send(&t, api(method, &path, &own, body)).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "account token: {path}");
    }
}

/// The same endpoints, called by an application with a key: the authority has
/// to find that each address is about what is being changed.
#[tokio::test]
async fn every_endpoint_works_with_a_key() {
    for admin_url in [None, Some("https://admin.acme.example:8443")] {
        let t = setup_with(|mut s| {
            s.provider.config.admin_url = admin_url.map(String::from);
            s.provider.config.admin_requires_dpop = true;
            with_a_source(s)
        })
        .await;
        let app = App::new(Algorithm::ES256);
        let bob = user_id(&t, "bob").await;
        for area in AREAS {
            let f = start_flow(&t, &format!("openid iams:admin:{area}")).await;
            let r = submit_password(&t, &f, "admin", PASSWORD).await;
            let mut request = exchange_request(&t, &f, r.header(header::LOCATION));
            let url = format!("{ISSUER}/token");
            let proof = app.proof("POST", &url, None, t.clock.now());
            let headers = request.headers_mut();
            headers.insert("dpop", proof.parse().unwrap());
            let tok = access(&send(&t, request).await.json());
            for (_, method, path, body) in endpoints(&bob).into_iter().filter(|e| e.0 == area) {
                let url = format!("{}{path}", admin_url.unwrap_or(ISSUER));
                let proof = app.proof(method.as_str(), &url, Some(&tok), t.clock.now());
                let mut request = api(method.clone(), &path, &tok, body);
                let headers = request.headers_mut();
                headers.insert("dpop", proof.parse().unwrap());
                headers.insert(
                    header::AUTHORIZATION,
                    format!("DPoP {tok}").parse().unwrap(),
                );
                let r = send(&t, request).await;
                assert!(r.status.is_success(), "{method} {path}: {}", r.body);
                if path.contains("rotate-secret") || path.contains("jwks") {
                    restore_secret(&t).await;
                }
            }
        }
        let alarms = t.audit.records();
        let alarms = alarms.iter().filter(|r| r.action == "system.keeper_alarm");
        assert_eq!(alarms.count(), 0);
    }
}

async fn restore_secret(t: &T) {
    let before = t.store.client("portal").await.unwrap().unwrap();
    let mut c = before.clone();
    c.kind = ClientKind::Confidential {
        secret_hash: iams_core::password::PasswordHasher::insecure_fast_for_tests()
            .hash(&t.secret)
            .unwrap(),
    };
    let signed = ask(&t.setup).change_client(Some(before), c, Proof::Setup);
    t.store.update_client(signed.unwrap()).await.unwrap();
}

async fn authorize(t: &T, client: &str, scope: &str) -> Resp {
    let query = form(&[
        ("response_type", "code"),
        ("client_id", client),
        ("redirect_uri", REDIRECT),
        ("scope", scope),
        ("code_challenge", &hash::pkce_s256(&random::token())),
        ("code_challenge_method", "S256"),
    ]);
    let req = Request::get(format!("/authorize?{query}")).body(Body::empty());
    send(t, req.unwrap()).await
}

#[tokio::test]
async fn no_token_can_hold_two_areas() {
    let t = setup().await;
    for scope in [
        "openid iams:admin",
        "iams:admin:users iams:admin:roles",
        "iams:account iams:admin:users",
        "openid iams:admin:users iams:admin:recovery iams:admin:clients",
    ] {
        let r = authorize(&t, "portal", scope).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{scope}");
        assert!(
            r.header(header::LOCATION).contains("error=invalid_scope"),
            "{scope}"
        );
    }
    // Refreshing cannot switch areas either.
    let tokens = sign_in(&t, "admin", "openid iams:admin:users offline_access").await;
    let body = form(&[
        ("grant_type", "refresh_token"),
        ("refresh_token", tokens["refresh_token"].as_str().unwrap()),
        ("scope", "iams:admin:roles"),
    ]);
    let r = send(
        &t,
        post_form("/token", body, &[(header::AUTHORIZATION, basic(&t))]),
    )
    .await;
    assert_eq!(r.json()["error"], "invalid_scope");
}

#[tokio::test]
async fn applications_only_get_the_areas_they_were_registered_for() {
    let t = setup().await;
    let client = |id: &str, scopes: &[&str]| OAuthClient {
        client_id: id.into(),
        tenant_id: t.tenant,
        name: id.into(),
        kind: ClientKind::Public,
        redirect_uris: vec![REDIRECT.into()],
        allowed_scopes: scopes.iter().map(ToString::to_string).collect(),
        backchannel_logout_uri: None,
        networks: Vec::new(),
        post_logout_redirect_uris: Vec::new(),
        own_sign_in: false,
        created_at: START,
        card: Default::default(),
    };
    for c in [
        client("helpdesk-app", &["iams:admin:users"]),
        client("wiki", &["openid"]),
    ] {
        t.add_client(c).await;
    }
    assert_eq!(
        authorize(&t, "helpdesk-app", "iams:admin:users")
            .await
            .status,
        StatusCode::OK
    );
    for (id, scope) in [
        ("helpdesk-app", "iams:admin:roles"),
        ("helpdesk-app", "iams:admin"),
        ("wiki", "iams:admin:users"),
        ("wiki", "iams:account"),
        ("portal", "iams:admin:everything"),
    ] {
        let r = authorize(&t, id, scope).await;
        assert!(
            r.header(header::LOCATION).contains("error=invalid_scope"),
            "{id} {scope}"
        );
    }
}

#[tokio::test]
async fn a_password_alone_does_not_open_the_admin_api() {
    let t = setup_with(|mut s| {
        s.provider.config.admin_requires_mfa = true;
        s
    })
    .await;
    let bob = user_id(&t, "bob").await;
    for area in AREAS {
        let tok = token(&t, "admin", area).await;
        for (_, method, path, body) in endpoints(&bob).into_iter().filter(|e| e.0 == area) {
            let r = send(&t, api(method, &path, &tok, body)).await;
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
            assert_eq!(r.json()["error"], "mfa_required", "{path}");
        }
    }
    // The way in: set up an authenticator app, then sign in with it.
    let own = access(&sign_in(&t, "admin", "openid iams:account").await);
    let e = send(
        &t,
        api(Method::POST, "/account/v1/mfa/totp/enroll", &own, None),
    )
    .await;
    let secret = iams_mfa::totp::decode_secret(e.json()["secret"].as_str().unwrap()).unwrap();
    let code = |at| iams_mfa::totp::code_at(&secret, at, &iams_mfa::TotpConfig::default());
    let body = json!({ "code": code(START) });
    let r = send(
        &t,
        api(
            Method::POST,
            "/account/v1/mfa/totp/confirm",
            &own,
            Some(body),
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    t.clock.advance(30);
    let f = start_flow(&t, "iams:admin:users").await;
    submit_password(&t, &f, "admin", PASSWORD).await;
    let body = form(&[("pending", &f.pending), ("code", &code(START + 30))]);
    let r = send(
        &t,
        post_form("/login/mfa", body, &[(header::COOKIE, f.cookie.clone())]),
    )
    .await;
    let tok = access(&exchange(&t, &f, r.header(header::LOCATION)).await);
    let r = send(&t, api(Method::GET, "/admin/v1/users", &tok, None)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

#[tokio::test]
async fn an_old_sign_in_can_look_but_not_touch_and_later_not_even_look() {
    let t = setup().await;
    let bob = user_id(&t, "bob").await;
    for area in AREAS {
        let scope = format!("openid offline_access iams:admin:{area}");
        let stolen = sign_in(&t, "admin", &scope).await;
        t.clock.advance(1);
        let stolen = keep_using(&t, stolen, 600).await;
        for (_, method, path, body) in endpoints(&bob).into_iter().filter(|e| e.0 == area) {
            let read = method == Method::GET;
            let r = send(&t, api(method, &path, &access(&stolen), body)).await;
            if read {
                assert_eq!(r.status, StatusCode::OK, "{path}");
            } else {
                assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
                assert_eq!(r.json()["error"], "login_required", "{path}");
            }
        }
        let stolen = keep_using(&t, stolen, 8 * 3600 - 1200).await;
        // Eight hours have passed. The last access token is still good for a
        // few minutes, but not here, and there won't be another.
        t.clock.advance(600);
        for (_, method, path, body) in endpoints(&bob).into_iter().filter(|e| e.0 == area) {
            let r = send(&t, api(method, &path, &access(&stolen), body)).await;
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
            assert_eq!(r.json()["error"], "login_required", "{path}");
        }
        let r = try_refresh(&t, stolen["refresh_token"].as_str().unwrap(), &[]).await;
        assert_eq!(r.json()["error"], "invalid_grant");
    }
}

#[tokio::test]
async fn a_hijacked_administrator_cannot_do_much_in_a_hurry() {
    let t = setup_with(|mut s| {
        s.admin_budget = Some(4);
        s
    })
    .await;
    let tok = token(&t, "admin", "users").await;
    let create = |n: u32| {
        let body = json!({ "username": format!("user{n}") });
        api(Method::POST, "/admin/v1/users", &tok, Some(body))
    };
    for n in 0..4 {
        assert_eq!(send(&t, create(n)).await.status, StatusCode::CREATED);
    }
    let r = send(&t, create(9)).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r.json()["error"], "too_many_changes");
    // The budget belongs to the account, not to a token or an area.
    let roles = token(&t, "admin", "roles").await;
    let body = json!({"name": "r", "permissions": []});
    let r = send(&t, api(Method::POST, "/admin/v1/roles", &roles, Some(body))).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    // Looking is free, and other administrators are unaffected.
    let r = send(&t, api(Method::GET, "/admin/v1/users", &tok, None)).await;
    assert_eq!(r.status, StatusCode::OK);
    let helen = token(&t, "helen", "users").await;
    let body = json!({ "username": "zoe" });
    let r = send(&t, api(Method::POST, "/admin/v1/users", &helen, Some(body))).await;
    assert_eq!(r.status, StatusCode::CREATED);
    assert!(
        t.audit
            .records()
            .iter()
            .any(|r| r.action == "authz.change_budget_spent")
    );
}

#[tokio::test]
async fn managing_applications_is_no_way_into_iams_itself() {
    let t = setup().await;
    // Someone who only runs applications.
    let role = Role {
        id: RoleId::generate(),
        tenant_id: t.tenant,
        name: "app-admin".into(),
        description: None,
        permissions: [Permission::parse("iams:clients:*").unwrap()].into(),
        created_at: START,
        card: Default::default(),
    };
    t.add_role(role.clone()).await;
    let mut bob = t
        .store
        .user_by_username(t.tenant, "bob")
        .await
        .unwrap()
        .unwrap();
    bob.roles.insert(role.id);
    t.put_user(bob).await;

    // Nobody, not even a full administrator, can register an application that
    // collects tokens for IAMS.
    for user in ["bob", "admin"] {
        let tok = token(&t, user, "clients").await;
        for scope in ["iams:admin", "iams:admin:roles", "iams:account"] {
            let body = json!({"name": "x", "redirect_uris": ["https://evil.example/cb"], "scopes": ["openid", scope]});
            let r = send(&t, api(Method::POST, "/admin/v1/clients", &tok, Some(body))).await;
            assert_eq!(
                r.status,
                StatusCode::FORBIDDEN,
                "{user} {scope}: {}",
                r.body
            );
        }
    }
    assert_eq!(t.store.list_clients(t.tenant).await.unwrap().len(), 1);

    // Nor can Bob take over one that exists: "portal" may call the admin API.
    let bob = token(&t, "bob", "clients").await;
    let rotate = |id: &str, tok: &str| {
        api(
            Method::POST,
            &format!("/admin/v1/clients/{id}/rotate-secret"),
            tok,
            None,
        )
    };
    let r = send(&t, rotate("portal", &bob)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    let path = "/admin/v1/clients/portal/backchannel-logout-uri";
    let r = send(&t, api(Method::PUT, path, &bob, Some(json!({"uri": null})))).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    let body =
        json!({"name": "Wiki", "redirect_uris": ["https://wiki.example/cb"], "scopes": ["openid"]});
    let r = send(&t, api(Method::POST, "/admin/v1/clients", &bob, Some(body))).await;
    let wiki = r.json()["client_id"].as_str().unwrap().to_string();
    assert_eq!(send(&t, rotate(&wiki, &bob)).await.status, StatusCode::OK);
}

#[tokio::test]
async fn creating_a_user_cannot_hand_out_roles() {
    let t = setup().await;
    let tok = token(&t, "admin", "users").await;
    let body = json!({"username": "mallory", "roles": ["iam-admin"]});
    let r = send(&t, api(Method::POST, "/admin/v1/users", &tok, Some(body))).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("iams:admin:roles"), "{}", r.body);
    assert!(
        t.store
            .user_by_username(t.tenant, "mallory")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn the_admin_api_can_have_a_door_of_its_own() {
    let t = setup_with(|mut s| {
        s.separate_admin = true;
        s
    })
    .await;
    let tok = token(&t, "admin", "users").await;
    let list = || api(Method::GET, "/admin/v1/users", &tok, None);
    // Not refused: not there at all.
    let r = send(&t, list()).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    let inside = T {
        app: t.admin_app.clone(),
        ..t
    };
    let r = send(&inside, list()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.header(header::X_CONTENT_TYPE_OPTIONS), "nosniff");
    // And that door leads nowhere else.
    for path in [
        "/authorize",
        "/account/v1/me",
        "/jwks.json",
        "/security/alert",
    ] {
        let r = send(&inside, api(Method::GET, path, &tok, None)).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}");
    }
}

#[derive(Debug, Default)]
struct Inbox(Mutex<Vec<Alert>>);

impl AlertSink for Inbox {
    fn deliver(&self, alert: Alert) {
        self.0.lock().unwrap().push(alert);
    }
}

impl Inbox {
    /// Alerts other than sign-ins: recipient and kind.
    fn take(&self) -> Vec<(String, AlertKind)> {
        std::mem::take(&mut *self.0.lock().unwrap())
            .into_iter()
            .filter(|a| a.kind != AlertKind::NewSignIn)
            .map(|a| (a.to, a.kind))
            .collect()
    }
}

#[tokio::test]
async fn administrators_hear_about_what_their_account_does() {
    let inbox = Arc::new(Inbox::default());
    let sink = inbox.clone();
    let t = setup_with(|mut s| {
        s.provider.alerts = Some(sink);
        s
    })
    .await;
    let bob = user_id(&t, "bob").await;
    let admin = "admin@acme.example".to_string();
    let did = |what: &str| (admin.clone(), AlertKind::AdminAction { what: what.into() });

    let tok = token(&t, "admin", "roles").await;
    let body = json!({"role": "helpdesk"});
    let path = format!("/admin/v1/users/{bob}/roles");
    send(&t, api(Method::POST, &path, &tok, Some(body))).await;
    assert_eq!(inbox.take(), [did("gave bob the role helpdesk")]);
    let path = format!("{path}/helpdesk");
    send(&t, api(Method::DELETE, &path, &tok, None)).await;
    assert_eq!(inbox.take(), [did("removed the role helpdesk from bob")]);
    let tok = token(&t, "admin", "users").await;
    for action in ["disable", "enable"] {
        let path = format!("/admin/v1/users/{bob}/{action}");
        assert!(
            send(&t, api(Method::POST, &path, &tok, None))
                .await
                .status
                .is_success()
        );
    }
    assert_eq!(
        inbox.take(),
        [
            did("disabled the account bob"),
            did("enabled the account bob")
        ]
    );

    let tok = token(&t, "admin", "recovery").await;
    send(
        &t,
        api(
            Method::POST,
            &format!("/admin/v1/users/{bob}/mfa/reset"),
            &tok,
            None,
        ),
    )
    .await;
    let bob_mail = "bob@acme.example".to_string();
    assert_eq!(
        inbox.take(),
        [
            (bob_mail.clone(), AlertKind::MfaReset),
            did("reset two-step verification for bob")
        ]
    );

    // Redirecting someone's alerts tells the old address.
    let link = |i: usize| {
        let all = inbox.0.lock().unwrap();
        all[all.len() - i]
            .link
            .split_once("?t=")
            .unwrap()
            .1
            .to_string()
    };
    sign_in(&t, "bob", "openid").await;
    let earlier = link(1);
    t.clock.advance(5);
    let opens = async |link: &str| {
        let page = format!("/security/alert?t={link}");
        let req = Request::get(page).body(Body::empty()).unwrap();
        send(&t, req).await.status
    };
    assert_eq!(opens(&earlier).await, StatusCode::OK);
    let tok = token(&t, "admin", "users").await;
    let path = format!("/admin/v1/users/{bob}/email");
    let set = |to: &str| api(Method::PUT, &path, &tok, Some(json!({ "email": to })));
    let r = send(&t, set("bob@evil.example")).await;
    assert_eq!(r.json()["email"], "bob@evil.example");
    // Links already in that mailbox stop working; the notice's own does not.
    assert_eq!(opens(&earlier).await, StatusCode::GONE);
    assert_eq!(opens(&link(2)).await, StatusCode::OK);
    assert_eq!(
        inbox.take(),
        [
            (bob_mail, AlertKind::EmailChanged),
            did("changed the e-mail address of bob")
        ]
    );
    assert_eq!(
        send(&t, set("nonsense")).await.status,
        StatusCode::BAD_REQUEST
    );
    send(&t, set("bob@evil.example")).await;
    assert!(inbox.take().is_empty(), "nothing changed");

    // Someone below cannot redirect an administrator's alerts.
    let helen = token(&t, "helen", "users").await;
    let path = format!("/admin/v1/users/{}/email", user_id(&t, "admin").await);
    let body = Some(json!({"email": "helen@acme.example"}));
    let r = send(&t, api(Method::PUT, &path, &helen, body)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

/// From the admin API, as somebody uses it who stands in for the help desk for a
/// day.
#[tokio::test]
async fn a_role_for_some_hours_ends_by_itself() {
    let t = setup_with(|mut s| {
        s.provider.config.admin_role_max = 24 * 3600;
        s
    })
    .await;
    let roles = access(&sign_in(&t, "admin", "openid iams:admin:roles").await);
    let bob = user_id(&t, "bob").await;
    let path = format!("/admin/v1/users/{bob}/roles");
    let give = |body: Value| api(Method::POST, &path, &roles, Some(body));
    let lent = |hours: Value| give(json!({ "role": "helpdesk", "hours": hours }));
    for (request, why) in [
        (give(json!({ "role": "helpdesk" })), "up to 24 hours"),
        (lent(json!(25)), "up to 24 hours"),
        (lent(json!(0)), "between 1 and"),
        (lent(json!(99_999_999)), "between 1 and"),
        (lent(json!(-1)), "hours"),
    ] {
        let r = send(&t, request).await;
        assert!(r.status.is_client_error(), "{}", r.body);
        assert!(r.body.contains(why), "{why}: {}", r.body);
    }
    let r = send(&t, lent(json!(8))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let helpdesk = r.json()["roles"][0].as_str().unwrap().to_string();
    assert_eq!(r.json()["role_ends"][&helpdesk], START + 8 * 3600);
    // Before it ends, it can't be put off by mistake.
    t.clock.advance(60);
    let r = send(&t, lent(json!(9))).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
    assert_eq!(r.json()["error"], "has_role");

    let look = async || {
        let token = access(&sign_in(&t, "bob", "openid iams:admin:users").await);
        let r = send(&t, api(Method::GET, "/admin/v1/users", &token, None)).await;
        (r.status, token)
    };
    t.clock.advance(8 * 3600 - 120);
    let (status, token) = look().await;
    assert_eq!(status, StatusCode::OK);
    // Within that very minute, also for somebody who is signed in.
    t.clock.advance(60);
    let r = send(&t, api(Method::GET, "/admin/v1/users", &token, None)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    assert_eq!(look().await.0, StatusCode::FORBIDDEN);

    // It doesn't look as if it were still there, and can be given again.
    let roles = access(&sign_in(&t, "admin", "openid iams:admin:roles").await);
    let users = access(&sign_in(&t, "admin", "openid iams:admin:users").await);
    let shown = async || {
        let path = format!("/admin/v1/users/{bob}");
        send(&t, api(Method::GET, &path, &users, None)).await.json()
    };
    let bob = shown().await;
    assert_eq!(bob["roles"], json!([]));
    assert!(bob.get("role_ends").is_none(), "{bob}");
    let again = json!({ "role": "helpdesk", "hours": 1 });
    let r = send(&t, api(Method::POST, &path, &roles, Some(again))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(shown().await["roles"], json!([helpdesk]));
    let gone = format!("{path}/helpdesk");
    let r = send(&t, api(Method::DELETE, &gone, &roles, None)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(shown().await["roles"], json!([]));
    let alarms = t.audit.records();
    let alarms = alarms.iter().filter(|r| r.action == "system.keeper_alarm");
    assert_eq!(alarms.count(), 0);
}

/// The server says so itself. The key keeper would refuse all of this, too, but
/// takes a server that asks for it for one that has been broken into.
#[tokio::test]
async fn whoever_stands_in_can_not_stay_with_the_help_of_others() {
    let t = setup_with(|mut s| {
        s.provider.config.admin_role_max = 24 * 3600;
        s
    })
    .await;
    let roles = access(&sign_in(&t, "admin", "openid iams:admin:roles").await);
    let (bob, helen) = (user_id(&t, "bob").await, user_id(&t, "helen").await);
    // The limit is for roles that make administrators, not for others.
    let guest = json!({ "name": "guest", "permissions": [] });
    let r = send(
        &t,
        api(Method::POST, "/admin/v1/roles", &roles, Some(guest)),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    for role in [
        json!({ "role": "guest" }),
        json!({ "role": "helpdesk", "hours": 8 }),
    ] {
        let path = format!("/admin/v1/users/{bob}/roles");
        let r = send(&t, api(Method::POST, &path, &roles, Some(role))).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    }

    // Bob stands in for eight hours.
    let roles = access(&sign_in(&t, "bob", "openid iams:admin:roles").await);
    let recovery = access(&sign_in(&t, "bob", "openid iams:admin:recovery").await);
    let users = access(&sign_in(&t, "bob", "openid iams:admin:users").await);
    let friend = json!({ "username": "friend" });
    let r = send(
        &t,
        api(Method::POST, "/admin/v1/users", &users, Some(friend)),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let friend = r.json()["id"].as_str().unwrap().to_string();
    let path = format!("/admin/v1/users/{friend}/roles");
    let give = |hours: u64| {
        let body = json!({ "role": "helpdesk", "hours": hours });
        api(Method::POST, &path, &roles, Some(body))
    };
    let r = send(&t, give(9)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    assert!(r.body.contains("for longer than you hold it"), "{}", r.body);
    let r = send(&t, give(8)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // Helen can do the same as he, but for good.
    let reset = format!("/admin/v1/users/{helen}/mfa/reset");
    let r = send(&t, api(Method::POST, &reset, &recovery, None)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    assert!(r.body.contains("for longer than you"), "{}", r.body);
    // To stop her, if that isn't her any more, is another matter.
    let disable = format!("/admin/v1/users/{helen}/disable");
    let r = send(&t, api(Method::POST, &disable, &users, None)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);

    let records = t.audit.records();
    let count = |action: &str| records.iter().filter(|r| r.action == action).count();
    assert_eq!(count("authz.escalation_blocked"), 1);
    assert_eq!(count("authz.target_out_of_reach"), 1);
    assert_eq!(count("system.keeper_alarm"), 0);
}
