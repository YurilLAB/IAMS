//! HTTP-level tests: drive the router like a browser and an API client would.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use base64::Engine;
use http_body_util::BodyExt;
use iams_audit::{AuditLog, MemorySink};
use iams_core::model::{ClientKind, OAuthClient, Role, Tenant, User};
use iams_core::password::PasswordHasher;
use iams_core::policy::PasswordPolicy;
use iams_core::{ManualClock, MemoryStore, Permission, RoleId, Store, TenantId};
use iams_crypto::{Algorithm, KeyRing, SealKey, SigningKey, hash, random};
use iams_mfa::totp;
use iams_oidc::{Provider, ProviderConfig};
use iams_server::{AppState, router};
use serde_json::{Value, json};
use tower::ServiceExt;

const ISSUER: &str = "http://localhost:8080";
const REDIRECT: &str = "http://localhost:9000/cb";
const PASSWORD: &str = "a long and sturdy passphrase";
const START: u64 = 1_800_000_000;
const AUDIT_KEY: [u8; 32] = [3; 32];

struct T {
    app: Router,
    clock: Arc<ManualClock>,
    audit: Arc<MemorySink>,
    secret: String,
    store: Arc<dyn Store>,
    tenant: TenantId,
}

async fn setup() -> T {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let hasher = PasswordHasher::insecure_fast_for_tests();
    let tenant = Tenant {
        id: TenantId::generate(),
        slug: "acme".into(),
        name: "Acme".into(),
        created_at: START,
    };
    store.create_tenant(tenant.clone()).await.unwrap();
    let role = |name: &str, perms: &[&str]| Role {
        id: RoleId::generate(),
        tenant_id: tenant.id,
        name: name.into(),
        description: None,
        permissions: perms
            .iter()
            .map(|p| Permission::parse(p).unwrap())
            .collect(),
        created_at: START,
    };
    let admin_role = role("iam-admin", &["iams:*"]);
    let helpdesk = role(
        "helpdesk",
        &[
            "iams:users:*",
            "iams:roles:read",
            "iams:roles:write",
            "iams:roles:assign",
        ],
    );
    store.create_role(admin_role.clone()).await.unwrap();
    store.create_role(helpdesk.clone()).await.unwrap();
    for (name, role) in [
        ("admin", Some(&admin_role)),
        ("helen", Some(&helpdesk)),
        ("bob", None),
    ] {
        let mut u = User::new(tenant.id, name.into(), START);
        u.email = Some(format!("{name}@acme.example"));
        u.password_hash = Some(hasher.hash(PASSWORD).unwrap());
        if let Some(r) = role {
            u.roles.insert(r.id);
        }
        store.create_user(u).await.unwrap();
    }
    let secret = random::token();
    store
        .create_client(OAuthClient {
            client_id: "portal".into(),
            tenant_id: tenant.id,
            name: "Acme <Portal>".into(),
            kind: ClientKind::Confidential {
                secret_hash: hasher.hash(&secret).unwrap(),
            },
            redirect_uris: vec![REDIRECT.into()],
            allowed_scopes: [
                "openid",
                "profile",
                "email",
                "offline_access",
                "iams:admin",
                "iams:account",
            ]
            .into_iter()
            .map(String::from)
            .collect::<BTreeSet<_>>(),
            created_at: START,
        })
        .await
        .unwrap();

    let clock = Arc::new(ManualClock::new(START));
    let audit = Arc::new(MemorySink::default());
    let provider = Provider {
        store: store.clone(),
        keys: Arc::new(KeyRing::new(SigningKey::generate(Algorithm::ES256))),
        clock: clock.clone(),
        hasher,
        seal: Arc::new(SealKey::new(&[5; 32])),
        audit: Arc::new(AuditLog::new(AUDIT_KEY, Box::new(audit.clone()), None)),
        config: ProviderConfig::new(ISSUER),
    };
    let state = Arc::new(AppState::new(provider, PasswordPolicy::default()));
    T {
        app: router(state),
        clock,
        audit,
        secret,
        store,
        tenant: tenant.id,
    }
}

struct Resp {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|_| panic!("not JSON: {}", self.body))
    }
    fn header(&self, name: header::HeaderName) -> &str {
        self.headers
            .get(name)
            .map(|v| v.to_str().unwrap())
            .unwrap_or_default()
    }
}

async fn send(t: &T, req: Request<Body>) -> Resp {
    let res = t.app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    Resp {
        status,
        headers,
        body: String::from_utf8_lossy(&bytes).into_owned(),
    }
}

fn form(pairs: &[(&str, &str)]) -> String {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        s.append_pair(k, v);
    }
    s.finish()
}

fn post_form(uri: &str, body: String, extra: &[(header::HeaderName, String)]) -> Request<Body> {
    let mut b = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    for (k, v) in extra {
        b = b.header(k, v);
    }
    b.body(Body::from(body)).unwrap()
}

fn api(method: Method, uri: &str, token: &str, body: Option<Value>) -> Request<Body> {
    let b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    match body {
        Some(v) => b
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(v.to_string()))
            .unwrap(),
        None => b.body(Body::empty()).unwrap(),
    }
}

fn basic(t: &T) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("portal:{}", t.secret))
    )
}

fn hidden_pending(html: &str) -> String {
    let marker = "name=\"pending\" value=\"";
    let start = html.find(marker).expect("pending field") + marker.len();
    html[start..start + html[start..].find('"').unwrap()].to_string()
}

fn flow_cookie(r: &Resp) -> String {
    let set = r.header(header::SET_COOKIE);
    assert!(
        set.contains("HttpOnly") && set.contains("SameSite=Strict"),
        "{set}"
    );
    set.split(';').next().unwrap().to_string()
}

struct Flow {
    pending: String,
    cookie: String,
    verifier: String,
}

async fn start_flow(t: &T, scope: &str) -> Flow {
    let verifier = random::token();
    let query = form(&[
        ("response_type", "code"),
        ("client_id", "portal"),
        ("redirect_uri", REDIRECT),
        ("scope", scope),
        ("state", "xyz"),
        ("code_challenge", &hash::pkce_s256(&verifier)),
        ("code_challenge_method", "S256"),
    ]);
    let r = send(
        t,
        Request::get(format!("/authorize?{query}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(
        r.body.contains("Acme &lt;Portal&gt;"),
        "client name must be escaped"
    );
    Flow {
        pending: hidden_pending(&r.body),
        cookie: flow_cookie(&r),
        verifier,
    }
}

async fn submit_password(t: &T, f: &Flow, user: &str, pw: &str) -> Resp {
    send(
        t,
        post_form(
            "/login",
            form(&[
                ("pending", &f.pending),
                ("username", user),
                ("password", pw),
            ]),
            &[(header::COOKIE, f.cookie.clone())],
        ),
    )
    .await
}

async fn exchange(t: &T, f: &Flow, location: &str) -> Value {
    assert!(location.starts_with(REDIRECT), "{location}");
    let url = url::Url::parse(location).unwrap();
    let get = |k: &str| {
        url.query_pairs()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.into_owned())
    };
    assert_eq!(get("state").as_deref(), Some("xyz"));
    assert_eq!(get("iss").as_deref(), Some(ISSUER));
    let r = send(
        t,
        post_form(
            "/token",
            form(&[
                ("grant_type", "authorization_code"),
                ("code", &get("code").unwrap()),
                ("redirect_uri", REDIRECT),
                ("code_verifier", &f.verifier),
            ]),
            &[(header::AUTHORIZATION, basic(t))],
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.header(header::CACHE_CONTROL), "no-store");
    assert_eq!(r.header(header::PRAGMA), "no-cache");
    r.json()
}

/// Password-only sign-in, returning the token response.
async fn sign_in(t: &T, user: &str, scope: &str) -> Value {
    let f = start_flow(t, scope).await;
    let r = submit_password(t, &f, user, PASSWORD).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert!(r.header(header::SET_COOKIE).contains("Max-Age=0"));
    exchange(t, &f, r.header(header::LOCATION)).await
}

fn access(tokens: &Value) -> String {
    tokens["access_token"].as_str().unwrap().to_string()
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
    // Admin token without the iams:admin scope.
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
    let bob = sign_in(&t, "bob", "openid iams:admin").await;
    let r = send(&t, api(Method::GET, "/admin/v1/users", &access(&bob), None)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.json()["error"], "forbidden");

    // Right scope and permission.
    let admin = sign_in(&t, "admin", "openid iams:admin").await;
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
    let helen = access(&sign_in(&t, "helen", "openid iams:admin").await);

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

    let users = send(&t, api(Method::GET, "/admin/v1/users", &helen, None))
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
    let bob = access(&sign_in(&t, "bob", "openid iams:admin").await);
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
    let admin = access(&sign_in(&t, "admin", "openid iams:admin").await);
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
            &admin,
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
            &admin,
            Some(json!({"name": "Wiki", "redirect_uris": ["https://wiki.acme.example/oidc"], "scopes": ["openid"]})),
        ),
    )
    .await;
    assert_eq!(client.status, StatusCode::CREATED);
    let c = client.json();
    assert!(c["client_id"].as_str().unwrap().starts_with("c_"));
    assert_eq!(c["client_secret"].as_str().unwrap().len(), 43);
}

#[tokio::test]
async fn disabling_a_user_cuts_off_their_sessions() {
    let t = setup().await;
    let bob = sign_in(&t, "bob", "openid offline_access").await;
    let admin = access(&sign_in(&t, "admin", "openid iams:admin").await);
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
