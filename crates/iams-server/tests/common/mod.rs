//! Shared test harness.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]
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
use iams_core::{ManualClock, Permission, RoleId, Store, TenantId};
use iams_crypto::{Algorithm, KeyRing, SealKey, SigningKey, hash, random};
use iams_oidc::{PasskeyPolicy, Provider, ProviderConfig};
use iams_server::{AppState, admin_router, router};
use serde_json::Value;
use tower::ServiceExt;

pub const ISSUER: &str = "http://localhost:8080";
pub const REDIRECT: &str = "http://localhost:9000/cb";
pub const PASSWORD: &str = "a long and sturdy passphrase";
pub const START: u64 = 1_800_000_000;
pub const AUDIT_KEY: [u8; 32] = [3; 32];

pub struct T {
    pub app: Router,
    /// The separate admin listener.
    pub admin_app: Router,
    pub clock: Arc<ManualClock>,
    pub audit: Arc<MemorySink>,
    pub secret: String,
    pub store: Arc<dyn Store>,
    pub tenant: TenantId,
}

pub async fn setup() -> T {
    setup_with(|s| s).await
}

/// Setup with a customised application state (rate limits, proxies, ...).
pub async fn setup_with(customise: impl FnOnce(AppState) -> AppState) -> T {
    let store: Arc<dyn Store> = default_store().await;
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
        breached: None,
        screened: Arc::default(),
        alerts: None,
        config: ProviderConfig {
            login_min_response: std::time::Duration::ZERO,
            // The passkey page would come before every redirect; its own
            // tests switch it on.
            passkeys: PasskeyPolicy::Off,
            // Most tests sign in with a password alone; `segmentation.rs`
            // switches this on.
            admin_requires_mfa: false,
            ..ProviderConfig::new(ISSUER)
        },
    };
    let state = Arc::new(customise(AppState::new(
        provider,
        PasswordPolicy::default(),
    )));
    T {
        app: router(state.clone()),
        admin_app: admin_router(state),
        clock,
        audit,
        secret,
        store,
        tenant: tenant.id,
    }
}

pub struct Resp {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: String,
}

impl Resp {
    pub fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|_| panic!("not JSON: {}", self.body))
    }
    pub fn header(&self, name: header::HeaderName) -> &str {
        self.headers
            .get(name)
            .map(|v| v.to_str().unwrap())
            .unwrap_or_default()
    }
}

pub async fn send(t: &T, req: Request<Body>) -> Resp {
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

pub fn form(pairs: &[(&str, &str)]) -> String {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        s.append_pair(k, v);
    }
    s.finish()
}

pub fn post_form(uri: &str, body: String, extra: &[(header::HeaderName, String)]) -> Request<Body> {
    let mut b = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    for (k, v) in extra {
        b = b.header(k, v);
    }
    b.body(Body::from(body)).unwrap()
}

pub fn api(method: Method, uri: &str, token: &str, body: Option<Value>) -> Request<Body> {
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

pub fn basic(t: &T) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("portal:{}", t.secret))
    )
}

pub fn hidden_pending(html: &str) -> String {
    let marker = "name=\"pending\" value=\"";
    let start = html.find(marker).expect("pending field") + marker.len();
    html[start..start + html[start..].find('"').unwrap()].to_string()
}

pub fn flow_cookie(r: &Resp) -> String {
    let set = r.header(header::SET_COOKIE);
    assert!(
        set.contains("HttpOnly") && set.contains("SameSite=Strict"),
        "{set}"
    );
    set.split(';').next().unwrap().to_string()
}

pub struct Flow {
    pub pending: String,
    pub cookie: String,
    pub verifier: String,
}

pub async fn start_flow(t: &T, scope: &str) -> Flow {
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

pub async fn submit_password(t: &T, f: &Flow, user: &str, pw: &str) -> Resp {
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

pub async fn exchange(t: &T, f: &Flow, location: &str) -> Value {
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
pub async fn sign_in(t: &T, user: &str, scope: &str) -> Value {
    let f = start_flow(t, scope).await;
    let r = submit_password(t, &f, user, PASSWORD).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert!(r.header(header::SET_COOKIE).contains("Max-Age=0"));
    exchange(t, &f, r.header(header::LOCATION)).await
}

pub fn access(tokens: &Value) -> String {
    tokens["access_token"].as_str().unwrap().to_string()
}

/// Attach a TCP peer address, as the real server does via ConnectInfo.
pub fn from_peer(mut req: Request<Body>, peer: &str) -> Request<Body> {
    let addr: std::net::SocketAddr = format!("{peer}:40000").parse().unwrap();
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(addr));
    req
}

pub async fn user_id(t: &T, name: &str) -> String {
    t.store
        .user_by_username(t.tenant, name)
        .await
        .unwrap()
        .unwrap()
        .id
        .to_string()
}

pub async fn refresh(t: &T, refresh_token: &str) -> Value {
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

/// Store for protocol tests: in-memory by default; a fresh PostgreSQL schema
/// when `IAMS_TEST_STORE=postgres` (and `IAMS_TEST_DATABASE_URL`) are set, so
/// every protocol and attack test can be run against both backends.
pub async fn default_store() -> std::sync::Arc<dyn iams_core::Store> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);
    if std::env::var("IAMS_TEST_STORE").as_deref() == Ok("postgres") {
        let url = std::env::var("IAMS_TEST_DATABASE_URL")
            .expect("IAMS_TEST_STORE=postgres needs IAMS_TEST_DATABASE_URL");
        let schema = format!(
            "p{}_{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        );
        let store = iams_store_postgres::PostgresStore::connect(
            &url,
            iams_store_postgres::PostgresOptions {
                max_connections: 4,
                schema: Some(schema),
                ..Default::default()
            },
        )
        .await
        .expect("connect to test database");
        std::sync::Arc::new(store)
    } else {
        std::sync::Arc::new(iams_core::MemoryStore::new())
    }
}
