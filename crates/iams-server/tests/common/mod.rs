//! Shared test harness.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]
pub mod faulty;

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use base64::Engine;
use http_body_util::BodyExt;
use iams_audit::{AuditLog, MemorySink};
use iams_core::model::{Card, ClientKind, OAuthClient, Role, Tenant, User};
use iams_core::password::PasswordHasher;
use iams_core::{Clock, ManualClock, Permission, RoleId, Store, TenantId};
use iams_crypto::{Algorithm, KeyRing, SealKey, SigningKey, hash, random};
use iams_oidc::authority::{Authority, GuardedStore, Keys, LocalAuthority, Proof, Rules, Source};
use iams_oidc::defence::{NOTABLE, NewBrowserCode, SHARED, kind_of};
use iams_oidc::pages::Pages;
use iams_oidc::{PasskeyPolicy, Provider, ProviderConfig};
use iams_server::{AppState, admin_router, router};
use serde_json::Value;
use tower::ServiceExt;

pub const ISSUER: &str = "http://localhost:8080";
pub const REDIRECT: &str = "http://localhost:9000/cb";
pub const PASSWORD: &str = "a long and sturdy passphrase";
pub const START: u64 = 1_800_000_000;
/// What decoys are made from.
pub const DECOYS: [u8; 32] = [3; 32];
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
    /// The authority as it was before the server listened: signs whatever a
    /// test needs.
    pub setup: LocalAuthority,
    /// What the store has, whoever has signed it.
    pub raw: Arc<dyn Store>,
    pub keys: Arc<KeyRing>,
    pub state: Arc<AppState>,
}

impl T {
    pub async fn add_client(&self, client: OAuthClient) {
        let signed = ask(&self.setup).change_client(None, client, Proof::Setup);
        self.store.create_client(signed.unwrap()).await.unwrap();
    }

    pub async fn add_role(&self, role: Role) {
        let signed = ask(&self.setup).sign_role(role, Proof::Setup);
        self.store.create_role(signed.unwrap()).await.unwrap();
    }

    pub async fn put_user(&self, user: User) {
        let signed = ask(&self.setup).change_user(None, Box::new(user), Proof::Setup);
        self.store.update_user(*signed.unwrap()).await.unwrap();
    }
}

pub fn ask(authority: &LocalAuthority) -> &dyn Authority {
    authority
}

pub async fn setup() -> T {
    setup_with(|s| s).await
}

/// A system that says who works at Acme, with this token.
pub fn source(name: &str, token: &str) -> Source {
    Source {
        name: name.into(),
        // The right one comes later.
        tenant: TenantId::generate(),
        token_hash: hash::fingerprint(token),
        expires: START + 300 * 24 * 60 * 60,
        networks: Vec::new(),
        email_domains: vec!["acme.example".into()],
        most_disabled: 5,
        changes_addresses: false,
    }
}

/// Setup with a customised application state (rate limits, proxies, ...).
pub async fn setup_with(customise: impl FnOnce(AppState) -> AppState) -> T {
    setup_at(START, customise).await
}

/// A bounded approval fixture shares real process clocks.
pub async fn setup_at(start: u64, customise: impl FnOnce(AppState) -> AppState) -> T {
    setup_on(start, default_store().await, customise).await
}

pub async fn setup_on(
    start: u64,
    raw: Arc<dyn Store>,
    customise: impl FnOnce(AppState) -> AppState,
) -> T {
    setup_with_cost(
        start,
        raw,
        PasswordHasher::insecure_fast_for_tests,
        customise,
    )
    .await
}

/// A separate process uses the deployed Argon2id policy. Pre-enroll
/// with those parameters there so sign-in need not upgrade a test hash.
pub(crate) async fn setup_with_cost(
    start: u64,
    raw: Arc<dyn Store>,
    make_hasher: fn() -> PasswordHasher,
    customise: impl FnOnce(AppState) -> AppState,
) -> T {
    let hasher = make_hasher();
    let clock = Arc::new(ManualClock::new(start));
    let audit = Arc::new(MemorySink::default());
    let config = ProviderConfig {
        login_min_response: std::time::Duration::ZERO,
        // The passkey page would come before every redirect; its own
        // tests switch it on.
        passkeys: PasskeyPolicy::Off,
        // Its own tests switch this on, too.
        new_browser_code: NewBrowserCode::Never,
        // Most tests sign in with a password alone; `segmentation.rs`
        // switches this on.
        admin_requires_mfa: false,
        ..ProviderConfig::new(ISSUER)
    };
    let keys = Arc::new(KeyRing::new(SigningKey::generate(Algorithm::ES256)));
    let log = audit_log(&audit);
    let setup = authority_with_cost(&keys, &config, &clock, &log, make_hasher());
    let store = guarded(&raw, &setup, clock.clone(), &log);
    let tenant = Tenant {
        id: TenantId::generate(),
        slug: "acme".into(),
        name: "Acme".into(),
        created_at: start,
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
        created_at: start,
        card: Card::default(),
    };
    let sign_role = |role| ask(&setup).sign_role(role, Proof::Setup).unwrap();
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
    store
        .create_role(sign_role(admin_role.clone()))
        .await
        .unwrap();
    store
        .create_role(sign_role(helpdesk.clone()))
        .await
        .unwrap();
    for (name, role) in [
        ("admin", Some(&admin_role)),
        ("helen", Some(&helpdesk)),
        ("bob", None),
    ] {
        let mut u = User::new(tenant.id, name.into(), start);
        u.email = Some(format!("{name}@acme.example"));
        u.password_hash = Some(hasher.hash(PASSWORD).unwrap());
        if let Some(r) = role {
            u.roles.insert(r.id);
        }
        let u = ask(&setup).change_user(None, Box::new(u), Proof::Setup);
        store.create_user(*u.unwrap()).await.unwrap();
    }
    let secret = random::token();
    let portal = ask(&setup).change_client(
        None,
        OAuthClient {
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
            backchannel_logout_uri: None,
            networks: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            own_sign_in: false,
            created_at: start,
            card: Card::default(),
        },
        Proof::Setup,
    );
    store.create_client(portal.unwrap()).await.unwrap();

    let authority = authority_with_cost(&keys, &config, &clock, &log, make_hasher());
    let known = (tenant.id, secret);
    instance_with(
        (raw, clock.clone(), keys),
        known,
        (audit, log),
        config,
        (setup, clock),
        authority,
        |mut s| {
            s.provider.hasher = make_hasher();
            customise(s)
        },
    )
}

/// Another instance with the same keys and the same database. It has a clock and
/// an audit log of its own.
pub fn another(t: &T, customise: impl FnOnce(AppState) -> AppState) -> T {
    let clock = Arc::new(ManualClock::new(t.clock.now()));
    let config = t.state.provider.config.clone();
    let audit = Arc::new(MemorySink::default());
    let log = audit_log(&audit);
    let setup = authority_of(&t.keys, &config, &clock, &log);
    let shared = (t.raw.clone(), clock, t.keys.clone());
    let known = (t.tenant, t.secret.clone());
    let new = instance(shared, known, (audit, log), config, setup, customise);
    // As they do some seconds after a start.
    let both = [t, &new].map(|t| &*t.state.provider.authority);
    let signs = both.map(|a| a.tell_keepers(None, vec![]).unwrap().sign);
    for authority in both {
        let signs = Some(signs.to_vec());
        authority.hear_keepers(vec![], signs).unwrap();
    }
    new
}

/// The same instance after a restart. It has its audit log, and nothing else.
pub fn restarted(t: &T, customise: impl FnOnce(AppState) -> AppState) -> T {
    restarted_as(t, t.state.provider.config.clone(), customise)
}

/// The same with other settings, also for whatever the authority hears before the server is
/// there.
pub fn restarted_as(
    t: &T,
    config: ProviderConfig,
    customise: impl FnOnce(AppState) -> AppState,
) -> T {
    let clock = Arc::new(ManualClock::new(t.clock.now()));
    let audit = t.audit.clone();
    let log = audit_log(&audit);
    let setup = authority_of(&t.keys, &config, &clock, &log);
    let shared = (t.raw.clone(), clock, t.keys.clone());
    let known = (t.tenant, t.secret.clone());
    instance(shared, known, (audit, log), config, setup, customise)
}

/// It goes on after what is in there.
pub(crate) fn audit_log(sink: &Arc<MemorySink>) -> Arc<AuditLog> {
    let last = sink.records().last().cloned();
    Arc::new(
        AuditLog::new(AUDIT_KEY, Box::new(sink.clone()), last.as_ref())
            .watching(NOTABLE)
            .sharing(SHARED)
            .sorted_by(kind_of),
    )
}

pub(crate) fn authority_of(
    keys: &Arc<KeyRing>,
    config: &ProviderConfig,
    clock: &Arc<impl Clock + 'static>,
    log: &Arc<AuditLog>,
) -> LocalAuthority {
    authority_with_cost(
        keys,
        config,
        clock,
        log,
        PasswordHasher::insecure_fast_for_tests(),
    )
}

fn authority_with_cost(
    keys: &Arc<KeyRing>,
    config: &ProviderConfig,
    clock: &Arc<impl Clock + 'static>,
    log: &Arc<AuditLog>,
    hasher: PasswordHasher,
) -> LocalAuthority {
    LocalAuthority::new(
        Keys {
            tokens: keys.clone(),
            records: SigningKey::from_secret_bytes(Algorithm::EdDSA, &[6; 32]).unwrap(),
            seal: SealKey::new(&[5; 32]),
            typing: [4; 32].into(),
            decoys: DECOYS.into(),
            saml: [6; 32].into(),
        },
        hasher,
        Rules::new(config, false, None),
        clock.clone(),
        log.clone(),
    )
    .with_appointers(config.appointers.clone())
}

fn guarded(
    raw: &Arc<dyn Store>,
    authority: &LocalAuthority,
    clock: Arc<dyn Clock>,
    log: &Arc<AuditLog>,
) -> Arc<dyn Store> {
    let key = authority.records_key().clone();
    Arc::new(GuardedStore::new(raw.clone(), key, log.clone(), clock))
}

fn instance(
    (raw, clock, keys): (Arc<dyn Store>, Arc<ManualClock>, Arc<KeyRing>),
    (tenant, secret): (TenantId, String),
    (audit, log): (Arc<MemorySink>, Arc<AuditLog>),
    config: ProviderConfig,
    setup: LocalAuthority,
    customise: impl FnOnce(AppState) -> AppState,
) -> T {
    let authority = authority_of(&keys, &config, &clock, &log);
    instance_with(
        (raw, clock.clone(), keys),
        (tenant, secret),
        (audit, log),
        config,
        (setup, clock),
        authority,
        customise,
    )
}

/// The setup clock may be frozen in a prior TOTP step. A live service
/// can instead share wall time with independent executors.
pub(crate) fn instance_with(
    (raw, service_clock, keys): (Arc<dyn Store>, Arc<dyn Clock>, Arc<KeyRing>),
    (tenant, secret): (TenantId, String),
    (audit, log): (Arc<MemorySink>, Arc<AuditLog>),
    config: ProviderConfig,
    (setup, clock): (LocalAuthority, Arc<ManualClock>),
    authority: LocalAuthority,
    customise: impl FnOnce(AppState) -> AppState,
) -> T {
    let authority = Arc::new(authority.with_history(&audit.records()));
    let store = guarded(&raw, &authority, service_clock.clone(), &log);
    let provider = Provider {
        watch: Arc::default(),
        pages: Some(Arc::new(Pages::new(&ask(&authority).watch_key().unwrap()))),
        store: store.clone(),
        authority: authority.clone(),
        keys: keys.clone(),
        clock: service_clock,
        hasher: PasswordHasher::insecure_fast_for_tests(),
        queues: Arc::default(),
        audit: log,
        breached: None,
        screened: Arc::default(),
        key_keepers: Arc::default(),
        alerts: None,
        config,
    };
    let mut state = customise(AppState::new(provider));
    for source in &mut state.sources {
        source.tenant = tenant;
        ask(&authority).add_source(source.clone()).unwrap();
    }
    let state = Arc::new(state);
    // As in a deployment, where one configuration file is for both.
    let recheck = state.provider.breached.is_some();
    let changes = state.admin_budget;
    authority.set_rules(Rules::new(&state.provider.config, recheck, changes));
    let named = ask(&authority).name_organisation(tenant, "acme".into(), false);
    named.unwrap();
    ask(&authority).open_for_business().unwrap();
    T {
        app: router(state.clone()),
        admin_app: admin_router(state.clone()),
        clock,
        audit,
        secret,
        store,
        tenant,
        setup,
        raw,
        keys,
        state,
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

/// Whether somebody who wrote this has got a tag, an attribute or a part of a script of their own
/// into the page. Read as browsers do: what is between quotes is a value, whatever it begins with.
pub fn breaks_out(page: &str, mark: &str) -> bool {
    let tag_of_theirs = format!("<{mark}");
    let mut rest = page;
    while let Some(at) = rest.find('<') {
        if rest[at..].starts_with(&tag_of_theirs) {
            return true;
        }
        rest = &rest[at + 1..];
        if !rest.starts_with(|c: char| c.is_ascii_alphabetic()) {
            continue;
        }
        let (mut quote, mut is_new, mut end) = (None, false, rest.len());
        for (at, c) in rest.char_indices() {
            match (quote, c) {
                (Some(open), _) if c == open => (quote, is_new) = (None, true),
                (Some(_), _) => {}
                (None, '>') => {
                    end = at;
                    break;
                }
                (None, '"' | '\'') => quote = Some(c),
                (None, _) if is_new && rest[at..].starts_with(mark) => return true,
                (None, _) => is_new = c.is_ascii_whitespace() || c == '/',
            }
        }
        let tag = &rest[..end];
        // Even in a value, nobody else's tags are there as they are.
        if tag.contains(&tag_of_theirs) {
            return true;
        }
        rest = &rest[end..];
        // No tags in there, and nothing that anybody else has written.
        if let Some(whole) = ["script", "style"]
            .iter()
            .find(|name| tag.starts_with(**name))
        {
            let inside = rest.find(&format!("</{whole}")).unwrap_or(rest.len());
            if rest[..inside].contains(mark) {
                return true;
            }
            rest = &rest[inside..];
        }
    }
    false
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
    /// The sign-in page.
    pub page: String,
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
        page: r.body,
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
    let r = send(t, exchange_request(t, f, location)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.header(header::CACHE_CONTROL), "no-store");
    assert_eq!(r.header(header::PRAGMA), "no-cache");
    r.json()
}

/// What the application sends to get its tokens.
pub fn exchange_request(t: &T, f: &Flow, location: &str) -> Request<Body> {
    assert!(location.starts_with(REDIRECT), "{location}");
    let url = url::Url::parse(location).unwrap();
    let get = |k: &str| {
        url.query_pairs()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.into_owned())
    };
    assert_eq!(get("state").as_deref(), Some("xyz"));
    assert_eq!(get("iss").as_deref(), Some(ISSUER));
    post_form(
        "/token",
        form(&[
            ("grant_type", "authorization_code"),
            ("code", &get("code").unwrap()),
            ("redirect_uri", REDIRECT),
            ("code_verifier", &f.verifier),
        ]),
        &[(header::AUTHORIZATION, basic(t))],
    )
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

/// An application that goes on being used for so many seconds.
pub async fn keep_using(t: &T, tokens: Value, secs: u64) -> Value {
    let mut tokens = tokens;
    for _ in 0..secs / 600 {
        t.clock.advance(600);
        tokens = refresh(t, tokens["refresh_token"].as_str().unwrap()).await;
    }
    tokens
}

pub async fn refresh(t: &T, refresh_token: &str) -> Value {
    let r = try_refresh(t, refresh_token, &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    r.json()
}

pub async fn try_refresh(
    t: &T,
    refresh_token: &str,
    extra: &[(header::HeaderName, String)],
) -> Resp {
    let mut headers = vec![(header::AUTHORIZATION, basic(t))];
    headers.extend_from_slice(extra);
    send(
        t,
        post_form(
            "/token",
            form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token),
            ]),
            &headers,
        ),
    )
    .await
}

/// Store for protocol tests: in-memory by default; a fresh PostgreSQL schema
/// when `IAMS_TEST_STORE=postgres` (and `IAMS_TEST_DATABASE_URL`) are set, so
/// every protocol and attack test can be run against both backends.
pub async fn default_store() -> std::sync::Arc<dyn iams_core::Store> {
    if std::env::var("IAMS_TEST_STORE").as_deref() == Ok("postgres") {
        let url = std::env::var("IAMS_TEST_DATABASE_URL")
            .expect("IAMS_TEST_STORE=postgres needs IAMS_TEST_DATABASE_URL");
        // Not the process ID: the system gives those out again.
        let schema = format!("p{}", iams_core::UserId::generate()).replace('-', "");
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
        iams_core::conformance::observed("pg-http");
        std::sync::Arc::new(store)
    } else {
        std::sync::Arc::new(iams_core::MemoryStore::new())
    }
}
