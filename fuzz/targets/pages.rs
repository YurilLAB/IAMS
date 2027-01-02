//! Whole requests to a server with accounts and an application in it, written as
//! text, with `===` between them:
//!
//! ```text
//! POST /login
//! cookie: {cookie}
//!
//! pending={pending}&username=bob&password=x
//! ```
//!
//! What is in braces is filled in. Whoever doesn't use `{password}`, `{secret}`,
//! `{session}`, `{token}`, `{hr}` or one of an administrator, such as `{users}`, knows
//! nothing and must get nothing: no token, no code. Neither does whoever has only
//! copied the cookie of a session that belongs to a computer (`{copied}`, and its
//! `{name}`). `{session}` alone never opens IAMS itself. And whatever is sent, no
//! answer breaks out of the page it is in or leads anywhere else.

#![no_main]

#[path = "../../crates/iams-server/tests/common/mod.rs"]
mod common;

use std::cell::RefCell;
use std::sync::LazyLock;

use axum::body::Body;
use axum::http::{HeaderName, HeaderValue, Method, Request, header};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::*;
use iams_core::model::{Card, ClientKind, OAuthClient};
use iams_crypto::dbsc::testing::Browser;
use iams_crypto::issued::Kind;
use iams_saml::request::AuthnRequest;
use libfuzzer_sys::fuzz_target;
use tokio::runtime::{Builder, Runtime};

/// After so many inputs, everything begins anew, or the memory fills up.
const FRESH_AFTER: usize = 300;
/// Of an application that isn't on the computer of whoever uses it.
const WIKI: &str = "https://wiki.acme.example/cb";
/// Of an application that only knows SAML.
const OLD: &str = "https://old.acme.example/acs";

struct Server {
    t: T,
    /// Bob's.
    id: String,
    used: usize,
}

thread_local! {
    static RUNTIME: Runtime = Builder::new_current_thread().enable_all().build().expect("a runtime");
    static SERVER: RefCell<Option<Server>> = const { RefCell::new(None) };
}

async fn fresh() -> Server {
    let t = setup_with(|mut s| {
        s.sources = vec![source("hr", &hr())];
        s.provider.config.session_max = 8 * 3600;
        s
    })
    .await;
    let wiki = OAuthClient {
        client_id: "wiki".into(),
        tenant_id: t.tenant,
        name: "Acme Wiki".into(),
        kind: ClientKind::Public,
        redirect_uris: vec![WIKI.into()],
        allowed_scopes: ["openid".into(), "iams:account".into()].into(),
        backchannel_logout_uri: None,
        networks: Vec::new(),
        post_logout_redirect_uris: vec![WIKI.into()],
        own_sign_in: false,
        created_at: START,
        card: Card::default(),
    };
    let saml = r#"{ "entity_id": "old", "attributes": { "mail": "email" }, "starts_here": true }"#;
    let saml = serde_json::from_str(saml).expect("settings");
    t.add_client(OAuthClient {
        client_id: "old".into(),
        kind: ClientKind::Saml(saml),
        redirect_uris: vec![OLD.into()],
        allowed_scopes: ["openid".into()].into(),
        post_logout_redirect_uris: Vec::new(),
        ..wiki.clone()
    })
    .await;
    t.add_client(wiki).await;
    let id = user_id(&t, "bob").await;
    Server { t, id, used: 0 }
}

/// Whose token to fill in, and what for.
const TOKENS: [(&str, &str, &str); 5] = [
    ("{token}", "bob", "openid profile email iams:account"),
    ("{users}", "admin", "openid iams:admin:users"),
    ("{clients}", "admin", "openid iams:admin:clients"),
    ("{roles}", "admin", "openid iams:admin:roles"),
    ("{recovery}", "admin", "openid iams:admin:recovery"),
];

/// The token of a system that says who works there.
fn hr() -> String {
    static TOKEN: LazyLock<String> = LazyLock::new(|| Kind::ProvisioningToken.generate());
    TOKEN.clone()
}

/// The cookie of a new session of Bob's, and what his browser needs to make a key for it.
async fn session(t: &T) -> (String, String) {
    let f = start_flow(t, "openid").await;
    let r = submit_password(t, &f, "bob", PASSWORD).await;
    let registration = r.headers.get("secure-session-registration");
    let registration = registration.and_then(|v| v.to_str().ok());
    let (_, rest) = registration
        .and_then(|r| r.split_once("challenge=\""))
        .expect("a challenge");
    let challenge = rest.split('"').next().unwrap_or_default();
    (cookie_of(&r), challenge.to_string())
}

fn cookie_of(r: &Resp) -> String {
    let mut set = r.headers.get_all(header::SET_COOKIE).iter();
    let set = set.find_map(|c| c.to_str().ok().filter(|c| c.starts_with("iams_session=")));
    let set = set.unwrap_or_else(|| panic!("no session: {} {}", r.status, r.body));
    set.split(';').next().unwrap_or_default().to_string()
}

/// What a thief finds who can read everything that a browser keeps, except its key,
/// after a while: the cookie, and what the browser calls the session.
async fn copied(t: &T) -> (String, String) {
    let (cookie, challenge) = session(t).await;
    let bind = Request::post("/session/bind")
        .header(header::COOKIE, cookie)
        .header(
            "secure-session-response",
            Browser::default().register(&challenge),
        );
    let r = send(t, bind.body(Body::empty()).expect("a request")).await;
    let name = r.json()["session_identifier"].as_str().map(String::from);
    (cookie_of(&r), name.expect("a name"))
}

/// What the application sends that only knows SAML.
fn saml_request(passive: bool) -> String {
    let request = AuthnRequest {
        id: "_1".into(),
        issuer: "old".into(),
        answer_to: None,
        destination: None,
        force: false,
        passive,
        name_format: None,
        contexts: Vec::new(),
    };
    form(&[("", &request.for_address())])[1..].into()
}

/// What goes on to that application, if anything does.
fn statement(body: &str) -> Option<String> {
    let (_, rest) = body.split_once("name=\"SAMLResponse\" value=\"")?;
    let document = STANDARD.decode(rest.split('"').next()?);
    let document = document.expect("Base64");
    let at = format!("<form method=\"post\" action=\"{OLD}\">");
    assert!(body.contains(&at), "{body}");
    Some(String::from_utf8(document).expect("text"))
}

fn parse(text: &str) -> Option<Request<Body>> {
    let (head, body) = text.split_once("\n\n").unwrap_or((text, ""));
    let mut lines = head.lines();
    let (method, path) = lines.next()?.split_once(' ')?;
    let method = Method::from_bytes(method.as_bytes()).ok()?;
    let mut request = Request::builder().method(method).uri(path);
    if !body.is_empty() {
        let kind = match body.starts_with('{') {
            true => "application/json",
            false => "application/x-www-form-urlencoded",
        };
        request = request.header(header::CONTENT_TYPE, kind);
    }
    for line in lines {
        let (name, value) = line.split_once(": ")?;
        let name = HeaderName::from_bytes(name.as_bytes()).ok()?;
        request = request.header(name, HeaderValue::from_str(value).ok()?);
    }
    request.body(Body::from(body.to_string())).ok()
}

fn check(input: &str, asked: &str, r: &Resp, knows_something: bool) {
    let about = || format!("{asked}\n---\n{} {:?}\n{}", r.status, r.headers, r.body);
    assert_ne!(r.status.as_u16(), 500, "{}", about());
    let is_page = r.header(header::CONTENT_TYPE).starts_with("text/html");
    if is_page && input.contains("x9") {
        assert!(!breaks_out(&r.body, "x9"), "{}", about());
    }
    if is_page {
        assert!(
            r.headers.contains_key(header::CONTENT_SECURITY_POLICY),
            "{}",
            about()
        );
    }
    let to = r.header(header::LOCATION);
    let is_ours = to.is_empty() || to.starts_with('/') && !to.starts_with("//");
    let is_theirs = [REDIRECT, WIKI].contains(&to.split('?').next().unwrap_or_default());
    assert!(
        is_ours || is_theirs || to.starts_with(&format!("{ISSUER}/")),
        "{}",
        about()
    );
    let said = statement(&r.body);
    if !knows_something {
        assert!(
            !said.is_some_and(|s| s.contains(":Assertion") || s.contains("status:Success")),
            "{}",
            about()
        );
        assert!(!to.contains("code="), "{}", about());
        let gives = |what: &str| r.body.contains(&format!("\"{what}\":\""));
        assert!(
            !gives("access_token") && !gives("refresh_token") && !gives("id_token"),
            "{}",
            about()
        );
        assert!(!r.body.contains("\"active\":true"), "{}", about());
        assert!(!r.body.contains("@acme.example"), "{}", about());
    }
}

async fn run(server: &mut Server, input: &str) {
    let t = &server.t;
    // Long enough for those who tried too often, too short for Bob to be one of
    // those who haven't been here for a long time.
    t.clock.advance(3 * 60 * 60);
    let mut tokens = Vec::new();
    for (name, user, scope) in TOKENS.iter().filter(|t| input.contains(t.0)) {
        tokens.push((name, access(&sign_in(t, user, scope).await)));
    }
    let only_session = tokens.is_empty() && input.contains("{session}");
    let session = match only_session {
        true => session(t).await.0,
        false => String::new(),
    };
    let copied = match input.contains("{copied}") || input.contains("{name}") {
        true => copied(t).await,
        false => Default::default(),
    };
    let knows_a_password = !tokens.is_empty()
        || ["{password}", "{secret}", "{hr}", PASSWORD]
            .iter()
            .any(|what| input.contains(what));
    let knows_something = knows_a_password || only_session;
    let f = start_flow(t, "openid").await;
    let (mut code, mut state) = (String::new(), String::new());
    for one in input.split("\n===\n").take(5) {
        let mut asked = one
            .replace("{pending}", &f.pending)
            .replace("{cookie}", &f.cookie)
            .replace("{verifier}", &f.verifier)
            .replace("{password}", &form(&[("", PASSWORD)])[1..])
            .replace("{secret}", &t.secret)
            .replace("{basic}", &basic(t))
            .replace("{hr}", &hr())
            .replace("{session}", &session)
            .replace("{copied}", &copied.0)
            .replace("{name}", &copied.1)
            .replace("{id}", &server.id)
            .replace("{request}", &saml_request(false))
            .replace("{passive}", &saml_request(true))
            .replace("{state}", &state)
            .replace("{code}", &code);
        for (name, token) in &tokens {
            asked = asked.replace(**name, token);
        }
        let Some(request) = parse(&asked) else {
            continue;
        };
        let only_reads = request.method() == Method::GET;
        let r = send(t, request).await;
        if !tokens.is_empty() && !only_reads && !r.status.is_client_error() {
            // Bob may have another password now.
            server.used = FRESH_AFTER;
        }
        let to = r.header(header::LOCATION);
        if let Some((_, rest)) = to.split_once("code=") {
            code = rest.split('&').next().unwrap_or_default().to_string();
            state = rest.split_once("state=").unwrap_or_default().1.to_string();
        }
        let has_key = knows_something || input.contains("{basic}");
        check(input, &asked, &r, has_key);
        if !knows_a_password {
            let scope = r.body.split_once("\"scope\":\"").map(|(_, rest)| rest);
            let scope = scope.and_then(|rest| rest.split('"').next());
            assert!(!scope.is_some_and(|s| s.contains("iams:")), "{}", r.body);
        }
    }
}

fuzz_target!(|input: &str| {
    RUNTIME.with(|runtime| {
        SERVER.with_borrow_mut(|server| {
            runtime.block_on(async {
                let mut now = match server.take() {
                    Some(server) if server.used < FRESH_AFTER => server,
                    _ => fresh().await,
                };
                now.used += 1;
                run(&mut now, input).await;
                *server = Some(now);
            });
        });
    });
});
