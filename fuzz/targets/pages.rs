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
//! `{token}`, `{hr}` or one of an administrator, such as `{users}`, knows nothing and
//! must get nothing: no token, no code. And whatever is sent, no answer breaks out of the page it is in or leads anywhere else.

#![no_main]

#[path = "../../crates/iams-server/tests/common/mod.rs"]
mod common;

use std::cell::RefCell;
use std::sync::LazyLock;

use axum::body::Body;
use axum::http::{HeaderName, HeaderValue, Method, Request, header};
use common::*;
use iams_crypto::issued::Kind;
use libfuzzer_sys::fuzz_target;
use tokio::runtime::{Builder, Runtime};

/// After so many inputs, everything begins anew, or the memory fills up.
const FRESH_AFTER: usize = 300;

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
        s
    })
    .await;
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
        // Marks that only the fuzzer writes, and that can't be part of a token.
        for mark in ["<x9", "\"x9=", "'x9="] {
            assert!(!r.body.contains(mark), "{}", about());
        }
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
    let is_theirs = to.split('?').next() == Some(REDIRECT);
    assert!(
        is_ours || is_theirs || to.starts_with(&format!("{ISSUER}/")),
        "{}",
        about()
    );
    if !knows_something {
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
    let knows_something = !tokens.is_empty()
        || ["{password}", "{secret}", "{hr}", PASSWORD]
            .iter()
            .any(|what| input.contains(what));
    let f = start_flow(t, "openid").await;
    let mut code = String::new();
    for one in input.split("\n===\n").take(5) {
        let mut asked = one
            .replace("{pending}", &f.pending)
            .replace("{cookie}", &f.cookie)
            .replace("{verifier}", &f.verifier)
            .replace("{password}", &form(&[("", PASSWORD)])[1..])
            .replace("{secret}", &t.secret)
            .replace("{basic}", &basic(t))
            .replace("{hr}", &hr())
            .replace("{id}", &server.id)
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
        }
        let has_key = knows_something || input.contains("{basic}");
        check(input, &asked, &r, has_key);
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
