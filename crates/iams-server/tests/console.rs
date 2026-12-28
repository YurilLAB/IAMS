//! The administrator console: what its address answers, and what that address may ask
//! IAMS for in a browser. No other one may.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, header};
use base64::Engine;
use common::*;
use iams_crypto::hash::sha256;
use iams_server::console::{self, Settings};
use serde_json::{Value, json};
use tower::ServiceExt;

const CONSOLE: &str = "https://console.acme.example";
const OFFICE: &str = "198.51.100.7";

fn settings(tenants: &[(&str, &str)]) -> Settings {
    Settings {
        issuer: "https://id.acme.example".into(),
        api: "https://admin.acme.example".into(),
        url: CONSOLE.into(),
        tenants: tenants
            .iter()
            .map(|(slug, name)| ((*slug).into(), (*name).into()))
            .collect(),
    }
}

async fn open(site: &Router, method: Method, path: &str) -> (StatusCode, HeaderMap, String) {
    let request = Request::builder().method(method).uri(path);
    let request = request.body(Body::empty()).unwrap();
    let (parts, body) = site.clone().oneshot(request).await.unwrap().into_parts();
    let body = to_bytes(body, 1024 * 1024).await.unwrap();
    let body = String::from_utf8(body.to_vec()).unwrap();
    (parts.status, parts.headers, body)
}

fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let from = text.split_once(start).expect(start).1;
    from.split_once(end).expect(end).0
}

#[tokio::test]
async fn the_page_can_ask_two_addresses_and_run_one_script() {
    let site = console::router(settings(&[("acme", "Acme \"<b>&Co\"")]));
    let (status, headers, page) = open(&site, Method::GET, "/acme").await;
    assert_eq!(status, StatusCode::OK);
    let policy = headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
    let hash = |start: &str, end: &str| {
        let hash = sha256(between(&page, start, end));
        base64::engine::general_purpose::STANDARD.encode(hash)
    };
    let expected = [
        "default-src 'none'".into(),
        format!("style-src 'sha256-{}'", hash("<style>", "</style>")),
        format!("script-src 'sha256-{}'", hash("<script>", "</script>")),
        "connect-src https://id.acme.example/token https://admin.acme.example/admin/v1/".into(),
        "form-action 'none'".into(),
        "frame-ancestors 'none'".into(),
        "base-uri 'none'".into(),
        "require-trusted-types-for 'script'".into(),
        "trusted-types 'none'".into(),
    ];
    assert_eq!(policy.split("; ").collect::<Vec<_>>(), expected);
    for (name, value) in [
        ("cache-control", "no-store"),
        ("x-frame-options", "DENY"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
        ("strict-transport-security", "max-age=31536000"),
    ] {
        assert_eq!(headers[name], value, "{name}");
    }

    // A name is a name, also inside of an attribute.
    assert_eq!(page.matches("<b>").count(), 0);
    let said = between(&page, "data-settings=\"", "\"");
    let said = said.replace("&quot;", "\"").replace("&lt;", "<");
    let said = said.replace("&gt;", ">").replace("&amp;", "&");
    assert_eq!(
        serde_json::from_str::<Value>(&said).unwrap(),
        json!({
            "issuer": "https://id.acme.example",
            "api": "https://admin.acme.example",
            "client": "iams-console.acme",
            "here": "https://console.acme.example/acme",
            "tenant": "Acme \"<b>&Co\"",
        })
    );
    // Nothing comes from anywhere else.
    for loads in ["src=", "<link", "@import", "url("] {
        assert!(!page.contains(loads), "{loads}");
    }
}

#[tokio::test]
async fn nobody_finds_out_which_organisations_there_are() {
    let one = console::router(settings(&[("acme", "Acme")]));
    let (status, headers, _) = open(&one, Method::GET, "/").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers[header::LOCATION], "/acme");

    let two = console::router(settings(&[("acme", "Acme"), ("globex", "Globex")]));
    let (status, _, page) = open(&two, Method::GET, "/globex").await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("iams-console.globex") && !page.contains("acme\""));
    let mut answers = Vec::new();
    for path in ["/", "/initech", "/acme/", "/acme/x", "/admin/v1/users"] {
        let (status, headers, page) = open(&two, Method::GET, path).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert!(headers.contains_key(header::CONTENT_SECURITY_POLICY));
        answers.push(page);
    }
    answers.dedup();
    assert_eq!(answers.len(), 1);
    assert!(!answers[0].contains("Acme") && !answers[0].contains("Globex"));
    let (status, ..) = open(&two, Method::POST, "/acme").await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
}

async fn with_console() -> T {
    setup_with(|mut s| {
        s.console = Some(CONSOLE.into());
        s
    })
    .await
}

/// What the script of a page at `origin` sends.
fn by_script(mut request: Request<Body>, origin: &str) -> Request<Body> {
    for (name, value) in [
        ("origin", origin),
        ("sec-fetch-site", "same-site"),
        ("sec-fetch-mode", "cors"),
        ("sec-fetch-dest", "empty"),
    ] {
        let name = HeaderName::try_from(name).unwrap();
        let value = HeaderValue::from_str(value).unwrap();
        request.headers_mut().insert(name, value);
    }
    from_peer(request, OFFICE)
}

/// What a browser asks first.
fn preflight(path: &str, origin: &str) -> Request<Body> {
    let request = Request::builder().method(Method::OPTIONS).uri(path);
    let request = request
        .header("access-control-request-method", "PUT")
        .header("access-control-request-headers", "authorization,dpop");
    by_script(request.body(Body::empty()).unwrap(), origin)
}

/// Whether the browser lets the page read this.
fn is_for(r: &Resp, origin: &str) -> bool {
    let allowed = r.headers.get(header::ACCESS_CONTROL_ALLOW_ORIGIN);
    // Cookies are never let through.
    let cookies = header::ACCESS_CONTROL_ALLOW_CREDENTIALS;
    assert!(!r.headers.contains_key(cookies));
    allowed.is_some_and(|a| a == origin)
}

fn says_anything(r: &Resp) -> bool {
    let mut names = r.headers.keys();
    names.any(|n| n.as_str().starts_with("access-control-"))
}

#[tokio::test]
async fn only_the_console_reads_what_the_api_says() {
    let t = with_console().await;
    let users = "/admin/v1/users?search=&limit=5";
    let r = send(&t, preflight(users, CONSOLE)).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert!(is_for(&r, CONSOLE));
    let allowed = |name| r.headers[name].to_str().unwrap().to_string();
    assert_eq!(
        allowed("access-control-allow-methods"),
        "GET, POST, PUT, DELETE"
    );
    assert_eq!(
        allowed("access-control-allow-headers"),
        "authorization, content-type, dpop"
    );
    assert_eq!(allowed("vary"), "origin");
    for path in ["/token", "/revoke", "/admin/v1/approvals"] {
        assert!(
            is_for(&send(&t, preflight(path, CONSOLE)).await, CONSOLE),
            "{path}"
        );
    }

    let token = access(&sign_in(&t, "admin", "iams:admin:users").await);
    let ask = |token: &str| api(Method::GET, users, token, None);
    let r = send(&t, by_script(ask(&token), CONSOLE)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(is_for(&r, CONSOLE));
    // The page has to know what time it is here to sign anything.
    assert_eq!(
        r.headers[header::ACCESS_CONTROL_EXPOSE_HEADERS],
        "date, retry-after"
    );
    // It can say what is wrong, too.
    let r = send(&t, by_script(ask("made-up"), CONSOLE)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(is_for(&r, CONSOLE));

    for other in [
        "https://evil.example",
        "null",
        "http://console.acme.example",
        "https://console.acme.example:8443",
        "https://console.acme.example.evil.example",
        "https://CONSOLE.acme.example",
    ] {
        for request in [preflight(users, other), by_script(ask(&token), other)] {
            assert!(!says_anything(&send(&t, request).await), "{other}");
        }
    }
    // Not for anybody else's use, the console's included.
    for path in [
        "/login",
        "/authorize",
        "/introspect",
        "/userinfo",
        "/account/v1/me",
        "/jwks.json",
    ] {
        let r = send(&t, preflight(path, CONSOLE)).await;
        assert!(!says_anything(&r), "{path}");
    }
}

#[tokio::test]
async fn without_a_console_no_page_reads_anything() {
    let t = setup().await;
    let token = access(&sign_in(&t, "admin", "iams:admin:users").await);
    let ask = api(Method::GET, "/admin/v1/users", &token, None);
    for request in [
        preflight("/admin/v1/users", CONSOLE),
        by_script(ask, CONSOLE),
    ] {
        assert!(!says_anything(&send(&t, request).await));
    }
}

/// Where the admin API has a port of its own, that answers the console.
#[tokio::test]
async fn a_separate_admin_api_answers_the_console() {
    let t = setup_with(|mut s| {
        s.console = Some(CONSOLE.into());
        s.separate_admin = true;
        s
    })
    .await;
    let r = send(&t, preflight("/admin/v1/users", CONSOLE)).await;
    assert!(!says_anything(&r));
    let r = send(&t, preflight("/token", CONSOLE)).await;
    assert!(is_for(&r, CONSOLE));
    let inside = T {
        app: t.admin_app.clone(),
        ..t
    };
    let r = send(&inside, preflight("/admin/v1/users", CONSOLE)).await;
    assert!(is_for(&r, CONSOLE));
    let r = send(
        &inside,
        preflight("/admin/v1/users", "https://evil.example"),
    )
    .await;
    assert!(!says_anything(&r));
}

/// Pages of other sites have a limit of their own, so that they can't use up that of the
/// office. The console is not one of them.
#[tokio::test]
async fn the_console_is_not_somebody_elses_page() {
    let t = setup_with(|s| {
        let mut s = s.with_rate_limit(1, 3);
        s.console = Some(CONSOLE.into());
        s
    })
    .await;
    let ask = |origin: &str| by_script(post_form("/token", "a=b".into(), &[]), origin);
    let evil = "https://evil.example";
    for _ in 0..5 {
        send(&t, ask(evil)).await;
    }
    let r = send(&t, ask(evil)).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    let r = send(&t, ask(CONSOLE)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.body);
}
