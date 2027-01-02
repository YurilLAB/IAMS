//! What a monitoring system gets to know, and who gets to know it.

#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;

use std::collections::{BTreeMap, BTreeSet};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use common::*;
use iams_server::AppState;
use iams_server::metrics::{Token, router};
use tower::ServiceExt;

const TOKEN: &str = "a token that only the monitoring system has";

async fn ask(app: Router, path: &str, token: Option<&str>) -> (StatusCode, String, String) {
    let mut request = Request::builder().uri(path);
    if let Some(token) = token {
        request = request.header(header::AUTHORIZATION, token);
    }
    let res = app.oneshot(request.body(Body::empty()).unwrap()).await;
    let res = res.unwrap();
    let kind = res.headers().get(header::CONTENT_TYPE);
    let kind = kind.map_or("", |k| k.to_str().unwrap()).to_string();
    let status = res.status();
    let body = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    (status, kind, String::from_utf8(body.to_vec()).unwrap())
}

/// Every sample by its name and labels.
async fn numbers(t: &T) -> BTreeMap<String, f64> {
    let (status, kind, text) = ask(router(t.state.clone(), None), "/metrics", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(kind, "text/plain; version=0.0.4; charset=utf-8");
    let mut all = BTreeMap::new();
    let mut described = BTreeSet::new();
    let mut current = String::new();
    for line in text.lines() {
        if let Some(about) = line.strip_prefix("# HELP ") {
            current = about.split(' ').next().unwrap().to_string();
            assert!(described.insert(current.clone()), "{current} twice");
        } else if let Some(kind) = line.strip_prefix("# TYPE ") {
            assert!(kind.starts_with(&format!("{current} ")), "{line}");
        } else {
            let (name, value) = line.rsplit_once(' ').unwrap();
            assert!(name.starts_with(&current), "{line} belongs to {current}");
            let before = all.insert(name.to_string(), value.parse().unwrap());
            assert!(before.is_none(), "{name} twice");
        }
    }
    all
}

async fn sign_in(t: &T, name: &str, password: &str) {
    let flow = start_flow(t, "openid").await;
    submit_password(t, &flow, name, password).await;
}

#[tokio::test]
async fn they_say_what_has_happened() {
    let t = setup_with(|mut s: AppState| {
        s.provider.config.attack_accounts = 10;
        s
    })
    .await;
    let before = numbers(&t).await;
    let event =
        |action, outcome| format!("iams_events_total{{action=\"{action}\",outcome=\"{outcome}\"}}");
    // Those that have never happened are there, or the first one would look as
    // if it had always been.
    assert_eq!(before[&event("decoy.used", "denied")], 0.0);
    assert_eq!(before[&event("auth.login", "success")], 0.0);
    assert_eq!(before["iams_store_up"], 1.0);
    assert_eq!(before["iams_audit_log_up"], 1.0);
    assert!(before["iams_started_timestamp_seconds"] > 1.7e9);
    assert_eq!(before["iams_keeper_quorum_enforced"], 0.);
    assert!(!before.contains_key("iams_scanner_pending"));
    assert_eq!(before["iams_instances"], 1.0);
    assert_eq!(before["iams_instances_behind"], 0.0);
    assert_eq!(before["iams_under_attack"], 0.0);
    assert_eq!(before["iams_paused_networks"], 0.0);

    sign_in(&t, "bob", PASSWORD).await;
    sign_in(&t, "bob", "not the right one").await;
    api_get(&t, "/account/v1/me").await;
    api_get(&t, "/nothing/here").await;
    let now = numbers(&t).await;
    assert_eq!(now[&event("auth.login", "success")], 1.0);
    assert_eq!(now[&event("auth.password", "failure")], 1.0);
    let records = t.audit.records().len();
    assert_eq!(now["iams_audit_log_records"], records as f64);
    let answered = |route: &str, status| {
        let name = format!("iams_http_requests_total{{route=\"{route}\",status=\"{status}\"}}");
        now.get(&name).copied().unwrap_or_default()
    };
    assert_eq!(answered("/authorize", 200), 2.0);
    let either: f64 = [200, 303, 401].map(|s| answered("/login", s)).iter().sum();
    assert_eq!(either, 2.0);
    assert_eq!(answered("/account/v1/me", 401), 1.0);
    assert_eq!(answered("none", 404), 1.0);
    let of = |name: &str| now[&format!("iams_http_request_duration_seconds_{name}")];
    assert_eq!(of("count"), 6.0);
    assert_eq!(of("bucket{le=\"+Inf\"}"), 6.0);
    assert!(of("sum") > 0.0 && of("bucket{le=\"0.005\"}") <= of("bucket{le=\"30\"}"));

    for n in 0..10 {
        sign_in(&t, &format!("guess{n}"), "Summer2026!").await;
    }
    let now = numbers(&t).await;
    assert_eq!(now["iams_under_attack"], 1.0);
    assert_eq!(now[&event("attack.started", "failure")], 1.0);
}

async fn api_get(t: &T, path: &str) {
    send(t, api(Method::GET, path, "x", None)).await;
}

/// They would tell attackers whether they have been noticed, and whose accounts
/// there are.
#[tokio::test]
async fn they_have_no_names_and_an_address_of_their_own() {
    let t = setup_with(|s| s).await;
    sign_in(&t, "bob", PASSWORD).await;
    sign_in(&t, "somebody.else", "not the right one").await;
    api_get(&t, "/admin/v1/users/0198c0de-0000-7000-8000-000000000000").await;
    api_get(&t, "/a%22path%0Awith/198.51.100.7").await;
    let everything = numbers(&t).await.into_keys().collect::<String>();
    let bob = t.store.user_by_username(t.tenant, "bob").await.unwrap();
    let bob = bob.unwrap().id.to_string();
    for name in ["bob", "somebody", "198.51", "0198c0de", "with", &bob] {
        assert!(!everything.contains(name), "{name}");
    }

    // Not where everybody else is.
    for path in ["/metrics", "/metrics/"] {
        let r = send(&t, api(Method::GET, path, "x", None)).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
    }
    // And nothing else is here.
    let app = || router(t.state.clone(), Some(Token::new(TOKEN)));
    let right = format!("Bearer {TOKEN}");
    for path in ["/", "/authorize", "/healthz", "/admin/v1/users"] {
        let (status, _, _) = ask(app(), path, Some(&right)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }

    let (status, _, text) = ask(app(), "/metrics", Some(&right)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(text.contains("iams_under_attack 0"));
    let wrong = [
        None,
        Some("Bearer "),
        Some("Bearer a token that only the monitoring system ha"),
        Some(TOKEN),
        Some("Basic YTpi"),
    ];
    for sent in wrong {
        let (status, _, text) = ask(app(), "/metrics", sent).await;
        assert_eq!((status, &*text), (StatusCode::UNAUTHORIZED, ""), "{sent:?}");
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn they_say_so_if_the_store_is_gone() {
    // Another process has it, and that has ended.
    let (line, _) = tokio::net::UnixStream::pair().unwrap();
    let nobody = iams_server::errands::Client::new(line, |_| {});
    let t = setup_with(|mut s: AppState| {
        s.provider.store = std::sync::Arc::new(nobody);
        s
    })
    .await;
    let numbers = numbers(&t).await;
    assert_eq!(numbers["iams_store_up"], 0.0);
    assert_eq!(numbers["iams_audit_log_up"], 1.0);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn screened_connections_expose_only_queue_counts() {
    let (line, _other) = tokio::net::UnixStream::pair().unwrap();
    let screened = iams_server::errands::Client::with_screening(
        line,
        Some(iams_server::errands::ONE_BY_ONE),
        |_| {},
    );
    let t = setup_with(|mut s: AppState| {
        s.porter = Some(screened);
        s
    })
    .await;
    let status = numbers(&t).await;
    for name in [
        "iams_scanner_pending",
        "iams_scanner_peak",
        "iams_scanner_busy_total",
        "iams_keeper_quorum_enforced",
    ] {
        assert_eq!(status[name], 0.0);
    }
}

const OUTSIDE: &str = "iams_audit_log_outside_timestamp_seconds";

/// Whoever renames something here would switch off somebody's alarm.
#[tokio::test]
async fn the_alert_rules_ask_for_what_there_is() {
    let t = setup_with(|mut s| {
        s.places = Some(iams_server::lanes::Places::new(10));
        s
    })
    .await;
    let numbers = numbers(&t).await;
    let rules = include_str!("../../../deploy/prometheus-rules.yml");
    let known = |name: &str| {
        let with_labels = format!("{name}{{");
        numbers.keys().any(|n| n == name || n.starts_with(&with_labels))
            // There are none in this test. `tests/isolation.rs` has a collector.
            || ["iams_connections", "iams_connections_max", OUTSIDE].contains(&name)
    };
    let word = |c: char| !c.is_ascii_alphanumeric() && c != '_';
    let names: BTreeSet<_> = rules
        .split(word)
        .filter(|w| w.starts_with("iams_") && w.len() > "iams_".len())
        .collect();
    assert!(names.len() > 5, "{names:?}");
    for name in names {
        assert!(known(name), "{name}");
    }
    let actions = rules.split("action=").skip(1).map(|rest| {
        let list = rest.trim_start_matches('~').trim_start_matches('"');
        list.split('"').next().unwrap()
    });
    let actions: Vec<_> = actions.flat_map(|list| list.split('|')).collect();
    assert!(actions.len() > 10, "{actions:?}");
    for action in actions {
        let name = format!("iams_events_total{{action=\"{action}\",outcome=\"failure\"}}");
        assert!(numbers.contains_key(&name), "{action}");
    }
}
