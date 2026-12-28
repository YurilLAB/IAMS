//! Attack-driven tests: each one encodes a bypass or a data-handling race
//! that must stay closed.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;

use common::*;
use iams_core::MemoryStore;
use iams_core::model::Browser;
use iams_core::password::PasswordHasher;
use iams_oidc::authorize::{AuthorizeOutcome, AuthorizeParams};
use iams_oidc::login::LoginOutcome;

/// Hasher slow enough that every concurrent request reads account state
/// before the first verification finishes.
fn slow_hasher() -> PasswordHasher {
    PasswordHasher::new(4 * 1024, 2, 1).unwrap()
}

fn password_verdicts(h: &H) -> usize {
    h.audit
        .records()
        .iter()
        .filter(|r| {
            r.action == "auth.password"
                && r.details.get("reason").map(String::as_str) == Some("bad_password")
        })
        .count()
}

async fn burst(h: &Arc<H>, flows: Vec<(String, String)>, pw: &'static str) -> Vec<LoginOutcome> {
    let mut tasks = Vec::new();
    for (pending, cookie) in flows {
        let h = h.clone();
        tasks.push(tokio::spawn(async move {
            password(&h, &pending, &cookie, pw).await
        }));
    }
    let mut out = Vec::new();
    for t in tasks {
        out.push(t.await.unwrap());
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_guesses_cannot_exceed_the_lockout_budget() {
    let h = Arc::new(harness_with(slow_hasher()).await);
    let (_, challenge) = pkce();
    let mut flows = Vec::new();
    for _ in 0..30 {
        flows.push(start(&h, "web", WEB_REDIRECT, "openid", &challenge).await);
    }
    burst(&h, flows, "wrong password guess").await;
    let verdicts = password_verdicts(&h);
    let budget = h.p.config.lockout.max_failures as usize;
    assert!(
        verdicts <= budget,
        "{verdicts} password guesses were evaluated in parallel; lockout allows {budget}"
    );
    let user = h.p.store.user(h.user.id).await.unwrap().unwrap();
    assert!(
        user.is_locked(Browser::New, START),
        "account must be locked after the burst"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_guesses_cannot_exceed_the_per_flow_limit() {
    let mut h = harness_with(slow_hasher()).await;
    h.p.config.lockout.max_failures = 1000; // isolate the per-flow limit
    h.apply_settings();
    let h = Arc::new(h);
    let (_, challenge) = pkce();
    let flow = start(&h, "web", WEB_REDIRECT, "openid", &challenge).await;
    burst(&h, vec![flow; 20], "wrong password guess").await;
    let verdicts = password_verdicts(&h);
    let limit = h.p.config.max_attempts_per_login as usize;
    assert!(
        verdicts <= limit,
        "{verdicts} guesses evaluated on one flow; the per-flow limit is {limit}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_authorization_request_yields_at_most_one_code() {
    let h = Arc::new(harness_with(slow_hasher()).await);
    let (_, challenge) = pkce();
    let flow = start(&h, "web", WEB_REDIRECT, "openid", &challenge).await;
    let outcomes = burst(&h, vec![flow; 2], PASSWORD).await;
    let codes = outcomes
        .iter()
        .filter(|o| matches!(o, LoginOutcome::Redirect(_, _)))
        .count();
    assert_eq!(
        codes, 1,
        "double submission must not mint two codes: {outcomes:?}"
    );
}

#[tokio::test]
async fn unsupported_response_modes_are_rejected_not_ignored() {
    let h = harness().await;
    let (_, challenge) = pkce();
    for mode in ["fragment", "form_post", "web_message"] {
        let mut p: AuthorizeParams = serde_json::from_value(serde_json::json!({
            "response_type": "code",
            "client_id": "web",
            "redirect_uri": WEB_REDIRECT,
            "scope": "openid",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "response_mode": mode,
        }))
        .unwrap();
        p.state = Some("s".into());
        match h.p.authorize(p).await.unwrap() {
            AuthorizeOutcome::RedirectError(url) => {
                assert_eq!(
                    query_param(&url, "error").as_deref(),
                    Some("invalid_request"),
                    "{mode}"
                );
            }
            other => panic!("response_mode={mode} must be rejected, got {other:?}"),
        }
    }
}

/// Median wall-clock time of `n` wrong-password submissions for `username`.
async fn median_login_time(h: &H, username: &str, n: usize) -> std::time::Duration {
    let (_, challenge) = pkce();
    let mut times = Vec::new();
    for _ in 0..n {
        let (pending, cookie) = start(h, "web", WEB_REDIRECT, "openid", &challenge).await;
        let started = std::time::Instant::now();
        h.p.submit_password(
            iams_oidc::login::PasswordForm {
                pending,
                username: username.into(),
                password: "wrong password guess".into(),
                sealed: String::new(),
            },
            Some(&cookie),
            None,
        )
        .await
        .unwrap();
        times.push(started.elapsed());
    }
    times.sort();
    times[n / 2]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_time_does_not_reveal_whether_a_user_exists() {
    // A store whose writes take 40 ms, like a remote database. Existing users
    // cost a lockout reservation + failure write; unknown users cost none.
    let store = MemoryStore::new().with_write_delay(std::time::Duration::from_millis(40));
    let mut h = harness_with_store(PasswordHasher::insecure_fast_for_tests(), store).await;
    h.p.config.lockout.max_failures = 1000;
    h.p.config.max_attempts_per_login = 1000;
    h.p.config.login_min_response = std::time::Duration::from_millis(250);
    h.apply_settings();
    let known = median_login_time(&h, "alice", 7).await;
    let unknown = median_login_time(&h, "nobody-here", 7).await;
    let gap = known.abs_diff(unknown);
    assert!(
        gap < std::time::Duration::from_millis(30),
        "known user took {known:?}, unknown user {unknown:?}: a {gap:?} gap enumerates accounts"
    );
}
