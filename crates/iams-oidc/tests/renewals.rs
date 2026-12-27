//! A stolen refresh token, and what puts an end to it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

use common::*;
use iams_core::store::USED_TOKENS_KEPT;
use iams_oidc::authority::{Ask, Authority, Refusal, Reply};
use iams_oidc::token::{RevokeRequest, TokenError, TokenRequest, TokenResponse};
use parking_lot::Mutex;

/// The same authority, but the first request for tokens waits there until it is
/// let go.
#[derive(Debug)]
struct Holding {
    authority: Arc<dyn Authority>,
    first: Mutex<Option<(Sender<()>, Receiver<()>)>>,
}

impl Authority for Holding {
    fn ask(&self, question: Ask) -> Result<Reply, Refusal> {
        if matches!(question, Ask::Refresh { .. } | Ask::Redeem { .. }) {
            let first = self.first.lock().take();
            if let Some((here, go_on)) = first {
                here.send(()).unwrap();
                // Other tasks may be waiting for this thread, one that gives a
                // connection to the database back among them.
                tokio::task::block_in_place(|| go_on.recv_timeout(PATIENCE)).unwrap();
            }
        }
        self.authority.ask(question)
    }
}

const PATIENCE: Duration = Duration::from_secs(60);

/// Returns what tells that the first request has arrived, and what lets it go.
fn hold_the_first(h: &mut H) -> (Receiver<()>, Sender<()>) {
    let (here, arrived) = channel();
    let (let_go, go_on) = channel();
    h.p.authority = Arc::new(Holding {
        authority: h.p.authority.clone(),
        first: Mutex::new(Some((here, go_on))),
    });
    (arrived, let_go)
}

async fn refresh(h: &H, token: &str) -> Result<TokenResponse, TokenError> {
    let request = TokenRequest {
        grant_type: Some("refresh_token".into()),
        refresh_token: Some(token.into()),
        ..TokenRequest::default()
    };
    h.p.token(request, web_creds(h), None).await
}

fn new_token(r: Result<TokenResponse, TokenError>) -> String {
    r.unwrap().refresh_token.unwrap()
}

fn count(h: &H, action: &str) -> usize {
    let records = h.audit.records();
    records.iter().filter(|r| r.action == action).count()
}

/// A thief who asks for new tokens without a pause nearly always has a request
/// in progress when the owner's application shows the old token. What comes out
/// of that request has to be worthless as well.
#[tokio::test(flavor = "multi_thread")]
async fn a_refresh_in_progress_does_not_survive_the_end_of_its_family() {
    let mut h = harness().await;
    let stolen = sign_in_web(&h, "openid offline_access").await;
    let stolen = stolen.refresh_token.unwrap();
    let second = new_token(refresh(&h, &stolen).await);

    let (arrived, let_go) = hold_the_first(&mut h);
    let h = Arc::new(h);
    let thief = tokio::spawn({
        let h = h.clone();
        async move { refresh(&h, &second).await }
    });
    arrived.recv_timeout(PATIENCE).unwrap();
    // The owner's application comes with the token that it still has.
    assert_eq!(oauth_error(refresh(&h, &stolen).await), "invalid_grant");
    assert_eq!(count(&h, "oauth.refresh_reuse"), 1);
    let_go.send(()).unwrap();
    // The thief gets no tokens at all, not only none that can be renewed.
    assert_eq!(oauth_error(thief.await.unwrap()), "invalid_grant");
    let too_late = |r: &iams_audit::Record| {
        r.action == "oauth.token" && r.outcome == iams_audit::Outcome::Denied
    };
    assert_eq!(h.audit.records().iter().filter(|r| too_late(r)).count(), 1);
}

/// The same for a code that is redeemed twice (RFC 6749, section 4.1.2).
#[tokio::test(flavor = "multi_thread")]
async fn a_code_that_is_used_twice_at_once_is_worth_nothing() {
    let mut h = harness().await;
    let (verifier, challenge) = pkce();
    let scope = "openid offline_access";
    let (pending, cookie) = start(&h, "web", WEB_REDIRECT, scope, &challenge).await;
    let code = code_from(password(&h, &pending, &cookie, PASSWORD).await);

    let (arrived, let_go) = hold_the_first(&mut h);
    let h = Arc::new(h);
    let request = code_request(&code, &verifier, WEB_REDIRECT);
    let first = tokio::spawn({
        let (h, request) = (h.clone(), request.clone());
        async move { h.p.token(request, web_creds(&h), None).await }
    });
    arrived.recv_timeout(PATIENCE).unwrap();
    let second = h.p.token(request, web_creds(&h), None).await;
    assert_eq!(oauth_error(second), "invalid_grant");
    let_go.send(()).unwrap();
    assert_eq!(oauth_error(first.await.unwrap()), "invalid_grant");
    assert_eq!(count(&h, "oauth.code_replay"), 1);
}

/// No pauses in the right places here: whoever comes first, in the end the
/// thief has nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_thief_who_renews_without_a_pause_is_stopped_all_the_same() {
    for round in 0..10 {
        let h = Arc::new(harness().await);
        let stolen = sign_in_web(&h, "openid offline_access").await;
        let stolen = stolen.refresh_token.unwrap();
        let mut last = new_token(refresh(&h, &stolen).await);
        let thief = tokio::spawn({
            let h = h.clone();
            async move {
                // Until it doesn't work any more.
                while let Ok(tokens) = refresh(&h, &last).await {
                    last = tokens.refresh_token.unwrap();
                }
                last
            }
        });
        tokio::time::sleep(Duration::from_millis(3 * round)).await;
        assert_eq!(oauth_error(refresh(&h, &stolen).await), "invalid_grant");
        let last = tokio::time::timeout(Duration::from_secs(20), thief).await;
        let last = last.expect("the thief is still signed in").unwrap();
        assert_eq!(oauth_error(refresh(&h, &last).await), "invalid_grant");
    }
}

/// Not every used token is kept. A thief must not gain from that by renewing so
/// often that the owner's is forgotten.
#[tokio::test]
async fn a_token_that_was_used_long_ago_still_ends_the_sign_in() {
    let h = harness().await;
    let stolen = sign_in_web(&h, "openid offline_access").await;
    let stolen = stolen.refresh_token.unwrap();
    let mut last = stolen.clone();
    for _ in 0..USED_TOKENS_KEPT + 5 {
        last = new_token(refresh(&h, &last).await);
    }
    let kept = iams_crypto::hash::fingerprint(&stolen);
    assert!(h.p.store.refresh(&kept).await.unwrap().is_none());
    // Somebody else's sign-in has nothing to do with it.
    let other = sign_in_web(&h, "openid offline_access").await;
    assert_eq!(oauth_error(refresh(&h, &stolen).await), "invalid_grant");
    assert_eq!(count(&h, "oauth.refresh_reuse"), 1);
    assert_eq!(oauth_error(refresh(&h, &last).await), "invalid_grant");
    refresh(&h, &other.refresh_token.unwrap()).await.unwrap();
}

/// Signing out with an old token works for just as long.
#[tokio::test]
async fn an_application_can_sign_out_with_a_token_from_long_ago() {
    let h = harness().await;
    let first = sign_in_web(&h, "openid offline_access").await;
    let first = first.refresh_token.unwrap();
    let mut last = first.clone();
    for _ in 0..USED_TOKENS_KEPT + 5 {
        last = new_token(refresh(&h, &last).await);
    }
    let request = RevokeRequest {
        token: Some((&*first).into()),
        ..RevokeRequest::default()
    };
    h.p.revoke(request, web_creds(&h), None).await.unwrap();
    assert_eq!(count(&h, "oauth.revoke"), 1);
    assert_eq!(oauth_error(refresh(&h, &last).await), "invalid_grant");
}
