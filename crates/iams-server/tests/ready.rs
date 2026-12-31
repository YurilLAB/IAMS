//! What a load balancer gets to hear, and what that costs.

#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::*;
use iams_core::MemoryStore;
use iams_server::lanes::{Lanes, Places};
use iams_server::router;
use tower::ServiceExt;

/// Longer than an answer is good for.
const LATER: Duration = Duration::from_millis(1_050);

async fn status(app: &Router, path: &str) -> StatusCode {
    let request = Request::builder().uri(path).body(Body::empty()).unwrap();
    app.clone().oneshot(request).await.unwrap().status()
}

/// Several can still let people in. So whoever has a full disk should say so.
#[tokio::test]
async fn a_store_that_can_not_be_written_is_not_ready_until_it_can() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("store");
    std::fs::create_dir(&folder).unwrap();
    let store = MemoryStore::open(&folder.join("store.json")).unwrap();
    let t = setup_on(START, Arc::new(store), |s| s).await;
    let app = router(t.state.clone());
    assert_eq!(status(&app, "/readyz").await, StatusCode::OK);

    std::fs::remove_dir_all(&folder).unwrap();
    let flow = start_flow(&t, "openid").await;
    let refused = submit_password(&t, &flow, "bob", PASSWORD).await;
    assert_eq!(refused.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(refused.headers.contains_key(header::RETRY_AFTER));
    tokio::time::sleep(LATER).await;
    assert_eq!(
        status(&app, "/readyz").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(status(&app, "/healthz").await, StatusCode::OK);

    // Nobody has sent anything else in the meantime.
    std::fs::create_dir(&folder).unwrap();
    tokio::time::sleep(LATER).await;
    assert_eq!(status(&app, "/readyz").await, StatusCode::OK);
    let flow = start_flow(&t, "openid").await;
    let done = submit_password(&t, &flow, "bob", PASSWORD).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER);
}

/// Strangers can ask for it as often as they like.
#[tokio::test]
async fn asking_again_and_again_costs_next_to_nothing() {
    // The store has one place, and somebody else has it.
    let (line, mut porter) = tokio::net::UnixStream::pair().unwrap();
    let silent = iams_server::errands::Client::new(line, |_| {});
    let t = setup_with(|mut s| {
        s.provider.store = Arc::new(Lanes::new(Arc::new(silent), Places::new(1)));
        s
    })
    .await;
    let app = router(t.state.clone());
    let began = Instant::now();
    let mut all = tokio::task::JoinSet::new();
    for _ in 0..500 {
        let app = app.clone();
        all.spawn(async move { status(&app, "/readyz").await });
    }
    for status in all.join_all().await {
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }
    // All of them have waited for the same question.
    assert!(began.elapsed() < Duration::from_secs(3));
    let mut asked = [0; 4096];
    let len = tokio::io::AsyncReadExt::read(&mut porter, &mut asked).await;
    let asked = String::from_utf8_lossy(&asked[..len.unwrap()]).into_owned();
    assert_eq!(asked.matches("ping").count(), 1, "{asked}");
}

#[tokio::test]
async fn whoever_is_about_to_leave_says_so_and_goes_on_until_then() {
    let t = setup().await;
    let app = router(t.state.clone());
    assert_eq!(status(&app, "/readyz").await, StatusCode::OK);
    t.state.ready.leave();
    assert_eq!(
        status(&app, "/readyz").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(status(&app, "/healthz").await, StatusCode::OK);
    let flow = start_flow(&t, "openid").await;
    let done = submit_password(&t, &flow, "bob", PASSWORD).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER);
}
