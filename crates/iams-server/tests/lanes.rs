//! With a database that is far away: a flood of one kind of request, people who want something
//! else, and somebody who presses a button twice.

#![allow(clippy::unwrap_used, clippy::expect_used)]
#![cfg(target_os = "linux")]
mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::*;
use iams_core::{MemoryStore, Store};
use iams_server::errands::{self, Bytes, Client, Errands};
use iams_server::lanes::{Lanes, Places};
use iams_server::router;
use tokio::task::JoinSet;
use tower::ServiceExt;

/// A database that is far away.
struct Far(Arc<dyn Store>);

#[async_trait]
impl Errands for Far {
    async fn run(&self, name: &str, arguments: &[u8]) -> Option<Bytes> {
        // Changes take longer.
        let far = if name.starts_with("create") { 3 } else { 1 };
        tokio::time::sleep(Duration::from_millis(20) * far).await;
        errands::use_store(&*self.0, name, arguments).await
    }
}

async fn far_away() -> (T, Arc<Places>) {
    let near: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let (ours, theirs) = tokio::net::UnixStream::pair().unwrap();
    tokio::spawn(errands::serve(theirs, Arc::new(Far(near))));
    let places = Places::new(5);
    let far = Lanes::new(Arc::new(Client::new(ours, |_| {})), places.clone());
    (setup_on(START, Arc::new(far), |s| s).await, places)
}

async fn status(app: Router, method: Method, uri: &str, body: &'static str) -> StatusCode {
    let request = Request::builder().method(method).uri(uri);
    let request = request.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    let res = app.oneshot(request.body(Body::from(body)).unwrap()).await;
    res.unwrap().status()
}

#[tokio::test]
async fn a_flood_of_pages_holds_up_nobody_who_is_in_the_middle_of_something() {
    let (t, places) = far_away().await;
    let app = router(t.state.clone());
    let flow = start_flow(&t, "openid").await;
    let page = "/authorize?response_type=code&client_id=nobody";
    let mut flood = JoinSet::new();
    let ask = |app: &Router| status(app.clone(), Method::GET, page, "");
    for _ in 0..1_500 {
        flood.spawn(ask(&app));
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let waiting = |places: &Places| places.pressure()[0].1;
    assert!(waiting(&places) > 1_000, "{:?}", places.pressure());

    let began = Instant::now();
    let refresh = "grant_type=refresh_token&client_id=nobody&refresh_token=x";
    let refused = status(app.clone(), Method::POST, "/token", refresh).await;
    assert_eq!(refused, StatusCode::UNAUTHORIZED);
    let done = submit_password(&t, &flow, "bob", PASSWORD).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER);
    let took = began.elapsed();
    assert!(waiting(&places) > 0, "the flood was over by then");
    // Each has some ten questions, and none has waited behind a thousand others.
    assert!(took < Duration::from_millis(1_500), "{took:?}");

    // What can't be served in time hears that it should try again.
    let all = flood.join_all().await;
    let busy = StatusCode::SERVICE_UNAVAILABLE;
    let told = all.iter().filter(|s| **s == busy).count() as u64;
    assert_eq!(places.pressure()[0].2, told);
    assert!(told > 0 && told < 1_500, "{told}");
    assert_eq!(ask(&app).await, StatusCode::BAD_REQUEST);
}

/// The second request comes while the first one still puts the page into the store.
#[tokio::test]
async fn pressing_the_button_twice_does_no_harm() {
    let (t, _) = far_away().await;
    let flow = start_flow(&t, "openid").await;
    let press = || submit_password(&t, &flow, "bob", "wrong");
    for answer in <[Resp; 2]>::from(tokio::join!(press(), press())) {
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.body);
        assert!(!answer.body.contains("expired"), "{}", answer.body);
    }
}

#[tokio::test]
async fn whatever_is_sent_waits_in_its_lane_as_well() {
    let (t, places) = far_away().await;
    let app = router(t.state.clone());
    let sent = [
        ("/login", "pending=x&username=bob&password=x", 1),
        ("/token", "grant_type=refresh_token&client_id=x", 2),
        ("/account/v1/password", "", 3),
    ];
    for (uri, body, lane) in sent {
        let mut many = JoinSet::new();
        for _ in 0..40 {
            many.spawn(status(app.clone(), Method::POST, uri, body));
        }
        let mut most = [0; 4];
        while many.try_join_next().is_none() {
            for (most, (_, waiting, _)) in most.iter_mut().zip(places.pressure()) {
                *most = waiting.max(*most);
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let others = (0..4)
            .filter(|i| *i != lane)
            .map(|i| most[i])
            .sum::<usize>();
        // Without a token, the last one gets no further than the door.
        assert_eq!((most[lane] > 0, others), (lane != 3, 0), "{uri}: {most:?}");
        many.join_all().await;
    }
}
