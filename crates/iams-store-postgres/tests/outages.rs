//! What becomes of the store when the connection to PostgreSQL breaks.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "common/line.rs"]
mod line;

use std::time::{Duration, Instant};

use iams_core::{Store, StoreError};
use iams_store_postgres::{PostgresOptions, PostgresStore};
use line::Line;

const MOST: u32 = 2;

fn url() -> Option<String> {
    let url = std::env::var("IAMS_TEST_DATABASE_URL").ok();
    if url.is_none() {
        eprintln!("skipped: IAMS_TEST_DATABASE_URL not set");
    }
    url
}

async fn open(url: &str) -> Result<PostgresStore, StoreError> {
    let schema = format!("t_{}", iams_core::UserId::generate()).replace('-', "");
    let options = PostgresOptions {
        max_connections: MOST,
        schema: Some(schema),
        ..PostgresOptions::default()
    };
    PostgresStore::connect(url, options).await
}

async fn works_within(store: &PostgresStore, secs: u64) -> bool {
    let limit = Duration::from_secs(secs);
    let works = async { while store.pending("x").await.is_err() {} };
    tokio::time::timeout(limit, works).await.is_ok()
}

/// Nobody says that such a connection is gone. If the driver waited for it, there would be
/// one less each time, and in the end none.
#[tokio::test(flavor = "multi_thread")]
async fn connections_that_went_silent_are_replaced() {
    let Some(url) = url() else { return };
    let line = Line::to(&url);
    let store = open(&line.url).await.unwrap();
    for _ in 0..2 {
        // All of them have been used just now, and are in the middle of a question.
        let ask = async || {
            let _ = tokio::join!(store.pending("x"), store.pending("y"));
        };
        ask().await;
        // They are taken back.
        tokio::time::sleep(Duration::from_millis(200)).await;
        line.go_silent();
        let asked = tokio::time::timeout(Duration::from_millis(500), ask()).await;
        assert!(asked.is_err(), "there is an answer");
        line.mend();
        assert!(works_within(&store, 10).await);
    }
    // And those that nobody was using at the time.
    let _ = tokio::join!(store.pending("x"), store.pending("y"));
    tokio::time::sleep(Duration::from_millis(1200)).await;
    line.go_silent();
    line.mend();
    assert!(works_within(&store, 10).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_outage_is_passing_and_leaves_nothing_behind() {
    let Some(url) = url() else { return };
    let line = Line::to(&url);
    let store = open(&line.url).await.unwrap();
    line.refuse();
    for answer in [store.pending("x").await.map(|_| ()), store.ping().await] {
        assert!(
            matches!(answer, Err(StoreError::Unavailable(_))),
            "{answer:?}"
        );
    }
    let new = open(&line.url).await.unwrap_err();
    assert!(new.is_passing(), "waiting makes sense: {new}");
    line.mend();
    assert!(works_within(&store, 5).await);
    // Waiting doesn't help here.
    let mut wrong = url::Url::parse(&line.url).unwrap();
    wrong.set_username("nobody-we-know").unwrap();
    let wrong = open(wrong.as_str()).await.unwrap_err();
    assert!(!wrong.is_passing(), "{wrong}");
}

#[tokio::test(flavor = "multi_thread")]
async fn it_goes_on_with_another_host() {
    let Some(url) = url() else { return };
    let (one, two) = (Line::to(&url), Line::to(&url));
    let port = url::Url::parse(&two.url).unwrap().port().unwrap();
    let before_the_name = one.url.rfind('/').unwrap();
    let mut both = one.url.clone();
    both.insert_str(before_the_name, &format!(",127.0.0.1:{port}"));
    one.refuse();
    let store = open(&both).await.unwrap();
    assert_eq!(store.pending("x").await, Ok(None));
    one.mend();
    two.refuse();
    let began = Instant::now();
    assert_eq!(store.ping().await, Ok(()), "it looks for the other one");
    assert_eq!(store.pending("x").await, Ok(None));
    assert!(began.elapsed() < Duration::from_secs(6));
    let heard = tokio::time::timeout(Duration::from_secs(1), async {
        store.moved().notified().await;
    });
    heard.await.expect("whoever has to know has heard of it");
    one.refuse();
    assert!(store.ping().await.unwrap_err().is_passing());
}
