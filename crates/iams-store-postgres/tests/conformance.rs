//! Runs the shared store conformance suite against a live PostgreSQL.
//!
//! Set `IAMS_TEST_DATABASE_URL` (e.g. `postgres://user:pw@127.0.0.1/iams_test`)
//! to enable. Every store gets its own throwaway schema.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use iams_core::Store;
use iams_store_postgres::{PostgresOptions, PostgresStore};

fn url() -> Option<String> {
    std::env::var("IAMS_TEST_DATABASE_URL").ok()
}

static N: AtomicUsize = AtomicUsize::new(0);

async fn fresh(url: &str) -> Arc<dyn Store> {
    let schema = format!(
        "t_{}_{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    );
    Arc::new(
        PostgresStore::connect(
            url,
            PostgresOptions {
                max_connections: 16,
                schema: Some(schema),
                ..PostgresOptions::default()
            },
        )
        .await
        .unwrap(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_passes_the_store_conformance_suite() {
    let Some(url) = url() else {
        eprintln!("skipped: IAMS_TEST_DATABASE_URL not set");
        return;
    };
    iams_core::conformance::run(|| fresh(&url)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn migrations_are_idempotent_and_safe_to_run_concurrently() {
    let Some(url) = url() else {
        eprintln!("skipped: IAMS_TEST_DATABASE_URL not set");
        return;
    };
    let schema = format!("t_mig_{}", std::process::id());
    let opts = PostgresOptions {
        schema: Some(schema),
        ..PostgresOptions::default()
    };
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let (url, opts) = (url.clone(), opts.clone());
        tasks.push(tokio::spawn(async move {
            PostgresStore::connect(&url, opts).await.unwrap()
        }));
    }
    for t in tasks {
        t.await.unwrap().ping().await.unwrap();
    }
}

#[tokio::test]
async fn rejects_unsafe_schema_names() {
    let url = url().unwrap_or_else(|| "postgres://unused@127.0.0.1:1/x".into());
    let err = PostgresStore::connect(
        &url,
        PostgresOptions {
            schema: Some("x; DROP TABLE users".into()),
            ..PostgresOptions::default()
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err, iams_core::StoreError::Invalid(_)));
}
