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
    // Creating the schema itself used to race (it ran before the migration
    // lock), so instances starting together could crash. One round only hits
    // that window about half the time, hence several.
    for round in 0..8 {
        let opts = PostgresOptions {
            max_connections: 1,
            schema: Some(format!("t_mig_{}_{round}", std::process::id())),
            ..PostgresOptions::default()
        };
        let start = Arc::new(tokio::sync::Barrier::new(4));
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let (url, opts, start) = (url.clone(), opts.clone(), start.clone());
            tasks.push(tokio::spawn(async move {
                start.wait().await;
                PostgresStore::connect(&url, opts).await.unwrap()
            }));
        }
        for t in tasks {
            let store = t.await.unwrap();
            store.ping().await.unwrap();
            store.close().await;
        }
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
