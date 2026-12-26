//! Runs the shared store conformance suite against a live PostgreSQL.
//!
//! Set `IAMS_TEST_DATABASE_URL` (e.g. `postgres://user:pw@127.0.0.1/iams_test`)
//! to enable. Every store gets its own throwaway schema.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use iams_core::Store;
use iams_store_postgres::{PostgresOptions, PostgresStore};

fn url() -> Option<String> {
    std::env::var("IAMS_TEST_DATABASE_URL").ok()
}

/// A name that no earlier run used. Process IDs are given out again.
fn unique(prefix: &str) -> String {
    format!("{prefix}{}", iams_core::UserId::generate()).replace('-', "")
}

fn fresh_schema() -> PostgresOptions {
    PostgresOptions {
        max_connections: 16,
        schema: Some(unique("t_")),
        ..PostgresOptions::default()
    }
}

async fn fresh(url: &str) -> Arc<dyn Store> {
    Arc::new(PostgresStore::connect(url, fresh_schema()).await.unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_passes_the_store_conformance_suite() {
    let Some(url) = url() else {
        eprintln!("skipped: IAMS_TEST_DATABASE_URL not set");
        return;
    };
    iams_core::conformance::run(|| fresh(&url)).await;
}

/// The rights that `grant` gives are few, but enough for everything.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_with_only_the_granted_rights_passes_it_too() {
    use sqlx_core::connection::Connection;
    use sqlx_core::executor::Executor;

    let Some(url) = url() else {
        eprintln!("skipped: IAMS_TEST_DATABASE_URL not set");
        return;
    };
    let role = unique("t_role_");
    let mut owner = sqlx_postgres::PgConnection::connect(&url).await.unwrap();
    let create = format!("CREATE ROLE {role} LOGIN PASSWORD 'only-for-this-test'");
    owner.execute(create.as_str()).await.unwrap();
    let mut limited = url::Url::parse(&url).unwrap();
    limited.set_username(&role).unwrap();
    limited.set_password(Some("only-for-this-test")).unwrap();

    // In a task of its own, so that the role goes away even if this fails.
    let (to, limited) = (role.clone(), limited.to_string());
    let suite = tokio::spawn(async move {
        iams_core::conformance::run(|| async {
            let options = fresh_schema();
            let prepared = PostgresStore::connect(&url, options.clone()).await.unwrap();
            assert!(prepared.owns_tables().await.unwrap());
            prepared.grant(&to).await.unwrap();
            prepared.close().await;
            let store = PostgresStore::connect(&limited, options).await.unwrap();
            assert!(!store.owns_tables().await.unwrap());
            assert!(store.powers().await.unwrap().is_empty());
            Arc::new(store) as Arc<dyn Store>
        })
        .await;
    });
    let result = suite.await;
    for sql in [format!("DROP OWNED BY {role}"), format!("DROP ROLE {role}")] {
        owner.execute(sql.as_str()).await.unwrap();
    }
    result.unwrap();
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
    for _ in 0..8 {
        let opts = PostgresOptions {
            max_connections: 1,
            schema: Some(unique("t_mig_")),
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
