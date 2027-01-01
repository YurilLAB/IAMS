//! Runs the shared store conformance suite against a live PostgreSQL.
//!
//! Set `IAMS_TEST_DATABASE_URL` (e.g. `postgres://user:pw@127.0.0.1/iams_test`)
//! to enable. Every store gets its own throwaway schema.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use iams_core::{Portable, Store};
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
    if let Ok(major) = std::env::var("IAMS_TEST_POSTGRES_MAJOR") {
        use sqlx_core::{connection::Connection, query::query, row::Row};
        let mut db = sqlx_postgres::PgConnection::connect(&url).await.unwrap();
        let row = query("SELECT current_setting('server_version_num')::integer AS version")
            .fetch_one(&mut db)
            .await
            .unwrap();
        assert_eq!(
            row.get::<i32, _>("version") / 10_000,
            major.parse::<i32>().unwrap()
        );
        iams_core::conformance::observed("pg-version");
    }
    iams_core::conformance::run(|| fresh(&url)).await;
    iams_core::conformance::observed("pg-conformance");
}

/// The PostgreSQL service can be reached at two addresses. Confirm the
/// store itself uses the mounted Unix socket, then read its work over TCP.
#[tokio::test]
async fn a_unix_socket_and_tcp_reach_the_same_postgres() {
    use sqlx_core::{connection::Connection, query::query, row::Row};

    let (Some(tcp), Ok(folder)) = (url(), std::env::var("IAMS_TEST_PG_SOCKET")) else {
        eprintln!("skipped: requires the test database and mounted PostgreSQL socket");
        return;
    };
    assert!(std::path::Path::new(&folder).is_absolute());
    let mut local = url::Url::parse(&tcp).unwrap();
    local.query_pairs_mut().append_pair("host", &folder);
    let target = iams_store_postgres::connection(local.as_str()).unwrap();
    assert!(target.hosts.is_empty());
    assert_eq!(target.socket.unwrap(), std::path::Path::new(&folder));

    let schema = unique("socket");
    let options = || PostgresOptions {
        max_connections: 1,
        schema: Some(schema.clone()),
        ..PostgresOptions::default()
    };
    let store = PostgresStore::connect(local.as_str(), options())
        .await
        .unwrap();
    store.count_for_nobody(40).await.unwrap();
    let mut db = sqlx_postgres::PgConnection::connect(&tcp).await.unwrap();
    let row = query(
        "SELECT inet_client_addr() IS NOT NULL AS tcp,
                client_addr IS NULL AND client_port = -1 AS local
         FROM pg_stat_activity WHERE datname = current_database()
            AND starts_with(application_name, $1)",
    )
    .bind(format!("iams/{schema}/"))
    .fetch_one(&mut db)
    .await
    .unwrap();
    assert!(row.get::<bool, _>("tcp") && row.get::<bool, _>("local"));
    let remote = PostgresStore::connect(&tcp, options()).await.unwrap();
    assert_eq!(remote.purge_expired(41).await.unwrap(), 1);
    assert_eq!(store.purge_expired(41).await.unwrap(), 0);
    drop((remote, store));
    query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(&mut db)
        .await
        .unwrap();
    iams_core::conformance::observed("pg-unix-socket");
}

async fn portable(url: &str) -> Arc<PostgresStore> {
    Arc::new(PostgresStore::connect(url, fresh_schema()).await.unwrap())
}

#[tokio::test]
async fn everything_can_be_taken_along() {
    let Some(url) = url() else {
        eprintln!("skipped: IAMS_TEST_DATABASE_URL not set");
        return;
    };
    iams_core::conformance::is_portable(|| portable(&url), true).await;
    iams_core::conformance::keeps_letters(&*portable(&url).await).await;
    iams_core::conformance::observed("pg-portable");
}

#[tokio::test]
async fn people_who_are_signing_in_are_not_pushed_out_by_a_flood() {
    let Some(url) = url() else {
        eprintln!("skipped: IAMS_TEST_DATABASE_URL not set");
        return;
    };
    let options = PostgresOptions {
        most_pending: 200,
        ..fresh_schema()
    };
    let store = PostgresStore::connect(&url, options).await.unwrap();
    iams_core::conformance::too_many_sign_ins(Arc::new(store), 200).await;
    iams_core::conformance::observed("pg-admission");
}

/// Commands ask whether somebody else is at work in the store. An instance that waits until the
/// operators have approved it has done nothing there, and may be what the command is for.
#[tokio::test]
async fn whoever_waits_is_not_at_work() {
    let Some(url) = url() else {
        eprintln!("skipped: IAMS_TEST_DATABASE_URL not set");
        return;
    };
    let options = fresh_schema();
    let connect = async |only_waits| {
        let options = PostgresOptions {
            only_waits,
            ..options.clone()
        };
        PostgresStore::connect(&url, options).await.unwrap()
    };
    let here = connect(false).await;
    assert!(here.others_here().await.unwrap().is_empty());
    let waits = connect(true).await;
    waits.ping().await.unwrap();
    assert!(here.others_here().await.unwrap().is_empty());
    let works = connect(false).await;
    works.ping().await.unwrap();
    assert_eq!(here.others_here().await.unwrap().len(), 1);
}

/// Something has to be written, and it doesn't stay.
#[tokio::test]
async fn a_name_that_nobody_has_leaves_nothing_behind() {
    let Some(url) = url() else {
        eprintln!("skipped: IAMS_TEST_DATABASE_URL not set");
        return;
    };
    let store = fresh(&url).await;
    for _ in 0..3 {
        store.count_for_nobody(40).await.unwrap();
    }
    assert_eq!(store.purge_expired(41).await.unwrap(), 3);
    assert_eq!(store.purge_expired(41).await.unwrap(), 0);
    iams_core::conformance::observed("pg-unmatched-login");
}

/// Somebody who can write to the tables leaves something there that isn't an
/// account.
#[tokio::test]
async fn planted_rows_do_not_end_the_search_for_unused_accounts() {
    use iams_core::model::{Tenant, User};
    use iams_core::{TenantId, UserId};
    use sqlx_core::connection::Connection;
    use sqlx_core::executor::Executor;

    let Some(url) = url() else {
        eprintln!("skipped: IAMS_TEST_DATABASE_URL not set");
        return;
    };
    let options = fresh_schema();
    let schema = options.schema.clone().unwrap();
    let store = PostgresStore::connect(&url, options).await.unwrap();
    let mut ids: Vec<_> = (0..6).map(|_| UserId::generate()).collect();
    ids.sort();
    let tenant = TenantId::generate();
    let acme = Tenant {
        id: tenant,
        slug: "acme".into(),
        name: "Acme".into(),
        created_at: 0,
    };
    store.create_tenant(acme).await.unwrap();
    for (n, id) in ids.iter().enumerate() {
        let mut user = User::new(tenant, format!("user{n}"), 10);
        user.id = *id;
        store.create_user(user).await.unwrap();
    }
    let mut intruder = sqlx_postgres::PgConnection::connect(&url).await.unwrap();
    let planted = [
        ("jsonb_set(data, '{created_at}', '\"never\"')", ids[0]),
        ("jsonb_set(data, '{enabled_at}', '[]')", ids[1]),
        ("jsonb_set(data, '{last_use}', '{\"at\": \"x\"}')", ids[2]),
        ("'{\"status\": \"active\"}'", ids[3]),
    ];
    for (data, id) in planted {
        let change = format!("UPDATE {schema}.users SET data = {data} WHERE id = '{id}'");
        intruder.execute(change.as_str()).await.unwrap();
    }
    // Somebody else's, in the place of this one.
    let copy = format!(
        "UPDATE {schema}.users SET data = (SELECT data FROM {schema}.users WHERE id = '{}') \
         WHERE id = '{}'",
        ids[5], ids[4]
    );
    intruder.execute(copy.as_str()).await.unwrap();

    let (mut after, mut found, mut pages) = (None, Vec::new(), 0);
    loop {
        let page = store.idle_users(20, after, 2).await.unwrap();
        let Some(last) = page.last else { break };
        assert!(Some(last) > after, "it goes on");
        after = Some(last);
        pages += 1;
        found.extend(page.users.into_iter().map(|(id, user)| (id, user.id)));
    }
    assert!(pages <= 4);
    // Nor do they keep anybody from making a backup.
    let all = store.contents().await.unwrap();
    assert_eq!((all.users.len(), all.unreadable), (1, 5));
    assert_eq!(found, [(ids[4], ids[5]), (ids[5], ids[5])]);
    let drop = format!("DROP SCHEMA {schema} CASCADE");
    intruder.execute(drop.as_str()).await.unwrap();
    iams_core::conformance::observed("pg-idle-scan");
}

/// The end of a sign-in comes while a new token for it is being added.
#[tokio::test(flavor = "multi_thread")]
async fn a_token_that_is_being_added_ends_with_its_family() {
    use iams_core::model::RefreshToken;
    use iams_core::{Redemption, TenantId, UserId};
    use sqlx_core::connection::Connection;
    use sqlx_core::executor::Executor;

    let Some(url) = url() else {
        eprintln!("skipped: IAMS_TEST_DATABASE_URL not set");
        return;
    };
    let options = fresh_schema();
    let schema = options.schema.clone().unwrap();
    let store = Arc::new(PostgresStore::connect(&url, options).await.unwrap());
    let token = RefreshToken {
        token_hash: "first".into(),
        family_id: "family".into(),
        mark: String::new(),
        client_id: "app".into(),
        tenant_id: TenantId::generate(),
        user_id: UserId::generate(),
        scopes: vec![],
        auth_time: 1,
        amr: vec![],
        issued_at: 1,
        expires_at: 100,
        consumed: false,
        revoked: false,
        grant: String::new(),
    };
    store.put_refresh(token).await.unwrap();

    // What `put_refresh` does, in slow motion.
    let mut other = sqlx_postgres::PgConnection::connect(&url).await.unwrap();
    let begin = format!(
        "BEGIN; UPDATE {schema}.refresh_families SET tokens = tokens + 1; \
         INSERT INTO {schema}.refresh_tokens \
             (token_hash, family_id, user_id, consumed, revoked, expires_at, data, number) \
         SELECT 'second', family_id, user_id, consumed, revoked, expires_at, data, 2 \
             FROM {schema}.refresh_tokens"
    );
    other.execute(begin.as_str()).await.unwrap();
    let end = tokio::spawn({
        let store = store.clone();
        async move { store.revoke_family("family", 10).await.unwrap() }
    });
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(!end.is_finished(), "it waits");
    other.execute("COMMIT").await.unwrap();
    assert_eq!(end.await.unwrap(), 2, "both of them");
    let second = store.consume_refresh("second").await.unwrap();
    assert!(matches!(second, Redemption::Replayed(_)), "{second:?}");
    let drop = format!("DROP SCHEMA {schema} CASCADE");
    other.execute(drop.as_str()).await.unwrap();
    iams_core::conformance::observed("pg-refresh-race");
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
        let few_rights = || async {
            let options = fresh_schema();
            let prepared = PostgresStore::connect(&url, options.clone()).await.unwrap();
            prepared.grant(&to).await.unwrap();
            prepared.close().await;
            Arc::new(PostgresStore::connect(&limited, options).await.unwrap())
        };
        iams_core::conformance::is_portable(few_rights, false).await;
        iams_core::conformance::keeps_letters(&*few_rights().await).await;
    });
    let result = suite.await;
    for sql in [format!("DROP OWNED BY {role}"), format!("DROP ROLE {role}")] {
        owner.execute(sql.as_str()).await.unwrap();
    }
    result.unwrap();
    iams_core::conformance::observed("pg-limited-role");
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
    iams_core::conformance::observed("pg-migrations");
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
    iams_core::conformance::observed("pg-schema-name");
}
