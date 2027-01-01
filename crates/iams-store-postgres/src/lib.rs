//! PostgreSQL [`Store`] for IAMS.
//!
//! Security-relevant operations are atomic at the database level:
//!
//! * code redemption and refresh-token consumption are single conditional
//!   `UPDATE ... WHERE NOT used RETURNING ...` statements, so concurrent
//!   requests (across any number of IAMS instances) get exactly one winner;
//! * adding a refresh token and ending its family both lock the family first,
//!   so that a token can't slip in while the family ends;
//! * user and sign-in-flow updates are optimistic (`WHERE version = $n`);
//! * lockout counters run under a row lock (`SELECT ... FOR UPDATE`).
//!
//! Columns hold keys, constraints and atomically-changing fields; the full
//! record is stored as JSONB next to them. Column values are authoritative
//! and are overlaid on the record when it is read.

pub mod credentials;
mod hosts;
mod reach;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use iams_core::contents::NOT_EMPTY;
use iams_core::model::{
    AuthCode, Browser, ChangeRequest, OAuthClient, PendingAuthorization, RefreshToken, Role,
    Tenant, User, Wrong,
};
use iams_core::policy::LockoutPolicy;
use iams_core::store::{
    ENDED_FAMILY_SECS, InstanceMessage, KEEPER_MESSAGES_KEPT_SECS, KEEPERS_KEPT_SECS,
    LETTERS_KEPT_SECS, MESSAGES_KEPT_SECS, MOST_AUDIT_ENDS, MOST_KEEPERS, MOST_PENDING,
    USED_TOKENS_KEPT, budget_in_ms,
};
use iams_core::{
    Contents, FoundUsers, IdleUsers, Listed, LoginGate, Portable, RecordKind, Redemption, Store,
    StoreError, TenantId, UserId,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sqlx_core::connection::Connection as _;
use sqlx_core::query::query;
use sqlx_core::query_scalar::query_scalar;
use sqlx_core::row::Row;
use sqlx_core::types::Json;
use sqlx_postgres::{PgConnectOptions, PgConnection, PgExecutor, PgPool, PgRow};

use hosts::Hosts;
use reach::{Reach, Taken, retry_later};
use tokio::sync::Notify;

/// Ordered, append-only schema migrations.
const MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../migrations/0001_init.sql")),
    (2, include_str!("../migrations/0002_change_requests.sql")),
    (3, include_str!("../migrations/0003_refresh_families.sql")),
    (4, include_str!("../migrations/0004_instances.sql")),
    (5, include_str!("../migrations/0005_audit_ends.sql")),
    (6, include_str!("../migrations/0006_keepers.sql")),
    (7, include_str!("../migrations/0007_orders.sql")),
    (8, include_str!("../migrations/0008_letters.sql")),
];

/// What a running server does with each table.
const RIGHTS: &[(&str, &str)] = &[
    ("iams_schema_migrations", "SELECT"),
    ("tenants", "SELECT, INSERT"),
    ("users", "SELECT, INSERT, UPDATE"),
    // Only to sign roles from before there were signatures.
    ("roles", "SELECT, INSERT, UPDATE (data)"),
    ("clients", "SELECT, INSERT, UPDATE"),
    ("pending_authorizations", "SELECT, INSERT, UPDATE, DELETE"),
    ("auth_codes", "SELECT, INSERT, UPDATE, DELETE"),
    ("refresh_tokens", "SELECT, INSERT, UPDATE, DELETE"),
    ("refresh_families", "SELECT, INSERT, UPDATE, DELETE"),
    ("change_requests", "SELECT, INSERT, DELETE"),
    ("used_once", "SELECT, INSERT, UPDATE, DELETE"),
    ("budgets", "SELECT, INSERT, UPDATE, DELETE"),
    ("instance_messages", "SELECT, INSERT, DELETE"),
    ("audit_ends", "SELECT, INSERT, UPDATE"),
    ("keeper_messages", "SELECT, INSERT, DELETE"),
    ("keepers", "SELECT, INSERT, UPDATE, DELETE"),
    // They only ever get more.
    ("orders", "SELECT, INSERT"),
    ("letters", "SELECT, INSERT, DELETE"),
];

/// Authorization codes are kept this long past expiry so a late replay is
/// still detected (matches `MemoryStore`).
const CODE_REPLAY_WINDOW: i64 = 10 * 60;

/// Connection settings.
#[derive(Debug, Clone)]
pub struct PostgresOptions {
    /// Maximum pool size.
    pub max_connections: u32,
    /// Time to wait for a free connection.
    pub acquire_timeout: Duration,
    /// Use this schema instead of `public` (created if missing). Must match
    /// `[a-z_][a-z0-9_]{0,62}`.
    pub schema: Option<String>,
    /// Unfinished sign-ins kept at most.
    pub most_pending: usize,
    /// The database ends whatever has come to a halt in the middle for this long, waits half
    /// of it for somebody else at most, and works on one question for three times as long. So
    /// an instance that is frozen doesn't hold up the others.
    pub patience: Option<Duration>,
    /// Whether this is only somebody who waits until they may go on. They don't count as
    /// another instance that uses the store.
    pub only_waits: bool,
}

impl Default for PostgresOptions {
    fn default() -> Self {
        Self {
            max_connections: 10,
            acquire_timeout: Duration::from_secs(5),
            schema: None,
            most_pending: MOST_PENDING,
            patience: None,
            only_waits: false,
        }
    }
}

/// What the driver needs to reach a database, apart from the network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connection {
    /// Names or addresses, with the TCP port, of all the hosts that it may be at. None if it
    /// is reached through a socket file.
    pub hosts: Vec<(String, u16)>,
    /// The folder that the socket file is in.
    pub socket: Option<PathBuf>,
    /// Certificates, keys and password files, which are read again for every
    /// new connection.
    pub files: Vec<PathBuf>,
}

/// Work out what connecting to `url` takes. The driver also goes by the usual
/// `PG...` environment variables.
pub fn connection(url: &str) -> Result<Connection, StoreError> {
    let hosts = Hosts::new(url)?;
    let mut files: Vec<PathBuf> = ["PGSSLROOTCERT", "PGSSLCERT", "PGSSLKEY", "PGPASSFILE"]
        .iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .collect();
    files.extend(std::env::home_dir().map(|home| home.join(".pgpass")));
    // They differ in nothing but the host.
    if let Some(Ok(url)) = hosts::single(url).first().map(|url| url::Url::parse(url)) {
        // `sslrootcert` and the like, in several spellings.
        files.extend(
            url.query_pairs()
                .filter(|(name, _)| name.starts_with("ssl"))
                .map(|(_, value)| PathBuf::from(&*value)),
        );
    }
    let (sockets, networks): (Vec<_>, _) =
        hosts.all().iter().partition(|h| h.get_socket().is_some());
    let networks: Vec<&PgConnectOptions> = networks;
    Ok(Connection {
        hosts: networks
            .iter()
            .map(|h| (h.get_host().to_string(), h.get_port()))
            .collect(),
        socket: sockets.first().and_then(|h| h.get_socket().cloned()),
        files,
    })
}

/// PostgreSQL-backed store.
#[derive(Debug, Clone)]
pub struct PostgresStore {
    reach: Arc<Reach>,
    /// Sign-ins begun since the last look at how many there are.
    begun: Arc<AtomicUsize>,
}

/// See the appendix of PostgreSQL's manual for these.
fn is_passing(code: &str) -> bool {
    // Connections, resources such as the disk, and errors of the operating system.
    ["08", "53", "58"].iter().any(|class| code.starts_with(class))
        // Shutting down, crashed, starting, and the limits of `patience`.
        || ["57P01", "57P02", "57P03", "57P05", "57014", "25P03", "55P03"].contains(&code)
}

fn backend(e: impl std::fmt::Display) -> StoreError {
    StoreError::Backend(e.to_string())
}

/// Map driver errors to store errors without leaking query details.
fn db(e: sqlx_core::Error) -> StoreError {
    use sqlx_core::Error;
    if matches!(
        e,
        Error::Io(_) | Error::Protocol(_) | Error::PoolTimedOut | Error::PoolClosed
    ) {
        return StoreError::Unavailable(e.to_string());
    }
    if let Error::Database(d) = &e {
        match d.code().as_deref() {
            Some("23505") => return StoreError::Conflict("record already exists".into()),
            Some("23503") => return StoreError::Invalid("unknown tenant".into()),
            Some("42501") => {
                return StoreError::Backend(format!(
                    "{} (after an upgrade, run `iams prepare-database` again)",
                    d.message()
                ));
            }
            Some("25006") => return StoreError::ReadOnly,
            Some(code) if is_passing(code) => {
                return StoreError::Unavailable(d.message().to_string());
            }
            _ => {}
        }
    }
    backend(e)
}

/// Split a migration file into statements. Migration files are ours and
/// must not contain `;` inside literals; `--` comments are stripped.
fn statements(sql: &str) -> Vec<String> {
    sql.lines()
        .map(|l| l.split("--").next().unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n")
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn ts(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn message_of(row: &PgRow) -> Result<InstanceMessage, StoreError> {
    let at: i64 = row.try_get("sent_at").map_err(db)?;
    Ok(InstanceMessage {
        id: row.try_get("id").map_err(db)?,
        at: u64::try_from(at).unwrap_or_default(),
        body: row.try_get("body").map_err(db)?,
    })
}

fn version(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

fn decode<T: DeserializeOwned>(row: &PgRow) -> Result<T, StoreError> {
    let Json(v): Json<T> = row.try_get("data").map_err(db)?;
    Ok(v)
}

fn json<T: Serialize>(v: &T) -> Json<&T> {
    Json(v)
}

fn valid_schema(s: &str) -> bool {
    let mut chars = s.chars();
    s.len() <= 63
        && chars
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// What the connections of one program are called in the database, so that a command can see
/// whether another instance is still at work there. The end is new every time.
fn name_of_connections(schema: Option<&str>, only_waits: bool) -> String {
    // No name is longer than 63 bytes.
    let schema: String = schema.unwrap_or_default().chars().take(40).collect();
    let own = UserId::generate().to_string();
    let own: String = own.chars().filter(|c| *c != '-').rev().take(12).collect();
    let what = if only_waits { "waits" } else { "iams" };
    format!("{what}/{schema}/{own}")
}

impl PostgresStore {
    /// Attach to one already authenticated, dedicated evidence connection.
    /// The caller must check the database role and the installed guards,
    /// and forbid reconnection before calling this. No schema creation,
    /// migrations, owner password or privilege changes on this path.
    pub async fn for_evidence(pool: PgPool, schema: &str) -> Result<Self, StoreError> {
        if !valid_schema(schema)
            || schema == "public"
            || pool.size() != 1
            || pool.options().get_max_connections() != 1
            || pool.options().get_max_lifetime().is_some()
            || pool.options().get_idle_timeout().is_some()
        {
            return Err(StoreError::Invalid("invalid evidence connection".into()));
        }
        let own_name = name_of_connections(Some(schema), false);
        query(
            "SELECT pg_catalog.set_config('search_path',
            pg_catalog.format('pg_catalog,%I,pg_temp',$1::text),false),
            pg_catalog.set_config('application_name',$2,false),
            pg_catalog.set_config('statement_timeout','4s',false),
            pg_catalog.set_config('idle_in_transaction_session_timeout','8s',false),
            pg_catalog.set_config('lock_timeout','2s',false)",
        )
        .bind(schema)
        .bind(&own_name)
        .execute(&pool)
        .await
        .map_err(db)?;
        let options = PostgresOptions {
            max_connections: 1,
            schema: Some(schema.into()),
            ..PostgresOptions::default()
        };
        Ok(Self {
            reach: Reach::this(pool, own_name, options),
            begun: Arc::default(),
        })
    }

    /// Connect and apply pending migrations. `url` may name several hosts, separated by
    /// commas: the one that takes changes is used, and looked for again if it stops.
    pub async fn connect(url: &str, opts: PostgresOptions) -> Result<Self, StoreError> {
        if let Some(schema) = opts.schema.as_ref().filter(|s| !valid_schema(s)) {
            let problem = format!("invalid schema name {schema:?}");
            return Err(StoreError::Invalid(problem));
        }
        let hosts = Hosts::new(url)?;
        let found = hosts.find().await?;
        if let Some(schema) = &opts.schema {
            // Create the schema on a throwaway connection first.
            let bootstrap =
                tokio::time::timeout(opts.acquire_timeout, PgConnection::connect_with(&found));
            let bootstrap = bootstrap.await.map_err(|_| retry_later("no answer"))?;
            let mut bootstrap = bootstrap.map_err(db)?;
            // `IF NOT EXISTS` alone is not enough: two instances starting
            // together can both see the schema missing, and the loser fails
            // on a unique index. The migration lock serialises them.
            let mut tx = bootstrap.begin().await.map_err(db)?;
            lock_schema_changes(&mut tx).await?;
            let exists: bool = query_scalar("SELECT to_regnamespace($1) IS NOT NULL")
                .bind(schema)
                .fetch_one(&mut *tx)
                .await
                .map_err(db)?;
            // Not only to save time: a role that may not create schemas may
            // not say "if not exists" either.
            if !exists {
                let create = format!("CREATE SCHEMA {schema}");
                query(&create).execute(&mut *tx).await.map_err(db)?;
            }
            tx.commit().await.map_err(db)?;
            bootstrap.close().await.map_err(db)?;
        }
        let own_name = name_of_connections(opts.schema.as_deref(), opts.only_waits);
        let reach = Reach::new(hosts, found, own_name, opts);
        let store = Self {
            reach,
            begun: Arc::default(),
        };
        store.migrate().await?;
        Ok(store)
    }

    async fn conn(&self) -> Result<Taken, StoreError> {
        self.reach.take().await
    }

    /// Hears about it when another host is in use from now on. A copy may lack what was last
    /// told to the one that was in charge before.
    pub fn moved(&self) -> Arc<Notify> {
        self.reach.moved.clone()
    }

    /// Apply migrations not yet recorded, under an advisory lock so several
    /// instances starting together migrate exactly once.
    pub async fn migrate(&self) -> Result<(), StoreError> {
        let mut conn = self.conn().await?;
        let mut tx = conn.begin().await.map_err(db)?;
        let conn: &mut PgConnection = &mut tx;
        // Another instance may be at it, and a big table takes its time.
        let no_limits = "SELECT set_config('statement_timeout', '0', true),
                                set_config('lock_timeout', '0', true)";
        query(no_limits).execute(&mut *conn).await.map_err(db)?;
        lock_schema_changes(conn).await?;
        let exists: bool = query_scalar("SELECT to_regclass('iams_schema_migrations') IS NOT NULL")
            .fetch_one(&mut *conn)
            .await
            .map_err(db)?;
        if !exists {
            query(
                "CREATE TABLE iams_schema_migrations (
                     version BIGINT PRIMARY KEY,
                     applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
                 )",
            )
            .execute(&mut *conn)
            .await
            .map_err(db)?;
        }
        let current: Option<i64> = query_scalar("SELECT max(version) FROM iams_schema_migrations")
            .fetch_one(&mut *conn)
            .await
            .map_err(db)?;
        for &(v, sql) in MIGRATIONS {
            if current.is_some_and(|c| c >= v) {
                continue;
            }
            for statement in statements(sql) {
                query(&statement).execute(&mut *conn).await.map_err(db)?;
            }
            query("INSERT INTO iams_schema_migrations (version) VALUES ($1)")
                .bind(v)
                .execute(&mut *conn)
                .await
                .map_err(db)?;
            tracing::info!(version = v, "applied database migration");
        }
        tx.commit().await.map_err(db)
    }

    /// Give `role` the rights a running server uses, and take away any others
    /// it has on these tables. In particular it can't delete users, roles,
    /// applications or tenants, and can't change the tables themselves.
    pub async fn grant(&self, role: &str) -> Result<(), StoreError> {
        // Same rules as for schemas, so that it needs no quoting.
        if !valid_schema(role) {
            return Err(StoreError::Invalid(format!("invalid role name {role:?}")));
        }
        let mut conn = self.conn().await?;
        let mut tx = conn.begin().await.map_err(db)?;
        let schema: String = query_scalar("SELECT quote_ident(current_schema())")
            .fetch_one(&mut *tx)
            .await
            .map_err(db)?;
        let mut changes = vec![
            format!("REVOKE ALL ON ALL TABLES IN SCHEMA {schema} FROM {role}"),
            format!("REVOKE ALL ON SCHEMA {schema} FROM {role}"),
            format!("GRANT USAGE ON SCHEMA {schema} TO {role}"),
        ];
        changes.extend(
            RIGHTS
                .iter()
                .map(|(table, rights)| format!("GRANT {rights} ON {table} TO {role}")),
        );
        for change in changes {
            query(&change).execute(&mut *tx).await.map_err(db)?;
        }
        tx.commit().await.map_err(db)
    }

    /// Powers of our role over the database server itself, which only a
    /// superuser or a member of certain groups has.
    pub async fn powers(&self) -> Result<Vec<&'static str>, StoreError> {
        let mut found = Vec::new();
        for (group, power) in [
            ("pg_execute_server_program", "run programs on it"),
            ("pg_read_server_files", "read its files"),
            ("pg_write_server_files", "write its files"),
        ] {
            let has: Option<bool> = query_scalar(
                "SELECT pg_has_role(current_user, oid, 'USAGE') FROM pg_roles WHERE rolname = $1",
            )
            .bind(group)
            .fetch_optional(&mut *self.conn().await?)
            .await
            .map_err(db)?;
            if has == Some(true) {
                found.push(power);
            }
        }
        Ok(found)
    }

    /// Whether our role could change or drop the tables.
    pub async fn owns_tables(&self) -> Result<bool, StoreError> {
        query_scalar(
            "SELECT pg_has_role(current_user, relowner, 'USAGE') FROM pg_class \
             WHERE oid = 'users'::regclass",
        )
        .fetch_one(&mut *self.conn().await?)
        .await
        .map_err(db)
    }

    /// Close the pool.
    pub async fn close(&self) {
        self.reach.close().await;
    }

    async fn insert_tenant(to: impl PgExecutor<'_>, tenant: &Tenant) -> Result<(), StoreError> {
        query("INSERT INTO tenants (id, slug, data) VALUES ($1, $2, $3)")
            .bind(tenant.id.0)
            .bind(&tenant.slug)
            .bind(json(tenant))
            .execute(to)
            .await
            .map_err(db)?;
        Ok(())
    }

    async fn insert_user(to: impl PgExecutor<'_>, user: &User) -> Result<(), StoreError> {
        query(
            "INSERT INTO users (id, tenant_id, username, version, data) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(user.id.0)
        .bind(user.tenant_id.0)
        .bind(&user.username)
        .bind(ts(user.version))
        .bind(json(user))
        .execute(to)
        .await
        .map_err(db)?;
        Ok(())
    }

    async fn insert_role(to: impl PgExecutor<'_>, role: &Role) -> Result<(), StoreError> {
        query("INSERT INTO roles (id, tenant_id, name, data) VALUES ($1, $2, $3, $4)")
            .bind(role.id.0)
            .bind(role.tenant_id.0)
            .bind(&role.name)
            .bind(json(role))
            .execute(to)
            .await
            .map_err(db)?;
        Ok(())
    }

    async fn insert_client(
        to: impl PgExecutor<'_>,
        client: &OAuthClient,
    ) -> Result<(), StoreError> {
        query("INSERT INTO clients (client_id, tenant_id, data) VALUES ($1, $2, $3)")
            .bind(&client.client_id)
            .bind(client.tenant_id.0)
            .bind(json(client))
            .execute(to)
            .await
            .map_err(db)?;
        Ok(())
    }

    fn user_from(row: &PgRow) -> Result<User, StoreError> {
        let mut u: User = decode(row)?;
        u.version = version(row.try_get("version").map_err(db)?);
        Ok(u)
    }

    fn pending_from(row: &PgRow) -> Result<PendingAuthorization, StoreError> {
        let mut p: PendingAuthorization = decode(row)?;
        p.version = version(row.try_get("version").map_err(db)?);
        Ok(p)
    }

    /// Make do with [`PostgresOptions::most_pending`]. See
    /// [`PendingAuthorization::progress`] for who has to go.
    async fn drop_excess_pending(&self) -> Result<(), StoreError> {
        query(
            "WITH steps AS (
                 SELECT progress, count(*) AS n FROM pending_authorizations GROUP BY progress
             )
             DELETE FROM pending_authorizations WHERE id IN (
                 SELECT id FROM pending_authorizations
                 WHERE progress = (SELECT progress FROM steps ORDER BY n DESC LIMIT 1)
                 ORDER BY expires_at
                 LIMIT GREATEST((SELECT sum(n) FROM steps) - $1, 0)
                 FOR UPDATE SKIP LOCKED
             )",
        )
        .bind(i64::try_from(self.reach.options.most_pending).unwrap_or(i64::MAX))
        .execute(&mut *self.conn().await?)
        .await
        .map_err(db)?;
        Ok(())
    }

    fn code_from(row: &PgRow) -> Result<AuthCode, StoreError> {
        let mut c: AuthCode = decode(row)?;
        c.used = row.try_get("used").map_err(db)?;
        Ok(c)
    }

    fn refresh_from(row: &PgRow) -> Result<RefreshToken, StoreError> {
        let mut t: RefreshToken = decode(row)?;
        t.consumed = row.try_get("consumed").map_err(db)?;
        t.revoked = row.try_get("revoked").map_err(db)?;
        Ok(t)
    }

    /// Lock a user row, let `f` change it, and write it back if `f` says so.
    async fn with_user_locked<T>(
        &self,
        id: UserId,
        f: impl FnOnce(&mut User) -> (bool, T),
    ) -> Result<Option<(User, T)>, StoreError> {
        let mut conn = self.conn().await?;
        let mut tx = conn.begin().await.map_err(db)?;
        let row = query("SELECT data, version FROM users WHERE id = $1 FOR UPDATE")
            .bind(id.0)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let mut user = Self::user_from(&row)?;
        let (write, out) = f(&mut user);
        if write {
            user.version += 1;
            write_user(&mut tx, &user).await?;
            tx.commit().await.map_err(db)?;
        }
        Ok(Some((user, out)))
    }
}

/// Serialise schema changes across every instance sharing the database.
/// Held until the surrounding transaction ends.
async fn lock_schema_changes(conn: &mut PgConnection) -> Result<(), StoreError> {
    query("SELECT pg_advisory_xact_lock(hashtext('iams-schema-migrations'))")
        .execute(conn)
        .await
        .map_err(db)?;
    Ok(())
}

async fn write_user(conn: &mut PgConnection, user: &User) -> Result<(), StoreError> {
    query("UPDATE users SET data = $2, version = $3 WHERE id = $1")
        .bind(user.id.0)
        .bind(json(user))
        .bind(ts(user.version))
        .execute(conn)
        .await
        .map_err(db)?;
    Ok(())
}

/// Every row of a table that is what it says it is, and how many are not. `key` names
/// the column with the `id` that a record of this kind has. In the same order on every
/// machine, whichever language the database is set to.
async fn all_of<T>(
    conn: &mut PgConnection,
    (table, key): (&str, &str),
    read: impl Fn(&PgRow) -> Result<T, StoreError>,
    id: impl Fn(&T) -> String,
) -> Result<(Vec<T>, usize), StoreError> {
    let select = format!(
        r#"SELECT *, {key}::text AS its_key FROM {table} ORDER BY {key}::text COLLATE "C""#
    );
    let rows = query(&select).fetch_all(conn).await.map_err(db)?;
    let all = rows.iter().filter_map(|row| {
        let its_key: String = row.try_get("its_key").ok()?;
        // Somebody may have put a copy of one in the place of another.
        read(row).ok().filter(|one| id(one) == its_key)
    });
    let all: Vec<_> = all.collect();
    let others = rows.len() - all.len();
    Ok((all, others))
}

#[async_trait]
impl Portable for PostgresStore {
    async fn contents(&self) -> Result<Contents, StoreError> {
        let mut conn = self.conn().await?;
        let mut tx = conn.begin().await.map_err(db)?;
        // Without it, a role that is created in between could be missing.
        query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        let conn = &mut *tx;
        let (tenants, a) = all_of(conn, ("tenants", "id"), decode, |t: &Tenant| {
            t.id.to_string()
        })
        .await?;
        let (roles, b) = all_of(conn, ("roles", "id"), decode, |r: &Role| r.id.to_string()).await?;
        let of_client = |c: &OAuthClient| c.client_id.clone();
        let (clients, c) = all_of(conn, ("clients", "client_id"), decode, of_client).await?;
        let (users, d) =
            all_of(conn, ("users", "id"), Self::user_from, |u| u.id.to_string()).await?;
        let all = Contents {
            tenants,
            users,
            roles,
            clients,
            unreadable: a + b + c + d,
        };
        tx.commit().await.map_err(db)?;
        Ok(all)
    }

    async fn fill(&self, contents: Contents) -> Result<(), StoreError> {
        let mut conn = self.conn().await?;
        let mut tx = conn.begin().await.map_err(db)?;
        // Not two of them at once, and no instance that starts in between.
        lock_schema_changes(&mut tx).await?;
        for table in ["tenants", "users", "roles", "clients"] {
            let look = format!("SELECT EXISTS (SELECT FROM {table})");
            let is_used: bool = query_scalar(&look).fetch_one(&mut *tx).await.map_err(db)?;
            if is_used {
                return Err(StoreError::Conflict(NOT_EMPTY.into()));
            }
        }
        for tenant in &contents.tenants {
            Self::insert_tenant(&mut *tx, tenant).await?;
        }
        for role in &contents.roles {
            Self::insert_role(&mut *tx, role).await?;
        }
        for client in &contents.clients {
            Self::insert_client(&mut *tx, client).await?;
        }
        for user in &contents.users {
            Self::insert_user(&mut *tx, user).await?;
        }
        tx.commit().await.map_err(db)
    }

    async fn replace(&self, contents: Contents) -> Result<(), StoreError> {
        let Contents {
            tenants,
            users,
            roles,
            clients,
            ..
        } = contents;
        let mut conn = self.conn().await?;
        let mut tx = conn.begin().await.map_err(db)?;
        lock_schema_changes(&mut tx).await?;
        // There may be very many accounts.
        query("SET LOCAL statement_timeout = 0")
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        for table in [
            "pending_authorizations",
            "auth_codes",
            "refresh_families",
            "refresh_tokens",
            "change_requests",
            "instance_messages",
            "keeper_messages",
            "keepers",
        ] {
            let all = format!("DELETE FROM {table}");
            query(&all).execute(&mut *tx).await.map_err(db)?;
        }
        let ids: Vec<_> = users.iter().map(|u| u.id.0.to_string()).collect();
        // Those that come back with another ID are there under their name.
        let names = users
            .iter()
            .map(|u| format!("{}/{}", u.tenant_id.0, u.username));
        let names: Vec<_> = names.collect();
        let roles_there: Vec<_> = roles.iter().map(|r| r.id.0.to_string()).collect();
        let clients_there: Vec<_> = clients.iter().map(|c| c.client_id.clone()).collect();
        for (table, keys, keep) in [
            (
                "users",
                "id::text <> ALL($1) AND tenant_id::text || '/' || username <> ALL($2)",
                [&ids, &names],
            ),
            (
                "roles",
                "id::text <> ALL($1) AND name <> ALL($2)",
                [&roles_there, &Vec::new()],
            ),
            (
                "clients",
                "client_id <> ALL($1) AND client_id <> ALL($2)",
                [&clients_there, &Vec::new()],
            ),
        ] {
            let may = query_scalar("SELECT has_table_privilege(current_user, $1, 'DELETE')");
            let may: bool = may.bind(table).fetch_one(&mut *tx).await.map_err(db)?;
            // What is left of these was signed by nobody who counts.
            if may {
                query(&format!("DELETE FROM {table} WHERE {keys}"))
                    .bind(keep[0])
                    .bind(keep[1])
                    .execute(&mut *tx)
                    .await
                    .map_err(db)?;
            }
        }
        for tenant in &tenants {
            let there = query_scalar("SELECT EXISTS (SELECT FROM tenants WHERE id = $1)");
            let there = there.bind(tenant.id.0).fetch_one(&mut *tx).await;
            if !there.map_err(db)? {
                Self::insert_tenant(&mut *tx, tenant).await?;
            }
        }
        for role in &roles {
            let done = query("UPDATE roles SET data = $2 WHERE id = $1")
                .bind(role.id.0)
                .bind(json(role))
                .execute(&mut *tx)
                .await
                .map_err(db)?;
            if done.rows_affected() == 0 {
                Self::insert_role(&mut *tx, role).await?;
            }
        }
        for client in &clients {
            let update = "UPDATE clients SET tenant_id = $2, data = $3 WHERE client_id = $1";
            let done = query(update)
                .bind(&client.client_id)
                .bind(client.tenant_id.0)
                .bind(json(client))
                .execute(&mut *tx)
                .await
                .map_err(db)?;
            if done.rows_affected() == 0 {
                Self::insert_client(&mut *tx, client).await?;
            }
        }
        for user in &users {
            let done = query(
                "UPDATE users SET id = $1, tenant_id = $2, username = $3, data = $4, \
                 version = version + 1 WHERE id = $1 OR tenant_id = $2 AND username = $3",
            )
            .bind(user.id.0)
            .bind(user.tenant_id.0)
            .bind(&user.username)
            .bind(json(user))
            .execute(&mut *tx)
            .await
            .map_err(db)?;
            match done.rows_affected() {
                0 => Self::insert_user(&mut *tx, user).await?,
                1 => {}
                _ => {
                    let problem = format!("there are several accounts {:?}", user.username);
                    return Err(StoreError::Conflict(problem));
                }
            }
        }
        tx.commit().await.map_err(db)
    }
}

#[async_trait]
impl Store for PostgresStore {
    // ---- tenants -------------------------------------------------------
    async fn create_tenant(&self, tenant: Tenant) -> Result<(), StoreError> {
        Self::insert_tenant(&mut *self.conn().await?, &tenant).await
    }

    async fn tenant(&self, id: TenantId) -> Result<Option<Tenant>, StoreError> {
        query("SELECT data FROM tenants WHERE id = $1")
            .bind(id.0)
            .fetch_optional(&mut *self.conn().await?)
            .await
            .map_err(db)?
            .map(|r| decode(&r))
            .transpose()
    }

    async fn tenant_by_slug(&self, slug: &str) -> Result<Option<Tenant>, StoreError> {
        query("SELECT data FROM tenants WHERE slug = $1")
            .bind(slug)
            .fetch_optional(&mut *self.conn().await?)
            .await
            .map_err(db)?
            .map(|r| decode(&r))
            .transpose()
    }

    async fn list_tenants(&self) -> Result<Vec<Tenant>, StoreError> {
        query(r#"SELECT data FROM tenants ORDER BY slug COLLATE "C""#)
            .fetch_all(&mut *self.conn().await?)
            .await
            .map_err(db)?
            .iter()
            .map(decode)
            .collect()
    }

    // ---- users ---------------------------------------------------------
    async fn create_user(&self, user: User) -> Result<(), StoreError> {
        Self::insert_user(&mut *self.conn().await?, &user).await
    }

    async fn user(&self, id: UserId) -> Result<Option<User>, StoreError> {
        query("SELECT data, version FROM users WHERE id = $1")
            .bind(id.0)
            .fetch_optional(&mut *self.conn().await?)
            .await
            .map_err(db)?
            .map(|r| Self::user_from(&r))
            .transpose()
    }

    async fn user_by_username(
        &self,
        tenant: TenantId,
        username: &str,
    ) -> Result<Option<User>, StoreError> {
        query("SELECT data, version FROM users WHERE tenant_id = $1 AND username = $2")
            .bind(tenant.0)
            .bind(username)
            .fetch_optional(&mut *self.conn().await?)
            .await
            .map_err(db)?
            .map(|r| Self::user_from(&r))
            .transpose()
    }

    async fn update_user(&self, user: User) -> Result<(), StoreError> {
        let mut next = user.clone();
        next.version = user.version + 1;
        let done = query(
            "UPDATE users SET data = $1, version = version + 1
             WHERE id = $2 AND version = $3 AND tenant_id = $4 AND username = $5",
        )
        .bind(json(&next))
        .bind(user.id.0)
        .bind(ts(user.version))
        .bind(user.tenant_id.0)
        .bind(&user.username)
        .execute(&mut *self.conn().await?)
        .await
        .map_err(db)?;
        if done.rows_affected() == 1 {
            return Ok(());
        }
        let row = query("SELECT tenant_id, username FROM users WHERE id = $1")
            .bind(user.id.0)
            .fetch_optional(&mut *self.conn().await?)
            .await
            .map_err(db)?;
        match row {
            None => Err(StoreError::NotFound),
            Some(r) => {
                let tenant: uuid::Uuid = r.try_get("tenant_id").map_err(db)?;
                let name: String = r.try_get("username").map_err(db)?;
                if tenant != user.tenant_id.0 || name != user.username {
                    Err(StoreError::Invalid(
                        "tenant and username are immutable".into(),
                    ))
                } else {
                    Err(StoreError::Conflict(
                        "user was modified concurrently; reload and retry".into(),
                    ))
                }
            }
        }
    }

    async fn reserve_login_attempt(
        &self,
        user: UserId,
        from: Browser,
        now: u64,
        policy: &LockoutPolicy,
    ) -> Result<LoginGate, StoreError> {
        let out = self
            .with_user_locked(user, |u| {
                let ok = u.reserve_attempt(from, now, policy);
                (ok, ok)
            })
            .await?;
        Ok(match out {
            None => LoginGate::NoSuchUser,
            Some((_, true)) => LoginGate::Reserved,
            Some((_, false)) => LoginGate::Locked,
        })
    }

    async fn fail_login_attempt(
        &self,
        user: UserId,
        from: Browser,
        wrong: Wrong,
        now: u64,
        policy: &LockoutPolicy,
    ) -> Result<Option<User>, StoreError> {
        Ok(self
            .with_user_locked(user, |u| {
                u.fail_attempt(from, wrong, now, policy);
                (true, ())
            })
            .await?
            .map(|(u, ())| u))
    }

    async fn release_login_attempt(&self, user: UserId, from: Browser) -> Result<(), StoreError> {
        self.with_user_locked(user, |u| {
            u.release_attempt(from);
            (true, ())
        })
        .await?;
        Ok(())
    }

    async fn count_for_nobody(&self, now: u64) -> Result<(), StoreError> {
        // As many ways to the database and back as `with_user_locked` takes, and
        // something to write, which has ended already.
        let mut conn = self.conn().await?;
        let mut tx = conn.begin().await.map_err(db)?;
        query("SELECT data, version FROM users WHERE id = $1 FOR UPDATE")
            .bind(uuid::Uuid::nil())
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?;
        query("INSERT INTO used_once (what, purpose, expires_at) VALUES ($1, '', $2)")
            .bind(format!("nobody {}", uuid::Uuid::new_v4()))
            .bind(ts(now))
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        tx.commit().await.map_err(db)
    }

    async fn hold_back(&self, user: UserId, now: u64) -> Result<bool, StoreError> {
        let changed = self.with_user_locked(user, |u| (true, u.hold_back(now)));
        Ok(changed.await?.is_some_and(|(_, is_new)| is_new))
    }

    async fn record_login_success(
        &self,
        user: UserId,
        from: Browser,
        now: u64,
    ) -> Result<(), StoreError> {
        self.with_user_locked(user, |u| {
            u.record_successful_login(from, now);
            (true, ())
        })
        .await?;
        Ok(())
    }

    async fn list_users(&self, tenant: TenantId) -> Result<Vec<User>, StoreError> {
        query(
            r#"SELECT data, version FROM users WHERE tenant_id = $1 ORDER BY username COLLATE "C""#,
        )
        .bind(tenant.0)
        .fetch_all(&mut *self.conn().await?)
        .await
        .map_err(db)?
        .iter()
        .map(Self::user_from)
        .collect()
    }

    async fn find_users(
        &self,
        tenant: TenantId,
        text: &str,
        after: Option<&str>,
        most: usize,
    ) -> Result<FoundUsers, StoreError> {
        // One more than wanted shows whether there are others.
        let most = i64::try_from(most).unwrap_or(i64::MAX - 1);
        let rows = query(
            r#"SELECT username, data, version FROM users
             WHERE tenant_id = $1
               AND ($3::text IS NULL OR username COLLATE "C" > $3)
               AND ($2 = '' OR strpos(lower(username), lower($2)) > 0
                    OR strpos(lower(data->>'email'), lower($2)) > 0
                    OR strpos(lower(data->>'display_name'), lower($2)) > 0)
             ORDER BY username COLLATE "C" LIMIT $4"#,
        )
        .bind(tenant.0)
        .bind(text)
        .bind(after)
        .bind(most + 1)
        .fetch_all(&mut *self.conn().await?)
        .await
        .map_err(db)?;
        let is_all = rows.len() as i64 <= most;
        let mut found = FoundUsers::default();
        for row in rows.iter().take(most as usize) {
            found.more_after = Some(row.try_get("username").map_err(db)?);
            // Not an account of IAMS, and no reason to hide the others.
            found.users.extend(Self::user_from(row).ok());
        }
        if is_all {
            found.more_after = None;
        }
        Ok(found)
    }

    async fn idle_users(
        &self,
        then: u64,
        after: Option<UserId>,
        most: usize,
    ) -> Result<IdleUsers, StoreError> {
        let rows = query(IDLE_USERS)
            .bind(ts(then))
            .bind(after.map(|id| id.0))
            .bind(i64::try_from(most).unwrap_or(i64::MAX))
            .fetch_all(&mut *self.conn().await?)
            .await
            .map_err(db)?;
        let mut found = IdleUsers::default();
        for row in rows {
            let id = UserId(row.try_get("id").map_err(db)?);
            found.last = Some(id);
            // Not an account of IAMS, and no reason to stop either.
            if let Ok(user) = Self::user_from(&row) {
                found.users.push((id, user));
            }
        }
        Ok(found)
    }

    // ---- roles ---------------------------------------------------------
    async fn create_role(&self, role: Role) -> Result<(), StoreError> {
        Self::insert_role(&mut *self.conn().await?, &role).await
    }

    async fn role_by_name(&self, tenant: TenantId, name: &str) -> Result<Option<Role>, StoreError> {
        query("SELECT data FROM roles WHERE tenant_id = $1 AND name = $2")
            .bind(tenant.0)
            .bind(name)
            .fetch_optional(&mut *self.conn().await?)
            .await
            .map_err(db)?
            .map(|r| decode(&r))
            .transpose()
    }

    async fn update_role(&self, role: Role) -> Result<(), StoreError> {
        let done =
            query("UPDATE roles SET data = $1 WHERE id = $2 AND tenant_id = $3 AND name = $4")
                .bind(json(&role))
                .bind(role.id.0)
                .bind(role.tenant_id.0)
                .bind(&role.name)
                .execute(&mut *self.conn().await?)
                .await
                .map_err(db)?;
        if done.rows_affected() == 1 {
            return Ok(());
        }
        let exists: Option<i32> = query_scalar("SELECT 1 FROM roles WHERE id = $1")
            .bind(role.id.0)
            .fetch_optional(&mut *self.conn().await?)
            .await
            .map_err(db)?;
        Err(match exists {
            Some(_) => StoreError::Invalid("tenant and name are immutable".into()),
            None => StoreError::NotFound,
        })
    }

    async fn list_roles(&self, tenant: TenantId) -> Result<Vec<Role>, StoreError> {
        query(r#"SELECT data FROM roles WHERE tenant_id = $1 ORDER BY name COLLATE "C""#)
            .bind(tenant.0)
            .fetch_all(&mut *self.conn().await?)
            .await
            .map_err(db)?
            .iter()
            .map(decode)
            .collect()
    }

    // ---- OAuth clients -------------------------------------------------
    async fn create_client(&self, client: OAuthClient) -> Result<(), StoreError> {
        Self::insert_client(&mut *self.conn().await?, &client).await
    }

    async fn client(&self, client_id: &str) -> Result<Option<OAuthClient>, StoreError> {
        query("SELECT data FROM clients WHERE client_id = $1")
            .bind(client_id)
            .fetch_optional(&mut *self.conn().await?)
            .await
            .map_err(db)?
            .map(|r| decode(&r))
            .transpose()
    }

    async fn update_client(&self, client: OAuthClient) -> Result<(), StoreError> {
        let done = query("UPDATE clients SET data = $1 WHERE client_id = $2 AND tenant_id = $3")
            .bind(json(&client))
            .bind(&client.client_id)
            .bind(client.tenant_id.0)
            .execute(&mut *self.conn().await?)
            .await
            .map_err(db)?;
        if done.rows_affected() == 1 {
            return Ok(());
        }
        let exists: Option<i32> = query_scalar("SELECT 1 FROM clients WHERE client_id = $1")
            .bind(&client.client_id)
            .fetch_optional(&mut *self.conn().await?)
            .await
            .map_err(db)?;
        Err(match exists {
            Some(_) => StoreError::Invalid("tenant is immutable".into()),
            None => StoreError::NotFound,
        })
    }

    async fn list_clients(&self, tenant: TenantId) -> Result<Vec<OAuthClient>, StoreError> {
        query(r#"SELECT data FROM clients WHERE tenant_id = $1 ORDER BY client_id COLLATE "C""#)
            .bind(tenant.0)
            .fetch_all(&mut *self.conn().await?)
            .await
            .map_err(db)?
            .iter()
            .map(decode)
            .collect()
    }

    // ---- browser sign-in flows ----------------------------------------
    async fn create_pending(&self, pending: PendingAuthorization) -> Result<(), StoreError> {
        query(
            "INSERT INTO pending_authorizations (id, version, progress, expires_at, data)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(&pending.id)
        .bind(ts(pending.version))
        .bind(i16::from(pending.progress()))
        .bind(ts(pending.expires_at))
        .bind(json(&pending))
        .execute(&mut *self.conn().await?)
        .await
        .map_err(db)?;
        // Counting takes a while, so not every time.
        let begun = self.begun.fetch_add(1, Ordering::Relaxed) + 1;
        if begun.is_multiple_of(self.reach.options.most_pending.div_ceil(100))
            && let Err(e) = self.drop_excess_pending().await
        {
            tracing::warn!("can't make room for new sign-ins: {e}");
        }
        Ok(())
    }

    async fn pending(&self, id: &str) -> Result<Option<PendingAuthorization>, StoreError> {
        query("SELECT data, version FROM pending_authorizations WHERE id = $1")
            .bind(id)
            .fetch_optional(&mut *self.conn().await?)
            .await
            .map_err(db)?
            .map(|r| Self::pending_from(&r))
            .transpose()
    }

    async fn update_pending(&self, pending: PendingAuthorization) -> Result<(), StoreError> {
        let done = query(
            "UPDATE pending_authorizations
             SET data = $1, version = version + 1, expires_at = $2, progress = $3
             WHERE id = $4 AND version = $5",
        )
        .bind(json(&pending))
        .bind(ts(pending.expires_at))
        .bind(i16::from(pending.progress()))
        .bind(&pending.id)
        .bind(ts(pending.version))
        .execute(&mut *self.conn().await?)
        .await
        .map_err(db)?;
        if done.rows_affected() == 1 {
            return Ok(());
        }
        let exists: Option<i32> =
            query_scalar("SELECT 1 FROM pending_authorizations WHERE id = $1")
                .bind(&pending.id)
                .fetch_optional(&mut *self.conn().await?)
                .await
                .map_err(db)?;
        Err(match exists {
            Some(_) => StoreError::Conflict("sign-in flow was modified concurrently".into()),
            None => StoreError::NotFound,
        })
    }

    async fn take_pending(&self, id: &str) -> Result<Option<PendingAuthorization>, StoreError> {
        query("DELETE FROM pending_authorizations WHERE id = $1 RETURNING data, version")
            .bind(id)
            .fetch_optional(&mut *self.conn().await?)
            .await
            .map_err(db)?
            .map(|r| Self::pending_from(&r))
            .transpose()
    }

    // ---- authorization codes ------------------------------------------
    async fn put_code(&self, code: AuthCode) -> Result<(), StoreError> {
        credentials::insert_code(&mut *self.conn().await?, &code)
            .await
            .map_err(db)
    }

    async fn redeem_code(&self, code_hash: &str) -> Result<Redemption<AuthCode>, StoreError> {
        let fresh = query(
            "UPDATE auth_codes SET used = TRUE WHERE code_hash = $1 AND NOT used
             RETURNING data, used",
        )
        .bind(code_hash)
        .fetch_optional(&mut *self.conn().await?)
        .await
        .map_err(db)?;
        if let Some(row) = fresh {
            return Ok(Redemption::Fresh(Self::code_from(&row)?));
        }
        let row = query("SELECT data, used FROM auth_codes WHERE code_hash = $1")
            .bind(code_hash)
            .fetch_optional(&mut *self.conn().await?)
            .await
            .map_err(db)?;
        Ok(match row {
            Some(r) => Redemption::Replayed(Self::code_from(&r)?),
            None => Redemption::Missing,
        })
    }

    // ---- refresh tokens -----------------------------------------------
    async fn put_refresh(&self, token: RefreshToken) -> Result<(), StoreError> {
        let mut conn = self.conn().await?;
        let mut tx = conn.begin().await.map_err(db)?;
        if !credentials::insert_refresh(&mut tx, &token)
            .await
            .map_err(db)?
        {
            return Err(StoreError::Ended);
        }
        tx.commit().await.map_err(db)
    }

    async fn family_marked(&self, mark: &str) -> Result<Option<RefreshToken>, StoreError> {
        query(
            "SELECT t.data, t.consumed, t.revoked
             FROM refresh_families f JOIN refresh_tokens t USING (family_id)
             WHERE f.mark = $1 AND f.mark <> '' LIMIT 1",
        )
        .bind(mark)
        .fetch_optional(&mut *self.conn().await?)
        .await
        .map_err(db)?
        .map(|r| Self::refresh_from(&r))
        .transpose()
    }

    async fn refresh(&self, token_hash: &str) -> Result<Option<RefreshToken>, StoreError> {
        query("SELECT data, consumed, revoked FROM refresh_tokens WHERE token_hash = $1")
            .bind(token_hash)
            .fetch_optional(&mut *self.conn().await?)
            .await
            .map_err(db)?
            .map(|r| Self::refresh_from(&r))
            .transpose()
    }

    async fn consume_refresh(
        &self,
        token_hash: &str,
    ) -> Result<Redemption<RefreshToken>, StoreError> {
        let fresh = query(
            "UPDATE refresh_tokens SET consumed = TRUE
             WHERE token_hash = $1 AND NOT consumed AND NOT revoked
             RETURNING data, consumed, revoked",
        )
        .bind(token_hash)
        .fetch_optional(&mut *self.conn().await?)
        .await
        .map_err(db)?;
        if let Some(row) = fresh {
            return Ok(Redemption::Fresh(Self::refresh_from(&row)?));
        }
        Ok(match self.refresh(token_hash).await? {
            Some(t) => Redemption::Replayed(t),
            None => Redemption::Missing,
        })
    }

    async fn revoke_family(&self, family_id: &str, now: u64) -> Result<usize, StoreError> {
        let mut conn = self.conn().await?;
        let mut tx = conn.begin().await.map_err(db)?;
        // First, and on its own: what was added while we waited for this is
        // only visible to the next statement.
        query(
            "INSERT INTO refresh_families AS f (family_id, ended, expires_at)
             VALUES ($1, TRUE, $2)
             ON CONFLICT (family_id) DO UPDATE
                 SET ended = TRUE, expires_at = GREATEST(f.expires_at, EXCLUDED.expires_at)",
        )
        .bind(family_id)
        .bind(ts(now.saturating_add(ENDED_FAMILY_SECS)))
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        let n: i64 = query_scalar(
            "WITH r AS (
                 UPDATE refresh_tokens SET revoked = TRUE
                 WHERE family_id = $1 AND NOT revoked
                 RETURNING consumed
             )
             SELECT count(*) FILTER (WHERE NOT consumed) FROM r",
        )
        .bind(family_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(usize::try_from(n).unwrap_or(0))
    }

    async fn revoke_user_tokens(&self, user: UserId) -> Result<usize, StoreError> {
        let n: i64 = query_scalar(
            "WITH r AS (
                 UPDATE refresh_tokens SET revoked = TRUE
                 WHERE user_id = $1 AND NOT revoked
                 RETURNING consumed
             )
             SELECT count(*) FILTER (WHERE NOT consumed) FROM r",
        )
        .bind(user.0)
        .fetch_one(&mut *self.conn().await?)
        .await
        .map_err(db)?;
        Ok(usize::try_from(n).unwrap_or(0))
    }

    // ---- changes that wait for approval --------------------------------
    async fn create_change_request(&self, request: ChangeRequest) -> Result<(), StoreError> {
        query(
            "INSERT INTO change_requests (id, tenant_id, asked_at, expires_at, data)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(&request.id)
        .bind(request.tenant_id.0)
        .bind(ts(request.asked_at))
        .bind(ts(request.expires_at))
        .bind(json(&request))
        .execute(&mut *self.conn().await?)
        .await
        .map_err(db)?;
        Ok(())
    }

    async fn change_request(&self, id: &str) -> Result<Option<ChangeRequest>, StoreError> {
        query("SELECT data FROM change_requests WHERE id = $1")
            .bind(id)
            .fetch_optional(&mut *self.conn().await?)
            .await
            .map_err(db)?
            .map(|r| decode(&r))
            .transpose()
    }

    async fn list_change_requests(
        &self,
        tenant: TenantId,
    ) -> Result<Vec<ChangeRequest>, StoreError> {
        query("SELECT data FROM change_requests WHERE tenant_id = $1 ORDER BY asked_at, id")
            .bind(tenant.0)
            .fetch_all(&mut *self.conn().await?)
            .await
            .map_err(db)?
            .iter()
            .map(decode)
            .collect()
    }

    async fn delete_change_request(&self, id: &str) -> Result<bool, StoreError> {
        let done = query("DELETE FROM change_requests WHERE id = $1")
            .bind(id)
            .execute(&mut *self.conn().await?)
            .await
            .map_err(db)?;
        Ok(done.rows_affected() == 1)
    }

    // ---- housekeeping --------------------------------------------------
    async fn first_time(
        &self,
        what: &str,
        purpose: &str,
        until: u64,
        now: u64,
    ) -> Result<bool, StoreError> {
        // One statement, so that only one of two at the same moment gets the row.
        let mine = query(
            "INSERT INTO used_once (what, purpose, expires_at) VALUES ($1, $2, $3)
             ON CONFLICT (what) DO UPDATE
             SET purpose = EXCLUDED.purpose,
                 expires_at = CASE WHEN used_once.expires_at < $4 THEN EXCLUDED.expires_at
                                   ELSE used_once.expires_at END
             WHERE used_once.expires_at < $4
                OR (used_once.purpose = EXCLUDED.purpose AND used_once.purpose <> '')",
        )
        .bind(what)
        .bind(purpose)
        .bind(ts(until))
        .bind(ts(now))
        .execute(&mut *self.conn().await?)
        .await
        .map_err(db)?;
        Ok(mine.rows_affected() > 0)
    }

    async fn spend(
        &self,
        budget: &str,
        most: u32,
        secs: u64,
        now: u64,
    ) -> Result<Option<u64>, StoreError> {
        let (each, whole, now) = budget_in_ms(most, secs, now);
        let spent = query(
            "INSERT INTO budgets (name, full_at) VALUES ($1, $2 + $3)
             ON CONFLICT (name) DO UPDATE SET full_at = GREATEST(budgets.full_at, $2) + $3
             WHERE GREATEST(budgets.full_at, $2) + $3 <= $2 + $4",
        )
        .bind(budget)
        .bind(ts(now))
        .bind(ts(each))
        .bind(ts(whole))
        .execute(&mut *self.conn().await?)
        .await
        .map_err(db)?;
        if spent.rows_affected() > 0 {
            return Ok(None);
        }
        let full_at = query_scalar::<_, i64>("SELECT full_at FROM budgets WHERE name = $1")
            .bind(budget)
            .fetch_optional(&mut *self.conn().await?)
            .await
            .map_err(db)?;
        let full_at = full_at.and_then(|at| u64::try_from(at).ok()).unwrap_or(now);
        let wait = (full_at.max(now) + each).saturating_sub(now + whole);
        Ok(Some(wait.div_ceil(1000).max(1)))
    }

    async fn tell_instances(&self, body: &str, now: u64) -> Result<(), StoreError> {
        query("INSERT INTO instance_messages (sent_at, body) VALUES ($1, $2)")
            .bind(ts(now))
            .bind(body)
            .execute(&mut *self.conn().await?)
            .await
            .map_err(db)?;
        Ok(())
    }

    async fn told_instances(
        &self,
        after: i64,
        since: u64,
        most: u32,
    ) -> Result<Vec<InstanceMessage>, StoreError> {
        let rows = query(
            "SELECT id, sent_at, body FROM instance_messages
             WHERE id > $1 AND sent_at >= $2 ORDER BY id DESC LIMIT $3",
        )
        .bind(after)
        .bind(ts(since))
        .bind(i64::from(most))
        .fetch_all(&mut *self.conn().await?)
        .await
        .map_err(db)?;
        rows.iter().rev().map(message_of).collect()
    }

    async fn keep_audit_end(&self, log: &str, body: &str, now: u64) -> Result<(), StoreError> {
        query(
            "INSERT INTO audit_ends (log, kept_at, body) VALUES ($1, $2, $3)
             ON CONFLICT (log) DO UPDATE SET kept_at = excluded.kept_at, body = excluded.body",
        )
        .bind(log)
        .bind(ts(now))
        .bind(body)
        .execute(&mut *self.conn().await?)
        .await
        .map_err(db)?;
        Ok(())
    }

    async fn audit_ends(&self) -> Result<Vec<String>, StoreError> {
        query_scalar("SELECT body FROM audit_ends ORDER BY kept_at DESC LIMIT $1")
            .bind(i64::from(MOST_AUDIT_ENDS))
            .fetch_all(&mut *self.conn().await?)
            .await
            .map_err(db)
    }

    async fn list_records(
        &self,
        kind: RecordKind,
        after: Option<&str>,
        most: usize,
    ) -> Result<Vec<Listed>, StoreError> {
        let rows = query(list_of(kind))
            .bind(after)
            .bind(i64::try_from(most).unwrap_or(i64::MAX))
            .fetch_all(&mut *self.conn().await?)
            .await
            .map_err(db)?;
        let listed = rows.iter().map(|row| {
            let serial: Option<String> = row.try_get("serial").map_err(db)?;
            let signature: Option<String> = row.try_get("signature").map_err(db)?;
            Ok(Listed {
                id: row.try_get("id").map_err(db)?,
                serial: serial.and_then(|s| s.parse().ok()).unwrap_or_default(),
                signature: signature.unwrap_or_default(),
            })
        });
        listed.collect()
    }

    async fn tell_keepers(&self, body: &str, now: u64) -> Result<(), StoreError> {
        query("INSERT INTO keeper_messages (sent_at, body) VALUES ($1, $2)")
            .bind(ts(now))
            .bind(body)
            .execute(&mut *self.conn().await?)
            .await
            .map_err(db)?;
        Ok(())
    }

    async fn told_keepers(
        &self,
        after: i64,
        most: u32,
    ) -> Result<Vec<InstanceMessage>, StoreError> {
        let rows = query(
            "SELECT id, sent_at, body FROM keeper_messages
             WHERE id > $1 ORDER BY id LIMIT $2",
        )
        .bind(after)
        .bind(i64::from(most))
        .fetch_all(&mut *self.conn().await?)
        .await
        .map_err(db)?;
        rows.iter().map(message_of).collect()
    }

    async fn show_keeper(&self, name: &str, body: &str, now: u64) -> Result<(), StoreError> {
        query(
            "INSERT INTO keepers (name, seen_at, body) VALUES ($1, $2, $3)
             ON CONFLICT (name) DO UPDATE SET seen_at = excluded.seen_at, body = excluded.body",
        )
        .bind(name)
        .bind(ts(now))
        .bind(body)
        .execute(&mut *self.conn().await?)
        .await
        .map_err(db)?;
        Ok(())
    }

    async fn keepers(&self) -> Result<Vec<String>, StoreError> {
        query_scalar("SELECT body FROM keepers ORDER BY seen_at DESC LIMIT $1")
            .bind(i64::from(MOST_KEEPERS))
            .fetch_all(&mut *self.conn().await?)
            .await
            .map_err(db)
    }

    async fn give_order(&self, body: &str, now: u64) -> Result<(), StoreError> {
        query("INSERT INTO orders (given_at, body) VALUES ($1, $2)")
            .bind(ts(now))
            .bind(body)
            .execute(&mut *self.conn().await?)
            .await
            .map_err(db)?;
        Ok(())
    }

    async fn orders(&self, most: u32) -> Result<Vec<String>, StoreError> {
        query_scalar("SELECT body FROM orders ORDER BY id DESC LIMIT $1")
            .bind(i64::from(most))
            .fetch_all(&mut *self.conn().await?)
            .await
            .map_err(db)
    }

    async fn send_letter(&self, body: &str, now: u64) -> Result<(), StoreError> {
        let mut conn = self.conn().await?;
        query("DELETE FROM letters WHERE sent_at <= $1")
            .bind(ts(now) - ts(LETTERS_KEPT_SECS))
            .execute(&mut *conn)
            .await
            .map_err(db)?;
        query("INSERT INTO letters (sent_at, body) VALUES ($1, $2)")
            .bind(ts(now))
            .bind(body)
            .execute(&mut *conn)
            .await
            .map_err(db)?;
        Ok(())
    }

    async fn letters(&self, most: u32) -> Result<Vec<String>, StoreError> {
        query_scalar("SELECT body FROM letters ORDER BY id DESC LIMIT $1")
            .bind(i64::from(most))
            .fetch_all(&mut *self.conn().await?)
            .await
            .map_err(db)
    }

    async fn purge_expired(&self, now: u64) -> Result<usize, StoreError> {
        let now = ts(now);
        let mut conn = self.conn().await?;
        let mut tx = conn.begin().await.map_err(db)?;
        // Nobody waits for this, and after a flood there is much to do.
        query("SET LOCAL statement_timeout = '50s'")
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        let mut removed = 0u64;
        for (sql, cutoff) in [
            (
                "DELETE FROM pending_authorizations WHERE expires_at <= $1",
                now,
            ),
            (
                "DELETE FROM auth_codes WHERE expires_at <= $1",
                now - CODE_REPLAY_WINDOW,
            ),
            // In this order, like whoever ends a family.
            ("DELETE FROM refresh_families WHERE expires_at <= $1", now),
            ("DELETE FROM refresh_tokens WHERE expires_at <= $1", now),
            ("DELETE FROM change_requests WHERE expires_at <= $1", now),
            ("DELETE FROM used_once WHERE expires_at < $1", now),
            (
                "DELETE FROM budgets WHERE full_at <= $1",
                now.saturating_mul(1000),
            ),
            (
                "DELETE FROM instance_messages WHERE sent_at <= $1",
                now - ts(MESSAGES_KEPT_SECS),
            ),
            (
                "DELETE FROM keeper_messages WHERE sent_at <= $1",
                now - ts(KEEPER_MESSAGES_KEPT_SECS),
            ),
            (
                "DELETE FROM keepers WHERE seen_at <= $1",
                now - ts(KEEPERS_KEPT_SECS),
            ),
        ] {
            removed += query(sql)
                .bind(cutoff)
                .execute(&mut *tx)
                .await
                .map_err(db)?
                .rows_affected();
        }
        tx.commit().await.map_err(db)?;
        Ok(usize::try_from(removed).unwrap_or(usize::MAX))
    }

    async fn ping(&self) -> Result<(), StoreError> {
        self.reach.is_there().await
    }

    async fn others_here(&self) -> Result<Vec<String>, StoreError> {
        let same = self
            .reach
            .own_name
            .rsplit_once('/')
            .map_or("", |(same, _)| same);
        let sql =
            "SELECT DISTINCT coalesce(host(client_addr), 'this machine') FROM pg_stat_activity
                   WHERE datname = current_database() AND starts_with(application_name, $1)
                   AND application_name <> $2 ORDER BY 1";
        query_scalar(sql)
            .bind(format!("{same}/"))
            .bind(&self.reach.own_name)
            .fetch_all(&mut *self.conn().await?)
            .await
            .map_err(db)
    }
}

/// `User::is_idle_since`, where the data is. Compared as JSON, or one row in which somebody
/// has written a word instead of a number would end the search with an error. For the
/// condition on the ID, see [`list_of`].
const IDLE_USERS: &str = "SELECT id, data, version FROM users
     WHERE data->>'status' = 'active'
       AND COALESCE(data->>'for_emergencies', 'false') = 'false'
       AND COALESCE(data->'created_at' < to_jsonb($1), true)
       AND COALESCE(data->'enabled_at' < to_jsonb($1), true)
       AND COALESCE(data->'last_use'->'at' < to_jsonb($1), true)
       AND id >= COALESCE($2::uuid, '00000000-0000-0000-0000-000000000000')
       AND ($2::uuid IS NULL OR id <> $2)
     ORDER BY id LIMIT $3";

/// Everything of this kind that comes after `$1`, or from the start, but no more than `$2`.
/// As text, or one row in which somebody has written a word instead of a number would end
/// it with an error. The text of an ID is in the same order as the ID.
///
/// PostgreSQL may make one plan for every `$1`. `$1 IS NULL OR id > $1` would then read
/// everything from the start for each page, so the index gets a condition that is always
/// there. There can be very many accounts, but not very many applications.
fn list_of(kind: RecordKind) -> &'static str {
    match kind {
        RecordKind::Account => {
            "SELECT id::text AS id, data->'card'->>'serial' AS serial,
                    data->'card'->>'signature' AS signature FROM users
             WHERE id >= COALESCE($1::uuid, '00000000-0000-0000-0000-000000000000')
               AND ($1::text IS NULL OR id <> $1::uuid)
             ORDER BY users.id LIMIT $2"
        }
        RecordKind::Role => {
            "SELECT id::text AS id, data->'card'->>'serial' AS serial,
                    data->'card'->>'signature' AS signature FROM roles
             WHERE id >= COALESCE($1::uuid, '00000000-0000-0000-0000-000000000000')
               AND ($1::text IS NULL OR id <> $1::uuid)
             ORDER BY roles.id LIMIT $2"
        }
        RecordKind::Application => {
            r#"SELECT client_id AS id, data->'card'->>'serial' AS serial,
                      data->'card'->>'signature' AS signature FROM clients
             WHERE $1::text IS NULL OR client_id COLLATE "C" > $1
             ORDER BY client_id COLLATE "C" LIMIT $2"#
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::Instant;

    use super::*;

    #[test]
    fn migrations_split_into_statements() {
        let parts = statements(MIGRATIONS[0].1);
        assert!(parts.len() >= 8, "{parts:?}");
        assert!(parts.iter().all(|p| !p.contains(';') && !p.contains("--")));
        assert!(parts[0].starts_with("CREATE TABLE tenants"));
        assert_eq!(statements(MIGRATIONS[2].1).len(), 6);
    }

    /// Or a list of a million accounts reads half a billion rows.
    #[tokio::test]
    async fn no_page_of_a_list_reads_what_came_before() {
        let Ok(url) = std::env::var("IAMS_TEST_DATABASE_URL") else {
            eprintln!("skipped: IAMS_TEST_DATABASE_URL not set");
            return;
        };
        let options = PostgresOptions {
            schema: Some(format!("t_{}", UserId::generate()).replace('-', "")),
            max_connections: 1,
            ..PostgresOptions::default()
        };
        let store = PostgresStore::connect(&url, options).await.unwrap();
        // As if there were many of them.
        for setting in [
            "plan_cache_mode = force_generic_plan",
            "enable_seqscan = off",
            "enable_bitmapscan = off",
        ] {
            let set = format!("SET {setting}");
            query(&set)
                .execute(&mut *store.conn().await.unwrap())
                .await
                .unwrap();
        }
        let lists = [RecordKind::Account, RecordKind::Role].map(list_of);
        for sql in lists.into_iter().chain([IDLE_USERS]) {
            let explain = format!("EXPLAIN {sql}");
            let explain = match sql == IDLE_USERS {
                true => query(&explain).bind(5_i64).bind(None::<uuid::Uuid>),
                false => query(&explain).bind(None::<&str>),
            };
            let plan = explain
                .bind(1000_i64)
                .fetch_all(&mut *store.conn().await.unwrap())
                .await
                .unwrap();
            let plan: Vec<String> = plan.iter().map(|r| r.try_get(0).unwrap()).collect();
            let plan = plan.join("\n");
            assert!(plan.contains("Index Cond: (id >= "), "{plan}");
            assert!(!plan.contains("Sort"), "{plan}");
        }
    }

    pub(crate) async fn open(options: PostgresOptions) -> Option<PostgresStore> {
        let Ok(url) = std::env::var("IAMS_TEST_DATABASE_URL") else {
            eprintln!("skipped: IAMS_TEST_DATABASE_URL not set");
            return None;
        };
        Some(PostgresStore::connect(&url, options).await.unwrap())
    }

    /// An instance that stops in the middle of a change, because its machine is paused, say,
    /// has locked what it was changing.
    #[tokio::test]
    async fn a_frozen_instance_holds_up_the_others_only_for_a_moment() {
        let options = PostgresOptions {
            schema: Some(format!("t_{}", UserId::generate()).replace('-', "")),
            patience: Some(Duration::from_secs(2)),
            ..PostgresOptions::default()
        };
        let Some(frozen) = open(options.clone()).await else {
            return;
        };
        let other = open(options).await.unwrap();
        let tenant = Tenant {
            id: TenantId::generate(),
            slug: "acme".into(),
            name: "Acme".into(),
            created_at: 0,
        };
        frozen.create_tenant(tenant).await.unwrap();
        let mut conn = frozen.conn().await.unwrap();
        let mut halfway = conn.begin().await.unwrap();
        let change = "UPDATE tenants SET slug = 'other'";
        query(change).execute(&mut *halfway).await.unwrap();
        let began = Instant::now();
        // Nobody waits for it for ever.
        let answer = query(change)
            .execute(&mut *other.conn().await.unwrap())
            .await
            .map_err(db);
        let waited = began.elapsed();
        assert!(
            matches!(answer, Err(StoreError::Unavailable(_))),
            "{answer:?}"
        );
        assert!(waited < Duration::from_millis(1900), "{waited:?}");
        // And after a while, the database gives up on it.
        while query(change)
            .execute(&mut *other.conn().await.unwrap())
            .await
            .is_err()
        {
            assert!(began.elapsed() < Duration::from_secs(5));
        }
        halfway.commit().await.unwrap_err();
    }

    #[test]
    fn what_a_connection_takes() {
        let c = connection("postgres://u:p@db.internal/x?sslrootcert=/srv/ca.pem").unwrap();
        assert_eq!(c.hosts, [("db.internal".to_string(), 5432)]);
        assert!(c.files.contains(&"/srv/ca.pem".into()));
        let c = connection("postgres://u@db.internal:6432/x").unwrap();
        assert_eq!(c.hosts, [("db.internal".to_string(), 6432)]);
        let c = connection("postgres://u@one,two:6432/x?sslrootcert=/srv/ca.pem").unwrap();
        assert_eq!(c.hosts, [("one".into(), 5432), ("two".into(), 6432)]);
        assert!(c.files.contains(&"/srv/ca.pem".into()));
        let c = connection("postgres://u@localhost/x?host=/run/postgresql").unwrap();
        assert!(c.hosts.is_empty());
        assert_eq!(c.socket, Some("/run/postgresql".into()));
        assert!(connection("not a url").is_err());
    }

    #[test]
    fn schema_names_are_validated() {
        for ok in ["iams", "_t1", "t_0123456789"] {
            assert!(valid_schema(ok), "{ok}");
        }
        for bad in [
            "",
            "1abc",
            "Iams",
            "a-b",
            "a;drop table users",
            "a b",
            &"a".repeat(64),
        ] {
            assert!(!valid_schema(bad), "{bad}");
        }
    }
}
