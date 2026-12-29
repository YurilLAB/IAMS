//! Disposable database accounts, created only in the PostgreSQL 16 test
//! database. The grant service gets neither the owner password nor its pool.
use super::*;
use approval::rights::Writer;
use sqlx_postgres::{PgConnectOptions, PgPoolOptions};

pub(in crate::fixture) struct Login {
    pub writer: Writer,
    pub password: Zeroizing<String>,
}
impl Login {
    pub(super) async fn provision(order: &Order) -> Self {
        let schema = &order.schema;
        let user = format!("{schema}_writer");
        let mut tx = order.pool.begin().await.unwrap();
        let login = Self::create(&mut tx, user.clone()).await;
        for sql in [
            format!("SET LOCAL search_path TO {schema}"),
            "ALTER TABLE roles ADD COLUMN guard boolean NOT NULL DEFAULT true CHECK(guard)".to_string(),
            "ALTER TABLE authorizations ADD COLUMN guard boolean NOT NULL DEFAULT true CHECK(guard)".to_string(),
            format!("GRANT USAGE ON SCHEMA {schema} TO {user}"),
            format!("GRANT SELECT ON users,roles,authorizations,fence,epochs,receipts,startup TO {user}"),
            format!("GRANT INSERT ON identifiers,receipts,outbox TO {user}"),
            format!("GRANT UPDATE(data,version) ON users TO {user}"),
            format!("GRANT UPDATE(guard) ON roles,authorizations TO {user}"),
            format!("GRANT UPDATE(singleton) ON fence TO {user}"),
            format!("GRANT UPDATE(dispatched,cancelled,reservation,completion) ON receipts TO {user}"),
        ]{query(&sql).execute(&mut *tx).await.unwrap();}
        tx.commit().await.unwrap();
        login
    }
    pub async fn create(
        tx: &mut sqlx_core::transaction::Transaction<'_, sqlx_postgres::Postgres>,
        user: String,
    ) -> Self {
        let password = Zeroizing::new(b64::encode(*random::bytes::<32>()));
        let owner = query("SELECT current_user::text AS who")
            .fetch_one(&mut **tx)
            .await
            .unwrap()
            .get("who");
        // Keep the temporary password out of SQL strings and diagnostics.
        query("SELECT set_config('iams.writer',$1,true),set_config('iams.pw',$2,true)")
            .bind(&user)
            .bind(&*password)
            .execute(&mut **tx)
            .await
            .unwrap();
        query("DO $$ BEGIN EXECUTE format(
            'CREATE ROLE %I NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION LOGIN PASSWORD %L',
            current_setting('iams.writer'), current_setting('iams.pw')); END $$")
            .execute(&mut **tx).await.unwrap();
        Self {
            writer: Writer { login: user, owner },
            password,
        }
    }
    pub async fn pool(&self, url: &str) -> PgPool {
        self.connect(url, PgPoolOptions::new().max_connections(1))
            .await
    }

    pub async fn connect(&self, url: &str, settings: PgPoolOptions) -> PgPool {
        let options = url
            .parse::<PgConnectOptions>()
            .unwrap()
            .username(&self.writer.login)
            .password(&self.password);
        settings.connect_with(options).await.unwrap()
    }
    pub(super) async fn checks(&self, order: &Order, url: &str) {
        let schema = &order.schema;
        let user = &self.writer.login;
        let db = self.pool(url).await;
        let verify = || self.writer.isolated(&db, schema);
        assert!(verify().await.unwrap());
        assert!(!self.writer.isolated(&order.pool, schema).await.unwrap());
        for access in [
            format!("UPDATE(epoch) ON {schema}.fence"),
            format!("DELETE ON {schema}.receipts"),
            format!("UPDATE(data) ON {schema}.roles"),
            format!("INSERT ON {schema}.epochs"),
            format!("CREATE ON SCHEMA {schema}"),
        ] {
            query(&format!("GRANT {access} TO {user}"))
                .execute(&order.pool)
                .await
                .unwrap();
            assert!(!verify().await.unwrap());
            query(&format!("REVOKE {access} FROM {user}"))
                .execute(&order.pool)
                .await
                .unwrap();
            assert!(verify().await.unwrap());
        }
        // A second login (or PUBLIC) must not retain a path to these tables.
        let extra = format!("{schema}_other");
        for sql in [
            format!("CREATE ROLE {extra} NOLOGIN"),
            format!("GRANT UPDATE ON {schema}.users TO {extra}"),
        ] {
            query(&sql).execute(&order.pool).await.unwrap();
        }
        assert!(!verify().await.unwrap());
        for sql in [
            format!("REVOKE UPDATE ON {schema}.users FROM {extra}"),
            format!("DROP ROLE {extra}"),
        ] {
            query(&sql).execute(&order.pool).await.unwrap();
        }
        assert!(verify().await.unwrap());
        for mutation in [
            "UPDATE fence SET epoch=epoch+1",
            "DELETE FROM receipts",
            "UPDATE roles SET data='{}'",
            "UPDATE authorizations SET revoked=false",
            "DELETE FROM startup",
        ] {
            let mut tx = db.begin().await.unwrap();
            query(&format!("SET LOCAL search_path TO {schema}"))
                .execute(&mut *tx)
                .await
                .unwrap();
            let error = query(mutation).execute(&mut *tx).await.unwrap_err();
            assert_eq!(
                error.as_database_error().and_then(|e| e.code()).as_deref(),
                Some("42501")
            );
            tx.rollback().await.unwrap();
        }
        db.close().await;
    }
    pub async fn retire(&self, pool: &PgPool) {
        query(&format!("DROP ROLE {}", self.writer.login))
            .execute(pool)
            .await
            .unwrap();
    }
}
