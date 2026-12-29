//! The test harness owns the synthetic realm. The ordering login cannot
//! insert usable codes. The storage login cannot also order their release.
use super::super::ordering::rights::Login;
use super::*;
use iams_server::operators::quorum::order::rights::Issuer;

pub(super) struct Access {
    pub order: Login,
    pub store: Login,
    pub auth: Login,
    pub policy: Issuer,
}
impl Access {
    pub async fn provision(pool: &PgPool, schema: &str) -> Self {
        let mut tx = pool.begin().await.unwrap();
        let orderer = format!("{schema}_issuer");
        let storage = format!("{schema}_credentials");
        let authentication = format!("{schema}_evidence");
        let auth = Login::create(&mut tx, authentication.clone()).await;
        let order = Login::create(&mut tx, orderer.clone()).await;
        let store = Login::create(&mut tx, storage.clone()).await;
        let owner = order.writer.owner.clone();
        query(&format!("SET LOCAL search_path TO {schema}"))
            .execute(&mut *tx)
            .await
            .unwrap();
        for table in [
            "users",
            "clients",
            "auth_codes",
            "refresh_tokens",
            "refresh_families",
        ] {
            query(&format!(
                "ALTER TABLE {table} ADD COLUMN guard boolean NOT NULL DEFAULT true CHECK(guard)"
            ))
            .execute(&mut *tx)
            .await
            .unwrap();
        }
        iams_server::operators::quorum::order::rights::evidence::protect(&mut tx)
            .await
            .unwrap();
        let both = format!("{orderer},{storage}");
        for sql in [
            format!("GRANT USAGE ON SCHEMA {schema} TO {both},{authentication}"),
            format!(
                "GRANT SELECT ON users,clients,auth_codes,refresh_tokens,epochs,startup,fence TO {authentication}"
            ),
            format!("GRANT UPDATE(singleton) ON fence TO {authentication}"),
            format!("GRANT UPDATE(data,version) ON users TO {authentication}"),
            format!("GRANT UPDATE(used) ON auth_codes TO {authentication}"),
            format!("GRANT UPDATE(consumed) ON refresh_tokens TO {authentication}"),
            format!("GRANT SELECT(mark,family_id) ON refresh_families TO {authentication}"),
            format!("GRANT INSERT ON used_once TO {authentication}"),
            format!(
                "GRANT SELECT,INSERT,UPDATE,DELETE ON pending_authorizations TO {authentication}"
            ),
            format!(
                "GRANT SELECT ON users,clients,auth_codes,refresh_tokens,refresh_families,epochs,startup,fence TO {both}"
            ),
            format!("GRANT UPDATE(guard) ON users,clients,auth_codes,refresh_tokens TO {both}"),
            format!("GRANT UPDATE(singleton) ON fence TO {both}"),
            format!("GRANT UPDATE(guard,ended) ON refresh_families TO {orderer}"),
            format!("GRANT UPDATE(revoked) ON refresh_tokens TO {orderer}"),
            format!("GRANT INSERT ON identifiers TO {orderer}"),
            format!(
                "GRANT SELECT, INSERT(id,input,output,digest,evidence,votes), UPDATE(reservation,completion,encrypted,end_id,ending) ON releases TO {orderer}"
            ),
            format!(
                "GRANT SELECT(id,input,output,digest,evidence,votes,completion,applied,end_id), UPDATE(applied) ON releases TO {storage}"
            ),
            format!("GRANT INSERT ON auth_codes,refresh_tokens,refresh_families TO {storage}"),
            format!("GRANT UPDATE(mark,tokens,expires_at) ON refresh_families TO {storage}"),
        ] {
            query(&sql).execute(&mut *tx).await.unwrap();
        }
        tx.commit().await.unwrap();
        Self {
            order,
            store,
            auth,
            policy: Issuer {
                owner,
                orderer,
                storage,
                authentication,
            },
        }
    }

    pub async fn check(&self, pool: &PgPool, url: &str, schema: &str) {
        let order = self.order.pool(url).await;
        let writer = self.store.pool(url).await;
        let auth = self.auth.pool(url).await;
        let roles = &self.policy;
        assert!(
            roles
                .isolated(&auth, schema, roles.evidence())
                .await
                .unwrap()
        );
        assert!(
            roles
                .isolated(&order, schema, roles.ordering())
                .await
                .unwrap()
        );
        assert!(
            roles
                .isolated(&writer, schema, roles.credentials())
                .await
                .unwrap()
        );
        assert!(
            !roles
                .isolated(&writer, schema, roles.ordering())
                .await
                .unwrap()
        );
        assert!(
            !roles
                .isolated(pool, schema, roles.ordering())
                .await
                .unwrap()
        );
        for (db, sql) in [
            (&order, "UPDATE releases SET applied=true"),
            (&order, "INSERT INTO auth_codes DEFAULT VALUES"),
            (&order, "UPDATE fence SET epoch=epoch+1"),
            (&writer, "SELECT encrypted FROM releases"),
            (&writer, "UPDATE releases SET end_id=NULL,ending=NULL"),
            (&writer, "UPDATE refresh_families SET ended=true"),
            (&auth, "UPDATE refresh_families SET ended=false"),
            (&auth, "SELECT ended FROM refresh_families"),
            (&writer, "UPDATE releases SET completion=NULL"),
            (&writer, "UPDATE users SET version=version+1"),
            (&writer, "DELETE FROM refresh_tokens"),
            (&auth, "SELECT votes FROM releases"),
            (&auth, "INSERT INTO auth_codes DEFAULT VALUES"),
            (&auth, "UPDATE refresh_tokens SET revoked=false"),
            (&auth, "UPDATE clients SET data=data"),
            (&auth, "UPDATE fence SET epoch=epoch+1"),
            (
                &auth,
                "UPDATE users SET version=version+1, data=jsonb_set(jsonb_set(data,'{version}',to_jsonb(version+1)),'{roles}','[]'::jsonb) WHERE data->'roles'<>'[]'::jsonb",
            ),
            (
                &auth,
                "UPDATE users SET version=version+1, data=jsonb_set(jsonb_set(data,'{version}',to_jsonb(version+1)),'{email}','null'::jsonb) WHERE data->>'email' IS NOT NULL",
            ),
            (
                &auth,
                "UPDATE users SET version=version+1, data=jsonb_set(jsonb_set(data,'{version}',to_jsonb(version+1)),'{mfa,totp,last_used_step}','0'::jsonb) WHERE data#>>'{mfa,totp,last_used_step}' IS NOT NULL",
            ),
        ] {
            let mut tx = db.begin().await.unwrap();
            query(&format!("SET LOCAL search_path TO {schema}"))
                .execute(&mut *tx)
                .await
                .unwrap();
            let error = query(sql).execute(&mut *tx).await.unwrap_err();
            assert_eq!(
                error.as_database_error().and_then(|e| e.code()).as_deref(),
                Some("42501")
            );
            tx.rollback().await.unwrap();
        }
        // Synthetic spent credentials live only in these transactions.
        // The owner seeds each row before assuming the restricted login.
        for (insert, rollback) in [
            (
                "INSERT INTO auth_codes(code_hash,used,expires_at,data)
             VALUES('spent',true,1,'{}')",
                "UPDATE auth_codes SET used=false",
            ),
            (
                "INSERT INTO refresh_tokens(token_hash,family_id,user_id,consumed,expires_at,data)
             VALUES('spent','test',gen_random_uuid(),true,1,'{}')",
                "UPDATE refresh_tokens SET consumed=false",
            ),
        ] {
            let mut tx = pool.begin().await.unwrap();
            query(&format!("SET LOCAL search_path TO {schema}"))
                .execute(&mut *tx)
                .await
                .unwrap();
            query(insert).execute(&mut *tx).await.unwrap();
            query(&format!("SET LOCAL ROLE {}", roles.authentication))
                .execute(&mut *tx)
                .await
                .unwrap();
            let error = query(rollback).execute(&mut *tx).await.unwrap_err();
            assert_eq!(
                error.as_database_error().and_then(|e| e.code()).as_deref(),
                Some("42501")
            );
            tx.rollback().await.unwrap();
        }
        let storage = &roles.storage;
        query(&format!(
            "GRANT UPDATE(completion) ON {schema}.releases TO {storage}"
        ))
        .execute(pool)
        .await
        .unwrap();
        assert!(
            !roles
                .isolated(&order, schema, roles.ordering())
                .await
                .unwrap()
        );
        assert!(
            !roles
                .isolated(&writer, schema, roles.credentials())
                .await
                .unwrap()
        );
        query(&format!(
            "REVOKE UPDATE(completion) ON {schema}.releases FROM {storage}"
        ))
        .execute(pool)
        .await
        .unwrap();
        query(&format!(
            "ALTER TABLE {schema}.users DISABLE TRIGGER iams_evidence_only"
        ))
        .execute(pool)
        .await
        .unwrap();
        for (login, db) in [
            (roles.evidence(), &auth),
            (roles.credentials(), &writer),
            (roles.ordering(), &order),
        ] {
            assert!(!roles.isolated(db, schema, login).await.unwrap());
        }
        query(&format!(
            "ALTER TABLE {schema}.users ENABLE TRIGGER iams_evidence_only"
        ))
        .execute(pool)
        .await
        .unwrap();
        auth.close().await;
        order.close().await;
        writer.close().await;
    }
    /// Check the live PostgreSQL session itself. An ordinary pooled
    /// connection may be replaced and must never back an evidence Porter.
    pub async fn evidence_connection(&self, url: &str, schema: &str) {
        use iams_core::Store;
        use iams_store_postgres::PostgresStore;
        use sqlx_postgres::PgPoolOptions;

        let single = || PgPoolOptions::new().max_connections(1);
        let fixed = || single().idle_timeout(None).max_lifetime(None);
        for settings in [
            single().idle_timeout(None),
            single().max_lifetime(None),
            fixed().max_connections(2),
        ] {
            let db = self.auth.connect(url, settings).await;
            assert!(
                PostgresStore::for_evidence(db.clone(), schema)
                    .await
                    .is_err()
            );
            db.close().await;
        }
        let db = self.auth.connect(url, fixed()).await;
        let role = self.policy.evidence();
        assert!(
            self.policy
                .isolated(&db, schema, role.clone())
                .await
                .unwrap()
        );
        for invalid in ["public", "", "two,schemas", "bad.name"] {
            assert!(
                PostgresStore::for_evidence(db.clone(), invalid)
                    .await
                    .is_err()
            );
        }
        let before = query("SELECT pg_backend_pid() AS pid")
            .fetch_one(&db)
            .await
            .unwrap();
        let store = PostgresStore::for_evidence(db.clone(), schema)
            .await
            .unwrap();
        let client = store.client("portal").await.unwrap().unwrap();
        assert_eq!(client.client_id, "portal");
        assert!(store.list_tenants().await.is_err());
        let session = query(
            "SELECT pg_backend_pid() AS pid, current_user::text AS role,
                current_setting('search_path') AS path,
                current_setting('application_name') AS name,
                current_setting('statement_timeout') AS statement,
                current_setting('idle_in_transaction_session_timeout') AS idle,
                current_setting('lock_timeout') AS lock",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(session.get::<i32, _>("pid"), before.get::<i32, _>("pid"));
        assert_eq!(session.get::<String, _>("role"), role.login);
        assert_eq!(
            session.get::<String, _>("path"),
            format!("pg_catalog,{schema},pg_temp")
        );
        assert!(
            session
                .get::<String, _>("name")
                .starts_with(&format!("iams/{schema}/"))
        );
        for (name, value) in [("statement", "4s"), ("idle", "8s"), ("lock", "2s")] {
            assert_eq!(session.get::<String, _>(name), value);
        }
        Self::watermark(&db).await;
        drop(store);
        db.close().await;
        assert!(PostgresStore::for_evidence(db, schema).await.is_err());
        iams_core::conformance::observed("pg-evidence-session");
    }

    // Exercise the last boundary directly with only the evidence login.
    // The valid control and every rejected change roll back independently.
    async fn watermark(db: &PgPool) {
        use iams_core::{
            model::{Browser, LastUse, User},
            policy::LockoutPolicy,
        };
        let sql = "UPDATE users SET data=$1, version=version+1 WHERE id=$2 AND version=$3";
        // From the seventh on, somebody else has an attempt under way, too. Only the owner's own
        // is over.
        for variant in 0..10 {
            let mut tx = db.begin().await.unwrap();
            let row = query(
                "SELECT data FROM users WHERE data#>>'{mfa,totp,last_used_step}' IS NOT NULL FOR UPDATE",
            )
            .fetch_one(&mut *tx)
            .await
            .unwrap();
            let mut user = row.get::<Json<User>, _>("data").0;
            let now = SystemClock.now();
            let step = iams_mfa::totp::TotpConfig::default().step_at(now);
            for _ in 0..(if variant > 5 {
                2
            } else {
                usize::from(variant != 1)
            }) {
                assert!(user.reserve_attempt(Browser::New, now, &LockoutPolicy::default()));
                user.version += 1;
                let row = query(sql)
                    .bind(Json(&user))
                    .bind(user.id.0)
                    .bind(i64::try_from(user.version - 1).unwrap())
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                assert_eq!(row.rows_affected(), 1);
            }
            user.mfa.totp.as_mut().unwrap().last_used_step = Some(step);
            user.record_successful_login(Browser::New, now);
            user.version += 1;
            match variant {
                0 | 1 => {}
                2 => user.card.serial += 1,
                3 => {
                    user.last_use = Some(LastUse {
                        at: now,
                        signature: "changed".into(),
                    })
                }
                4 => user.mfa.totp.as_mut().unwrap().last_used_step = Some(step + 10),
                5 => user.updated_at = now + 60,
                6 => assert_eq!(user.attempts.pending_attempts, 1),
                7 => user.attempts.pending_attempts = 0,
                8 => user.attempts.pending_since = None,
                _ => {
                    user.attempts.pending_attempts = 0;
                    user.attempts.pending_since = None;
                }
            }
            let result = query(sql)
                .bind(Json(&user))
                .bind(user.id.0)
                .bind(i64::try_from(user.version - 1).unwrap())
                .execute(&mut *tx)
                .await;
            if [0, 6].contains(&variant) {
                assert_eq!(result.unwrap().rows_affected(), 1);
            } else {
                assert_eq!(
                    result
                        .unwrap_err()
                        .as_database_error()
                        .and_then(|e| e.code())
                        .as_deref(),
                    Some("42501"),
                    "variant {variant}"
                );
            }
            tx.rollback().await.unwrap();
        }
    }

    pub async fn retire(pool: &PgPool, schema: &str) {
        query(&format!(
            "DROP ROLE {schema}_issuer, {schema}_credentials, {schema}_evidence"
        ))
        .execute(pool)
        .await
        .unwrap();
    }
}
