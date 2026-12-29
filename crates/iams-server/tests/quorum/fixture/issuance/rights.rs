//! The test harness owns the synthetic realm. The ordering login cannot
//! insert usable codes. The storage login cannot also order their release.
use super::super::ordering::rights::Login;
use super::*;
use iams_server::operators::quorum::order::rights::Issuer;

pub(super) struct Access {
    pub order: Login,
    pub store: Login,
    pub policy: Issuer,
}
impl Access {
    pub async fn provision(pool: &PgPool, schema: &str) -> Self {
        let mut tx = pool.begin().await.unwrap();
        let orderer = format!("{schema}_issuer");
        let storage = format!("{schema}_credentials");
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
        let both = format!("{orderer},{storage}");
        for sql in [
            format!("GRANT USAGE ON SCHEMA {schema} TO {both}"),
            format!(
                "GRANT SELECT ON users,clients,auth_codes,refresh_tokens,refresh_families,epochs,startup,fence TO {both}"
            ),
            format!("GRANT UPDATE(guard) ON users,clients,auth_codes,refresh_tokens TO {both}"),
            format!("GRANT UPDATE(singleton) ON fence TO {both}"),
            format!("GRANT UPDATE(guard) ON refresh_families TO {orderer}"),
            format!("GRANT INSERT ON identifiers TO {orderer}"),
            format!(
                "GRANT SELECT, INSERT(id,input,output,digest,evidence,votes), UPDATE(reservation,completion,encrypted) ON releases TO {orderer}"
            ),
            format!(
                "GRANT SELECT(id,input,output,digest,evidence,votes,completion,applied), UPDATE(applied) ON releases TO {storage}"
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
            policy: Issuer {
                owner,
                orderer,
                storage,
            },
        }
    }

    pub async fn check(&self, pool: &PgPool, url: &str, schema: &str) {
        let order = self.order.pool(url).await;
        let writer = self.store.pool(url).await;
        let roles = &self.policy;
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
            (&writer, "UPDATE releases SET completion=NULL"),
            (&writer, "UPDATE users SET version=version+1"),
            (&writer, "DELETE FROM refresh_tokens"),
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
        order.close().await;
        writer.close().await;
    }
    pub async fn retire(pool: &PgPool, schema: &str) {
        query(&format!("DROP ROLE {schema}_issuer, {schema}_credentials"))
            .execute(pool)
            .await
            .unwrap();
    }
}
