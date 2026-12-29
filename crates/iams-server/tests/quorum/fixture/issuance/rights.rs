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
    pub async fn retire(pool: &PgPool, schema: &str) {
        query(&format!(
            "DROP ROLE {schema}_issuer, {schema}_credentials, {schema}_evidence"
        ))
        .execute(pool)
        .await
        .unwrap();
    }
}
