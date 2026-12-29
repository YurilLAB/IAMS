//! Narrow grant writer profile. This checks direct table and column
//! privileges in the dedicated schema. Database administration, ownership,
//! extensions, role administration and security-definer code remain trusted.
//! Never run this service as the owner or share its login with a backend.
use super::*;
use serde::Deserialize;
use std::collections::BTreeSet;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Writer {
    pub login: String,
    pub owner: String,
}

const TABLES: [&str; 9] = [
    "authorizations",
    "epochs",
    "fence",
    "identifiers",
    "outbox",
    "receipts",
    "roles",
    "startup",
    "users",
];

/// The one constant column on each locked, read-only table exists because
/// SELECT FOR SHARE needs UPDATE on at least one column in PostgreSQL 16.
/// It cannot be changed to a different value. The fence already has one.
const ALLOW: &[(&str, &str, &str)] = &[
    ("authorizations", "", "SELECT"),
    ("authorizations", "guard", "UPDATE"),
    ("epochs", "", "SELECT"),
    ("fence", "", "SELECT"),
    ("fence", "singleton", "UPDATE"),
    ("identifiers", "", "INSERT"),
    ("outbox", "", "INSERT"),
    ("receipts", "", "INSERT"),
    ("receipts", "", "SELECT"),
    ("receipts", "dispatched", "UPDATE"),
    ("receipts", "cancelled", "UPDATE"),
    ("receipts", "reservation", "UPDATE"),
    ("receipts", "completion", "UPDATE"),
    ("roles", "", "SELECT"),
    ("roles", "guard", "UPDATE"),
    ("startup", "", "SELECT"),
    ("users", "", "SELECT"),
    ("users", "data", "UPDATE"),
    ("users", "version", "UPDATE"),
];

impl Writer {
    pub async fn isolated(&self, pool: &PgPool, schema: &str) -> Result<bool, Unavailable> {
        let mut tx = epoch::transaction(pool, schema)
            .await
            .map_err(|_| Unavailable)?;
        self.check(&mut tx, schema).await.map_err(|_| Unavailable)
    }

    pub(super) async fn check(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        schema: &str,
    ) -> Result<bool, Error> {
        if schema.is_empty() || schema == "public" || self.login == self.owner {
            return Ok(false);
        }
        let found = query(
            "SELECT 1 FROM pg_roles w JOIN pg_namespace n ON n.nspname=$1
             JOIN pg_roles owner ON owner.oid=n.nspowner
             WHERE w.rolname=session_user AND current_user=session_user
             AND w.rolname=$2 AND owner.rolname=$3 AND w.rolcanlogin
             AND NOT (w.rolsuper OR w.rolinherit OR w.rolcreaterole OR w.rolcreatedb
                 OR w.rolreplication OR w.rolbypassrls)
             AND NOT EXISTS(SELECT FROM pg_auth_members
                 WHERE member=w.oid OR (roleid=w.oid AND member<>owner.oid))
             AND NOT has_schema_privilege(w.oid,n.oid,'CREATE')
             AND has_schema_privilege(w.oid,n.oid,'USAGE')
             AND NOT EXISTS(SELECT FROM aclexplode(n.nspacl) a
                 WHERE a.grantee<>owner.oid AND
                 (a.grantee<>w.oid OR a.privilege_type<>'USAGE' OR a.is_grantable))
             AND (SELECT count(*) FROM pg_class c WHERE c.relnamespace=n.oid
                 AND c.relname=ANY($4) AND c.relkind='r' AND c.relpersistence='p'
                 AND c.relowner=owner.oid AND NOT c.relrowsecurity)=9",
        )
        .bind(schema)
        .bind(&self.login)
        .bind(&self.owner)
        .bind(TABLES.as_slice())
        .fetch_optional(&mut **tx)
        .await?;
        if found.is_none() {
            return Ok(false);
        }
        let rows = query(
            "WITH tables AS (
               SELECT c.oid,c.relname,c.relacl,c.relowner FROM pg_namespace n
               JOIN pg_class c ON n.oid=c.relnamespace
               WHERE n.nspname=$1 AND c.relkind IN ('r','p','v','m','f','S')
             ), access AS (
               SELECT t.relname,t.relowner,''::text AS col,a.* FROM tables t,aclexplode(t.relacl) a
               UNION ALL
               SELECT t.relname,t.relowner,c.attname::text,a.* FROM tables t
               JOIN pg_attribute c ON c.attrelid=t.oid, aclexplode(c.attacl) a
             )
             SELECT relname::text,col,privilege_type,
                grantee=current_user::regrole::oid AND NOT is_grantable AS local
             FROM access WHERE grantee<>relowner LIMIT 32",
        )
        .bind(schema)
        .fetch_all(&mut **tx)
        .await?;
        if rows.len() != ALLOW.len() {
            return Ok(false);
        }
        let mut expected: BTreeSet<_> = ALLOW.iter().copied().collect();
        for row in &rows {
            if !row.try_get::<bool, _>("local")?
                || !expected.remove(&(
                    row.try_get::<&str, _>("relname")?,
                    row.try_get::<&str, _>("col")?,
                    row.try_get::<&str, _>("privilege_type")?,
                ))
            {
                return Ok(false);
            }
        }
        Ok(expected.is_empty())
    }
}
