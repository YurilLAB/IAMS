//! Restricted grant, issuer and credential writer profiles. This checks direct table and column
//! privileges in the dedicated schema. Database administration, ownership,
//! extensions, role administration and security-definer code remain trusted.
//! Never run this service as the owner or share its login with a backend.
pub mod evidence;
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

type Privilege = (&'static str, &'static str, &'static str);

/// The issuer cannot store a credential. The credential writer cannot
/// authorize a release, touch its stored JWT or mint a new decision.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Issuer {
    pub owner: String,
    pub orderer: String,
    pub storage: String,
    pub authentication: String,
}

const OIDC_TABLES: &[&str] = &[
    "pending_authorizations",
    "used_once",
    "users",
    "clients",
    "auth_codes",
    "refresh_tokens",
    "refresh_families",
    "releases",
    "identifiers",
    "fence",
    "epochs",
    "startup",
];
const READ: &[Privilege] = &[
    ("users", "", "SELECT"),
    ("users", "guard", "UPDATE"),
    ("clients", "", "SELECT"),
    ("clients", "guard", "UPDATE"),
    ("auth_codes", "", "SELECT"),
    ("auth_codes", "guard", "UPDATE"),
    ("refresh_tokens", "", "SELECT"),
    ("refresh_tokens", "guard", "UPDATE"),
    ("refresh_families", "", "SELECT"),
    ("epochs", "", "SELECT"),
    ("startup", "", "SELECT"),
    ("fence", "", "SELECT"),
    ("fence", "singleton", "UPDATE"),
];
const ORDER: &[Privilege] = &[
    ("identifiers", "", "INSERT"),
    ("refresh_families", "guard", "UPDATE"),
    ("refresh_families", "ended", "UPDATE"),
    ("refresh_tokens", "revoked", "UPDATE"),
    ("releases", "end_id", "UPDATE"),
    ("releases", "ending", "UPDATE"),
    ("releases", "", "SELECT"),
    ("releases", "id", "INSERT"),
    ("releases", "input", "INSERT"),
    ("releases", "output", "INSERT"),
    ("releases", "digest", "INSERT"),
    ("releases", "evidence", "INSERT"),
    ("releases", "votes", "INSERT"),
    ("releases", "completion", "UPDATE"),
    ("releases", "reservation", "UPDATE"),
    ("releases", "encrypted", "UPDATE"),
];
const STORE: &[Privilege] = &[
    ("releases", "id", "SELECT"),
    ("releases", "input", "SELECT"),
    ("releases", "output", "SELECT"),
    ("releases", "digest", "SELECT"),
    ("releases", "evidence", "SELECT"),
    ("releases", "votes", "SELECT"),
    ("releases", "completion", "SELECT"),
    ("releases", "applied", "SELECT"),
    ("releases", "end_id", "SELECT"),
    ("releases", "applied", "UPDATE"),
    ("auth_codes", "", "INSERT"),
    ("refresh_tokens", "", "INSERT"),
    ("refresh_families", "", "INSERT"),
    ("refresh_families", "expires_at", "UPDATE"),
    ("refresh_families", "mark", "UPDATE"),
    ("refresh_families", "tokens", "UPDATE"),
];

const AUTHENTICATION: &[Privilege] = &[
    ("epochs", "", "SELECT"),
    ("startup", "", "SELECT"),
    ("fence", "", "SELECT"),
    ("fence", "singleton", "UPDATE"),
    ("clients", "", "SELECT"),
    ("users", "", "SELECT"),
    ("users", "data", "UPDATE"),
    ("users", "version", "UPDATE"),
    ("auth_codes", "", "SELECT"),
    ("auth_codes", "used", "UPDATE"),
    ("refresh_tokens", "", "SELECT"),
    ("refresh_tokens", "consumed", "UPDATE"),
    ("refresh_families", "family_id", "SELECT"),
    ("refresh_families", "mark", "SELECT"),
    ("pending_authorizations", "", "SELECT"),
    ("pending_authorizations", "", "INSERT"),
    ("pending_authorizations", "", "UPDATE"),
    ("pending_authorizations", "", "DELETE"),
    ("used_once", "", "INSERT"),
];

impl Issuer {
    pub fn evidence(&self) -> Writer {
        Writer {
            login: self.authentication.clone(),
            owner: self.owner.clone(),
        }
    }

    pub fn ordering(&self) -> Writer {
        Writer {
            login: self.orderer.clone(),
            owner: self.owner.clone(),
        }
    }
    pub fn credentials(&self) -> Writer {
        Writer {
            login: self.storage.clone(),
            owner: self.owner.clone(),
        }
    }
    pub(super) async fn check(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        schema: &str,
        writer: Writer,
    ) -> Result<bool, Error> {
        if writer.owner != self.owner || !evidence::installed(tx, schema).await? {
            return Ok(false);
        }
        let common = [READ, ORDER].concat();
        let store = [READ, STORE].concat();
        writer
            .verify(
                tx,
                schema,
                OIDC_TABLES,
                &[
                    (&self.orderer, &common),
                    (&self.storage, &store),
                    (&self.authentication, AUTHENTICATION),
                ],
            )
            .await
    }
    pub async fn isolated(
        &self,
        pool: &PgPool,
        schema: &str,
        writer: Writer,
    ) -> Result<bool, Unavailable> {
        let mut tx = epoch::transaction(pool, schema)
            .await
            .map_err(|_| Unavailable)?;
        if writer.owner != self.owner {
            return Ok(false);
        }
        self.check(&mut tx, schema, writer)
            .await
            .map_err(|_| Unavailable)
    }
}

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
        self.verify(tx, schema, &TABLES, &[(&self.login, ALLOW)])
            .await
    }
    async fn verify(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        schema: &str,
        tables: &[&str],
        roles: &[(&str, &[Privilege])],
    ) -> Result<bool, Error> {
        let logins: Vec<_> = roles.iter().map(|(login, _)| *login).collect();
        if schema.is_empty()
            || schema == "public"
            || logins.contains(&self.owner.as_str())
            || !logins.contains(&self.login.as_str())
        {
            return Ok(false);
        }
        let found = query(
            "SELECT 1 FROM pg_roles w JOIN pg_namespace n ON n.nspname=$1
             JOIN pg_roles owner ON owner.oid=n.nspowner
             WHERE session_user=$2 AND current_user=session_user
             AND w.rolname::text=ANY($5::text[]) AND owner.rolname=$3 AND w.rolcanlogin
             AND NOT (w.rolsuper OR w.rolinherit OR w.rolcreaterole OR w.rolcreatedb
                 OR w.rolreplication OR w.rolbypassrls)
             AND NOT EXISTS(SELECT FROM pg_auth_members
                 WHERE member=w.oid OR (roleid=w.oid AND member<>owner.oid))
             AND NOT has_schema_privilege(w.oid,n.oid,'CREATE')
             AND has_schema_privilege(w.oid,n.oid,'USAGE')
             AND NOT EXISTS(SELECT FROM aclexplode(n.nspacl) a
                 WHERE a.grantee<>owner.oid AND
                 (a.privilege_type<>'USAGE' OR a.is_grantable OR NOT EXISTS(
                     SELECT FROM pg_roles r WHERE r.oid=a.grantee AND r.rolname::text=ANY($5::text[]))))
             AND (SELECT count(*) FROM pg_class c WHERE c.relnamespace=n.oid
                 AND c.relname::text=ANY($4::text[]) AND c.relkind='r' AND c.relpersistence='p'
                 AND c.relowner=owner.oid AND NOT c.relrowsecurity)=cardinality($4::text[])",
        )
        .bind(schema)
        .bind(&self.login)
        .bind(&self.owner)
        .bind(tables)
        .bind(logins.as_slice())
        .fetch_all(&mut **tx)
        .await?;
        if found.len() != roles.len() {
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
                pg_get_userbyid(grantee)::text AS principal, is_grantable
             FROM access WHERE grantee<>relowner LIMIT 128",
        )
        .bind(schema)
        .fetch_all(&mut **tx)
        .await?;
        let mut expected = BTreeSet::new();
        for &(principal, privileges) in roles {
            for &(table, column, privilege) in privileges {
                expected.insert((principal, table, column, privilege));
            }
        }
        if rows.len() != expected.len() || rows.len() >= 128 {
            return Ok(false);
        }
        for row in &rows {
            if row.try_get::<bool, _>("is_grantable")?
                || !expected.remove(&(
                    row.try_get::<&str, _>("principal")?,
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
