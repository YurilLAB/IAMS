//! Additional PostgreSQL guards for an isolated personal OIDC schema.
//! Install as its owner before publishing any lease. No security definer,
//! dynamic SQL, operator credentials or authorization decisions in PL/pgSQL.
use super::*;

const BODY: &str = include_str!("evidence.sql");
const TARGETS: [&str; 5] = [
    "users",
    "auth_codes",
    "refresh_tokens",
    "refresh_families",
    "releases",
];

/// The creator owns the transaction and has set the explicit schema.
/// Existing functions or triggers are an error, never replaced at runtime.
pub async fn protect(tx: &mut Transaction<'_, Postgres>) -> Result<(), Error> {
    query(&format!(
        "CREATE FUNCTION iams_evidence_only() RETURNS trigger
         LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog AS $body${BODY}$body$"
    ))
    .execute(&mut **tx)
    .await?;
    query("REVOKE ALL ON FUNCTION iams_evidence_only() FROM PUBLIC")
        .execute(&mut **tx)
        .await?;
    for table in TARGETS {
        query(&format!(
            "CREATE TRIGGER iams_evidence_only BEFORE UPDATE ON {table}
             FOR EACH ROW EXECUTE FUNCTION iams_evidence_only()"
        ))
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

pub(super) async fn installed(
    tx: &mut Transaction<'_, Postgres>,
    schema: &str,
) -> Result<bool, Error> {
    let found = query(
        "SELECT c.relname::text AS target,
             (t.tgname='iams_evidence_only' AND t.tgtype=19 AND t.tgenabled='O'
              AND t.tgnargs=0 AND t.tgqual IS NULL AND t.tgattr=''::int2vector
              AND p.proname='iams_evidence_only' AND p.pronamespace=n.oid
              AND p.proowner=n.nspowner AND NOT p.prosecdef AND p.pronargs=0
              AND p.proconfig=ARRAY['search_path=pg_catalog']
              AND l.lanname='plpgsql' AND p.prosrc=$2) AS valid
         FROM pg_namespace n JOIN pg_class c ON c.relnamespace=n.oid
         JOIN pg_trigger t ON t.tgrelid=c.oid
         JOIN pg_proc p ON p.oid=t.tgfoid JOIN pg_language l ON l.oid=p.prolang
         WHERE n.nspname=$1 AND NOT t.tgisinternal LIMIT 6",
    )
    .bind(schema)
    .bind(BODY)
    .fetch_all(&mut **tx)
    .await?;
    let mut tables = BTreeSet::from(TARGETS);
    for row in &found {
        if row.try_get::<Option<bool>, _>("valid")? != Some(true)
            || !tables.remove(row.try_get::<&str, _>("target")?)
        {
            return Ok(false);
        }
    }
    Ok(tables.is_empty())
}
