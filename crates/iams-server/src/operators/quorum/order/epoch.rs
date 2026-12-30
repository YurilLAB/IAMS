//! One trusted epoch pointer. Never collect signatures under its lock.
use super::*;
const CURRENT: &str = "SELECT domain, recorded FROM fence JOIN epochs USING(epoch) WHERE enabled";

async fn begin(order: &Orderer<'_>) -> Result<Transaction<'static, Postgres>, Error> {
    transaction(order.pool, order.schema).await
}
pub(super) async fn transaction(
    pool: &PgPool,
    schema: &str,
) -> Result<Transaction<'static, Postgres>, Error> {
    let mut tx = pool.begin().await?;
    query("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE")
        .execute(&mut *tx)
        .await?;
    // Only an independently provisioned explicit schema is searched. Quote
    // its name server-side, regardless of the launch configuration.
    query(
        "SELECT pg_catalog.set_config('search_path',
        pg_catalog.format('pg_catalog,%I,pg_temp', $1::text),true)",
    )
    .bind(schema)
    .execute(&mut *tx)
    .await?;
    query("SET LOCAL idle_in_transaction_session_timeout='8s'")
        .execute(&mut *tx)
        .await?;
    query("SET LOCAL statement_timeout='5s'")
        .execute(&mut *tx)
        .await?;
    query("SET LOCAL lock_timeout='2s'")
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

pub(super) async fn consume(tx: &mut Transaction<'_, Postgres>, id: &[u8]) -> Result<bool, Error> {
    let result = query("INSERT INTO identifiers(id) VALUES($1) ON CONFLICT DO NOTHING")
        .bind(id)
        .execute(&mut **tx)
        .await?;
    Ok(result.rows_affected() == 1)
}

async fn record(
    tx: &mut Transaction<'_, Postgres>,
    domain: &Domain,
    ops: &Operators,
    id: &[u8],
    proof: &impl Serialize,
    enabled: bool,
) -> Result<bool, Error> {
    let Some(epoch) = i64::try_from(domain.epoch).ok() else {
        return Ok(false);
    };
    if !consume(tx, id).await? {
        return Ok(false);
    }
    let row = query(
        "INSERT INTO epochs(epoch,id,domain,recorded,proof,enabled)
                   VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING",
    )
    .bind(epoch)
    .bind(id)
    .bind(Json(domain))
    .bind(Json(ops))
    .bind(Json(
        serde_json::to_value(proof).map_err(|_| Error::Protocol("invalid certificate".into()))?,
    ))
    .bind(enabled)
    .execute(&mut **tx)
    .await?;
    Ok(row.rows_affected() == 1)
}

pub(super) async fn locked(
    order: &Orderer<'_>,
    view: &View,
    p: &Proposal,
) -> Result<Option<Transaction<'static, Postgres>>, Error> {
    let Some(mut tx) = fenced(order, view, p.issued, p.expires).await? else {
        return Ok(None);
    };
    if !access::current(&mut tx, view, p).await? {
        return Ok(None);
    }
    Ok(Some(tx))
}

pub(super) async fn fenced(
    order: &Orderer<'_>,
    view: &View,
    issued: u64,
    expires: u64,
) -> Result<Option<Transaction<'static, Postgres>>, Error> {
    let mut tx = begin(order).await?;
    let Some((domain, recorded)) = pinned(&mut tx, issued, expires).await? else {
        return Ok(None);
    };
    if let Some((writer, publication)) = &order.writer
        && (!publication.matches(&mut tx).await? || !writer.check(&mut tx, order.schema).await?)
    {
        return Ok(None);
    }
    if !order.owns(&domain) || !view.current(&domain, &recorded) {
        return Ok(None);
    }
    Ok(Some(tx))
}

pub(super) async fn pinned(
    tx: &mut Transaction<'_, Postgres>,
    issued: u64,
    expires: u64,
) -> Result<Option<(Domain, Operators)>, Error> {
    let row = query(&format!(
        "{CURRENT} AND clock_timestamp()>=to_timestamp($1)
        AND clock_timestamp()<to_timestamp($2) FOR SHARE OF fence"
    ))
    .bind(issued as f64)
    .bind(expires as f64)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(row) = row else { return Ok(None) };
    let domain = row.try_get::<Json<Domain>, _>("domain")?.0;
    let recorded = row.try_get::<Json<Operators>, _>("recorded")?.0;
    Ok(Some((domain, recorded)))
}

#[derive(Debug, Clone, Copy)]
pub enum Change<'a> {
    Replace(&'a Certificate, &'a Operators),
    Retire(&'a Retirement),
}
impl Change<'_> {
    async fn attempt(self, order: &Orderer<'_>) -> Result<bool, Error> {
        if order.writer.is_some() {
            return Ok(false);
        }
        let mut tx = begin(order).await?;
        let row = query(&format!(
            "{CURRENT} AND clock_timestamp()>=to_timestamp(leased_until) FOR UPDATE OF fence"
        ))
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else { return Ok(false) };
        let current = row.try_get::<Json<Domain>, _>("domain")?.0;
        if !order.owns(&current) {
            return Ok(false);
        }
        let ops = row.try_get::<Json<Operators>, _>("recorded")?.0;
        let Some(epoch) = current.epoch.checked_add(1) else {
            return Ok(false);
        };
        query("UPDATE receipts SET cancelled=true WHERE NOT dispatched AND NOT cancelled AND expires<=clock_timestamp()")
            .execute(&mut *tx).await?;
        // A notice can't be delivered once its proposal has expired. It stays on record as
        // unconfirmed, but must not keep a compromised keeper on the roster for ever.
        if query(
            "SELECT 1 FROM receipts WHERE completion IS NULL AND NOT cancelled
            UNION ALL SELECT 1 FROM outbox JOIN receipts USING(id)
            WHERE NOT confirmed AND expires>clock_timestamp() LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await?
        .is_some()
        {
            return Ok(false);
        }
        let now = SystemClock.now();
        let (inserted, expires) = match self {
            Self::Replace(certificate, candidate) => {
                let t = &certificate.transition;
                if current.epoch >= crate::operators::quorum::membership::lease::MAX_STEPS as u64
                    || !certificate.verifies(Some(&current), &ops, candidate, now)
                {
                    return Ok(false);
                }
                (
                    record(&mut tx, &t.to, candidate, &t.id, certificate, true).await?,
                    t.expires,
                )
            }
            Self::Retire(proof) => {
                if !proof.verifies(&current, &ops, now) {
                    return Ok(false);
                }
                let retired = Domain {
                    epoch,
                    ..current.clone()
                };
                (
                    record(&mut tx, &retired, &ops, &proof.id, proof, false).await?,
                    proof.expires,
                )
            }
        };
        if !inserted {
            return Ok(false);
        }
        let advanced = query(
            "UPDATE fence SET epoch=epoch+1 WHERE epoch=$1 AND clock_timestamp()<to_timestamp($2)",
        )
        .bind(current.epoch as i64)
        .bind(expires as f64)
        .execute(&mut *tx)
        .await?;
        if advanced.rows_affected() != 1 {
            return Ok(false);
        }
        tx.commit().await?;
        Ok(true)
    }
    pub async fn install(self, order: &Orderer<'_>) -> Result<bool, Unavailable> {
        for _ in 0..6 {
            match self.attempt(order).await {
                Ok(ok) => return Ok(ok),
                Err(e) if serialization_failure(&e) => continue,
                Err(_) => return Err(Unavailable),
            }
        }
        Err(Unavailable)
    }
}
