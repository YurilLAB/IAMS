//! Serialize membership leases against replacement and retirement. A
//! verifier must independently retain the initial pin and latest domain,
//! including across a database restore. Receipts are public attestations.
use super::*;
use crate::operators::quorum::membership::lease::{Installed, Lease, MAX_STEPS};

impl Orderer<'_> {
    pub async fn renew(
        &self,
        root: [u8; 32],
        expected: &Domain,
        challenge: [u8; 32],
        seconds: u64,
    ) -> Result<Option<Lease>, Unavailable> {
        if self.writer.is_some() || !self.owns(expected) {
            return Ok(None);
        }
        renew(
            self.pool,
            self.schema,
            self.key,
            root,
            expected,
            challenge,
            seconds,
        )
        .await
    }
}

pub(super) async fn renew(
    pool: &PgPool,
    schema: &str,
    key: &SigningKey,
    root: [u8; 32],
    expected: &Domain,
    challenge: [u8; 32],
    seconds: u64,
) -> Result<Option<Lease>, Unavailable> {
    for _ in 0..6 {
        let result = attempt(pool, schema, key, root, expected, challenge, seconds).await;
        match result {
            Ok(lease) => return Ok(lease),
            Err(e) if serialization_failure(&e) => continue,
            Err(_) => return Err(Unavailable),
        }
    }
    Err(Unavailable)
}

async fn attempt(
    pool: &PgPool,
    schema: &str,
    key: &SigningKey,
    root: [u8; 32],
    expected: &Domain,
    challenge: [u8; 32],
    seconds: u64,
) -> Result<Option<Lease>, Error> {
    let mut tx = epoch::transaction(pool, schema).await?;
    let Some(row) = query(
        "SELECT domain, recorded FROM fence JOIN epochs USING(epoch)
        WHERE enabled FOR UPDATE OF fence",
    )
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Ok(None);
    };
    if row.try_get::<Json<Domain>, _>("domain")?.0 != *expected {
        return Ok(None);
    }
    let ops = row.try_get::<Json<Operators>, _>("recorded")?.0;
    let rows = query(
        "SELECT epoch,id,domain,recorded,proof,enabled,installed
        FROM epochs ORDER BY epoch LIMIT $1",
    )
    .bind((MAX_STEPS + 1) as i64)
    .fetch_all(&mut *tx)
    .await?;
    if rows.len() > MAX_STEPS || rows.len() as u64 != expected.epoch {
        return Ok(None);
    }
    let mut history = Vec::with_capacity(rows.len());
    for row in rows {
        if !row.try_get::<bool, _>("enabled")? {
            return Ok(None);
        }
        let certificate = row.try_get::<Json<Certificate>, _>("proof")?.0;
        let t = &certificate.transition;
        if t.to != row.try_get::<Json<Domain>, _>("domain")?.0
            || t.to.epoch != row.try_get::<i64, _>("epoch")? as u64
            || t.id.as_slice() != row.try_get::<Vec<u8>, _>("id")?
        {
            return Ok(None);
        }
        history.push(Installed {
            recorded: row.try_get::<Json<Operators>, _>("recorded")?.0,
            certificate,
            at: row.try_get::<i64, _>("installed")? as u64,
        });
    }
    let now = SystemClock.now();
    let Some(until) = now.checked_add(seconds) else {
        return Ok(None);
    };
    let Some(lease) = Lease::sign(history, key, challenge, now, until, (root, expected, &ops))
    else {
        return Ok(None);
    };
    let Some(fence) = lease.fence_until() else {
        return Ok(None);
    };
    let updated = query(
        "UPDATE fence SET leased_until=GREATEST(leased_until,$1)
         WHERE epoch=$2 AND clock_timestamp()>=to_timestamp($3)
         AND clock_timestamp()<to_timestamp($4)",
    )
    .bind(fence as i64)
    .bind(expected.epoch as i64)
    .bind(now as f64)
    .bind(until as f64)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() != 1 {
        return Ok(None);
    }
    tx.commit().await?;
    Ok(Some(lease))
}
