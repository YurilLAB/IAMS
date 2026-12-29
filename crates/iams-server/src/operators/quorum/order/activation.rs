//! Initial publication into a new, independently fenced decision register.
//! This is one step of trusted provisioning. The supervisor must previously
//! have excluded legacy writers and verified the signer and public pins.
//! These routines never read server configuration or recover a missing fence.
use super::*;
use crate::operators::quorum::membership::lease::Lease;
#[cfg(target_os = "linux")]
use crate::operators::quorum::private::Provision;
use iams_crypto::keeper::vote::Ready;
use serde::Deserialize;

/// Fresh independently chosen expectations, supplied by the provisioning
/// authority, outside the voter and signer transport. Never replace them
/// with fields from the proof under examination.
#[derive(Clone, Debug)]
pub struct Expected {
    pub domain: Domain,
    pub root: [u8; 32],
    pub challenge: [u8; 32],
}

/// Public, independently verifiable evidence of a five-party launch.
/// Only the digest of the input is retained with the readiness receipts.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchRecord {
    pub pin: [u8; 32],
    pub proof: Lease,
    pub replies: Vec<Ready>,
}
impl LaunchRecord {
    /// Retain independently of a database backup. Ordinary services do
    /// not accept an unpinned replacement of the initial publication.
    pub fn anchor(&self, at: u64) -> Option<[u8; 32]> {
        super::super::fingerprint(&("iams startup record v1", self, at))
    }
    pub fn verifies(&self, expected: &Expected, at: u64) -> bool {
        let Some(first) = self.proof.history.first() else {
            return false;
        };
        self.proof.history.len() == 1
            && self.proof.active(
                expected.root,
                &expected.domain,
                &first.recorded,
                expected.challenge,
                at,
            )
            && super::super::membership::roster(&first.recorded).is_some_and(|roster| {
                roster.all_ready(
                    self.pin,
                    expected.challenge,
                    self.proof.issued,
                    at,
                    &self.replies,
                )
            })
    }
}

/// The external startup checkpoint and minimum lease fence. Build it
/// from a verified supervisor plan, never from the database under test.
#[derive(Clone)]
pub(super) struct Publication {
    anchor: [u8; 32],
    until: i64,
}
impl Publication {
    async fn read(
        &self,
        tx: &mut Transaction<'_, Postgres>,
    ) -> Result<Option<(LaunchRecord, u64)>, Error> {
        let row = query(
            "SELECT proof,published FROM startup WHERE singleton AND EXISTS
            (SELECT FROM fence WHERE singleton AND leased_until >= $1)",
        )
        .bind(self.until)
        .fetch_optional(&mut **tx)
        .await?;
        let Some(row) = row else { return Ok(None) };
        let record = row.try_get::<Json<LaunchRecord>, _>("proof")?.0;
        let Ok(at) = u64::try_from(row.try_get::<i64, _>("published")?) else {
            return Ok(None);
        };
        Ok((record.anchor(at) == Some(self.anchor)).then_some((record, at)))
    }

    /// Under the current epoch lock, compare the entire publication
    /// with the independently verified copy from worker startup.
    pub(super) async fn matches(&self, tx: &mut Transaction<'_, Postgres>) -> Result<bool, Error> {
        Ok(self.read(tx).await?.is_some())
    }
}

/// Call under the live epoch lock. A copy of the history alone cannot
/// replace the external startup checkpoint or shorten the lease fence.
#[cfg(target_os = "linux")]
pub(super) async fn pinned(
    tx: &mut Transaction<'_, Postgres>,
    lease: &Lease,
    root: [u8; 32],
    anchor: [u8; 32],
) -> Option<Publication> {
    let publication = Publication {
        anchor,
        until: i64::try_from(lease.fence_until()?).ok()?,
    };
    let (record, published) = publication.read(tx).await.ok()??;
    let expected = Expected {
        domain: lease.history.first()?.certificate.transition.to.clone(),
        root,
        challenge: record.proof.challenge,
    };
    record.verifies(&expected, published).then_some(publication)
}

/// For a new explicit schema only. Caller owns the serializable transaction
/// that excludes prior writers. Refuse existing relations, even if empty.
pub async fn create(tx: &mut Transaction<'_, Postgres>) -> Result<(), Error> {
    for sql in [
        "CREATE TABLE identifiers(id bytea PRIMARY KEY CHECK(octet_length(id)=16))",
        "CREATE TABLE epochs(epoch bigint PRIMARY KEY CHECK(epoch>0),
            id bytea UNIQUE NOT NULL REFERENCES identifiers(id),
            domain jsonb NOT NULL,recorded jsonb NOT NULL,proof jsonb NOT NULL,
            enabled boolean NOT NULL,
            installed bigint NOT NULL DEFAULT floor(extract(epoch from clock_timestamp()))::bigint)",
        "CREATE TABLE fence(singleton boolean PRIMARY KEY CHECK(singleton),
            epoch bigint NOT NULL REFERENCES epochs(epoch),leased_until bigint NOT NULL CHECK(leased_until>=0))",
        "CREATE TABLE startup(singleton boolean PRIMARY KEY CHECK(singleton),
            proof jsonb NOT NULL,published bigint NOT NULL)",
    ] {
        query(sql).execute(&mut **tx).await?;
    }
    Ok(())
}

/// Consume the transition identifier and publish the epoch and readiness
/// evidence together. No network waits or partial publication. Caller must
/// restart the entire provisioning transaction on serialization failure.
#[cfg(target_os = "linux")]
pub async fn publish(
    tx: &mut Transaction<'_, Postgres>,
    expected: &Expected,
    input: &Provision,
    confirmations: &[Ready],
) -> Result<bool, Error> {
    if confirmations.len() != 5
        || expected.domain.epoch != 1
        || input.domain != expected.domain
        || expected.challenge != input.challenge
        || expected.root != input.root
        || input.checkpoint.is_some()
    {
        return Ok(false);
    }
    let Ok(pin) = input.digest() else {
        return Ok(false);
    };
    let record = LaunchRecord {
        pin,
        proof: input.lease.clone(),
        replies: confirmations.to_vec(),
    };
    let now = SystemClock.now();
    if !record.verifies(expected, now) {
        return Ok(false);
    }
    let first = &record.proof.history[0];
    if first.recorded != input.recorded {
        return Ok(false);
    }
    let Some(fence) = record
        .proof
        .fence_until()
        .and_then(|v| i64::try_from(v).ok())
    else {
        return Ok(false);
    };
    let first = &first.certificate;
    let end = first
        .transition
        .expires
        .min(record.proof.until)
        .min(record.proof.issued.saturating_add(11));
    let result = query(
        "WITH used AS (
            INSERT INTO identifiers(id) SELECT $1
            WHERE current_setting('transaction_isolation')='serializable'
            AND clock_timestamp()>=to_timestamp($2)
            AND clock_timestamp()<to_timestamp($3)
            AND NOT EXISTS(SELECT FROM epochs) AND NOT EXISTS(SELECT FROM fence)
            AND NOT EXISTS(SELECT FROM startup) RETURNING id
        ), installed AS (
            INSERT INTO epochs(epoch,id,domain,recorded,proof,enabled,installed)
            SELECT 1,id,$4,$5,$6,true,$7 FROM used RETURNING epoch
        ), activated AS (
            INSERT INTO fence(singleton,epoch,leased_until)
            SELECT true,epoch,$8 FROM installed RETURNING singleton
        ) INSERT INTO startup(singleton,proof,published)
            SELECT singleton,$9,$7 FROM activated",
    )
    .bind(first.transition.id.as_slice())
    .bind(now as f64)
    .bind(end as f64)
    .bind(Json(&expected.domain))
    .bind(Json(&input.recorded))
    .bind(Json(first))
    .bind(now as i64)
    .bind(fence)
    .bind(Json(&record))
    .execute(&mut **tx)
    .await?;
    Ok(result.rows_affected() == 1)
}
