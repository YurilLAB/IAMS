//! Experimental independent PostgreSQL orderer for one non-admin role
//! grant. The HTTP process must not hold this role, key or database access.
//! There is no production wiring or migration, and no automatic bootstrap.
//! All session, device and permission facts require a pinned current view.
mod access;
pub mod activation;
mod enrollment;
mod epoch;
mod outbox;
#[cfg(target_os = "linux")]
pub mod process;
mod revoke;
pub mod rights;
pub mod tokens;
use super::{
    Domain, Notice, Operators, Proposal, Request, View,
    holds::{Holds, Session},
    membership::{Certificate, Retirement},
    receipt::Receipt,
};
pub use epoch::Change;
use iams_core::{
    Clock, SystemClock,
    model::{Card, Role, User},
};
use iams_crypto::{SigningKey, VerifyingKey, hash::sha256, keeper::vote::Vote};
use iams_oidc::authority::records::is_genuine;
pub use outbox::{Delivery, Receiver};
use serde::Serialize;
use sqlx_core::{error::Error, query::query, row::Row, transaction::Transaction, types::Json};
use sqlx_postgres::{PgPool, Postgres};

/// Sole purpose of the independent signer. It may sign only the derived
/// record after verifying the entire bundle and a fresh signed reservation.
/// Implementations must bound the cost and duration of an exchange.
pub trait RecordSigner: Send + Sync {
    fn public(&self) -> &VerifyingKey;
    fn issue(&self, r: &Request, votes: &[Vote], reserve: Challenge<'_>)
    -> Option<(Card, Receipt)>;
}
pub type Challenge<'a> = Box<dyn FnOnce([u8; 32]) -> Option<Receipt> + Send + 'a>;

/// Failure of a mandatory dependency. Never return database or key
/// diagnostics, which can include the row being written, to the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unavailable;

pub struct Orderer<'a> {
    pool: &'a PgPool,
    schema: &'a str,
    cluster: [u8; 16],
    signer: &'a dyn RecordSigner,
    holds: &'a Holds,
    key: &'a SigningKey,
    writer: Option<(&'a rights::Writer, activation::Publication)>,
}

impl std::fmt::Debug for Orderer<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Orderer").finish_non_exhaustive()
    }
}

#[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ResultOfGrant {
    Denied,
    Committed(Receipt),
    Recorded(Receipt),
}
enum Step {
    Reserved,
    Denied,
    Committed(Receipt),
    Recorded(Receipt),
}

fn serialization_failure(e: &Error) -> bool {
    e.as_database_error().and_then(|e| e.code()).as_deref() == Some("40001")
}

impl<'a> Orderer<'a> {
    pub fn new(
        pool: &'a PgPool,
        schema: &'a str,
        cluster: [u8; 16],
        key: &'a SigningKey,
        signer: &'a dyn RecordSigner,
        holds: &'a Holds,
    ) -> Self {
        Self {
            pool,
            schema,
            cluster,
            signer,
            holds,
            key,
            writer: None,
        }
    }

    /// This credential may only execute grants. Keep the administrative
    /// epoch transition, lease renewal and recovery paths separate.
    #[cfg(target_os = "linux")]
    fn restricted(
        mut self,
        writer: &'a rights::Writer,
        publication: activation::Publication,
    ) -> Self {
        self.writer = Some((writer, publication));
        self
    }

    fn held(&self, view: &View) -> bool {
        self.holds.refuses(Session::of(view))
    }

    fn owns(&self, domain: &Domain) -> bool {
        self.cluster == domain.cluster
            && domain.ordering.as_slice() == self.key.verifying_key().to_bytes()
            && domain.executor == sha256(self.signer.public().to_bytes())
    }

    /// Collection must finish before entering the first transaction. Always
    /// start over on SQLSTATE 40001, including every final authorization check.
    pub async fn commit(
        &self,
        view: &View,
        r: &Request,
        votes: &[Vote],
    ) -> Result<ResultOfGrant, Unavailable> {
        for _ in 0..6 {
            match self.attempt(view, r, votes).await {
                Ok(Step::Reserved) => continue,
                Ok(Step::Denied) => return Ok(ResultOfGrant::Denied),
                Ok(Step::Recorded(receipt)) => return Ok(ResultOfGrant::Recorded(receipt)),
                Ok(Step::Committed(receipt)) => return Ok(ResultOfGrant::Committed(receipt)),
                Err(e) if serialization_failure(&e) => continue,
                Err(_) => return Err(Unavailable),
            }
        }
        Err(Unavailable)
    }
    async fn attempt(&self, view: &View, r: &Request, votes: &[Vote]) -> Result<Step, Error> {
        let p = &r.proposal;
        if self.held(view) || !view.permits(r, votes, SystemClock.now()) {
            return Ok(Step::Denied);
        }
        let Some(mut tx) = epoch::locked(self, view, p).await? else {
            return Ok(Step::Denied);
        };
        let id = p.id.as_slice();
        let digest = p.ballot().digest;
        let stored = query(
            "SELECT digest,completion,cancelled,dispatched,votes FROM receipts WHERE id=$1 FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(row) = &stored {
            if row.try_get::<bool, _>("cancelled")?
                || row.try_get::<Vec<u8>, _>("digest")? != digest
            {
                return Ok(Step::Denied);
            }
            let original = row.try_get::<Json<Vec<Vote>>, _>("votes")?.0;
            if !view.permits(r, &original, SystemClock.now()) {
                return Ok(Step::Denied);
            }
        }
        let target = p.grant.target.0;
        let row = query("SELECT data,version FROM users WHERE id=$1 AND tenant_id=$2 FOR UPDATE")
            .bind(target)
            .bind(p.grant.tenant.0)
            .fetch_one(&mut *tx)
            .await?;
        let mut user = row.try_get::<Json<User>, _>("data")?.0;
        let revision = row.try_get::<i64, _>("version")?;
        user.version = revision as u64;
        let role = query("SELECT data FROM roles WHERE id=$1 AND tenant_id=$2 FOR SHARE")
            .bind(p.grant.role.0)
            .bind(p.grant.tenant.0)
            .fetch_one(&mut *tx)
            .await?
            .try_get::<Json<Role>, _>("data")?
            .0;
        if let Some(row) = &stored
            && let Some(completion) = row.try_get::<Option<Json<Receipt>>, _>("completion")?
        {
            if !row.try_get::<bool, _>("dispatched")?
                || self.held(view)
                || super::fingerprint(&role) != Some(p.grant.role_digest)
                || !is_genuine(self.signer.public(), &user)
                || !completion.0.matches_record(&p.domain, p, &user)
                || !view.permits(r, votes, SystemClock.now())
            {
                return Ok(Step::Denied);
            }
            tx.commit().await?;
            return Ok(Step::Recorded(completion.0));
        }
        let Some(mut next) = view.apply(r, votes, SystemClock.now(), &user, &role) else {
            return Ok(Step::Denied);
        };
        if stored.is_none() {
            if !epoch::consume(&mut tx, id).await? {
                return Ok(Step::Denied);
            }
            // An expired, never dispatched reservation can be abandoned
            // without reusing the ID or deleting its audit evidence.
            query(
                "UPDATE receipts SET cancelled=true WHERE target=$1 AND revision=$2
                AND NOT dispatched AND NOT cancelled AND expires <= clock_timestamp()",
            )
            .bind(target)
            .bind(revision)
            .execute(&mut *tx)
            .await?;
            let reserved = query(
                "INSERT INTO receipts(id,digest,target,revision,votes,expires)
                 VALUES($1,$2,$3,$4,$5,to_timestamp($6)) ON CONFLICT DO NOTHING",
            )
            .bind(id)
            .bind(digest.as_slice())
            .bind(target)
            .bind(revision)
            .bind(Json(votes))
            .bind(p.expires as f64)
            .execute(&mut *tx)
            .await?;
            if reserved.rows_affected() != 1 {
                return Ok(Step::Denied);
            }
            tx.commit().await?;
            return Ok(Step::Reserved);
        }
        // Once a release may have been attempted, do not recycle its
        // reservation automatically. An uncertain result requires recovery.
        if let Some(row) = stored
            && !row.try_get::<bool, _>("dispatched")?
        {
            query("UPDATE receipts SET dispatched=true WHERE id=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            return Ok(Step::Reserved);
        }
        // The trusted orderer sends only a committed, still-current work
        // item. The separate signer independently derives the same record.
        let mut sent = None;
        let Some((card, reservation)) = self.signer.issue(
            r,
            votes,
            Box::new(|nonce| {
                let now = SystemClock.now();
                if self.held(view) || !view.permits(r, votes, now) {
                    return None;
                }
                let receipt = Receipt::reserve(self.key, p, now, nonce)?;
                sent = Some(receipt.clone());
                Some(receipt)
            }),
        ) else {
            return Ok(Step::Denied);
        };
        next.card = card;
        if self.held(view)
            || sent.as_ref() != Some(&reservation)
            || !is_genuine(self.signer.public(), &next)
            || !reservation.reserved(&p.domain, p, SystemClock.now(), &reservation.challenge)
            || !view.permits(r, votes, SystemClock.now())
        {
            return Ok(Step::Denied);
        }
        let result = query(
            "UPDATE users SET data=$1, version=version+1
             WHERE id=$2 AND version=$3 AND clock_timestamp()<to_timestamp($4)",
        )
        .bind(Json(&next))
        .bind(target)
        .bind(revision)
        .bind(p.expires as f64)
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() != 1 {
            return Ok(Step::Denied);
        }
        let Some(completion) = Receipt::complete(self.key, p, SystemClock.now(), &next) else {
            return Ok(Step::Denied);
        };
        query("UPDATE receipts SET reservation=$2,completion=$3 WHERE id=$1")
            .bind(id)
            .bind(Json(reservation))
            .bind(Json(&completion))
            .execute(&mut *tx)
            .await?;
        outbox::enqueue(&mut tx, p).await?;
        if self.held(view) || !view.permits(r, votes, SystemClock.now()) {
            return Ok(Step::Denied);
        }
        tx.commit().await?;
        Ok(Step::Committed(completion))
    }
}
