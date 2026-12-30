//! Independent OIDC work register. A committed reservation consumes one
//! input. The orderer never waits for votes under a database lock. A bounded
//! synchronous exchange with the exclusive signer occurs only after ordering.
mod end;
#[cfg(target_os = "linux")]
pub mod process;
mod state;
mod storage;
use super::*;
use crate::operators::quorum::holds::FamilyCheck;
use crate::operators::quorum::issuer::{Evidence, Issuance};
pub use end::Termination;
use iams_crypto::SealKey;
use iams_oidc::authority::release::{
    Attestation, Authorized, Bodies, Digest, Flow, Ordered, Signed, Statement,
};
pub use storage::{Entry, Proof, Storage};
use zeroize::Zeroizing;

/// Read time *after* the bounded journal exchange. A slow response
/// cannot carry a proposal or a lease across its deadline.
fn checked(holds: &dyn FamilyCheck, window: &std::ops::Range<u64>, p: &Statement) -> Option<u64> {
    if !holds.clear(p) {
        return None;
    }
    let now = SystemClock.now();
    (window.contains(&now) && p.current(now)).then_some(now)
}

/// Created by the trusted schema owner in the bootstrap transaction only.
pub async fn install(tx: &mut Transaction<'_, Postgres>) -> Result<(), Error> {
    query(
        "CREATE TABLE releases(id bytea PRIMARY KEY REFERENCES identifiers(id),
        input bytea UNIQUE NOT NULL,output bytea UNIQUE NOT NULL,digest bytea UNIQUE NOT NULL,
        evidence jsonb NOT NULL,votes jsonb NOT NULL,reservation jsonb,completion jsonb,
        encrypted text,applied boolean NOT NULL DEFAULT false,
        end_id bytea UNIQUE REFERENCES identifiers(id),ending jsonb,
        CHECK ((end_id IS NULL) = (ending IS NULL)))",
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub type Reservation<'a> = Box<dyn FnOnce(Digest) -> Option<Ordered> + Send + 'a>;
pub trait TokenSigner: Send + Sync {
    fn public(&self) -> &VerifyingKey;
    fn sign(
        &self,
        e: &Evidence,
        votes: &[Vote],
        bodies: &Bodies,
        reserve: Reservation<'_>,
    ) -> Option<(Signed, Ordered)>;
}

/// Only an authenticated worker plan can create a permit. The login and
/// lifetime are properties of that plan, never arguments from an errand.
struct Permit {
    schema: String,
    roles: rights::Issuer,
    login: rights::Writer,
    publication: activation::Publication,
    window: std::ops::Range<u64>,
}

impl Permit {
    async fn current(
        &self,
        pool: &PgPool,
        view: &Issuance,
        valid: std::ops::Range<u64>,
    ) -> Result<Option<Transaction<'static, Postgres>>, Error> {
        let now = SystemClock.now();
        if !self.window.contains(&now) || !valid.contains(&now) {
            return Ok(None);
        }
        let mut tx = epoch::transaction(pool, &self.schema).await?;
        let Some((domain, ops)) = epoch::pinned(
            &mut tx,
            self.window.start.max(valid.start),
            self.window.end.min(valid.end),
        )
        .await?
        else {
            return Ok(None);
        };
        if domain != view.domain
            || ops != view.operators
            || !self.publication.matches(&mut tx).await?
            || !self
                .roles
                .check(&mut tx, &self.schema, self.login.clone())
                .await?
        {
            return Ok(None);
        }
        Ok(Some(tx))
    }
}

pub struct TokenOrder<'a> {
    pool: &'a PgPool,
    schema: &'a str,
    view: &'a Issuance,
    key: &'a SigningKey,
    seal: &'a SealKey,
    signer: &'a dyn TokenSigner,
    holds: &'a dyn FamilyCheck,
    permit: Option<&'a Permit>,
    window: std::ops::Range<u64>,
}
impl std::fmt::Debug for TokenOrder<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenOrder").finish_non_exhaustive()
    }
}
enum Phase {
    Selected,
    Denied,
    Released(Box<Authorized>),
}

impl<'a> TokenOrder<'a> {
    /// Enrollment only. An issuer must separately verify the external
    /// startup pin, live lease and restricted database login in its worker.
    pub fn new(
        pool: &'a PgPool,
        schema: &'a str,
        view: &'a Issuance,
        key: &'a SigningKey,
        seal: &'a SealKey,
        signer: &'a dyn TokenSigner,
        holds: &'a dyn FamilyCheck,
    ) -> Self {
        Self {
            pool,
            schema,
            view,
            key,
            seal,
            signer,
            holds,
            permit: None,
            window: 0..0,
        }
    }
    #[cfg(target_os = "linux")]
    fn online(mut self, permit: &'a Permit) -> Self {
        self.permit = Some(permit);
        self.window = permit.window.clone();
        self
    }
    async fn current(
        &self,
        a: &Attestation,
    ) -> Result<Option<Transaction<'static, Postgres>>, Error> {
        if !self.holds.clear(&a.statement)
            || self.key.verifying_key().to_bytes() != self.view.domain.ordering
            || sha256(self.signer.public().to_bytes()) != self.view.domain.executor
        {
            return Ok(None);
        }
        let Some(permit) = self.permit else {
            return Ok(None);
        };
        state::current(self.pool, self.view, a, permit).await
    }
    /// Whether the database still answers.
    #[cfg(target_os = "linux")]
    async fn is_connected(&self) -> bool {
        self.pool.acquire().await.is_ok()
    }
    pub async fn renew(
        &self,
        root: Digest,
        challenge: Digest,
        seconds: u64,
    ) -> Result<Option<crate::operators::quorum::membership::lease::Lease>, Unavailable> {
        if self.permit.is_some()
            || sha256(self.signer.public().to_bytes()) != self.view.domain.executor
        {
            return Ok(None);
        }
        enrollment::renew(
            self.pool,
            self.schema,
            self.key,
            root,
            &self.view.domain,
            challenge,
            seconds,
        )
        .await
    }
    /// Attest only to a statement that an independent credential verifier
    /// has signed and that the current database records still support.
    pub async fn prepare(&self, factors: Attestation) -> Result<Option<Evidence>, Unavailable> {
        for _ in 0..6 {
            let result = async {
                let Some(tx) = self.current(&factors).await? else {
                    return Ok(false);
                };
                tx.commit().await?;
                Ok(true)
            }
            .await;
            match result {
                Ok(true) => {
                    let Some(now) = checked(self.holds, &self.window, &factors.statement) else {
                        return Ok(None);
                    };
                    if !self.view.verified(&factors, now) {
                        return Ok(None);
                    }
                    return Ok(Evidence::certify(factors, now, self.key));
                }
                Ok(false) => return Ok(None),
                Err(e) if serialization_failure(&e) => continue,
                Err(_) => return Err(Unavailable),
            }
        }
        Err(Unavailable)
    }
    pub async fn release(
        &self,
        e: &Evidence,
        votes: &[Vote],
        bodies: Option<&Bodies>,
    ) -> Result<Option<Authorized>, Unavailable> {
        for _ in 0..6 {
            match self.attempt(e, votes, bodies).await {
                Ok(Phase::Selected) => continue,
                Ok(Phase::Denied) => return Ok(None),
                Ok(Phase::Released(done)) => return Ok(Some(*done)),
                Err(err) if serialization_failure(&err) => continue,
                Err(_) => return Err(Unavailable),
            }
        }
        Err(Unavailable)
    }

    async fn attempt(
        &self,
        e: &Evidence,
        votes: &[Vote],
        bodies: Option<&Bodies>,
    ) -> Result<Phase, Error> {
        let p = e.statement();
        if !self.view.permits(e, votes, SystemClock.now()) || !self.view.exact(p, bodies) {
            return Ok(Phase::Denied);
        }
        let Some(mut tx) = self.current(&e.factors).await? else {
            return Ok(Phase::Denied);
        };
        let digest = p.ballot().digest;
        let row=query("SELECT id,input,output,digest,evidence,completion,encrypted,votes,reservation FROM releases WHERE id=$1 FOR UPDATE")
            .bind(p.id.as_slice()).fetch_optional(&mut *tx).await?;
        let Some(row) = row else {
            if !epoch::consume(&mut tx, p.id.as_slice()).await? {
                return Ok(Phase::Denied);
            }
            let selected = query(
                "INSERT INTO releases(id,input,output,digest,evidence,votes)
                SELECT $1,$2,$3,$4,$5,$6 WHERE clock_timestamp()>=to_timestamp($7)
                    AND clock_timestamp()<to_timestamp($8) ON CONFLICT DO NOTHING",
            )
            .bind(p.id.as_slice())
            .bind(p.input.as_slice())
            .bind(p.output.as_slice())
            .bind(digest.as_slice())
            .bind(Json(e))
            .bind(Json(votes))
            .bind(p.issued.max(self.window.start) as f64)
            .bind(p.expires.min(self.window.end) as f64)
            .execute(&mut *tx)
            .await?;
            let Some(now) = checked(self.holds, &self.window, p) else {
                return Ok(Phase::Denied);
            };
            if selected.rows_affected() != 1 || !self.view.permits(e, votes, now) {
                return Ok(Phase::Denied);
            }
            tx.commit().await?;
            return Ok(Phase::Selected);
        };
        // Check the stored evidence as well as the incoming retry. The
        // authority can be reattested, but the statement cannot change.
        let original = row.try_get::<Json<Evidence>, _>("evidence")?.0;
        if !Proof::matches(&row, p)?
            || original.statement() != p
            || !self.view.accepts(&original, SystemClock.now())
        {
            return Ok(Phase::Denied);
        }
        let votes = row.try_get::<Json<Vec<Vote>>, _>("votes")?.0;
        if !self.view.permits(e, &votes, SystemClock.now()) {
            return Ok(Phase::Denied);
        }
        let context = [b"iams ordered jwt result v1\0".as_slice(), &digest].concat();
        let prior = row.try_get::<Option<Json<Ordered>>, _>("completion")?;
        let completed = prior.is_some();
        let (done, reservation) = if let Some(Json(completion)) = prior {
            let tokens = match row.try_get::<Option<String>, _>("encrypted")? {
                Some(cipher) => {
                    let Ok(plaintext) = self.seal.open(&context, &cipher) else {
                        return Ok(Phase::Denied);
                    };
                    let Ok(pair) = serde_json::from_slice(&plaintext) else {
                        return Ok(Phase::Denied);
                    };
                    Some(pair)
                }
                None => None,
            };
            let receipt = row
                .try_get::<Option<Json<Ordered>>, _>("reservation")?
                .map(|r| r.0);
            (
                Authorized {
                    votes,
                    completion,
                    tokens,
                },
                receipt,
            )
        } else {
            let Some(output) = self.execute(e, votes, bodies) else {
                return Ok(Phase::Denied);
            };
            output
        };
        let domain = &self.view.domain;
        let Some(now) = checked(self.holds, &self.window, p) else {
            return Ok(Phase::Denied);
        };
        let exact = match (&done.tokens, bodies, &reservation) {
            (None, None, None) => matches!(p.flow, Flow::Login { .. }),
            (Some(s), Some(b), Some(o)) => {
                s.matches(&SigningKey::held_elsewhere(self.signer.public().clone()), b)
                    && o.reserved(domain, p, now, o.challenge)
                    && o.at <= done.completion.at
            }
            _ => false,
        };
        if !exact || !done.permits(domain, &self.view.roster, p, now) {
            return Ok(Phase::Denied);
        }
        if !completed {
            let encrypted = if let Some(pair) = &done.tokens {
                let Ok(bytes) = serde_json::to_vec(pair) else {
                    return Ok(Phase::Denied);
                };
                Some(self.seal.seal(&context, &Zeroizing::new(bytes)))
            } else {
                None
            };
            let result = query(
                "UPDATE releases SET completion=$2,encrypted=$3,reservation=$4
                WHERE id=$1 AND completion IS NULL AND clock_timestamp()<to_timestamp($5)",
            )
            .bind(p.id.as_slice())
            .bind(Json(&done.completion))
            .bind(encrypted)
            .bind(reservation.map(Json))
            .bind(p.expires.min(self.window.end) as f64)
            .execute(&mut *tx)
            .await?;
            if result.rows_affected() != 1 {
                return Ok(Phase::Denied);
            }
        }
        if checked(self.holds, &self.window, p).is_none() {
            return Ok(Phase::Denied);
        }
        tx.commit().await?;
        if checked(self.holds, &self.window, p).is_none() {
            return Ok(Phase::Denied);
        }
        Ok(Phase::Released(Box::new(done)))
    }

    fn execute(
        &self,
        e: &Evidence,
        votes: Vec<Vote>,
        bodies: Option<&Bodies>,
    ) -> Option<(Authorized, Option<Ordered>)> {
        let p = e.statement();
        let mut sent = None;
        let tokens = if let Some(b) = bodies {
            let (pair, receipt) = self.signer.sign(
                e,
                &votes,
                b,
                Box::new(|challenge| {
                    let at = checked(self.holds, &self.window, p)?;
                    if !self.view.permits(e, &votes, at) {
                        return None;
                    }
                    let r = Ordered::reserve(self.key, p, at, challenge)?;
                    sent = Some(r.clone());
                    Some(r)
                }),
            )?;
            if sent.as_ref() != Some(&receipt) {
                return None;
            }
            Some(pair)
        } else {
            None
        };
        let now = checked(self.holds, &self.window, p)?;
        let completion = Ordered::complete(self.key, p, now, tokens.as_ref())?;
        Some((
            Authorized {
                votes,
                completion,
                tokens,
            },
            sent,
        ))
    }
}
