//! Final executor for ending an entire OIDC family. The original login
//! row orders termination against every code, retry and refresh. No lock
//! survives a round trip to operators or voters.
use super::*;
use crate::operators::quorum::{
    fingerprint,
    issuer::end::{Before, CodeState, Draft, Generation, Receipt, Request},
};
use iams_core::model::{AuthCode, RefreshToken};
use iams_crypto::b64;

struct Current {
    login: Proof,
    before: Before,
    ended: Option<Receipt>,
}

type Tx = Transaction<'static, Postgres>;

/// Recovery and termination only. Holds no JWT channel, factor key,
/// credential login, plaintext token or encryption key for stored replies.
pub struct Termination<'a> {
    pub(super) pool: &'a PgPool,
    pub(super) key: &'a SigningKey,
    pub(super) view: Issuance,
    pub(super) permit: Permit,
}

impl std::fmt::Debug for Termination<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Termination").finish_non_exhaustive()
    }
}

impl Termination<'_> {
    async fn locked_family(
        &self,
        family: Digest,
        issued: u64,
        expires: u64,
    ) -> Result<Option<(Tx, Current)>, Error> {
        let at = SystemClock.now();
        if family == [0; 32] || self.key.verifying_key().to_bytes() != self.view.domain.ordering {
            return Ok(None);
        }
        let Some(mut tx) = self
            .permit
            .current(self.pool, &self.view, issued..expires)
            .await?
        else {
            return Ok(None);
        };
        let row = query(
            "SELECT id,input,output,digest,evidence,votes,completion,applied,end_id,ending
            FROM releases WHERE output=$1 AND completion IS NOT NULL FOR UPDATE",
        )
        .bind(family.as_slice())
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else { return Ok(None) };
        let Some(login) = Proof::read(&row)? else {
            return Ok(None);
        };
        if !login.authenticated_login(&self.view, at) {
            return Ok(None);
        }
        let end_id = row.try_get::<Option<Vec<u8>>, _>("end_id")?;
        let ended = row
            .try_get::<Option<Json<Receipt>>, _>("ending")?
            .map(|r| r.0);
        if end_id.as_deref() != ended.as_ref().map(|r| r.request.draft.change.id.as_slice()) {
            return Ok(None);
        }
        let code =
            query("SELECT data,used,expires_at FROM auth_codes WHERE code_hash=$1 FOR SHARE")
                .bind(b64::encode(family))
                .fetch_optional(&mut *tx)
                .await?;
        let code = match (row.try_get::<bool, _>("applied")?, code) {
            (false, None) => CodeState::Prepared,
            (true, Some(row)) => {
                let code = row.try_get::<Json<AuthCode>, _>("data")?.0;
                if !login.prior(&self.view, Entry::Code(&code), at)
                    || row.try_get::<i64, _>("expires_at")? != code.expires_at as i64
                {
                    return Ok(None);
                }
                if row.try_get::<bool, _>("used")? {
                    CodeState::Used
                } else {
                    CodeState::Inserted
                }
            }
            _ => return Ok(None),
        };
        let Some(refresh) = generation(&mut tx, &login, &self.view, ended.is_some(), at).await?
        else {
            return Ok(None);
        };
        let before = Before { code, refresh };
        Ok(Some((
            tx,
            Current {
                login,
                before,
                ended,
            },
        )))
    }

    pub async fn propose_end(
        &self,
        family: Digest,
        id: [u8; 16],
    ) -> Result<Option<Draft>, Unavailable> {
        for _ in 0..6 {
            let result = async {
                let Some((tx, state)) = self
                    .locked_family(family, self.permit.window.start, self.permit.window.end)
                    .await?
                else {
                    return Ok(None);
                };
                if state.ended.is_some() {
                    tx.rollback().await?;
                    return Ok(None);
                }
                tx.commit().await?;
                let now = SystemClock.now();
                if !self.permit.window.contains(&now) {
                    return Ok(None);
                }
                Ok(Draft::issue(
                    &self.view,
                    self.key,
                    state.login,
                    state.before,
                    id,
                    now,
                    self.permit.window.end,
                ))
            }
            .await;
            match result {
                Ok(draft) => return Ok(draft),
                Err(e) if serialization_failure(&e) => continue,
                Err(_) => return Err(Unavailable),
            }
        }
        Err(Unavailable)
    }

    /// A lost reply must not strand a pending hold. Read only an existing
    /// receipt for this login under the current pin. Its proof is historical
    /// and can reconcile a refusal, never authorize a new action.
    pub async fn recorded_end(&self, family: Digest) -> Result<Option<Receipt>, Unavailable> {
        for _ in 0..6 {
            let result = async {
                let Some((tx, state)) = self
                    .locked_family(family, self.permit.window.start, self.permit.window.end)
                    .await?
                else {
                    return Ok(None);
                };
                let Some(done) = state.ended else {
                    // The supervisor can immediately ask a different
                    // worker to propose an end. Finish releasing the login
                    // lock before handing control back to a blocking caller.
                    tx.rollback().await?;
                    return Ok(None);
                };
                let c = &done.request.draft.change;
                if c.family != family
                    || fingerprint(&state.login) != Some(c.login)
                    || !done.authentic(&self.view, SystemClock.now())
                {
                    return Ok(None);
                }
                tx.commit().await?;
                Ok(self
                    .permit
                    .window
                    .contains(&SystemClock.now())
                    .then_some(done))
            }
            .await;
            match result {
                Ok(receipt) => return Ok(receipt),
                Err(e) if serialization_failure(&e) => continue,
                Err(_) => return Err(Unavailable),
            }
        }
        Err(Unavailable)
    }

    pub async fn end_family(
        &self,
        r: &Request,
        votes: &[Vote],
    ) -> Result<Option<Receipt>, Unavailable> {
        for _ in 0..6 {
            match self.end_attempt(r, votes).await {
                Ok(result) => return Ok(result),
                Err(e) if serialization_failure(&e) => continue,
                Err(_) => return Err(Unavailable),
            }
        }
        Err(Unavailable)
    }

    async fn end_attempt(&self, r: &Request, votes: &[Vote]) -> Result<Option<Receipt>, Error> {
        let c = &r.draft.change;
        if !r.permits(&self.view, votes, SystemClock.now()) {
            return Ok(None);
        }
        let Some((mut tx, current)) = self.locked_family(c.family, c.issued, c.expires).await?
        else {
            return Ok(None);
        };
        if fingerprint(&current.login) != Some(c.login) || current.before != c.before {
            return Ok(None);
        }
        let receipt = if let Some(done) = current.ended {
            if done.request.draft.change != *c || !done.authentic(&self.view, SystemClock.now()) {
                return Ok(None);
            }
            done
        } else {
            if !epoch::consume(&mut tx, &c.id).await? {
                return Ok(None);
            }
            if let Some(g) = &c.before.refresh {
                let family = b64::encode(c.family);
                let changed = query(
                    "UPDATE refresh_families SET ended=true WHERE family_id=$1 AND NOT ended
                    AND tokens=$2 AND mark=$3 AND expires_at=$4",
                )
                .bind(&family)
                .bind(g.number as i64)
                .bind(b64::encode(g.series))
                .bind(g.valid_until as i64)
                .execute(&mut *tx)
                .await?;
                if changed.rows_affected() != 1 {
                    return Ok(None);
                }
                let changed = query(
                    "UPDATE refresh_tokens SET revoked=true WHERE family_id=$1
                    AND user_id=$2 AND NOT revoked AND number BETWEEN 1 AND $3",
                )
                .bind(&family)
                .bind(c.subject.0)
                .bind(g.number as i64)
                .execute(&mut *tx)
                .await?;
                if changed.rows_affected() != g.number {
                    return Ok(None);
                }
            }
            let Some(done) = Receipt::complete(self.key, &self.view, r, votes, SystemClock.now())
            else {
                return Ok(None);
            };
            let result = query(
                "UPDATE releases SET end_id=$1,ending=$2
                WHERE output=$3 AND end_id IS NULL AND clock_timestamp()>=to_timestamp($4)
                AND clock_timestamp()<to_timestamp($5)",
            )
            .bind(c.id.as_slice())
            .bind(Json(&done))
            .bind(c.family.as_slice())
            .bind(c.issued.max(self.permit.window.start) as f64)
            .bind(c.expires.min(self.permit.window.end) as f64)
            .execute(&mut *tx)
            .await?;
            if result.rows_affected() != 1 {
                return Ok(None);
            }
            done
        };
        let now = SystemClock.now();
        if !self.permit.window.contains(&now) || !r.permits(&self.view, votes, now) {
            return Ok(None);
        }
        tx.commit().await?;
        Ok(Some(receipt))
    }
}

// Absence of a refresh family is legitimate for a code. A malformed,
// incomplete or already externally ended family is never treated as absent.
async fn generation(
    tx: &mut Tx,
    login: &Proof,
    view: &Issuance,
    ended: bool,
    at: u64,
) -> Result<Option<Option<Generation>>, Error> {
    let p = login.statement();
    let family = b64::encode(p.output);
    let row = query(
        "SELECT tokens,mark,ended,expires_at FROM refresh_families WHERE family_id=$1 FOR UPDATE",
    )
    .bind(&family)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(row) = row else {
        let orphan = query("SELECT FROM refresh_tokens WHERE family_id=$1 LIMIT 1")
            .bind(&family)
            .fetch_optional(&mut **tx)
            .await?;
        return Ok(orphan.is_none().then_some(None));
    };
    let number = row.try_get::<i64, _>("tokens")?;
    let valid_until = row.try_get::<i64, _>("expires_at")?;
    if number <= 0 || valid_until <= 0 || row.try_get::<bool, _>("ended")? != ended {
        return Ok(None);
    }
    // Protected storage never prunes spent credentials. Check the entire
    // numbered series rather than assuming a row count identifies it. The
    // database statement deadline also bounds work on a long-lived family.
    let totals = query(
        "SELECT count(*)=$2 AND count(DISTINCT number)=$2
         AND bool_and(number BETWEEN 1 AND $2 AND user_id=$3 AND revoked=$4
                      AND (consumed OR number=$2)) AS complete
         FROM refresh_tokens WHERE family_id=$1",
    )
    .bind(&family)
    .bind(number)
    .bind(p.subject.0)
    .bind(ended)
    .fetch_one(&mut **tx)
    .await?;
    if totals.try_get::<Option<bool>, _>("complete")? != Some(true) {
        return Ok(None);
    }
    let rows = query(
        "SELECT data,token_hash,revoked,consumed,expires_at FROM refresh_tokens
        WHERE family_id=$1 AND number=$2 AND user_id=$3 LIMIT 2 FOR SHARE",
    )
    .bind(&family)
    .bind(number)
    .bind(p.subject.0)
    .fetch_all(&mut **tx)
    .await?;
    let [token] = rows.as_slice() else {
        return Ok(None);
    };
    let t = token.try_get::<Json<RefreshToken>, _>("data")?.0;
    let decode = |text| -> Option<Digest> { b64::decode(text)?.try_into().ok() };
    let (Some(last), Some(series)) = (decode(&t.token_hash), decode(&t.mark)) else {
        return Ok(None);
    };
    if token.try_get::<bool, _>("revoked")? != ended
        || token.try_get::<String, _>("token_hash")? != t.token_hash
        || token.try_get::<i64, _>("expires_at")? != t.expires_at as i64
        || t.user_id != p.subject
        || t.tenant_id != p.tenant
        || t.family_id != family
        || t.mark != row.try_get::<String, _>("mark")?
    {
        return Ok(None);
    }
    let row = query(
        "SELECT id,input,output,digest,evidence,votes,completion FROM releases
        WHERE output=$1 AND completion IS NOT NULL AND applied FOR SHARE",
    )
    .bind(last.as_slice())
    .fetch_optional(&mut **tx)
    .await?;
    let Some(row) = row else { return Ok(None) };
    let Some(proof) = Proof::read(&row)? else {
        return Ok(None);
    };
    if !proof.prior(view, Entry::Refresh(&t), at) {
        return Ok(None);
    }
    Ok(Some(Some(Generation {
        series,
        number: number as u64,
        last,
        consumed: token.try_get("consumed")?,
        valid_until: valid_until as u64,
    })))
}
