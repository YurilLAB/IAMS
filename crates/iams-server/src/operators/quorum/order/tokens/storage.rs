//! Token issuance and storing a usable credential are two separate effects.
//! Only the exact row already named in the statement can follow a completed
//! release. The writer holds verification keys, never the issuing keys.
use super::*;
use iams_core::model::{AuthCode, RefreshToken};
use iams_crypto::b64;
use iams_store_postgres::credentials::{append_refresh, insert_code};
use sqlx_postgres::PgRow;

/// No opaque vectors or caller-selected SQL operation.
#[derive(Clone, Copy)]
pub enum Entry<'a> {
    Code(&'a AuthCode),
    Refresh(&'a RefreshToken),
}
impl std::fmt::Debug for Entry<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Code(_) => "Code(..)",
            Self::Refresh(_) => "Refresh(..)",
        })
    }
}

impl Entry<'_> {
    fn hash(self) -> Option<Digest> {
        let id = match self {
            Self::Code(c) => &c.code_hash,
            Self::Refresh(t) => &t.token_hash,
        };
        if id.len() != 43 {
            return None;
        }
        b64::decode(id)?.try_into().ok()
    }
    /// Check every stored field. Explicit destructuring ensures that adding
    /// a field to either model requires an authorization decision here.
    fn matches(self, p: &Statement) -> bool {
        match (self, p.flow) {
            (
                Self::Code(AuthCode {
                    code_hash,
                    client_id,
                    tenant_id,
                    user_id,
                    redirect_uri,
                    scopes,
                    nonce,
                    code_challenge,
                    auth_time,
                    amr,
                    expires_at,
                    used,
                    grant,
                }),
                Flow::Login {
                    redirect,
                    pkce,
                    nonce: bound,
                },
            ) => {
                !*used
                    && *code_hash == b64::encode(p.output)
                    && sha256(client_id.as_bytes()) == p.client
                    && *tenant_id == p.tenant
                    && *user_id == p.subject
                    && sha256(redirect_uri.as_bytes()) == redirect
                    && *scopes == p.scopes
                    && nonce.as_ref().map(|v| sha256(v.as_bytes())) == bound
                    && sha256(code_challenge.as_bytes()) == pkce
                    && *auth_time == p.authenticated
                    && *amr == p.methods
                    && *expires_at == p.valid_until
                    && sha256(grant.as_bytes()) == p.sealed
            }
            (
                Self::Refresh(RefreshToken {
                    token_hash,
                    family_id,
                    mark,
                    client_id,
                    tenant_id,
                    user_id,
                    scopes,
                    auth_time,
                    amr,
                    issued_at,
                    expires_at,
                    consumed,
                    revoked,
                    grant,
                }),
                Flow::Redeem(pair) | Flow::Refresh(pair),
            ) => {
                !*consumed
                    && !*revoked
                    && *token_hash == b64::encode(p.output)
                    && *family_id == b64::encode(pair.family)
                    && *mark == b64::encode(pair.series)
                    && sha256(client_id.as_bytes()) == p.client
                    && *tenant_id == p.tenant
                    && *user_id == p.subject
                    && *scopes == p.scopes
                    && *auth_time == p.authenticated
                    && *amr == p.methods
                    && *issued_at == p.issued
                    && *expires_at == p.valid_until
                    && sha256(grant.as_bytes()) == p.sealed
            }
            _ => false,
        }
    }
    async fn present(self, tx: &mut Transaction<'_, Postgres>) -> Result<bool, Error> {
        Ok(match self {
            Self::Code(c) => {
                let row=query("SELECT data FROM auth_codes WHERE code_hash=$1 AND NOT used AND expires_at=$2 FOR SHARE")
                    .bind(&c.code_hash).bind(c.expires_at as i64).fetch_optional(&mut **tx).await?;
                let Some(row) = row else { return Ok(false) };
                row.try_get::<Json<AuthCode>, _>("data")?.0 == *c
            }
            Self::Refresh(t) => {
                let row=query("SELECT t.data FROM refresh_tokens t JOIN refresh_families f USING(family_id)
                    WHERE t.token_hash=$1 AND NOT t.consumed AND NOT t.revoked AND NOT f.ended
                    AND t.family_id=$2 AND t.user_id=$3 AND t.expires_at=$4 AND f.mark=$5 FOR SHARE OF t,f")
                    .bind(&t.token_hash).bind(&t.family_id).bind(t.user_id.0).bind(t.expires_at as i64)
                    .bind(&t.mark).fetch_optional(&mut **tx).await?;
                let Some(row) = row else { return Ok(false) };
                row.try_get::<Json<RefreshToken>, _>("data")?.0 == *t
            }
        })
    }
}

/// Signed public evidence available without opening a stored JWT.
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    evidence: Evidence,
    votes: Vec<Vote>,
    completion: Ordered,
}
impl Proof {
    pub(super) fn matches(row: &PgRow, p: &Statement) -> Result<bool, Error> {
        Ok(row.try_get::<Vec<u8>, _>("id")? == p.id
            && row.try_get::<Vec<u8>, _>("input")? == p.input
            && row.try_get::<Vec<u8>, _>("output")? == p.output
            && row.try_get::<Vec<u8>, _>("digest")? == p.ballot().digest)
    }
    pub(super) fn read(row: &PgRow) -> Result<Option<Self>, Error> {
        let evidence = row.try_get::<Json<Evidence>, _>("evidence")?.0;
        if !Self::matches(row, evidence.statement())? {
            return Ok(None);
        }
        Ok(Some(Self {
            evidence,
            votes: row.try_get::<Json<Vec<Vote>>, _>("votes")?.0,
            completion: row.try_get::<Json<Ordered>, _>("completion")?.0,
        }))
    }
    pub fn statement(&self) -> &Statement {
        self.evidence.statement()
    }
    pub(crate) fn authenticated_login(&self, view: &Issuance, at: u64) -> bool {
        let p = self.statement();
        matches!(p.flow, Flow::Login { .. })
            && self.completion.at <= at
            && self.completion.challenge == [0; 32]
            && self.completion.result == Some(p.sealed)
            && self.completion.authentic(&view.domain, p)
            && view.permits(&self.evidence, &self.votes, self.completion.at)
    }
    pub fn permits(&self, view: &Issuance, entry: Entry<'_>, now: u64) -> bool {
        let p = self.statement();
        self.completion.at <= now
            && self.completion.challenge == [0; 32]
            && self.completion.result.is_some()
            && (!matches!(p.flow, Flow::Login { .. }) || self.completion.result == Some(p.sealed))
            && entry.matches(p)
            && self.completion.authentic(&view.domain, p)
            && view.permits(&self.evidence, &self.votes, now)
    }
    pub(super) fn prior(&self, view: &Issuance, entry: Entry<'_>, issued: u64) -> bool {
        self.completion.at <= issued && self.permits(view, entry, self.completion.at)
    }
}

/// Single authorized writer for the issuance experiment. This role has
/// access to the live state and the register. No master or signing key.
pub struct Storage {
    pool: PgPool,
    schema: String,
    view: Issuance,
    holds: Box<dyn FamilyCheck>,
    rights: Option<rights::Issuer>,
    pub(super) window: std::ops::Range<u64>,
}
impl std::fmt::Debug for Storage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Storage").finish_non_exhaustive()
    }
}
impl Storage {
    pub fn new(pool: PgPool, schema: String, view: Issuance, holds: Box<dyn FamilyCheck>) -> Self {
        Self {
            pool,
            schema,
            view,
            holds,
            rights: None,
            window: 0..u64::MAX,
        }
    }
    pub fn restricted(mut self, roles: rights::Issuer) -> Self {
        self.rights = Some(roles);
        self
    }
    /// The Porter independently validates this against its own pinned view.
    /// The returned proof alone cannot cause a write.
    pub async fn decision(&self, entry: Entry<'_>) -> Result<Option<Proof>, Unavailable> {
        if !self.window.contains(&SystemClock.now()) {
            return Ok(None);
        }
        let Some(id) = entry.hash() else {
            return Ok(None);
        };
        let mut tx = epoch::transaction(&self.pool, &self.schema)
            .await
            .map_err(|_| Unavailable)?;
        if let Some(roles) = &self.rights
            && !roles
                .check(&mut tx, &self.schema, roles.credentials())
                .await
                .map_err(|_| Unavailable)?
        {
            return Ok(None);
        }
        let row=query("SELECT id,input,output,digest,evidence,votes,completion FROM releases WHERE output=$1 AND completion IS NOT NULL")
            .bind(id.as_slice()).fetch_optional(&mut *tx).await.map_err(|_|Unavailable)?;
        tx.commit().await.map_err(|_| Unavailable)?;
        row.as_ref()
            .map(Proof::read)
            .transpose()
            .map(Option::flatten)
            .map_err(|_| Unavailable)
    }
    pub async fn store(&self, entry: Entry<'_>, proof: &Proof) -> Result<bool, Unavailable> {
        for _ in 0..6 {
            match self.attempt(entry, proof).await {
                Ok(ok) => return Ok(ok),
                Err(e) if serialization_failure(&e) => continue,
                Err(_) => return Err(Unavailable),
            }
        }
        Err(Unavailable)
    }
    async fn attempt(&self, entry: Entry<'_>, proof: &Proof) -> Result<bool, Error> {
        if !self.holds.clear(proof.statement())
            || !proof.permits(&self.view, entry, SystemClock.now())
        {
            return Ok(false);
        }
        let p = proof.statement();
        let Some(mut tx) = state::current(
            &self.pool,
            &self.schema,
            &self.view,
            &proof.evidence.factors,
            &self.window,
            self.rights.as_ref().map(|r| (r, r.credentials())),
        )
        .await?
        else {
            return Ok(false);
        };
        let row = query(
            "SELECT id,input,output,digest,evidence,votes,completion,applied FROM releases
            WHERE id=$1 AND digest=$2 AND output=$3 AND completion IS NOT NULL FOR UPDATE",
        )
        .bind(p.id.as_slice())
        .bind(p.ballot().digest.as_slice())
        .bind(p.output.as_slice())
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else { return Ok(false) };
        let Some(current) = Proof::read(&row)? else {
            return Ok(false);
        };
        if checked(&*self.holds, &self.window, p).is_none()
            || current.completion != proof.completion
            || !current.permits(&self.view, entry, SystemClock.now())
        {
            return Ok(false);
        }
        if row.try_get::<bool, _>("applied")? {
            if !entry.present(&mut tx).await? {
                return Ok(false);
            }
        } else {
            match entry {
                Entry::Code(c) => insert_code(&mut *tx, c).await?,
                Entry::Refresh(t) => {
                    if append_refresh(&mut tx, t).await?.is_none() {
                        return Ok(false);
                    }
                }
            }
            let applied = query(
                "UPDATE releases SET applied=true WHERE id=$1 AND NOT applied
                AND clock_timestamp()<to_timestamp($2)",
            )
            .bind(p.id.as_slice())
            .bind(p.expires.min(self.window.end) as f64)
            .execute(&mut *tx)
            .await?;
            if applied.rows_affected() != 1 {
                return Ok(false);
            }
        }
        if checked(&*self.holds, &self.window, p).is_none()
            || !proof.permits(&self.view, entry, SystemClock.now())
        {
            return Ok(false);
        }
        tx.commit().await?;
        Ok(checked(&*self.holds, &self.window, p).is_some())
    }
}
