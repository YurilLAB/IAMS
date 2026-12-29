//! Lock the epoch, issuer policy, signed records, prior authorized work and
//! live code or token family. The usual IAMS replay checks run first and
//! may burn a credential on denial. A consumed row alone grants nothing.
use super::*;
use crate::operators::quorum::fingerprint;
use iams_core::model::{AuthCode, OAuthClient, RefreshToken};
use iams_crypto::b64;

pub(super) async fn current(
    pool: &PgPool,
    schema: &str,
    view: &Issuance,
    a: &Attestation,
    window: &std::ops::Range<u64>,
    profile: Option<(&rights::Issuer, rights::Writer)>,
) -> Result<Option<Transaction<'static, Postgres>>, Error> {
    let now = SystemClock.now();
    if !window.contains(&now) || !view.verified(a, now) {
        return Ok(None);
    }
    let p = &a.statement;
    let mut tx = epoch::transaction(pool, schema).await?;
    if let Some((roles, login)) = profile
        && !roles.check(&mut tx, schema, login).await?
    {
        return Ok(None);
    }
    let Some((domain, ops)) = epoch::pinned(
        &mut tx,
        p.issued.max(window.start),
        p.expires.min(window.end),
    )
    .await?
    else {
        return Ok(None);
    };
    if domain != view.domain || ops != view.operators {
        return Ok(None);
    }
    // Serialize every family operation against its original login, even
    // before the first refresh row exists. An end is irreversible.
    let family = crate::operators::quorum::issuer::family(p);
    let login = query("SELECT end_id IS NULL AS live FROM releases WHERE output=$1 FOR UPDATE")
        .bind(family.as_slice())
        .fetch_optional(&mut *tx)
        .await?;
    match login {
        Some(row) if !row.try_get::<bool, _>("live")? => return Ok(None),
        None if !matches!(p.flow, Flow::Login { .. }) => return Ok(None),
        _ => {}
    }
    let row = query(
        "SELECT u.data AS account,c.data AS client
        FROM users u JOIN clients c ON u.tenant_id=c.tenant_id
        WHERE u.tenant_id=$1 AND u.id=$2 AND u.version=$3 AND c.client_id=$4 FOR SHARE OF u,c",
    )
    .bind(p.tenant.0)
    .bind(p.subject.0)
    .bind(p.revision as i64)
    .bind(&view.policy.client)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else { return Ok(None) };
    let user = row.try_get::<Json<User>, _>("account")?.0;
    let client = row.try_get::<Json<OAuthClient>, _>("client")?.0;
    if !user.is_active()
        || user.for_emergencies
        || user.id != p.subject
        || user.tenant_id != p.tenant
        || !user.roles.is_empty()
        || !user.accepts_token_issued_at(p.authenticated)
        || user.version != p.revision
        || fingerprint(&user.card) != Some(p.card)
        || !is_genuine(&view.records, &user)
        || !is_genuine(&view.records, &client)
        || client.client_id != view.policy.client
        || client.tenant_id != p.tenant
        || fingerprint(&client) != Some(view.policy.client_digest)
        || !client
            .redirect_uris
            .iter()
            .any(|u| sha256(u.as_bytes()) == view.policy.redirect)
        || !p.scopes.iter().all(|s| client.allowed_scopes.contains(s))
        || !previous(&mut tx, p, view).await?
    {
        return Ok(None);
    }
    Ok(Some(tx))
}

async fn previous(
    tx: &mut Transaction<'_, Postgres>,
    p: &Statement,
    view: &Issuance,
) -> Result<bool, Error> {
    let pair = match p.flow {
        Flow::Login { .. } => return Ok(true),
        Flow::Redeem(pair) | Flow::Refresh(pair) => pair,
    };
    let row = query(
        "SELECT id,input,output,digest,evidence,votes,completion FROM releases
        WHERE output=$1 AND applied AND completion IS NOT NULL FOR SHARE",
    )
    .bind(p.input.as_slice())
    .fetch_optional(&mut **tx)
    .await?;
    let Some(row) = row else { return Ok(false) };
    let Some(proof) = Proof::read(&row)? else {
        return Ok(false);
    };
    let old = proof.statement();
    let now = SystemClock.now();
    if old.output != p.input
        || old.subject != p.subject
        || old.tenant != p.tenant
        || old.client != p.client
        || old.authenticated != p.authenticated
        || old.methods != p.methods
        || old.card != p.card
        || old.valid_until <= now
        || old.revision != p.revision
    {
        return Ok(false);
    }
    let source = b64::encode(p.input);
    match (old.flow, p.flow) {
        (Flow::Login { nonce, .. }, Flow::Redeem(_)) => {
            let row=query("SELECT data FROM auth_codes WHERE code_hash=$1 AND used AND expires_at=$2 FOR SHARE")
                .bind(&source).bind(old.valid_until as i64).fetch_optional(&mut **tx).await?;
            let Some(row) = row else { return Ok(false) };
            let code = row.try_get::<Json<AuthCode>, _>("data")?.0;
            // A replay may have ended the family before first issuance.
            let ended =
                query("SELECT 1 FROM refresh_families WHERE family_id=$1 AND ended FOR SHARE")
                    .bind(&source)
                    .fetch_optional(&mut **tx)
                    .await?;
            Ok(ended.is_none()
                && pair.nonce == nonce
                && pair.family == p.input
                && old.scopes == p.scopes
                && proof.prior(view, Entry::Code(&code), p.issued))
        }
        (Flow::Redeem(prior) | Flow::Refresh(prior), Flow::Refresh(_)) => {
            let row=query("SELECT t.data FROM refresh_tokens t JOIN refresh_families f USING(family_id)
                WHERE t.token_hash=$1 AND t.consumed AND NOT t.revoked AND NOT f.ended
                AND t.family_id=$2 AND t.user_id=$3 AND t.expires_at=$4 AND f.mark=$5 FOR SHARE OF t,f")
                .bind(&source).bind(b64::encode(prior.family)).bind(old.subject.0)
                .bind(old.valid_until as i64).bind(b64::encode(prior.series)).fetch_optional(&mut **tx).await?;
            let Some(row) = row else { return Ok(false) };
            let token = row.try_get::<Json<RefreshToken>, _>("data")?.0;
            Ok(prior.device == pair.device
                && prior.family == pair.family
                && prior.series == pair.series
                && old.scopes == p.scopes
                && old.valid_until >= p.valid_until
                && proof.prior(view, Entry::Refresh(&token), p.issued))
        }
        _ => Ok(false),
    }
}
