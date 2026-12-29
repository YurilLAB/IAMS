//! Lock the epoch, issuer policy, signed records, prior authorized work and
//! live code or token family. The usual IAMS replay checks run first and
//! may burn a credential on denial. A consumed row alone grants nothing.
use super::*;
use crate::operators::quorum::fingerprint;
use iams_core::model::{AuthCode, OAuthClient, RefreshToken};
use iams_crypto::b64;

pub(super) async fn current(
    order: &TokenOrder<'_>,
    a: &Attestation,
) -> Result<Option<Transaction<'static, Postgres>>, Error> {
    let view = order.view;
    if !view.verified(a, SystemClock.now()) {
        return Ok(None);
    }
    let p = &a.statement;
    let mut tx = epoch::transaction(order.pool, order.schema).await?;
    let Some((domain, ops)) = epoch::pinned(&mut tx, p.issued, p.expires).await? else {
        return Ok(None);
    };
    if domain != view.domain
        || ops != view.operators
        || order.key.verifying_key().to_bytes() != domain.ordering
        || sha256(order.signer.public().to_bytes()) != domain.executor
    {
        return Ok(None);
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
        "SELECT evidence,completion FROM releases
        WHERE output=$1 AND completion IS NOT NULL FOR SHARE",
    )
    .bind(p.input.as_slice())
    .fetch_optional(&mut **tx)
    .await?;
    let Some(row) = row else { return Ok(false) };
    let e = row.try_get::<Json<Evidence>, _>("evidence")?.0;
    let completed = row.try_get::<Json<Ordered>, _>("completion")?.0;
    let old = e.statement();
    let now = SystemClock.now();
    if !completed.authentic(&view.domain, old)
        || completed.result.is_none()
        || old.output != p.input
        || old.subject != p.subject
        || old.tenant != p.tenant
        || old.client != p.client
        || old.authenticated != p.authenticated
        || old.methods != p.methods
        || old.card != p.card
        || old.valid_until <= now
        || completed.at > p.issued
    {
        return Ok(false);
    }
    let source = b64::encode(p.input);
    match (old.flow, p.flow) {
        (
            Flow::Login {
                redirect,
                pkce,
                nonce,
            },
            Flow::Redeem(_),
        ) => {
            let row=query("SELECT data FROM auth_codes WHERE code_hash=$1 AND used AND expires_at>$2 FOR SHARE")
                .bind(&source).bind(now as i64).fetch_optional(&mut **tx).await?;
            let Some(row) = row else { return Ok(false) };
            let code = row.try_get::<Json<AuthCode>, _>("data")?.0;
            // A code replay might have ended the family before first issue.
            let ended =
                query("SELECT 1 FROM refresh_families WHERE family_id=$1 AND ended FOR SHARE")
                    .bind(&source)
                    .fetch_optional(&mut **tx)
                    .await?;
            Ok(ended.is_none()
                && pair.nonce == nonce
                && pair.family == p.input
                && code.code_hash == source
                && code.user_id == p.subject
                && code.tenant_id == p.tenant
                && code.client_id == view.policy.client
                && code.auth_time == p.authenticated
                && code.amr == p.methods
                && code.scopes == p.scopes
                && old.scopes == p.scopes
                && code.expires_at > now
                && sha256(code.grant.as_bytes()) == old.sealed
                && sha256(code.redirect_uri.as_bytes()) == redirect
                && sha256(code.code_challenge.as_bytes()) == pkce
                && code.nonce.map(|n| sha256(n.as_bytes())) == nonce)
        }
        (Flow::Redeem(prior) | Flow::Refresh(prior), Flow::Refresh(_)) => {
            let row = query(
                "SELECT t.data FROM refresh_tokens t JOIN refresh_families f USING(family_id)
                WHERE t.token_hash=$1 AND t.consumed AND NOT t.revoked AND NOT f.ended
                AND t.expires_at>$2 FOR SHARE OF t,f",
            )
            .bind(&source)
            .bind(now as i64)
            .fetch_optional(&mut **tx)
            .await?;
            let Some(row) = row else { return Ok(false) };
            let token = row.try_get::<Json<RefreshToken>, _>("data")?.0;
            Ok(prior.device == pair.device
                && prior.family == pair.family
                && prior.series == pair.series
                && token.family_id == b64::encode(pair.family)
                && token.mark == b64::encode(pair.series)
                && token.token_hash == source
                && token.user_id == p.subject
                && token.tenant_id == p.tenant
                && token.client_id == view.policy.client
                && token.auth_time == p.authenticated
                && token.amr == p.methods
                && token.scopes == p.scopes
                && old.scopes == p.scopes
                && token.expires_at >= p.valid_until
                && old.valid_until >= p.valid_until
                && sha256(token.grant.as_bytes()) == old.sealed)
        }
        _ => Ok(false),
    }
}
