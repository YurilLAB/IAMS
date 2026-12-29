//! Only the service's existing session projection can be revoked here.
//! There is no paired "enable" or "clear hold" operation.
use super::super::revoke::{EndSession, Revoked};
use super::*;

impl Orderer<'_> {
    pub async fn revoke(
        &self,
        view: &View,
        r: &EndSession,
        votes: &[Vote],
    ) -> Result<Option<Revoked>, Unavailable> {
        for _ in 0..6 {
            match revoke(self, view, r, votes).await {
                Ok(done) => return Ok(done),
                Err(e) if serialization_failure(&e) => continue,
                Err(_) => return Err(Unavailable),
            }
        }
        Err(Unavailable)
    }
}

async fn revoke(
    order: &Orderer<'_>,
    view: &View,
    r: &EndSession,
    votes: &[Vote],
) -> Result<Option<Revoked>, Error> {
    if !r.permits(view, votes, SystemClock.now()) {
        return Ok(None);
    }
    let p = &r.change;
    let Some(mut tx) = epoch::fenced(order, view, p.issued, p.expires).await? else {
        return Ok(None);
    };
    let id = p.id.as_slice();
    if let Some(row) = query("SELECT completion FROM revocations WHERE id=$1")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
    {
        let receipt = row.try_get::<Json<Revoked>, _>("completion")?.0;
        return Ok(receipt.authentic(view, r, votes).then_some(receipt));
    }
    if !epoch::consume(&mut tx, id).await? {
        return Ok(None);
    }
    let a = &view.access;
    let current =
        query("SELECT 1 FROM users WHERE tenant_id=$1 AND id=$2 AND version=$3 FOR SHARE")
            .bind(p.tenant.0)
            .bind(p.actor.0)
            .bind(p.revision as i64)
            .fetch_optional(&mut *tx)
            .await?;
    if current.is_none() {
        return Ok(None);
    }
    let result = query(
        "UPDATE authorizations SET revoked=true
        WHERE tenant=$1 AND actor=$2 AND session=$3 AND device=$4 AND mfa=$5
        AND scope=$6 AND origin=$7 AND NOT revoked AND clock_timestamp()<to_timestamp($8)",
    )
    .bind(p.tenant.0)
    .bind(p.actor.0)
    .bind(a.session.as_slice())
    .bind(&a.device)
    .bind(a.verified_mfa_at as i64)
    .bind(&a.scope)
    .bind(&a.origin)
    .bind(p.expires as f64)
    .execute(&mut *tx)
    .await?;
    let now = SystemClock.now();
    if result.rows_affected() != 1 || !r.permits(view, votes, now) {
        return Ok(None);
    }
    let Some(receipt) = Revoked::complete(order.key, p, now) else {
        return Ok(None);
    };
    query("INSERT INTO revocations(id,request,votes,completion) VALUES($1,$2,$3,$4)")
        .bind(id)
        .bind(Json(r))
        .bind(Json(votes))
        .bind(Json(&receipt))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Some(receipt))
}
