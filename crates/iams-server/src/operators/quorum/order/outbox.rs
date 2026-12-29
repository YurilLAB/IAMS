//! Revalidate authorized work at release. A failed acknowledgment can
//! mean delivery already happened. Only a deduplicating receiver can safely
//! accept retries.
use super::*;

#[derive(Debug, PartialEq, Eq)]
pub enum Delivery {
    Denied,
    NoReceipt,
    Confirmed,
    AlreadyDelivered,
}

#[async_trait::async_trait]
pub trait Receiver: Send + Sync {
    /// Send one typed inbox item with its validity bound and idempotency key.
    async fn accept(&self, id: [u8; 16], notice: &Notice, expires: u64) -> bool;
}

pub(super) async fn enqueue(tx: &mut Transaction<'_, Postgres>, p: &Proposal) -> Result<(), Error> {
    query("INSERT INTO outbox(id,proposal) VALUES ($1,$2)")
        .bind(p.id.as_slice())
        .bind(Json(p))
        .execute(&mut **tx)
        .await?;
    Ok(())
}

impl Orderer<'_> {
    pub async fn deliver(
        &self,
        view: &View,
        r: &Request,
        before: &User,
        receiver: &dyn Receiver,
    ) -> Result<Delivery, Unavailable> {
        for _ in 0..6 {
            match deliver(self, view, r, before, receiver).await {
                Ok(sent) => return Ok(sent),
                Err(e) if serialization_failure(&e) => continue,
                Err(_) => return Err(Unavailable),
            }
        }
        Err(Unavailable)
    }
}
async fn deliver(
    order: &Orderer<'_>,
    view: &View,
    request: &Request,
    before: &User,
    receiver: &dyn Receiver,
) -> Result<Delivery, Error> {
    use Delivery::*;
    let p = &request.proposal;
    let id = p.id.as_slice();
    let Some(mut tx) = epoch::locked(order, view, p).await? else {
        return Ok(Denied);
    };
    let item = query(
        "SELECT proposal,confirmed,votes,completion FROM outbox JOIN receipts USING(id)
        WHERE id=$1 AND NOT cancelled FOR UPDATE OF outbox",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(item) = item else { return Ok(Denied) };
    let stored = item.try_get::<Json<Proposal>, _>("proposal")?.0;
    let votes = item.try_get::<Json<Vec<Vote>>, _>("votes")?.0;
    let receipt = item.try_get::<Json<Receipt>, _>("completion")?.0;
    if order.held(view) || stored != *p || !view.permits(request, &votes, SystemClock.now()) {
        return Ok(Denied);
    }
    if item.try_get::<bool, _>("confirmed")? {
        return Ok(AlreadyDelivered);
    }
    let row = query(
        "SELECT u.data AS account, u.version, r.data AS role FROM users u
        JOIN roles r ON r.tenant_id=u.tenant_id
        WHERE u.tenant_id=$1 AND u.id=$2 AND r.id=$3 FOR SHARE OF u,r",
    )
    .bind(p.grant.tenant.0)
    .bind(p.grant.target.0)
    .bind(p.grant.role.0)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else { return Ok(Denied) };
    let mut user = row.try_get::<Json<User>, _>("account")?.0;
    user.version = row.try_get::<i64, _>("version")? as u64;
    let role = row.try_get::<Json<Role>, _>("role")?.0;
    let Some(mut expected) = view.apply(request, &votes, SystemClock.now(), before, &role) else {
        return Ok(Denied);
    };
    expected.card = user.card.clone();
    if order.held(view)
        || !is_genuine(order.signer.public(), &user)
        || !receipt.matches_record(&p.domain, p, &user)
        || expected != user
    {
        return Ok(Denied);
    }
    let sent = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        receiver.accept(p.id, &p.grant.notice, p.expires),
    )
    .await;
    if !matches!(sent, Ok(true)) {
        tx.rollback().await?;
        return Ok(NoReceipt);
    }
    query("UPDATE outbox SET confirmed=true WHERE id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Confirmed)
}
