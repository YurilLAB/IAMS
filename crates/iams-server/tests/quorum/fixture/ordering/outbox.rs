//! One durable work item per committed role notice. The isolated inbox
//! represents a receiver that remembers delivery IDs independently. No mail
//! or external traffic leaves this fixture.
use super::*;
use sqlx_core::transaction::Transaction;
use sqlx_postgres::Postgres;

pub(super) async fn create(order: &Order) {
    let schema = &order.schema;
    for ddl in [
        format!(
            "CREATE TABLE {schema}.outbox(
            id bytea PRIMARY KEY REFERENCES {schema}.receipts(id), proposal jsonb NOT NULL,
            confirmed boolean NOT NULL DEFAULT false)"
        ),
        format!(
            "CREATE TABLE {schema}.inbox(
            inbox bytea NOT NULL, id bytea PRIMARY KEY, body bytea NOT NULL)"
        ),
    ] {
        query(&ddl).execute(&order.pool).await.unwrap();
    }
}

pub(super) async fn enqueue(tx: &mut Transaction<'_, Postgres>, p: &Proposal) -> Result<(), Error> {
    query("INSERT INTO outbox(id,proposal) VALUES ($1,$2)")
        .bind(p.id.as_slice())
        .bind(Json(p))
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub(super) async fn counts(order: &Order) -> (i64, i64, i64) {
    let schema = &order.schema;
    let row = query(&format!(
        "SELECT count(*) AS queued, count(*) FILTER(WHERE confirmed) AS acked,
        (SELECT count(*) FROM {schema}.inbox) AS delivered FROM {schema}.outbox"
    ))
    .fetch_one(&order.pool)
    .await
    .unwrap();
    (row.get("queued"), row.get("delivered"), row.get("acked"))
}

#[derive(Debug, PartialEq, Eq)]
enum ResultOfDelivery {
    Denied,
    NoReceipt,
    Confirmed,
    AlreadyDelivered,
}

/// The receiver commits in its own transaction, never under the sender's
/// transaction. It deduplicates the same ID and compares the actual payload.
async fn accept(order: &Order, p: &Proposal) -> Result<bool, Error> {
    let schema = &order.schema;
    let notice = &p.grant.notice;
    let row = query(&format!(
        "INSERT INTO {schema}.inbox(inbox,id,body)
        SELECT $1,$2,$3 WHERE clock_timestamp()<to_timestamp($4)
        ON CONFLICT(id) DO NOTHING"
    ))
    .bind(notice.inbox.as_slice())
    .bind(p.id.as_slice())
    .bind(notice.body.as_slice())
    .bind(p.expires as f64)
    .execute(&order.pool)
    .await?;
    if row.rows_affected() == 1 {
        return Ok(true);
    }
    // Compare an earlier receipt without firing UPDATE triggers a second time.
    let known=query(&format!(
        "SELECT 1 FROM {schema}.inbox WHERE id=$1 AND inbox=$2 AND body=$3 AND clock_timestamp()<to_timestamp($4)"
    )).bind(p.id.as_slice()).bind(notice.inbox.as_slice()).bind(notice.body.as_slice())
        .bind(p.expires as f64).fetch_optional(&order.pool).await?;
    Ok(known.is_some())
}

async fn deliver(
    order: &Order,
    view: &View,
    request: &Request,
    before: &User,
    now: u64,
    drop_ack: bool,
) -> Result<ResultOfDelivery, Error> {
    use ResultOfDelivery::*;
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
    if stored != *p || !view.permits(request, &votes, now) {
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
    if !is_genuine(&order.signer.public, &user)
        || !receipt.completed(&p.domain, p, &user.card)
        || expected != user
        || !accept(order, &stored).await?
    {
        return Ok(Denied);
    }
    if drop_ack {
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

pub(super) async fn exercise(order: &Order, view: &View, request: &Request, before: &User) {
    use ResultOfDelivery::*;
    assert_eq!(counts(order).await, (1, 0, 0));
    let now = SystemClock.now();
    let mut changed = request.clone();
    changed.proposal.grant.notice.inbox[0] ^= 1;
    assert_eq!(
        deliver(order, view, &changed, before, now, false)
            .await
            .unwrap(),
        Denied
    );
    assert_eq!(
        deliver(
            order,
            view,
            request,
            before,
            request.proposal.expires,
            false
        )
        .await
        .unwrap(),
        Denied
    );
    assert_eq!(counts(order).await, (1, 0, 0));
    assert_eq!(
        deliver(order, view, request, before, now, true)
            .await
            .unwrap(),
        NoReceipt
    );
    assert_eq!(counts(order).await, (1, 1, 0));
    assert!(!accept(order, &changed.proposal).await.unwrap());
    assert_eq!(
        deliver(order, view, request, before, now, false)
            .await
            .unwrap(),
        Confirmed
    );
    assert_eq!(
        deliver(order, view, request, before, now, false)
            .await
            .unwrap(),
        AlreadyDelivered
    );
    assert_eq!(counts(order).await, (1, 1, 1));
    println!("PostgreSQL outbox, expiry, lost acknowledgment and receiver deduplication passed");
}
