//! One durable work item per committed role notice. The isolated inbox
//! represents a receiver that remembers delivery IDs independently. No mail
//! or external traffic leaves this fixture.
use super::*;
use approval::{Delivery, Receiver};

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

struct Inbox<'a> {
    site: &'a Order,
    lose_ack: bool,
}

#[async_trait::async_trait]
impl approval::Receiver for Inbox<'_> {
    async fn accept(&self, id: [u8; 16], notice: &Notice, expires: u64) -> bool {
        accept(self.site, id, notice, expires).await.unwrap() && !self.lose_ack
    }
}

/// The receiver commits in its own transaction, never under the sender's
/// transaction. It deduplicates the same ID and compares the actual payload.
async fn accept(order: &Order, id: [u8; 16], notice: &Notice, expires: u64) -> Result<bool, Error> {
    let schema = &order.schema;
    let row = query(&format!(
        "INSERT INTO {schema}.inbox(inbox,id,body)
        SELECT $1,$2,$3 WHERE clock_timestamp()<to_timestamp($4)
        ON CONFLICT(id) DO NOTHING"
    ))
    .bind(notice.inbox.as_slice())
    .bind(id.as_slice())
    .bind(notice.body.as_slice())
    .bind(expires as f64)
    .execute(&order.pool)
    .await?;
    if row.rows_affected() == 1 {
        return Ok(true);
    }
    // Compare an earlier receipt without firing UPDATE triggers a second time.
    let known=query(&format!(
        "SELECT 1 FROM {schema}.inbox WHERE id=$1 AND inbox=$2 AND body=$3 AND clock_timestamp()<to_timestamp($4)"
    )).bind(id.as_slice()).bind(notice.inbox.as_slice()).bind(notice.body.as_slice())
        .bind(expires as f64).fetch_optional(&order.pool).await?;
    Ok(known.is_some())
}

pub(super) async fn exercise(order: &Order, view: &View, request: &Request, before: &User) {
    use Delivery::*;
    let service = order.service();
    let uncertain = Inbox {
        site: order,
        lose_ack: true,
    };
    let inbox = Inbox {
        site: order,
        lose_ack: false,
    };
    assert_eq!(counts(order).await, (1, 0, 0));
    access::revoked(order, true).await;
    assert_eq!(
        service
            .deliver(view, request, before, &inbox)
            .await
            .unwrap(),
        Denied
    );
    access::revoked(order, false).await;
    let mut changed = request.clone();
    changed.proposal.grant.notice.inbox[0] ^= 1;
    assert_eq!(
        service
            .deliver(view, &changed, before, &inbox)
            .await
            .unwrap(),
        Denied
    );
    let mut stale = before.clone();
    stale.version += 1;
    assert_eq!(
        service
            .deliver(view, request, &stale, &inbox)
            .await
            .unwrap(),
        Denied
    );
    let p = &request.proposal;
    // Simulate an expired delivery at the independent receiver's clock.
    assert!(!inbox.accept(p.id, &p.grant.notice, 0).await);
    assert_eq!(counts(order).await, (1, 0, 0));
    assert_eq!(
        service
            .deliver(view, request, before, &uncertain)
            .await
            .unwrap(),
        NoReceipt
    );
    assert_eq!(counts(order).await, (1, 1, 0));
    assert!(
        !inbox
            .accept(p.id, &changed.proposal.grant.notice, p.expires)
            .await
    );
    assert_eq!(
        service
            .deliver(view, request, before, &inbox)
            .await
            .unwrap(),
        Confirmed
    );
    assert_eq!(
        service
            .deliver(view, request, before, &inbox)
            .await
            .unwrap(),
        AlreadyDelivered
    );
    assert_eq!(counts(order).await, (1, 1, 1));
    println!("PostgreSQL outbox, expiry, lost acknowledgment and receiver deduplication passed");
}
