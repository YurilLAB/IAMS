//! Disposable representation of an independently verified admin session.
//! All edits here are synthetic changes made by the trusted fixture owner.
use super::*;

pub(super) async fn install(order: &Order, site: &Site, store: &PostgresStore) -> Role {
    let a = &site.access;
    let role = site.login.delegation.clone();
    store.create_role(role.clone()).await.unwrap();
    store.create_user(site.login.actor.clone()).await.unwrap();
    let db = &order.pool;
    let schema = &order.schema;
    query(&format!(
        "CREATE TABLE {schema}.authorizations(
        session bytea PRIMARY KEY CHECK(octet_length(session)=32),
        actor uuid NOT NULL, tenant uuid NOT NULL, mfa bigint NOT NULL,
        origin text NOT NULL, scope text NOT NULL, device text NOT NULL,
        expires timestamptz NOT NULL, revoked boolean NOT NULL DEFAULT false)"
    ))
    .execute(db)
    .await
    .unwrap();
    query(&format!(
        "INSERT INTO {schema}.authorizations
        (session,actor,tenant,mfa,origin,scope,device,expires)
        VALUES($1,$2,$3,$4,$5,$6,$7,to_timestamp($8))"
    ))
    .bind(a.session.as_slice())
    .bind(a.actor.0)
    .bind(a.tenant.0)
    .bind(a.verified_mfa_at as i64)
    .bind(&a.origin)
    .bind(&a.scope)
    .bind(&a.device)
    .bind(site.snapshot.until as f64)
    .execute(db)
    .await
    .unwrap();
    role
}

pub(super) async fn revoked(order: &Order, revoked: bool) {
    query(&format!(
        "UPDATE {}.authorizations SET revoked=$1",
        order.schema
    ))
    .bind(revoked)
    .execute(&order.pool)
    .await
    .unwrap();
}

pub(super) async fn exercise(order: &Order, site: &Site, delegator: &Role, votes: &[Vote]) {
    let denied = || async {
        assert_eq!(
            order.commit(&site.view, &site.request, votes).await,
            Outcome::Denied
        )
    };
    revoked(order, true).await;
    denied().await;
    revoked(order, false).await;
    let schema = &order.schema;
    for delta in [1, 0] {
        query(&format!("UPDATE {schema}.users SET version=$1 WHERE id=$2"))
            .bind(site.access.actor_revision as i64 + delta)
            .bind(site.access.actor.0)
            .execute(&order.pool)
            .await
            .unwrap();
        if delta == 1 {
            denied().await
        }
    }
    for required in ["docs:read", "iams:roles:assign"] {
        let mut diminished = delegator.clone();
        diminished
            .permissions
            .remove(&iams_core::Permission::parse(required).unwrap());
        query(&format!("UPDATE {schema}.roles SET data=$1 WHERE id=$2"))
            .bind(Json(&diminished))
            .bind(delegator.id.0)
            .execute(&order.pool)
            .await
            .unwrap();
        denied().await;
    }
    query(&format!("UPDATE {schema}.roles SET data=$1 WHERE id=$2"))
        .bind(Json(delegator))
        .bind(delegator.id.0)
        .execute(&order.pool)
        .await
        .unwrap();
    println!("PostgreSQL rechecked administrator revision, delegation and session revocation");
}

pub(super) async fn reconcile(order: &Order, site: &Site, decisions: &Decisions, holds: &Holds) {
    let schema = &order.schema;
    query(&format!(
        "CREATE TABLE {schema}.revocations(
        id bytea PRIMARY KEY REFERENCES {schema}.identifiers(id),request jsonb NOT NULL,
        votes jsonb NOT NULL, completion jsonb NOT NULL)"
    ))
    .execute(&order.pool)
    .await
    .unwrap();
    let view = &site.view;
    let service = order.at(holds);
    let r = &decisions.end;
    let votes = &decisions.revoked;
    let session = Session::of(view);
    let state = || async {
        query(&format!("SELECT revoked,(SELECT count(*) FROM {schema}.revocations) AS n FROM {schema}.authorizations"))
            .fetch_one(&order.pool).await.map(|row|(row.get::<bool,_>("revoked"),row.get::<i64,_>("n"))).unwrap()
    };
    for invalid in [&decisions.grants[..], &votes[..2]] {
        assert!(service.revoke(view, r, invalid).await.unwrap().is_none());
        assert!(holds.refuses(session) && holds.pending() == [session]);
        assert_eq!(state().await, (false, 0));
    }
    let (first, second) = tokio::join!(
        service.revoke(view, r, votes),
        service.revoke(view, r, votes)
    );
    let done = first.unwrap().unwrap();
    assert_eq!(second.unwrap().unwrap(), done);
    assert_eq!(state().await, (true, 1));
    let mut wrong = done.clone();
    wrong.signature[0] ^= 1;
    assert!(holds.reconcile(view, r, votes, &wrong).is_err());
    assert!(holds.reconcile(view, r, &votes[..2], &done).is_err());
    assert!(holds.pending() == [session]);
    let head = holds.reconcile(view, r, votes, &done).unwrap();
    assert_eq!(holds.reconcile(view, r, votes, &done).unwrap(), head);
    assert!(holds.refuses(session) && holds.pending().is_empty());
    assert_eq!(
        order.commit(view, &site.request, &decisions.grants).await,
        Outcome::Denied
    );
    println!("PostgreSQL offline session hold, quorum revocation and signed reconciliation passed");
}

/// Exercise the transaction's retry branch independently of the remote
/// worker's counters. Restore each synthetic row before the next case.
pub(super) async fn stale_retry(order: &Order, site: &Site, votes: &[Vote]) {
    let schema = &order.schema;
    let grant = &site.request.proposal.grant;
    let retry = || order.commit(&site.view, &site.request, votes);
    for version in [grant.revision + 2, grant.revision + 1] {
        query(&format!("UPDATE {schema}.users SET version=$1 WHERE id=$2"))
            .bind(version as i64)
            .bind(grant.target.0)
            .execute(&order.pool)
            .await
            .unwrap();
        if version != grant.revision + 1 {
            assert_eq!(retry().await, Outcome::Denied);
        }
    }
    let mut changed = site.role.clone();
    changed.description = Some("revised".into());
    for role in [&changed, &site.role] {
        query(&format!("UPDATE {schema}.roles SET data=$1 WHERE id=$2"))
            .bind(Json(role))
            .bind(grant.role.0)
            .execute(&order.pool)
            .await
            .unwrap();
        if role == &changed {
            assert_eq!(retry().await, Outcome::Denied);
        }
    }
    for bundle in [&votes[..2], votes] {
        query(&format!(
            "UPDATE {schema}.receipts SET votes=$1 WHERE id=$2"
        ))
        .bind(Json(bundle))
        .bind(site.request.proposal.id.as_slice())
        .execute(&order.pool)
        .await
        .unwrap();
        if bundle.len() < 3 {
            assert_eq!(retry().await, Outcome::Denied);
        }
    }
    assert_eq!(retry().await, Outcome::Recorded);
    assert_eq!(outbox::counts(order).await, (1, 0, 0));
}
