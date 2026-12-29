//! Disposable representation of an independently verified admin session.
//! All edits here are synthetic changes made by the trusted fixture owner.
use super::*;

pub(super) async fn install(order: &Order, site: &Site, store: &PostgresStore) -> Role {
    let a = &site.access;
    let role = Role {
        id: RoleId::generate(),
        tenant_id: a.tenant,
        name: "delegator".into(),
        permissions: a.permissions.clone(),
        ..site.role.clone()
    };
    store.create_role(role.clone()).await.unwrap();
    let mut actor = User::new(a.tenant, "administrator".into(), a.verified_mfa_at);
    actor.id = a.actor;
    actor.give_role(role.id, None);
    actor.version = a.actor_revision;
    store.create_user(actor).await.unwrap();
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
