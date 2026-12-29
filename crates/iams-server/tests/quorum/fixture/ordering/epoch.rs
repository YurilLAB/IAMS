//! Disposable, trusted epoch register. A row lock orders changes against
//! reservations and final releases. Never hold it while collecting signatures.
use super::*;
use iams_server::operators::quorum::membership::Retirement;
use sqlx_core::transaction::Transaction;
use sqlx_postgres::Postgres;

const CURRENT: &str = "SELECT domain, recorded FROM fence JOIN epochs USING(epoch) WHERE enabled";

async fn begin(order: &Order) -> Result<Transaction<'static, Postgres>, Error> {
    let mut tx = order.pool.begin().await?;
    query("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE")
        .execute(&mut *tx)
        .await?;
    query(&format!("SET LOCAL search_path TO {}", order.schema))
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

pub(super) async fn consume(tx: &mut Transaction<'_, Postgres>, id: &[u8]) -> Result<bool, Error> {
    let result = query("INSERT INTO identifiers(id) VALUES($1) ON CONFLICT DO NOTHING")
        .bind(id)
        .execute(&mut **tx)
        .await?;
    Ok(result.rows_affected() == 1)
}

async fn record(
    tx: &mut Transaction<'_, Postgres>,
    domain: &Domain,
    ops: &Operators,
    id: &[u8],
    proof: &impl Serialize,
    enabled: bool,
) -> Result<bool, Error> {
    let Some(epoch) = i64::try_from(domain.epoch).ok() else {
        return Ok(false);
    };
    if !consume(tx, id).await? {
        return Ok(false);
    }
    let row = query(
        "INSERT INTO epochs(epoch,id,domain,recorded,proof,enabled)
                   VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING",
    )
    .bind(epoch)
    .bind(id)
    .bind(Json(domain))
    .bind(Json(ops))
    .bind(Json(serde_json::to_value(proof).unwrap()))
    .bind(enabled)
    .execute(&mut **tx)
    .await?;
    Ok(row.rows_affected() == 1)
}

pub(super) async fn bootstrap(order: &Order, site: &Site) {
    let certificate = &site.certificate;
    let domain = &site.request.proposal.domain;
    let mut tx = begin(order).await.unwrap();
    let legacy = format!("{}_legacy", order.schema);
    for sql in [
        "CREATE TABLE identifiers(id bytea PRIMARY KEY CHECK(octet_length(id)=16))",
        "CREATE TABLE epochs(epoch bigint PRIMARY KEY CHECK(epoch > 0), id bytea UNIQUE NOT NULL,
         domain jsonb NOT NULL, recorded jsonb NOT NULL, proof jsonb NOT NULL, enabled boolean NOT NULL)",
        "CREATE TABLE fence(singleton boolean PRIMARY KEY CHECK(singleton),
         epoch bigint NOT NULL REFERENCES epochs(epoch))",
    ] {
        query(sql).execute(&mut *tx).await.unwrap();
    }
    // Only in the disposable integration database. Show that a former
    // writer really did have this right, then fence it before publishing
    // the first epoch. No login credential is created.
    for sql in [
        format!("CREATE ROLE {legacy} NOLOGIN"),
        format!("GRANT USAGE ON SCHEMA {} TO {legacy}", order.schema),
        format!("GRANT SELECT,UPDATE ON users TO {legacy}"),
    ] {
        query(&sql).execute(&mut *tx).await.unwrap();
    }
    assert!(
        query("SELECT has_table_privilege($1,'users','UPDATE') AS ok")
            .bind(&legacy)
            .fetch_one(&mut *tx)
            .await
            .unwrap()
            .get::<bool, _>("ok")
    );
    query(&format!(
        "REVOKE ALL ON ALL TABLES IN SCHEMA {} FROM {legacy}",
        order.schema
    ))
    .execute(&mut *tx)
    .await
    .unwrap();
    assert_eq!(certificate.transition.to, *domain);
    assert!(certificate.verifies(None, &site.ops, &site.ops, SystemClock.now()));
    assert!(
        record(
            &mut tx,
            domain,
            &site.ops,
            &certificate.transition.id,
            certificate,
            true
        )
        .await
        .unwrap()
    );
    query("INSERT INTO fence VALUES(true,1)")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    for cmd in [
        "UPDATE users SET version=version+1",
        "UPDATE fence SET epoch=1",
        "DELETE FROM receipts",
        "DELETE FROM identifiers",
        "DELETE FROM outbox",
    ] {
        let mut tx = begin(order).await.unwrap();
        query(&format!("SET LOCAL ROLE {legacy}"))
            .execute(&mut *tx)
            .await
            .unwrap();
        let failure = query(cmd).execute(&mut *tx).await.unwrap_err();
        assert_eq!(
            failure
                .as_database_error()
                .and_then(|e| e.code())
                .as_deref(),
            Some("42501")
        );
        tx.rollback().await.unwrap();
    }
    let mut tx = begin(order).await.unwrap();
    query(&format!(
        "REVOKE USAGE ON SCHEMA {} FROM {legacy}",
        order.schema
    ))
    .execute(&mut *tx)
    .await
    .unwrap();
    query(&format!("DROP ROLE {legacy}"))
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    println!("PostgreSQL legacy writer fenced before publishing epoch 1");
}

pub(super) async fn locked(
    order: &Order,
    view: &View,
    p: &Proposal,
) -> Result<Option<Transaction<'static, Postgres>>, Error> {
    let mut tx = begin(order).await?;
    let row = query(&format!(
        "{CURRENT} AND clock_timestamp()>=to_timestamp($1)
        AND clock_timestamp()<to_timestamp($2) FOR SHARE OF fence"
    ))
    .bind(p.issued as f64)
    .bind(p.expires as f64)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else { return Ok(None) };
    let domain = row.try_get::<Json<Domain>, _>("domain")?.0;
    let recorded = row.try_get::<Json<Operators>, _>("recorded")?.0;
    Ok(view.current(&domain, &recorded).then_some(tx))
}

#[derive(Clone, Copy)]
enum Change<'a> {
    Replace(&'a Certificate, &'a Operators),
    Retire(&'a Retirement),
}
impl Change<'_> {
    async fn attempt(self, order: &Order) -> Result<bool, Error> {
        let mut tx = begin(order).await?;
        let row = query(&format!("{CURRENT} FOR UPDATE OF fence"))
            .fetch_optional(&mut *tx)
            .await?;
        let Some(row) = row else { return Ok(false) };
        let current = row.try_get::<Json<Domain>, _>("domain")?.0;
        let ops = row.try_get::<Json<Operators>, _>("recorded")?.0;
        let Some(epoch) = current.epoch.checked_add(1) else {
            return Ok(false);
        };
        query("UPDATE receipts SET cancelled=true WHERE NOT dispatched AND NOT cancelled AND expires<=clock_timestamp()")
            .execute(&mut *tx).await?;
        if query(
            "SELECT 1 FROM receipts WHERE completion IS NULL AND NOT cancelled
            UNION ALL SELECT 1 FROM outbox WHERE NOT confirmed LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await?
        .is_some()
        {
            return Ok(false);
        }
        let now = SystemClock.now();
        let (inserted, expires) = match self {
            Self::Replace(certificate, candidate) => {
                let t = &certificate.transition;
                if !certificate.verifies(Some(&current), &ops, candidate, now) {
                    return Ok(false);
                }
                (
                    record(&mut tx, &t.to, candidate, &t.id, certificate, true).await?,
                    t.expires,
                )
            }
            Self::Retire(proof) => {
                if !proof.verifies(&current, &ops, now) {
                    return Ok(false);
                }
                let retired = Domain {
                    epoch,
                    ..current.clone()
                };
                (
                    record(&mut tx, &retired, &ops, &proof.id, proof, false).await?,
                    proof.expires,
                )
            }
        };
        if !inserted {
            return Ok(false);
        }
        let advanced = query(
            "UPDATE fence SET epoch=epoch+1 WHERE epoch=$1 AND clock_timestamp()<to_timestamp($2)",
        )
        .bind(current.epoch as i64)
        .bind(expires as f64)
        .execute(&mut *tx)
        .await?;
        if advanced.rows_affected() != 1 {
            return Ok(false);
        }
        tx.commit().await?;
        Ok(true)
    }
    async fn install(self, order: &Order) -> bool {
        for _ in 0..6 {
            match self.attempt(order).await {
                Ok(ok) => return ok,
                Err(e) if serialization_failure(&e) => continue,
                Err(e) => panic!("epoch transaction failed: {e}"),
            }
        }
        false
    }
}

pub(super) async fn replace_then_retire(
    order: &Order,
    site: &Site,
    keys: &[KeeperSecret; 5],
    winner: &Request,
    bundle: &[Vote],
    view: &View,
) {
    let old = &site.request.proposal.domain;
    let replacement = KeeperSecret::generate();
    let members = [&replacement, &keys[1], &keys[2], &keys[3], &keys[4]];
    let roster = Roster::new(members.map(KeeperSecret::public)).unwrap();
    let mut rules = serde_json::to_value(&site.ops).unwrap();
    rules["keepers"] = serde_json::json!(members.map(|k| k.public().to_string()));
    let candidate: Operators = serde_json::from_value(rules).unwrap();
    let next = Domain {
        epoch: 2,
        roster: roster.digest(),
        ..old.clone()
    };
    let now = SystemClock.now();
    let make = || {
        let transition = Transition {
            from: Some(old.clone()),
            to: next.clone(),
            id: *random::bytes(),
            issued: now,
            expires: now + 30,
        };
        let ballot = transition.ballot();
        Certificate {
            operators: vec![site.operator.sign(&transition.bytes())],
            old: keys[2..].iter().map(|k| ballot.sign(k, true)).collect(),
            new: members[..3].iter().map(|k| ballot.sign(k, true)).collect(),
            transition,
        }
    };
    let a = make();
    let b = make();
    let mut bad = make();
    bad.old.pop();
    assert!(!Change::Replace(&bad, &candidate).install(order).await);
    let mut bad = make();
    bad.new.pop();
    assert!(!Change::Replace(&bad, &candidate).install(order).await);
    let changed = Change::Replace(&a, &candidate);
    let other = Change::Replace(&b, &candidate);
    let (left, right) = tokio::join!(changed.install(order), other.install(order));
    assert_ne!(left, right);
    assert!(!changed.install(order).await);
    assert!(view.permits(winner, bundle, SystemClock.now()));
    // The old view is still internally consistent, even for a recorded
    // success. Current trusted state wins over that stale local copy.
    assert_eq!(order.commit(view, winner, bundle).await, Outcome::Denied);
    let mut proof = Retirement {
        current: next,
        id: *random::bytes(),
        issued: now,
        expires: now + 30,
        operators: vec![],
        votes: vec![],
    };
    proof.votes = members[2..]
        .iter()
        .map(|k| proof.ballot().sign(k, true))
        .collect();
    assert!(!Change::Retire(&proof).install(order).await);
    proof.operators.push(site.operator.sign(&proof.bytes()));
    assert!(Change::Retire(&proof).install(order).await);
    assert!(!Change::Retire(&proof).install(order).await);
    assert!(!other.install(order).await);
    assert_eq!(order.commit(view, winner, bundle).await, Outcome::Denied);
    let mut tx = begin(order).await.unwrap();
    let history = query("SELECT epoch,enabled FROM epochs ORDER BY epoch")
        .fetch_all(&mut *tx)
        .await
        .unwrap();
    let epochs: Vec<_> = history
        .iter()
        .map(|r| (r.get::<i64, _>("epoch"), r.get::<bool, _>("enabled")))
        .collect();
    assert_eq!(epochs, [(1, true), (2, true), (3, false)]);
    tx.rollback().await.unwrap();
}
