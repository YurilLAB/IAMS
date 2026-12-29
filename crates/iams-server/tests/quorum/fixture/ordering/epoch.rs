//! Disposable, trusted epoch register. A row lock orders changes against
//! reservations and final releases. Never hold it while collecting signatures.
use super::*;
use iams_server::operators::quorum::membership::Retirement;
use sqlx_core::transaction::Transaction;
use sqlx_postgres::Postgres;

use approval::Change;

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
         domain jsonb NOT NULL, recorded jsonb NOT NULL, proof jsonb NOT NULL, enabled boolean NOT NULL,installed bigint NOT NULL DEFAULT floor(extract(epoch from clock_timestamp()))::bigint)",
        "CREATE TABLE fence(singleton boolean PRIMARY KEY CHECK(singleton),
         epoch bigint NOT NULL REFERENCES epochs(epoch),leased_until bigint NOT NULL DEFAULT 0)",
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
    query("INSERT INTO fence VALUES(true,1,$1)")
        .bind(site.lease.fence_until().unwrap() as i64)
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

// Real process and database clocks. Never modify the register to speed up
// the test. The expiry margin is part of what is exercised here.
async fn after_lease(until: u64) {
    let left = until.saturating_sub(SystemClock.now());
    assert!(left <= 18);
    if left > 0 {
        tokio::time::sleep(Duration::from_secs(left)).await;
    }
}

// No config, key, database or live host is consulted by the public
// proof checker. The command must not infer enforcement or liveness.
fn check_status(lease: &Lease, root: [u8; 32], domain: &Domain, challenge: [u8; 32]) {
    let bytes = serde_json::to_vec(lease).unwrap();
    let pin = Lease::domain_pin(domain).unwrap();
    let run = |challenge: [u8; 32]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_iams"))
            .env_clear()
            .args([
                "quorum-status",
                "--root",
                &b64::encode(root),
                "--domain",
                &b64::encode(pin),
                "--challenge",
                &b64::encode(challenge),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        cmd.stdin.take().unwrap().write_all(&bytes).unwrap();
        cmd.wait_with_output().unwrap()
    };
    let ok = run(challenge);
    assert!(ok.status.success());
    assert_eq!(ok.stdout, format!(
        "membership_verified=true confirmed_epoch={} enrolled=5 lease_until={} quorum_enforced=false activation_available=false active_epoch=none eligible_voters=0\n",
        domain.epoch, lease.until
    ).as_bytes());
    let bad = run([0; 32]);
    assert!(!bad.status.success() && bad.stdout.is_empty());
    assert_eq!(bad.stderr, b"error: membership proof rejected\n");
    let inspect = |input: &[u8], pin| Lease::inspect(input, root, pin, challenge, &SystemClock);
    assert!(inspect(&bytes, [1; 32]).is_none());
    assert!(inspect(&vec![0; 65536], pin).is_none());
    let mut trailing = bytes.clone();
    trailing.extend_from_slice(b" {}");
    assert!(inspect(&trailing, pin).is_none());
    let history = &lease.history[0];
    assert!(
        inspect(
            &bytes,
            Lease::domain_pin(&history.certificate.transition.to).unwrap()
        )
        .is_none()
    );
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
    let service = order.service();
    let a = make();
    let b = make();
    let root = site.lease.history[0].pin().unwrap();
    let challenge = *random::bytes();
    assert!(
        service
            .renew([0; 32], old, challenge, 4)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        service
            .renew(root, &next, challenge, 4)
            .await
            .unwrap()
            .is_none()
    );
    let last = service
        .renew(root, old, challenge, 3)
        .await
        .unwrap()
        .unwrap();
    assert!(last.active(root, old, &site.ops, challenge, SystemClock.now()));
    assert!(!last.active(root, old, &site.ops, [0; 32], SystemClock.now()));
    assert!(!last.active(root, old, &site.ops, challenge, last.until));
    // Even complete old and new bundles must wait for the outstanding lease
    // and the clock margin. No locks are held while waiting.
    assert!(
        !Change::Replace(&a, &candidate)
            .install(&service)
            .await
            .unwrap()
    );
    after_lease(
        last.fence_until()
            .unwrap()
            .max(site.lease.fence_until().unwrap()),
    )
    .await;
    let mut bad = make();
    bad.old.pop();
    assert!(
        !Change::Replace(&bad, &candidate)
            .install(&service)
            .await
            .unwrap()
    );
    let mut bad = make();
    bad.new.pop();
    assert!(
        !Change::Replace(&bad, &candidate)
            .install(&service)
            .await
            .unwrap()
    );
    let changed = Change::Replace(&a, &candidate);
    let other = Change::Replace(&b, &candidate);
    let (left, right) = tokio::join!(changed.install(&service), other.install(&service));
    assert_ne!(left.unwrap(), right.unwrap());
    assert!(!changed.install(&service).await.unwrap());
    assert!(view.permits(winner, bundle, SystemClock.now()));
    assert!(
        order
            .signer
            .issue(winner, bundle, |nonce| Receipt::reserve(
                &order.key,
                &winner.proposal,
                SystemClock.now(),
                nonce
            ))
            .is_none()
    );
    // The old view is still internally consistent, even for a recorded
    // success. Current trusted state wins over that stale local copy.
    assert_eq!(order.commit(view, winner, bundle).await, Outcome::Denied);
    let challenge = *random::bytes();
    assert!(
        service
            .renew(root, old, challenge, 3)
            .await
            .unwrap()
            .is_none()
    );
    let lease = service
        .renew(root, &next, challenge, 4)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(lease.history.len(), 2);
    check_status(&lease, root, &next, challenge);
    assert!(lease.active(root, &next, &candidate, challenge, SystemClock.now()));
    let mut altered = lease.clone();
    altered.history[1].certificate.old.pop();
    assert!(!altered.active(root, &next, &candidate, challenge, SystemClock.now()));
    // The replacement must demonstrate key possession under its own pin,
    // and refuse every earlier proposal. No change is authorized by startup.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("replacement");
    iams_server::keystore::write_private(&path, b"").unwrap();
    let at = SystemClock.now();
    let facts = Snapshot::attest(&order.key, &next, &site.user, site.access.clone(), at).unwrap();
    let next_view = facts.verify(&next, &candidate, at).unwrap();
    let mut future = site.request.clone();
    let p = &mut future.proposal;
    p.id = *random::bytes();
    p.domain = next.clone();
    p.issued = at;
    p.expires = at + 30;
    future.intent = intent(&site.app, &site.access, p);
    future.approvals = vec![site.operator.sign(&p.bytes())];
    let provision = Provision {
        domain: next.clone(),
        recorded: candidate.clone(),
        root,
        challenge,
        lease: lease.clone(),
        facts: Facts::Grant(Box::new(facts)),
        checkpoint: None,
    };
    let mut node = Peer::provisioned(&replacement, &path, &provision);
    assert!(node.vote(winner).is_none());
    let mut proof = Retirement {
        current: next.clone(),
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
    assert!(!Change::Retire(&proof).install(&service).await.unwrap());
    proof.operators.push(site.operator.sign(&proof.bytes()));
    assert!(!Change::Retire(&proof).install(&service).await.unwrap());
    after_lease(lease.fence_until().unwrap()).await;
    let votes: Vec<_> = members[..3]
        .iter()
        .map(|k| future.proposal.ballot().sign(k, true))
        .collect();
    assert!(next_view.permits(&future, &votes, SystemClock.now()));
    assert!(node.vote(&future).is_none());
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
    proof.operators.clear();
    assert!(!Change::Retire(&proof).install(&service).await.unwrap());
    proof.operators.push(site.operator.sign(&proof.bytes()));
    assert!(Change::Retire(&proof).install(&service).await.unwrap());
    assert!(
        service
            .renew(root, &next, *random::bytes(), 2)
            .await
            .unwrap()
            .is_none()
    );
    println!(
        "PostgreSQL expiring voter leases, challenged replacement and retired register passed"
    );
    assert!(!Change::Retire(&proof).install(&service).await.unwrap());
    assert!(!other.install(&service).await.unwrap());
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
