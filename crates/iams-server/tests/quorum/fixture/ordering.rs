//! Disposable PostgreSQL ordering and signer fixture. Never migrate a live
//! IAMS database here. Only the test schema has this receipt table.
mod epoch;
mod outbox;
use super::signer::Signer;
use super::*;
use iams_core::{Store, model::Tenant};
use iams_oidc::authority::records::is_genuine;
use iams_server::errands;
use iams_store_postgres::{PostgresOptions, PostgresStore};
use sqlx_core::{error::Error, query::query, row::Row, types::Json};
use sqlx_postgres::PgPool;
use std::sync::Arc;

struct Order {
    pool: PgPool,
    schema: String,
    signer: Signer,
    key: iams_crypto::SigningKey,
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Reserved,
    Denied,
    Committed,
    Recorded,
}
fn serialization_failure(e: &Error) -> bool {
    e.as_database_error().and_then(|e| e.code()).as_deref() == Some("40001")
}

impl Order {
    async fn commit(&self, view: &View, r: &Request, votes: &[Vote]) -> Outcome {
        for _ in 0..6 {
            match self.attempt(view, r, votes).await {
                Ok(Outcome::Reserved) => continue,
                Ok(outcome) => return outcome,
                Err(e) if serialization_failure(&e) => {
                    continue;
                }
                Err(e) => panic!("unexpected transaction error: {e}"),
            }
        }
        Outcome::Denied
    }
    async fn attempt(&self, view: &View, r: &Request, votes: &[Vote]) -> Result<Outcome, Error> {
        let p = &r.proposal;
        if !view.permits(r, votes, SystemClock.now()) {
            return Ok(Outcome::Denied);
        }
        let Some(mut tx) = epoch::locked(self, view, p).await? else {
            return Ok(Outcome::Denied);
        };
        let id = p.id.as_slice();
        let digest = p.ballot().digest;
        let stored = query(
            "SELECT digest,completion,cancelled,dispatched FROM receipts WHERE id=$1 FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(row) = &stored {
            if row.try_get::<bool, _>("cancelled")?
                || row.try_get::<Vec<u8>, _>("digest")? != digest
            {
                return Ok(Outcome::Denied);
            }
            if let Some(completion) = row.try_get::<Option<Json<Receipt>>, _>("completion")? {
                return Ok(
                    if completion.0.card.is_some() && completion.0.authentic(&p.domain, p) {
                        Outcome::Recorded
                    } else {
                        Outcome::Denied
                    },
                );
            }
        }
        let target = p.grant.target.0;
        let row = query("SELECT data,version FROM users WHERE id=$1 AND tenant_id=$2 FOR UPDATE")
            .bind(target)
            .bind(p.grant.tenant.0)
            .fetch_one(&mut *tx)
            .await?;
        let mut user = row.try_get::<Json<User>, _>("data")?.0;
        let revision = row.try_get::<i64, _>("version")?;
        user.version = revision as u64;
        let role = query("SELECT data FROM roles WHERE id=$1 AND tenant_id=$2 FOR SHARE")
            .bind(p.grant.role.0)
            .bind(p.grant.tenant.0)
            .fetch_one(&mut *tx)
            .await?
            .try_get::<Json<Role>, _>("data")?
            .0;
        let Some(mut next) = view.apply(r, votes, SystemClock.now(), &user, &role) else {
            return Ok(Outcome::Denied);
        };
        if stored.is_none() {
            if !epoch::consume(&mut tx, id).await? {
                return Ok(Outcome::Denied);
            }
            // An expired, never dispatched reservation can be abandoned
            // without reusing the ID or deleting its audit evidence.
            query(
                "UPDATE receipts SET cancelled=true WHERE target=$1 AND revision=$2
                AND NOT dispatched AND NOT cancelled AND expires <= clock_timestamp()",
            )
            .bind(target)
            .bind(revision)
            .execute(&mut *tx)
            .await?;
            let reserved = query(
                "INSERT INTO receipts(id,digest,target,revision,votes,expires)
                 VALUES($1,$2,$3,$4,$5,to_timestamp($6)) ON CONFLICT DO NOTHING",
            )
            .bind(id)
            .bind(digest.as_slice())
            .bind(target)
            .bind(revision)
            .bind(Json(votes))
            .bind(p.expires as f64)
            .execute(&mut *tx)
            .await?;
            if reserved.rows_affected() != 1 {
                return Ok(Outcome::Denied);
            }
            tx.commit().await?;
            return Ok(Outcome::Reserved);
        }
        // Once a release may have been attempted, do not recycle its
        // reservation automatically. An uncertain result requires recovery.
        if let Some(row) = stored
            && !row.try_get::<bool, _>("dispatched")?
        {
            query("UPDATE receipts SET dispatched=true WHERE id=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            return Ok(Outcome::Reserved);
        }
        // The trusted orderer sends only a committed, still-current work
        // item. The separate signer independently derives the same record.
        let Some((card, reservation)) = self.signer.issue(r, votes, |nonce| {
            Receipt::reserve(&self.key, p, SystemClock.now(), nonce)
        }) else {
            return Ok(Outcome::Denied);
        };
        next.card = card;
        if !is_genuine(&self.signer.public, &next) {
            return Ok(Outcome::Denied);
        }
        let result = query(
            "UPDATE users SET data=$1, version=version+1
             WHERE id=$2 AND version=$3 AND clock_timestamp()<to_timestamp($4)",
        )
        .bind(Json(&next))
        .bind(target)
        .bind(revision)
        .bind(p.expires as f64)
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() != 1 {
            return Ok(Outcome::Denied);
        }
        let Some(completion) = Receipt::complete(&self.key, p, SystemClock.now(), &next.card)
        else {
            return Ok(Outcome::Denied);
        };
        query("UPDATE receipts SET reservation=$2,completion=$3 WHERE id=$1")
            .bind(id)
            .bind(Json(reservation))
            .bind(Json(completion))
            .execute(&mut *tx)
            .await?;
        outbox::enqueue(&mut tx, p).await?;
        tx.commit().await?;
        Ok(Outcome::Committed)
    }
}

// A restricted test endpoint. Votes arrive out of band. Only the typed
// update_user frame goes through the production scanner and errand server.
struct Endpoint {
    order: Arc<Order>,
    view: View,
    request: Request,
    votes: Vec<Vote>,
    expected: User,
    outcome: std::sync::Mutex<Option<Outcome>>,
}

#[async_trait::async_trait]
impl errands::Errands for Endpoint {
    async fn run(&self, name: &str, json: &[u8]) -> Option<errands::Bytes> {
        let outcome = if name == "update_user"
            && errands::arguments::<(User,)>(json).is_some_and(|(user,)| user == self.expected)
        {
            self.order
                .commit(&self.view, &self.request, &self.votes)
                .await
        } else {
            Outcome::Denied
        };
        let answer: Result<(), iams_core::StoreError> = match outcome {
            Outcome::Denied => Err(iams_core::StoreError::Invalid("not approved".into())),
            _ => Ok(()),
        };
        *self.outcome.lock().unwrap() = Some(outcome);
        errands::result(&answer)
    }
}

/// The same mutually pinned TLS transport and back relay used after
/// session admission. Session startup is covered by the isolation test.
async fn through_back(client: errands::Client) -> errands::Client {
    use iams_server::link::{self, LinkKey};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::{TlsAcceptor, TlsConnector};
    let front = LinkKey::generate();
    let back = LinkKey::generate();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let from = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (to, _) = listener.accept().await.unwrap();
    let connector = TlsConnector::from(Arc::new(link::connects(&front, back.public()).unwrap()));
    let acceptor = TlsAcceptor::from(Arc::new(link::accepts(&back, front.public()).unwrap()));
    let (mut uplink, downlink) = tokio::try_join!(
        connector.connect(link::name().unwrap(), from),
        acceptor.accept(to)
    )
    .unwrap();
    let (ours, mut theirs) = tokio::net::UnixStream::pair().unwrap();
    tokio::spawn(async move {
        let _ = tokio::io::copy_bidirectional(&mut theirs, &mut uplink).await;
    });
    tokio::spawn(async move {
        let _ = link::back::forward_porter(downlink, &client, || async {
            panic!("malformed test traffic")
        })
        .await;
    });
    errands::Client::new(ours, |_| {})
}

async fn screened(
    split: bool,
    order: &Arc<Order>,
    view: &View,
    r: &Request,
    votes: &[Vote],
    before: &User,
) -> Outcome {
    let (front, input) = UnixStream::pair().unwrap();
    let (output, back) = UnixStream::pair().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_iams"))
        .arg("scanner")
        .env_clear()
        .stdin(OwnedFd::from(input))
        .stdout(OwnedFd::from(output))
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let socket = |line: UnixStream| {
        line.set_nonblocking(true).unwrap();
        tokio::net::UnixStream::from_std(line).unwrap()
    };
    let client = errands::Client::with_screening(socket(front), true, |_| {});
    let client = if split {
        through_back(client).await
    } else {
        client
    };
    let mut intended = before.clone();
    intended.give_role(r.proposal.grant.role, None);
    let endpoint = Arc::new(Endpoint {
        order: order.clone(),
        view: view.clone(),
        request: r.clone(),
        votes: votes.to_vec(),
        expected: intended.clone(),
        outcome: Default::default(),
    });
    let task = tokio::spawn(errands::serve(socket(back), endpoint.clone()));
    let mut changed = intended.clone();
    changed.email = Some("not-approved@example.invalid".into());
    assert!(client.update_user(changed).await.is_err());
    let answer = client.update_user(intended).await;
    let outcome = endpoint.outcome.lock().unwrap().take().unwrap();
    assert_eq!(answer.is_err(), outcome == Outcome::Denied);
    drop(client);
    task.await.unwrap().unwrap();
    assert!(child.wait().unwrap().success());
    outcome
}

pub(super) async fn exercise(
    url: &str,
    site: &Site,
    votes: &[Vote],
    keys: &[KeeperSecret; 5],
    signer: Signer,
    snapshot: Snapshot,
    key: iams_crypto::SigningKey,
) {
    let schema = format!("q_{}", UserId::generate().to_string().replace('-', ""));
    let opts = PostgresOptions {
        schema: Some(schema.clone()),
        ..Default::default()
    };
    let store = PostgresStore::connect(url, opts).await.unwrap();
    let pool = PgPool::connect(url).await.unwrap();
    let r = &site.request;
    let p = &r.proposal;
    assert!(
        site.certificate
            .verifies(None, &site.ops, &site.ops, SystemClock.now())
    );
    assert_eq!(site.certificate.transition.to, p.domain);
    let view = &site
        .snapshot
        .verify(&p.domain, &site.ops, SystemClock.now())
        .unwrap();
    let tenant = Tenant {
        id: p.grant.tenant,
        name: "fixture".into(),
        slug: "test".into(),
        created_at: p.issued,
    };
    store.create_tenant(tenant).await.unwrap();
    store.create_user(site.user.clone()).await.unwrap();
    store.create_role(site.role.clone()).await.unwrap();
    query(&format!(
        "CREATE TABLE {schema}.receipts(
        id bytea PRIMARY KEY,digest bytea NOT NULL,target uuid NOT NULL,revision bigint NOT NULL,
        votes jsonb NOT NULL,reservation jsonb,completion jsonb,expires timestamptz NOT NULL,
        dispatched boolean NOT NULL DEFAULT false,cancelled boolean NOT NULL DEFAULT false,
        CHECK(NOT cancelled OR NOT dispatched))"
    ))
    .execute(&pool)
    .await
    .unwrap();
    query(&format!(
        "CREATE UNIQUE INDEX one_revision ON {schema}.receipts(target,revision)
        WHERE NOT cancelled"
    ))
    .execute(&pool)
    .await
    .unwrap();
    let order = Arc::new(Order {
        pool,
        schema: schema.clone(),
        signer,
        key,
    });
    outbox::create(&order).await;
    epoch::bootstrap(&order, site).await;
    let count = || async {
        query(&format!("SELECT count(*) AS n FROM {schema}.receipts"))
            .fetch_one(&order.pool)
            .await
            .unwrap()
            .get::<i64, _>("n")
    };
    for split in [false, true] {
        assert_eq!(
            screened(split, &order, view, r, &votes[..2], &site.user).await,
            Outcome::Denied
        );
    }
    assert_eq!(count().await, 0);
    assert_eq!(outbox::counts(&order).await, (0, 0, 0));
    assert_eq!(store.user(site.user.id).await.unwrap().unwrap(), site.user);
    // Simulate a double-voting intersection. Both bundles are valid.
    let mut rival = r.clone();
    let alternative = snapshot
        .verify(&p.domain, &site.ops, SystemClock.now())
        .unwrap();
    let access = snapshot.access;
    let second = access.role.clone();
    store.create_role(second.clone()).await.unwrap();
    rival.proposal.grant = snapshot.grant;
    rival.proposal.id = *random::bytes();
    rival.intent = intent(&site.app, &access, &rival.proposal);
    rival.approvals = vec![site.operator.sign(&rival.proposal.bytes())];
    let other: Vec<_> = keys[..3]
        .iter()
        .map(|k| rival.proposal.ballot().sign(k, true))
        .collect();
    assert!(alternative.permits(&rival, &other, SystemClock.now()));
    let (a, b) = tokio::join!(
        screened(false, &order, view, r, &votes[2..], &site.user),
        screened(true, &order, &alternative, &rival, &other, &site.user)
    );
    let retry = match (a, b) {
        (Outcome::Committed, Outcome::Denied) => {
            screened(true, &order, view, r, &votes[2..], &site.user).await
        }
        (Outcome::Denied, Outcome::Committed) => {
            screened(false, &order, &alternative, &rival, &other, &site.user).await
        }
        pair => panic!("unexpected ordering {pair:?}"),
    };
    assert_eq!(retry, Outcome::Recorded);
    assert_eq!(count().await, 1);
    let current = store.user(site.user.id).await.unwrap().unwrap();
    assert_eq!(current.version, site.user.version + 1);
    assert_ne!(
        current.has_role(site.role.id, SystemClock.now()),
        current.has_role(second.id, SystemClock.now())
    );
    assert_eq!(current.roles.len(), 1);
    let receipt = query(&format!(
        "SELECT reservation,completion FROM {schema}.receipts"
    ))
    .fetch_one(&order.pool)
    .await
    .unwrap();
    let selected = receipt.get::<Json<Receipt>, _>("reservation").0;
    let confirmed = receipt.get::<Json<Receipt>, _>("completion").0;
    let (winner, bundle, loser, rival_bundle) = if current.has_role(site.role.id, SystemClock.now())
    {
        (r, &votes[2..], &rival, &other[..])
    } else {
        (&rival, &other[..], r, &votes[2..])
    };
    assert!(confirmed.completed(&p.domain, &winner.proposal, &current.card));
    assert!(selected.authentic(&p.domain, &winner.proposal));
    // Neither a genuine previous reservation nor a completion is a fresh
    // answer to the signer's challenge.
    for receipt in [selected, confirmed] {
        assert!(
            order
                .signer
                .issue(winner, bundle, |_| Some(receipt))
                .is_none()
        );
    }
    let sign_again = |request: &Request, votes: &[Vote]| {
        order.signer.issue(request, votes, |nonce| {
            Receipt::reserve(&order.key, &request.proposal, SystemClock.now(), nonce)
        })
    };
    assert_eq!(sign_again(winner, bundle).unwrap().0, current.card);
    assert!(sign_again(loser, rival_bundle).is_none());
    assert!(is_genuine(&order.signer.public, &current));
    let winning_view = if winner.proposal == *p {
        view
    } else {
        &alternative
    };
    outbox::exercise(&order, winning_view, winner, &site.user).await;
    epoch::replace_then_retire(&order, site, keys, winner, bundle, winning_view).await;
    assert_eq!(store.user(site.user.id).await.unwrap().unwrap(), current);
    println!("PostgreSQL joint replacement, stale retry refusal and terminal retirement passed");
    query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(&order.pool)
        .await
        .unwrap();
    println!(
        "PostgreSQL role grant, independent signature check, conflicting bundles and retry passed"
    );
}
