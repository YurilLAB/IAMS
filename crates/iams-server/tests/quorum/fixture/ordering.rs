//! Disposable PostgreSQL ordering and signer fixture. Never migrate a live
//! IAMS database here. Only the test schema has this receipt table.
mod access;
mod epoch;
pub(super) mod live;
mod outbox;
pub(super) mod rights;
mod worker;
use super::signer::Signer;
use super::*;
use iams_core::{Store, model::Tenant};
use iams_oidc::authority::records::is_genuine;
use iams_server::operators::quorum::holds::{Holds, Session};
use iams_server::{
    errands,
    operators::quorum::{Notice, order as approval},
    porter::grant::{Executor, GrantPorter},
};
use iams_store_postgres::{PostgresOptions, PostgresStore};
use sqlx_core::{error::Error, query::query, row::Row, types::Json};
use sqlx_postgres::PgPool;
use std::sync::Arc;

struct Order {
    cluster: [u8; 16],
    pool: PgPool,
    schema: String,
    signer: Signer,
    holds: Holds,
    key: iams_crypto::SigningKey,
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Denied,
    Committed,
    Recorded,
}
impl approval::RecordSigner for Signer {
    fn public(&self) -> &iams_crypto::VerifyingKey {
        &self.public
    }
    fn issue(
        &self,
        r: &Request,
        votes: &[Vote],
        reserve: approval::Challenge<'_>,
    ) -> Option<(iams_core::model::Card, Receipt)> {
        Signer::issue(self, r, votes, reserve)
    }
}

impl Order {
    fn service(&self) -> approval::Orderer<'_> {
        self.at(&self.holds)
    }
    fn at<'a>(&'a self, holds: &'a Holds) -> approval::Orderer<'a> {
        approval::Orderer::new(
            &self.pool,
            &self.schema,
            self.cluster,
            &self.key,
            &self.signer,
            holds,
        )
    }
    async fn commit(&self, view: &View, r: &Request, votes: &[Vote]) -> Outcome {
        use approval::ResultOfGrant::*;
        match self.service().commit(view, r, votes).await.unwrap() {
            Denied => Outcome::Denied,
            Committed(receipt) => {
                assert!(receipt.authentic(&r.proposal.domain, &r.proposal));
                Outcome::Committed
            }
            Recorded(receipt) => {
                assert!(receipt.authentic(&r.proposal.domain, &r.proposal));
                Outcome::Recorded
            }
        }
    }
}

// Only the in-process ordering adapter belongs to the fixture.
struct Endpoint {
    order: Arc<Order>,
    outcome: std::sync::Mutex<Option<Outcome>>,
    alarms: std::sync::Mutex<Vec<&'static str>>,
}
#[async_trait::async_trait]
impl Executor for Endpoint {
    async fn commit(
        &self,
        view: &View,
        r: &Request,
        votes: &[Vote],
    ) -> Result<approval::ResultOfGrant, approval::Unavailable> {
        use approval::ResultOfGrant::*;
        let result = self.order.service().commit(view, r, votes).await?;
        *self.outcome.lock().unwrap() = Some(match &result {
            Denied => Outcome::Denied,
            Committed(_) => Outcome::Committed,
            Recorded(_) => Outcome::Recorded,
        });
        Ok(result)
    }
    fn alarm(&self, reason: &'static str) {
        self.alarms.lock().unwrap().push(reason);
    }
}

/// The same mutually pinned TLS transport and back relay used after
/// session admission. Session startup is covered by the isolation test.
pub(super) async fn through_back(client: errands::Client) -> errands::Client {
    errands::Client::with_screening(
        through_back_socket(client).await,
        Some(errands::ONE_BY_ONE),
        |_| {},
    )
}

pub(super) async fn through_back_socket(client: errands::Client) -> tokio::net::UnixStream {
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
    let acceptor = TlsAcceptor::from(Arc::new(link::accepts(&back, &[front.public()]).unwrap()));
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
        let whose = link::back::Share {
            front: 0,
            at_once: 4,
        };
        let _ = link::back::forward_porter(downlink, &client, whose, || async {
            panic!("malformed test traffic")
        })
        .await;
    });
    ours
}

pub(super) type SessionTask = (tokio::task::JoinHandle<io::Result<()>>, Child);
pub(super) async fn channel(
    split: bool,
    porter: Arc<impl errands::Errands>,
) -> (errands::Client, SessionTask) {
    let (front, input) = UnixStream::pair().unwrap();
    let (output, back) = UnixStream::pair().unwrap();
    let child = Command::new(crate::IAMS)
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
    let client = errands::Client::with_screening(socket(front), Some(errands::ONE_BY_ONE), |_| {});
    let client = if split {
        through_back(client).await
    } else {
        client
    };
    let task = tokio::spawn(errands::serve(socket(back), porter));
    (client, (task, child))
}

async fn screened(
    split: bool,
    order: &Arc<Order>,
    view: &View,
    r: &Request,
    votes: &[Vote],
    site: &Site,
) -> Outcome {
    let mut intended = site.user.clone();
    intended.give_role(r.proposal.grant.role, None);
    let endpoint = Arc::new(Endpoint {
        order: order.clone(),
        outcome: Default::default(),
        alarms: Default::default(),
    });
    let porter = Arc::new(GrantPorter::new(
        endpoint.clone(),
        view.clone(),
        r.clone(),
        votes.to_vec(),
    ));
    let (client, (task, mut child)) = channel(split, porter).await;
    let mut changed = intended.clone();
    changed.email = Some("not-approved@example.invalid".into());
    assert!(client.update_user(changed).await.is_err());
    assert_eq!(*endpoint.alarms.lock().unwrap(), ["different grant"]);
    assert!(endpoint.outcome.lock().unwrap().is_none());
    let answer = admission::submit(site, view, r, client.clone()).await;
    let outcome = endpoint
        .outcome
        .lock()
        .unwrap()
        .take()
        .unwrap_or(Outcome::Denied);
    assert_eq!(
        answer,
        if outcome == Outcome::Denied {
            axum::http::StatusCode::FORBIDDEN
        } else {
            axum::http::StatusCode::NO_CONTENT
        }
    );
    drop(client);
    task.await.unwrap().unwrap();
    assert!(child.wait().unwrap().success());
    outcome
}

async fn initialize(
    url: &str,
    site: &Site,
    signer: Signer,
    key: iams_crypto::SigningKey,
    started: &[Ready; 5],
) -> (Arc<Order>, PostgresStore, Role) {
    let schema = format!("q_{}", UserId::generate().to_string().replace('-', ""));
    let opts = PostgresOptions {
        schema: Some(schema.clone()),
        ..Default::default()
    };
    let store = PostgresStore::connect(url, opts).await.unwrap();
    let pool = PgPool::connect(url).await.unwrap();
    let p = &site.request.proposal;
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
        cluster: p.domain.cluster,
        pool,
        schema: schema.clone(),
        signer,
        holds: Holds::open(tempfile::tempfile().unwrap(), [0; 32]).unwrap(),
        key,
    });
    let delegator = access::install(&order, site, &store).await;
    outbox::create(&order).await;
    epoch::bootstrap(&order, site, started).await;
    (order, store, delegator)
}

pub(super) async fn exercise(
    url: &str,
    site: &Site,
    decisions: &Decisions,
    keys: &[KeeperSecret; 5],
    signer: Signer,
    snapshot: Snapshot,
    key: iams_crypto::SigningKey,
) {
    let votes = &decisions.grants;
    refuse_an_unauthenticated_result(site, votes).await;
    let (order, store, delegator) = initialize(url, site, signer, key, &decisions.started).await;
    let schema = &order.schema;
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
    let count = || async {
        query(&format!("SELECT count(*) AS n FROM {schema}.receipts"))
            .fetch_one(&order.pool)
            .await
            .unwrap()
            .get::<i64, _>("n")
    };
    access::exercise(&order, site, &delegator, votes).await;
    let file = tempfile::NamedTempFile::new().unwrap();
    let hold = Holds::open(file.reopen().unwrap(), [0; 32]).unwrap();
    let session = Session::of(view);
    let head = hold.deny(session).unwrap();
    drop(hold);
    let hold = Holds::open(file.reopen().unwrap(), head).unwrap();
    assert!(hold.pending() == [session]);
    assert_eq!(
        order.at(&hold).commit(view, r, votes).await.unwrap(),
        approval::ResultOfGrant::Denied
    );
    assert!(!order.holds.refuses(session));
    for split in [false, true] {
        assert_eq!(
            screened(split, &order, view, r, &votes[..2], site).await,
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
    let access = snapshot.access.clone();
    let second = access.role.clone();
    store.create_role(second.clone()).await.unwrap();
    rival.proposal.grant = snapshot.grant.clone();
    rival.proposal.id = *random::bytes();
    rival.intent = intent(&site.app, &access, &rival.proposal);
    rival.approvals = vec![site.operator.sign(&rival.proposal.bytes())];
    let other: Vec<_> = keys[..3]
        .iter()
        .map(|k| rival.proposal.ballot().sign(k, true))
        .collect();
    assert!(alternative.permits(&rival, &other, SystemClock.now()));
    let (a, b) = tokio::join!(
        screened(false, &order, view, r, &votes[2..], site),
        screened(true, &order, &alternative, &rival, &other, site)
    );
    let retry = match (a, b) {
        (Outcome::Committed, Outcome::Denied) => {
            screened(true, &order, view, r, &votes[2..], site).await
        }
        (Outcome::Denied, Outcome::Committed) => {
            screened(false, &order, &alternative, &rival, &other, site).await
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
    // A fresh signing process must verify a new challenge and produce
    // the same card when the register authorizes an exact retry.
    order.signer.stop();
    order.signer.provision(site, &snapshot, &order.key);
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
    // A fresh reader with its own pool and no local hold must still stop
    // returning even a recorded result when the shared revocation commits.
    let pool = PgPool::connect(url).await.unwrap();
    let reader = approval::Orderer::new(
        &pool,
        schema,
        p.domain.cluster,
        &order.key,
        &order.signer,
        &order.holds,
    );
    assert!(matches!(
        reader.commit(winning_view, winner, bundle).await.unwrap(),
        approval::ResultOfGrant::Recorded(_)
    ));
    access::reconcile(&order, site, decisions, &hold).await;
    assert!(!order.holds.refuses(session));
    assert_eq!(
        reader.commit(winning_view, winner, bundle).await.unwrap(),
        approval::ResultOfGrant::Denied
    );
    pool.close().await;
    epoch::replace_then_retire(&order, site, keys, winner, bundle, winning_view).await;
    assert!(
        order
            .service()
            .revoke(&site.view, &decisions.end, &decisions.revoked)
            .await
            .unwrap()
            .is_none()
    );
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

async fn refuse_an_unauthenticated_result(site: &Site, votes: &[Vote]) {
    use errands::Errands;
    struct Untrusted(std::sync::Mutex<Vec<&'static str>>);
    #[async_trait::async_trait]
    impl Executor for Untrusted {
        async fn commit(
            &self,
            _: &View,
            r: &Request,
            _: &[Vote],
        ) -> Result<approval::ResultOfGrant, approval::Unavailable> {
            Ok(approval::ResultOfGrant::Committed(Receipt {
                digest: r.proposal.ballot().digest,
                at: SystemClock.now(),
                challenge: [0; 32],
                card: Some([1; 32]),
                outcome: Some([1; 32]),
                signature: vec![0; 64],
            }))
        }
        fn alarm(&self, reason: &'static str) {
            self.0.lock().unwrap().push(reason)
        }
    }
    let bad = Arc::new(Untrusted(Default::default()));
    let porter = GrantPorter::new(
        bad.clone(),
        site.view.clone(),
        site.request.clone(),
        votes.to_vec(),
    );
    assert!(porter.run("ping", b"null").await.is_none());
    let mut update = site.user.clone();
    update.give_role(site.role.id, None);
    let json = serde_json::to_vec(&(update,)).unwrap();
    let answer = porter.run("update_user", &json).await.unwrap();
    let outcome = serde_json::from_slice::<Result<(), iams_core::StoreError>>(&answer).unwrap();
    assert!(outcome.is_err());
    assert_eq!(
        *bad.0.lock().unwrap(),
        ["unexpected grant errand", "invalid grant receipt"]
    );
}
