//! Disposable issuer realm. A confined process owns the online decision
//! service. It uses a restricted PostgreSQL login. No
//! unconstrained JWT signing key exists in the HTTP or voting processes.
use super::signer::Signer;
use super::*;
use crate::common::{ISSUER, REDIRECT, T};
use iams_crypto::{KeyRing, SigningKey};
use iams_oidc::authority::release::{Attestation, Authorized, Bodies, Ordered, Service};
use iams_server::operators::quorum::{
    collect::{Counts, Stop},
    holds::family,
    issuer::{Issuance, Policy, gate::Gate},
    order::tokens::TokenSigner,
};
use sqlx_core::{query::query, row::Row, types::Json};
use sqlx_postgres::PgPool;
use std::sync::{Arc, Mutex, mpsc::sync_channel};
use tokio::sync::mpsc;
mod ending;
pub(super) mod flows;
mod readiness;
mod recovery;
mod rights;
mod screened;
mod supervised;
mod worker;

#[derive(Debug, Copy, Clone)]
enum Schedule {
    Reach(usize),
    Direct(usize),
    RevokeWhileVoting,
    /// Somebody else tries a password for the same account.
    GuessWhileVoting,
    /// Somebody else has the account locked for longer than anybody waits.
    Busy,
    EndFamily,
    HoldBeforeSign,
    HoldBeforeWrite,
    Bench(measure::Case),
}
struct Job {
    factors: Attestation,
    bodies: Option<Bodies>,
    schedule: Schedule,
    reply: std::sync::mpsc::SyncSender<Option<Authorized>>,
}
#[derive(Debug)]
struct Bridge {
    schedule: Arc<Mutex<Schedule>>,
    tx: mpsc::Sender<Job>,
    online: Live,
}
#[derive(Debug)]
struct Live {
    gate: Gate,
    faults: partitions::Faults,
}
impl Service for Bridge {
    fn authorize(&self, e: &Attestation, b: Option<&Bodies>) -> Option<Authorized> {
        let schedule = *self.schedule.lock().unwrap();
        let live = &self.online;
        match schedule {
            Schedule::Direct(n) => live.faults.reachable(n),
            Schedule::Bench(case) => {
                if case == measure::Case::Recovered {
                    live.faults.reachable(2);
                    assert!(live.gate.authorize(e, b).is_none());
                }
                case.setup(&live.faults);
            }
            Schedule::Reach(_)
            | Schedule::RevokeWhileVoting
            | Schedule::GuessWhileVoting
            | Schedule::Busy
            | Schedule::HoldBeforeSign
            | Schedule::EndFamily
            | Schedule::HoldBeforeWrite => {
                return self.probe(e, b, schedule);
            }
        }
        live.gate.authorize(e, b)
    }
}
impl Bridge {
    // Only the negative probes need to intervene between voting, signing
    // and retry. Direct and timed cases use the verifier's Gate intact.
    fn probe(&self, e: &Attestation, b: Option<&Bodies>, schedule: Schedule) -> Option<Authorized> {
        let (reply, rx) = sync_channel(1);
        self.tx
            .try_send(Job {
                factors: e.clone(),
                bodies: b.cloned(),
                schedule,
                reply,
            })
            .ok()?;
        rx.recv_timeout(Duration::from_secs(10)).unwrap()
    }
}

struct Installation {
    dir: tempfile::TempDir,
    peers: [Peer; 5],
    keys: [KeeperSecret; 5],
    order: SigningKey,
    operator: OperatorSecret,
    signer: Signer,
    view: Issuance,
    provision: Provision,
}
/// Select the original trust anchors before the factor verifier
/// generates its ephemeral run key. Approve the completed policy afterwards.
struct Founders {
    keys: [KeeperSecret; 5],
    operator: OperatorSecret,
    order: SigningKey,
    cluster: [u8; 16],
    ops: Operators,
}
impl Founders {
    fn new() -> Self {
        let order = SigningKey::generate(Algorithm::EdDSA);
        let keys: [_; 5] = std::array::from_fn(|_| KeeperSecret::generate());
        let operator = OperatorSecret::generate();
        let public = keys.each_ref().map(KeeperSecret::public);
        let ops: Operators = serde_json::from_value(serde_json::json!({
            "keys":[operator.public().to_string()],"needed":1,"recovery":[],
            "keepers":public.each_ref().map(ToString::to_string)
        }))
        .unwrap();
        Self {
            keys,
            operator,
            order,
            cluster: *random::bytes(),
            ops,
        }
    }
}

impl Installation {
    fn new(signer: Signer, policy: Policy) -> Self {
        Self::enrolled(signer, policy, Founders::new())
    }
    fn enrolled(signer: Signer, policy: Policy, founders: Founders) -> Self {
        let Founders {
            keys,
            operator,
            order,
            ops,
            cluster,
        } = founders;
        let public = keys.each_ref().map(KeeperSecret::public);
        let domain = Domain {
            cluster,
            epoch: 1,
            roster: Roster::new(public).unwrap().digest(),
            policy: policy.digest(&ops).unwrap(),
            executor: sha256(signer.public.to_bytes()),
            ordering: order.verifying_key().to_bytes().try_into().unwrap(),
        };
        let now = SystemClock.now();
        let transition = Transition {
            from: None,
            to: domain.clone(),
            issued: now,
            expires: now + 30,
            id: *random::bytes(),
        };
        let initial = Certificate {
            operators: vec![operator.sign(&transition.bytes())],
            old: vec![],
            new: keys
                .iter()
                .map(|k| transition.ballot().sign(k, true))
                .collect(),
            transition,
        };
        assert!(initial.verifies(None, &ops, &ops, now));
        let lease = Lease::bootstrap(
            Installed {
                certificate: initial.clone(),
                recorded: ops.clone(),
                at: now,
            },
            &order,
            *random::bytes(),
            now + 60,
        )
        .unwrap();
        let view = Issuance::new(domain.clone(), ops.clone(), policy.clone()).unwrap();
        let provision = Provision {
            domain,
            recorded: ops,
            root: lease.history[0].pin().unwrap(),
            challenge: lease.challenge,
            lease,
            facts: Facts::Issuer(Box::new(policy)),
            checkpoint: None,
        };
        let dir = tempfile::tempdir().unwrap();
        let path = |i: usize| dir.path().join(i.to_string());
        let peers: [_; 5] = std::array::from_fn(|i| {
            iams_server::keystore::write_private(&path(i), b"").unwrap();
            Peer::provisioned(&keys[i], &path(i), &provision)
        });
        Self {
            peers,
            dir,
            keys,
            order,
            operator,
            signer,
            view,
            provision,
        }
    }
    async fn register(&self, pool: &PgPool, schema: &str) {
        use iams_server::operators::quorum::order::activation::{self, Expected};
        let mut tx = pool.begin().await.unwrap();
        query("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE")
            .execute(&mut *tx)
            .await
            .unwrap();
        query(&format!("SET LOCAL search_path TO {schema}"))
            .execute(&mut *tx)
            .await
            .unwrap();
        activation::create(&mut tx).await.unwrap();
        iams_server::operators::quorum::order::tokens::install(&mut tx)
            .await
            .unwrap();
        let p = &self.provision;
        let expected = Expected {
            root: p.root,
            challenge: p.challenge,
            domain: p.domain.clone(),
        };
        let started = self.peers.each_ref().map(|p| p.ready.clone());
        assert!(
            activation::publish(&mut tx, &expected, p, &started)
                .await
                .unwrap()
        );
        tx.commit().await.unwrap();
    }
    async fn serve(
        self,
        url: String,
        schema: String,
        mut rx: mpsc::Receiver<Job>,
        ready: std::sync::mpsc::SyncSender<(Vec<u32>, Live)>,
        access: rights::Access,
        (mut holds, journal, recover): (family::Supervisor, UnixStream, bool),
    ) -> (Counts, Option<[u8; 32]>) {
        let pool = PgPool::connect(&url).await.unwrap();
        let (mut child, mut monitor, order, plan) =
            self.worker(&pool, &url, &schema, &access, &journal).await;
        drop(journal);
        let mut stopped = None;
        let peers = self.peers;
        let path = |i: usize| self.dir.path().join(i.to_string());
        let mut connections = relays(None, &self.keys, &peers).await;
        if recover {
            readiness::exercise(&plan, &mut monitor, &pool, self.dir.path(), &connections).await;
        }
        let mut ids = vec![self.signer.pid(), child.id(), holds.pid()];
        ids.extend(connections.pids());
        ids.extend(peers.iter().map(|p| p.child.id()));
        let (gate, remote) = tokio::net::UnixStream::pair().unwrap();
        let order = Arc::new(
            iams_server::operators::quorum::order::tokens::process::Client::new(order).unwrap(),
        );
        let collector = connections.network.clone();
        let issuer = self.view.clone();
        let task = tokio::spawn(async move { collector.collect_issuer(remote, &issuer).await });
        let live = Live {
            gate: Gate::new(
                self.provision.root,
                &self.provision.lease,
                self.view.clone(),
                self.signer.public.clone(),
                order.clone(),
                gate.into_std().unwrap(),
            )
            .unwrap(),
            faults: connections.faults.clone(),
        };
        ready.send((ids, live)).unwrap();
        let mut inspected = false;
        while let Some(job) = rx.recv().await {
            let reachable = match job.schedule {
                Schedule::Reach(n) => n,
                Schedule::RevokeWhileVoting
                | Schedule::GuessWhileVoting
                | Schedule::Busy
                | Schedule::HoldBeforeSign
                | Schedule::EndFamily
                | Schedule::HoldBeforeWrite => 3,
                Schedule::Direct(_) | Schedule::Bench(_) => {
                    panic!("online path used the probe channel")
                }
            };
            if matches!(job.schedule, Schedule::Busy) {
                let mut other = pool.begin().await.unwrap();
                query(&format!("SELECT id FROM {schema}.users FOR UPDATE"))
                    .fetch_all(&mut *other)
                    .await
                    .unwrap();
                // This one is refused, and that is not the end of the orderer.
                assert!(order.prepare(job.factors).unwrap().is_none());
                assert!(order.is_open());
                other.rollback().await.unwrap();
                job.reply.send(None).unwrap();
                continue;
            }
            let e = order
                .prepare(job.factors)
                .unwrap()
                .expect("independent state attestation");
            let q = Question::Issue(Box::new(e.clone()));
            let mut wrong = e.clone();
            wrong.state[0] ^= 1;
            assert!(
                connections.remotes[4]
                    .question(&Question::Issue(Box::new(wrong)))
                    .await
                    .is_none()
            );
            connections.faults.reachable(reachable);
            let responses = connections
                .network
                .ask(Context::Issuer(&self.view), &q)
                .await;
            if reachable < 3 {
                assert_eq!(responses.unwrap_err(), Stop::Insufficient);
                job.reply.send(None).unwrap();
                continue;
            }
            let votes = responses.unwrap().votes;
            let b = job.bodies.as_ref();
            if !inspected && b.is_none() {
                let prior = monitor.status().unwrap();
                worker::untrusted(
                    &self.provision,
                    &self.view,
                    &self.signer,
                    &order,
                    &e.factors,
                    &votes,
                );
                let after = monitor.status().unwrap();
                assert_eq!(after.prepared - prior.prepared, 2);
                assert_eq!(
                    (after.released, after.denied),
                    (prior.released, prior.denied)
                );
            }
            assert!(order.release(&e, &votes[..2], b).unwrap().is_none());
            if let Some(b) = b {
                let reserve =
                    |nonce| Ordered::reserve(&self.order, e.statement(), SystemClock.now(), nonce);
                assert!(
                    self.signer
                        .sign(&e, &votes[..2], b, Box::new(reserve))
                        .is_none()
                );
                let mut altered = b.clone();
                altered.identity.push(b' ');
                assert!(
                    self.signer
                        .sign(&e, &votes, &altered, Box::new(reserve))
                        .is_none()
                );
                assert!(
                    self.signer
                        .sign(&e, &votes, b, Box::new(|_| reserve([9; 32])))
                        .is_none()
                );
            }
            if matches!(job.schedule, Schedule::EndFamily) {
                let (head, family, confirmed) = ending::Case {
                    view: &self.view,
                    operator: &self.operator,
                    order: &mut monitor,
                    holds: &mut holds,
                    links: &connections,
                    pool: &pool,
                    schema: &schema,
                }
                .end(e.statement())
                .await;
                assert!(order.release(&e, &votes, b).unwrap().is_none());
                assert!(order.prepare(e.factors.clone()).unwrap().is_none());
                if confirmed {
                    stopped = Some((head, family, true));
                }
                job.reply.send(None).unwrap();
                continue;
            }
            if matches!(job.schedule, Schedule::HoldBeforeSign) {
                // The votes are genuine. Apply a refusal without contacting
                // another voter, before a signing reservation can be used.
                connections.faults.reachable(0);
                let family = e.statement().input;
                let head = holds.hold(family).unwrap();
                assert_eq!(holds.pending().unwrap(), 1);
                assert!(order.release(&e, &votes, b).unwrap().is_none());
                assert!(order.prepare(e.factors.clone()).unwrap().is_none());
                stopped = Some((head, family, false));
                job.reply.send(None).unwrap();
                continue;
            }
            if matches!(job.schedule, Schedule::RevokeWhileVoting) {
                let sql = format!(
                    "UPDATE {schema}.refresh_families SET ended=true WHERE family_id IN
                    (SELECT family_id FROM {schema}.refresh_tokens WHERE token_hash=$1)"
                );
                assert_eq!(
                    query(&sql)
                        .bind(b64::encode(e.statement().input))
                        .execute(&pool)
                        .await
                        .unwrap()
                        .rows_affected(),
                    1
                );
                assert!(order.release(&e, &votes, b).unwrap().is_none());
                job.reply.send(None).unwrap();
                continue;
            }
            if matches!(job.schedule, Schedule::GuessWhileVoting) {
                let sql = format!(
                    "UPDATE {schema}.users SET version=version+1, data=jsonb_set(
                    jsonb_set(data,'{{version}}',to_jsonb(version+1)),'{{failed_logins}}',
                    to_jsonb((data->>'failed_logins')::bigint+1)) WHERE id=$1"
                );
                let guess = query(&sql).bind(e.statement().subject.0);
                assert_eq!(guess.execute(&pool).await.unwrap().rows_affected(), 1);
            }
            let done = order
                .release(&e, &votes, b)
                .unwrap()
                .expect("exact authorized release");
            if !inspected {
                // The test owner changes the register, never the worker's
                // input or password. No signed result can escape on retry.
                let sql = format!(
                    "UPDATE {schema}.releases SET evidence=$2,input=$3,output=$4 WHERE id=$1"
                );
                let p = e.statement();
                for changed in 0..4 {
                    let mut original = e.clone();
                    let (mut input, mut output) = (p.input, p.output);
                    match changed {
                        0 => original.state[0] ^= 1,
                        1 => input[0] ^= 1,
                        2 => output[0] ^= 1,
                        _ => {}
                    }
                    // The preceding denial must also release its row lock
                    // while the client is idle, before any new submission.
                    let updated = tokio::time::timeout(
                        Duration::from_secs(2),
                        query(&sql)
                            .bind(p.id.as_slice())
                            .bind(Json(&original))
                            .bind(input.as_slice())
                            .bind(output.as_slice())
                            .execute(&pool),
                    )
                    .await
                    .expect("idle worker retained its transaction")
                    .unwrap();
                    assert_eq!(updated.rows_affected(), 1);
                    if changed < 3 {
                        assert!(order.release(&e, &votes, b).unwrap().is_none());
                    }
                }
                inspected = true;
            }
            let retry = order
                .release(&e, &votes, b)
                .unwrap()
                .expect("same ordered result");
            assert_eq!(retry.completion, done.completion);
            assert_eq!(retry.tokens.is_some(), done.tokens.is_some());
            if let (Some(a), Some(b)) = (&retry.tokens, &done.tokens) {
                assert!(a.access == b.access && a.identity == b.identity);
            }
            if matches!(job.schedule, Schedule::HoldBeforeWrite) {
                // Deliberately forward the original valid completion. The
                // independent credential Porter must refuse it at insertion.
                connections.faults.reachable(0);
                let family = e.statement().output;
                let head = holds.hold(family).unwrap();
                assert_eq!(holds.pending().unwrap(), 1);
                assert!(order.release(&e, &votes, b).unwrap().is_none());
                stopped = Some((head, family, false));
            }
            job.reply.send(Some(done)).unwrap();
        }
        task.await.unwrap().unwrap();
        let status = monitor.status().unwrap();
        assert!(status.lease_current && status.prepared > 0);
        drop(order);
        drop(monitor);
        assert!(child.wait().unwrap().success());
        self.signer.stop();
        let counts = connections.network.counts();
        let checkpoint = holds.checkpoint().unwrap();
        let incident = if stopped.is_none() {
            checkpoint.first
        } else {
            None
        };
        if let Some(family) = incident {
            assert_eq!(checkpoint.pending, 1);
            stopped = Some((checkpoint.head, family, false));
        }
        holds.stop().unwrap();
        if let Some((head, family, confirmed)) = stopped {
            assert_eq!(checkpoint.head, head);
            assert_eq!(checkpoint.first, (!confirmed).then_some(family));
            let log = self.dir.path().join("holds");
            let launch =
                |h| family::Supervisor::launch(Path::new(crate::IAMS), &log, h, &self.view);
            assert!(launch([0; 32]).is_err());
            let (mut restarted, _first, _second) = launch(head).unwrap();
            assert_eq!(restarted.pending().unwrap(), usize::from(!confirmed));
            let recovered = restarted.checkpoint().unwrap();
            assert!(!recovered.reporter_ready);
            assert_eq!(recovered.first, checkpoint.first);
            assert_eq!(recovered.head, checkpoint.head);
            assert_eq!(restarted.hold(family).unwrap(), head);
            assert_eq!(
                std::fs::metadata(log).unwrap().len(),
                if confirmed { 130 } else { 65 }
            );
            if recover {
                assert_eq!(incident, Some(family));
                recovery::Scenario {
                    plan: &plan,
                    key_file: &self.dir.path().join("ordering"),
                    owner: &pool,
                    access: &access,
                    url: &url,
                    view: &self.view,
                    key: &self.order,
                    operator: &self.operator,
                    links: &connections,
                }
                .finish(&mut restarted)
                .await;
            }
            restarted.stop().unwrap();
        }
        connections.shutdown().await;
        drop(peers);
        for (i, own) in self.keys.iter().enumerate() {
            let log = std::fs::read_to_string(path(i)).unwrap();
            // A random base64url public key can contain the substring
            // "bob". Authenticate that one field before excluding it
            // from the free-text privacy check. Reject extra fields.
            let key = own.public();
            for line in log.lines() {
                let mut entry: (ending::Recorded, Vote, Checkpoint) =
                    serde_json::from_str(line).unwrap();
                assert!(serde_json::to_string(&entry).unwrap() == line);
                assert!(entry.1.authentic(&key) && entry.1.ballot == entry.0.ballot());
                entry.1.signer.clear();
                let record = serde_json::to_string(&entry).unwrap();
                assert!(
                    !record.contains(crate::common::PASSWORD)
                        && !record.contains("bob")
                        && !record.contains("access_token")
                );
            }
        }
        pool.close().await;
        (counts, incident)
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}
pub(super) fn run(url: &str) {
    runtime().block_on(flows::exercise(url))
}
