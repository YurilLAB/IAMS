//! Disposable issuer realm. A confined process owns the online decision
//! service. It uses a restricted PostgreSQL login. No
//! unconstrained JWT signing key exists in the HTTP or voting processes.
use super::signer::Signer;
use super::*;
use crate::common::{ISSUER, REDIRECT, T};
use iams_core::ManualClock;
use iams_crypto::{KeyRing, SealKey, SigningKey};
use iams_oidc::authority::release::{Attestation, Authorized, Bodies, Ordered, Service};
use iams_server::operators::quorum::{
    collect::{Counts, Stop},
    issuer::{Issuance, Policy},
    order::tokens::TokenSigner,
};
use sqlx_core::{query::query, row::Row, types::Json};
use sqlx_postgres::PgPool;
use std::sync::{Arc, Mutex, mpsc::sync_channel};
use tokio::sync::mpsc;
pub(super) mod flows;
mod rights;
mod screened;
mod worker;

#[derive(Debug, Copy, Clone)]
enum Schedule {
    Reach(usize),
    RevokeWhileVoting,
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
    clock: Arc<ManualClock>,
    schedule: Arc<Mutex<Schedule>>,
    tx: mpsc::Sender<Job>,
}
impl Service for Bridge {
    fn authorize(&self, e: &Attestation, b: Option<&Bodies>) -> Option<Authorized> {
        let (reply, rx) = sync_channel(1);
        self.tx
            .try_send(Job {
                factors: e.clone(),
                bodies: b.cloned(),
                schedule: *self.schedule.lock().unwrap(),
                reply,
            })
            .ok()?;
        let result = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        self.clock.set(SystemClock.now());
        result
    }
}

struct Installation {
    dir: tempfile::TempDir,
    peers: [Peer; 5],
    keys: [KeeperSecret; 5],
    order: SigningKey,
    signer: Signer,
    view: Issuance,
    provision: Provision,
}
impl Installation {
    fn new(signer: Signer, policy: Policy) -> Self {
        let order = SigningKey::generate(Algorithm::EdDSA);
        let keys: [_; 5] = std::array::from_fn(|_| KeeperSecret::generate());
        let operator = OperatorSecret::generate();
        let public = keys.each_ref().map(KeeperSecret::public);
        let ops: Operators = serde_json::from_value(serde_json::json!({
            "keys":[operator.public().to_string()],"needed":1,"recovery":[],
            "keepers":public.each_ref().map(ToString::to_string)
        }))
        .unwrap();
        let domain = Domain {
            cluster: *random::bytes(),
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
        query(
            "CREATE TABLE releases(id bytea PRIMARY KEY REFERENCES identifiers(id),
            input bytea UNIQUE NOT NULL,output bytea UNIQUE NOT NULL,digest bytea UNIQUE NOT NULL,
            evidence jsonb NOT NULL,votes jsonb NOT NULL,reservation jsonb,completion jsonb,encrypted text,applied boolean NOT NULL DEFAULT false)",
        ).execute(&mut *tx).await.unwrap();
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
        ready: std::sync::mpsc::SyncSender<Vec<u32>>,
        access: rights::Access,
    ) -> Counts {
        let pool = PgPool::connect(&url).await.unwrap();
        let (mut child, mut monitor, order) = self.worker(&pool, &url, &schema, &access).await;
        let peers = self.peers;
        let path = |i: usize| self.dir.path().join(i.to_string());
        let mut connections = relays(None, &self.keys, &peers).await;
        let mut ids = vec![self.signer.pid(), child.id()];
        ids.extend(connections.pids());
        ids.extend(peers.iter().map(|p| p.child.id()));
        ready.send(ids).unwrap();
        let mut inspected = false;
        while let Some(job) = rx.recv().await {
            let reachable = match job.schedule {
                Schedule::Reach(n) => n,
                Schedule::RevokeWhileVoting => 3,
                Schedule::Bench(_) => 5,
            };
            let e = order
                .prepare(job.factors)
                .unwrap()
                .expect("independent state attestation");
            let q = Question::Issue(Box::new(e.clone()));
            if let Schedule::Bench(case) = job.schedule {
                // The timed path uses every verifier and does not run the
                // negative probes or duplicate success assertions.
                if case == measure::Case::Recovered {
                    connections.reachable(2);
                    assert_eq!(
                        connections
                            .network
                            .ask(Context::Issuer(&self.view), &q)
                            .await
                            .unwrap_err(),
                        Stop::Insufficient
                    );
                }
                case.setup(&connections);
                let votes = connections
                    .network
                    .ask(Context::Issuer(&self.view), &q)
                    .await
                    .unwrap()
                    .votes;
                let done = order
                    .release(&e, &votes, job.bodies.as_ref())
                    .unwrap()
                    .unwrap();
                job.reply.send(Some(done)).unwrap();
                continue;
            }
            let mut wrong = e.clone();
            wrong.state[0] ^= 1;
            assert!(
                connections.remotes[4]
                    .question(&Question::Issue(Box::new(wrong)))
                    .await
                    .is_none()
            );
            connections.reachable(reachable);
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
            job.reply.send(Some(done)).unwrap();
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
                let mut entry: (iams_oidc::authority::release::Statement, Vote, Checkpoint) =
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
        let status = monitor.status().unwrap();
        assert!(status.lease_current && status.prepared > 0);
        drop(order);
        drop(monitor);
        assert!(child.wait().unwrap().success());
        pool.close().await;
        connections.network.counts()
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
