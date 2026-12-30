//! Cold decisions. The independent worker is provisioned with one exact
//! proposal. No vote is collected until the HTTP request crosses the filter.
use super::*;
use axum::http::StatusCode;
use iams_crypto::SigningKey;

use approval::process::Submit;
use iams_server::link::votes::Network;
use iams_server::porter::grant::process::{Plan, Supervisor};

struct Gateway {
    supervisor: Supervisor,
    collector: tokio::task::JoinHandle<io::Result<()>>,
}
impl Gateway {
    fn plan(site: &Site, worker: &worker::Worker) -> Plan {
        Plan {
            root: site.lease.history[0].pin().unwrap(),
            startup: worker.startup,
            lease: site.lease.clone(),
            snapshot: site.snapshot.clone(),
            request: site.request.clone(),
        }
    }
    fn binary() -> &'static Path {
        Path::new(crate::IAMS)
    }
    fn check_invalid(site: &Site, worker: &worker::Worker) {
        let mut bad = Self::plan(site, worker);
        bad.lease.challenge[0] ^= 1;
        let (collector, _other) = UnixStream::pair().unwrap();
        let (orderer, _worker) = UnixStream::pair().unwrap();
        assert!(
            Supervisor::launch(Self::binary(), &worker.profile, &bad, collector, orderer).is_err()
        );
        let mut stale = Self::plan(site, worker);
        stale.startup[0] ^= 1;
        let (collector, _other) = UnixStream::pair().unwrap();
        assert!(
            Supervisor::launch(
                Self::binary(),
                &worker.profile,
                &stale,
                collector,
                worker.app.try_clone().unwrap()
            )
            .is_err()
        );
        // Even a matching local file and plan cannot counterfeit the
        // independent worker's activation checkpoint.
        let path = worker.profile.with_file_name("restored.toml");
        std::fs::write(&path, worker::Worker::config(site, stale.startup)).unwrap();
        let (collector, _other) = UnixStream::pair().unwrap();
        assert!(
            Supervisor::launch(
                Self::binary(),
                &path,
                &stale,
                collector,
                worker.app.try_clone().unwrap()
            )
            .is_err()
        );
        let run = |action: &str| {
            Command::new(Self::binary())
                .env_clear()
                .args([action, "--config"])
                .arg(&worker.profile)
                .output()
                .unwrap()
        };
        assert!(run("check-config").status.success());
        let cold = run("quorum-status");
        assert!(cold.status.success());
        assert!(
            String::from_utf8(cold.stdout)
                .unwrap()
                .contains("live_proof=false")
        );
        assert!(!run("serve").status.success());
    }
    fn status(
        worker: &worker::Worker,
        nonce: [u8; 32],
        proof: &impl Serialize,
        responding: Option<usize>,
    ) {
        let bytes = serde_json::to_vec(proof).unwrap();
        let check = |nonce: [u8; 32], input: &[u8], metrics: bool| {
            let mut child = Command::new(Self::binary())
                .env_clear()
                .arg("quorum-status")
                .args(metrics.then_some("--metrics"))
                .arg("--config")
                .arg(&worker.profile)
                .arg(format!("--challenge={}", b64::encode(nonce)))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(input).unwrap();
            child.wait_with_output().unwrap()
        };
        let verified = check(nonce, &bytes, false);
        assert!(verified.status.success() && verified.stderr.is_empty());
        let text = String::from_utf8(verified.stdout).unwrap();
        assert!(text.contains(
            "signer_and_orderer_verified=true active_epoch=1 eligible_voters=5 threshold=3"
        ));
        if let Some(n) = responding {
            assert!(
                text.contains(&format!(
                    "responding_voters={n} threshold_observed={} service_wide_enforcement=false",
                    n >= 3
                )),
                "{text}"
            );
        } else {
            assert!(text.contains("reachability=unknown service_wide_enforcement=false"));
        }
        assert!(!text.contains(&b64::encode(nonce)) && text.len() < 240);
        let metrics = check(nonce, &bytes, true);
        assert!(metrics.status.success() && metrics.stderr.is_empty());
        let samples = String::from_utf8(metrics.stdout).unwrap();
        assert!(samples.contains("iams_quorum_active_epoch{scope=\"role_grant\"} 1\n"));
        assert!(samples.contains("iams_keeper_quorum_enforced 0\n"));
        assert_eq!(samples.contains("responding_voters"), responding.is_some());
        assert!(!samples.contains(&b64::encode(nonce)) && samples.len() < 2048);
        for rejected in [
            check([2; 32], &bytes, false),
            check(nonce, b"{\"secret\":false}", false),
            check(nonce, &[b'x'; 4097], false),
            check([2; 32], &bytes, true),
            check(nonce, b"{\"secret\":false}", true),
        ] {
            assert!(!rejected.status.success());
            assert!(rejected.stdout.is_empty());
            assert_eq!(rejected.stderr, b"error: grant readiness proof rejected\n");
        }
    }
    fn check_shutdown(site: &Site, worker: &mut worker::Worker) {
        // A malformed frame ends at the scanner. A valid legacy ping
        // reaches the restricted Porter and is also refused. Neither
        // path asks for votes or submits a decision.
        for invalid in [true, false] {
            let (collector, mut votes) = UnixStream::pair().unwrap();
            let orderer = worker.app.try_clone().unwrap();
            let (mut supervisor, mut client) = Supervisor::launch(
                Self::binary(),
                &worker.profile,
                &Self::plan(site, worker),
                collector,
                orderer,
            )
            .unwrap();
            let limit = Some(Duration::from_secs(3));
            client.set_read_timeout(limit).unwrap();
            votes.set_read_timeout(limit).unwrap();

            if invalid {
                client.write_all(&[255; 4]).unwrap();
            } else {
                client.write_all(&17u32.to_le_bytes()).unwrap();
                client.write_all(&0u64.to_le_bytes()).unwrap();
                client.write_all(b"\x04pingnull").unwrap();
            }
            assert_eq!(client.read(&mut [0; 1]).unwrap(), 0);
            assert!(supervisor.stop().is_err());
            assert_eq!(
                supervisor.scan_failure(),
                Some((if invalid { "invalid" } else { "transport" }, 0))
            );
            assert_eq!(votes.read(&mut [0; 1]).unwrap(), 0);
            let order = worker.control.status().unwrap();
            assert_eq!((order.commits, order.recorded, order.denied), (0, 0, 0));
        }
    }
    async fn launch(
        site: &Site,
        worker: &worker::Worker,
        network: Arc<Network>,
        split: bool,
    ) -> (Self, errands::Client) {
        let plan = Self::plan(site, worker);
        let view = plan.view().unwrap();
        let (collector, line) = tokio::net::UnixStream::pair().unwrap();
        let (mut supervisor, front) = Supervisor::launch(
            Self::binary(),
            &worker.profile,
            &plan,
            line.into_std().unwrap(),
            worker.app.try_clone().unwrap(),
        )
        .unwrap();
        let status = supervisor.status().unwrap();
        assert!(status.current && status.epoch == 1 && status.eligible == 5);
        assert_eq!((status.submissions, status.alarms), (0, 0));
        let collector =
            tokio::spawn(
                async move { network.collect_grant(collector, &view, &plan.request).await },
            );
        front.set_nonblocking(true).unwrap();
        let client = errands::Client::with_screening(
            tokio::net::UnixStream::from_std(front).unwrap(),
            Some(errands::ONE_BY_ONE),
            |_| {},
        );
        let client = if split {
            through_back(client).await
        } else {
            client
        };
        (
            Self {
                supervisor,
                collector,
            },
            client,
        )
    }
    async fn stop(mut self) {
        self.supervisor.stop().unwrap();
        assert!(self.supervisor.scan_failure().is_none());
        self.collector.await.unwrap().unwrap();
    }
}

async fn fresh(url: &str, split: bool) {
    let keys = std::array::from_fn(|_| KeeperSecret::generate());
    let key = SigningKey::generate(Algorithm::EdDSA);
    let signer = Signer::start();
    // Cold startup, negative boot checks and the live retry all use one
    // signed proposal. Cover its full window, even on a busy runner.
    let site = Site::new(&keys, sha256(signer.public.to_bytes()), &key, 30).await;
    let dir = tempfile::tempdir().unwrap();
    let peers = std::array::from_fn(|i| {
        let path = dir.path().join(i.to_string());
        iams_server::keystore::write_private(&path, b"").unwrap();
        Peer::start(&keys[i], &site, &path, None)
    });
    let started = peers.each_ref().map(|p| p.ready.clone());
    let (order, store, _) = initialize(url, &site, signer, key, &started).await;
    let writer = rights::Login::provision(&order).await;
    writer.checks(&order, url).await;
    let mut worker = worker::Worker::launch(&order, &site, url, &writer, dir.path(), [0; 32]).await;
    let mut links = relays(None, &keys, &peers).await;
    Gateway::check_invalid(&site, &worker);
    Gateway::check_shutdown(&site, &mut worker);
    let (mut gate, client) = Gateway::launch(&site, &worker, links.network.clone(), split).await;
    let challenge = *random::bytes();
    let proof = gate.supervisor.observe(challenge).unwrap().unwrap();
    Gateway::status(&worker, challenge, &proof, None);
    let plan = Gateway::plan(&site, &worker);
    let domain = Lease::domain_pin(&site.request.proposal.domain).unwrap();
    let now = SystemClock.now();
    assert!(
        proof
            .verify(plan.root, domain, worker.startup, challenge, now)
            .is_some()
    );
    assert!(
        proof
            .verify(plan.root, domain, worker.startup, [1; 32], now)
            .is_none()
    );
    assert!(
        proof
            .verify(plan.root, domain, worker.startup, challenge, now + 5)
            .is_none()
    );
    assert!(gate.supervisor.observe([0; 32]).unwrap().is_none());
    // A live status query uses no voting slot, submission or decision.
    for n in [2, 3, 5] {
        links.faults.reachable(n);
        let nonce = *random::bytes();
        let proof = gate.supervisor.observe(nonce).unwrap().unwrap();
        let survey = links.network.survey(&proof).await.unwrap();
        Gateway::status(&worker, nonce, &survey, Some(n));
    }
    assert_eq!(gate.supervisor.status().unwrap().submissions, 0);
    assert_eq!(worker.control.status().unwrap().commits, 0);
    iams_core::conformance::observed("pg-grant-voter-status");
    let submit = || admission::submit(&site, &site.view, &site.request, client.clone());
    assert!(client.update_user(site.user.clone()).await.is_err());
    assert_eq!(links.network.counts().completed, 0);
    assert_eq!(links.network.counts().denied, 0);
    for reachable in [2, 3, 5] {
        links.faults.reachable(reachable);
        let started = std::time::Instant::now();
        let status = submit().await;
        let checkpoint = gate.supervisor.status().unwrap();
        assert_eq!(checkpoint.alarms, 1);
        let ordered = worker.control.status().unwrap();
        let result = match (ordered.commits, ordered.recorded, ordered.denied) {
            (0, 0, 0) => None,
            (1, 0, 0) => Some(Outcome::Committed),
            (1, 1, 0) => Some(Outcome::Recorded),
            other => panic!(
                "unexpected ordering counters {other:?}, split={split}, reachable={reachable}, lease_current={}",
                ordered.lease_current
            ),
        };
        assert_eq!(checkpoint.submissions, ordered.commits + ordered.recorded);
        let user = store.user(site.user.id).await.unwrap().unwrap();
        if reachable == 2 {
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert_eq!(result, None);
            assert_eq!(user, site.user);
            assert_eq!(outbox::counts(&order).await, (0, 0, 0));
            assert_eq!(links.network.counts().denied, 1);
            let row = query(&format!(
                "SELECT count(*) AS n FROM {}.receipts",
                order.schema
            ))
            .fetch_one(&order.pool)
            .await
            .unwrap();
            assert_eq!(row.get::<i64, _>("n"), 0);
        } else {
            assert_eq!(
                status,
                StatusCode::NO_CONTENT,
                "split={split}, reachable={reachable}, elapsed={:?}, age_s={}, collector={:?}, porter={checkpoint:?}, orderer={ordered:?}",
                started.elapsed(),
                SystemClock.now().saturating_sub(site.lease.issued),
                links.network.counts()
            );
            assert_eq!(
                result,
                Some(if reachable == 3 {
                    Outcome::Committed
                } else {
                    Outcome::Recorded
                })
            );
            assert!(user.has_role(site.role.id, SystemClock.now()));
            assert_eq!(user.version, site.user.version + 1);
            assert_eq!(outbox::counts(&order).await, (1, 0, 0));
            assert!(is_genuine(&order.signer.public, &user));
        }
    }
    assert_eq!(links.network.counts().completed, 2);
    assert_eq!(links.network.counts().timed_out, 0);
    let status = worker.control.status().unwrap();
    assert_eq!((status.commits, status.recorded, status.denied), (1, 1, 0));
    drop(client);
    gate.stop().await;
    let endpoint = Submit::new(worker.app.try_clone().unwrap()).unwrap();
    // Even the exact previously successful bundle cannot release a
    // recorded result after an emergency hold, including across restart.
    let votes = query(&format!("SELECT votes FROM {}.receipts", order.schema))
        .fetch_one(&order.pool)
        .await
        .unwrap()
        .get::<Json<Vec<Vote>>, _>("votes")
        .0;
    let digest = site.request.proposal.ballot().digest;
    access::stale_retry(&order, &site, &votes).await;
    access::revoked(&order, true).await;
    assert!(endpoint.observe(*random::bytes()).unwrap().is_none());
    access::revoked(&order, false).await;
    let denied = |r| assert!(matches!(r, approval::ResultOfGrant::Denied));
    denied(endpoint.submit(digest, &votes[..2]).await.unwrap());
    denied(endpoint.submit([0; 32], &votes).await.unwrap());
    // Newly broadened rights must stop even an already ordered result.
    let privilege = format!("UPDATE(epoch) ON {}.fence", order.schema);
    let login = &writer.writer.login;
    query(&format!("GRANT {privilege} TO {login}"))
        .execute(&order.pool)
        .await
        .unwrap();
    denied(endpoint.submit(digest, &votes).await.unwrap());
    assert!(endpoint.observe(*random::bytes()).unwrap().is_none());
    query(&format!("REVOKE {privilege} FROM {login}"))
        .execute(&order.pool)
        .await
        .unwrap();
    assert!(matches!(
        endpoint.submit(digest, &votes).await.unwrap(),
        approval::ResultOfGrant::Recorded(_)
    ));
    assert_eq!(worker.control.status().unwrap().denied, 3);
    let head = worker.control.hold().unwrap();
    assert!(worker.control.status().unwrap().held);
    assert!(endpoint.observe(*random::bytes()).unwrap().is_none());
    denied(endpoint.submit(digest, &votes).await.unwrap());
    let stopped = worker.control.status().unwrap();
    assert_eq!(
        (stopped.denied, stopped.commits, stopped.recorded),
        (4, 1, 2)
    );
    worker.stop();
    let again = worker::Worker::launch(&order, &site, url, &writer, dir.path(), head).await;
    let restarted = Submit::new(again.app.try_clone().unwrap()).unwrap();
    denied(restarted.submit(digest, &votes).await.unwrap());
    again.stop();

    links.shutdown().await;
    drop(peers);
    query(&format!("DROP SCHEMA {} CASCADE", order.schema))
        .execute(&order.pool)
        .await
        .unwrap();
    writer.retire(&order.pool).await;
}
/// Simulate a database restore in the trusted administrative session.
/// The live worker must see both the retained publication and the lease
/// floor for an initial grant and for returning a recorded result.
async fn restored(url: &str) {
    let keys = std::array::from_fn(|_| KeeperSecret::generate());
    let key = SigningKey::generate(Algorithm::EdDSA);
    let signer = Signer::start();
    let site = Site::new(&keys, sha256(signer.public.to_bytes()), &key, 30).await;
    let dir = tempfile::tempdir().unwrap();
    let mut peers: [_; 5] = std::array::from_fn(|i| {
        let path = dir.path().join(i.to_string());
        iams_server::keystore::write_private(&path, b"").unwrap();
        Peer::start(&keys[i], &site, &path, None)
    });
    let started = peers.each_ref().map(|p| p.ready.clone());
    let (order, store, _) = initialize(url, &site, signer, key, &started).await;
    let writer = rights::Login::provision(&order).await;
    let mut worker = worker::Worker::launch(&order, &site, url, &writer, dir.path(), [0; 32]).await;
    let votes: Vec<_> = peers[2..]
        .iter_mut()
        .map(|p| p.vote(&site.request).unwrap())
        .collect();
    assert!(site.view.permits(&site.request, &votes, SystemClock.now()));
    let digest = site.request.proposal.ballot().digest;
    let endpoint = Submit::new(worker.app.try_clone().unwrap()).unwrap();
    for committed in [false, true] {
        let expected = store.user(site.user.id).await.unwrap().unwrap();
        let previous = outbox::counts(&order).await;
        for (table, field, delta) in [
            ("startup", "published", 1_i64),
            ("fence", "leased_until", -1),
        ] {
            let sql = format!(
                "UPDATE {}.{table} SET {field}={field}+$1 WHERE singleton",
                order.schema
            );
            for offset in [delta, -delta] {
                assert_eq!(
                    query(&sql)
                        .bind(offset)
                        .execute(&order.pool)
                        .await
                        .unwrap()
                        .rows_affected(),
                    1
                );
                if offset == delta {
                    assert!(endpoint.observe(*random::bytes()).unwrap().is_none());
                    assert!(
                        matches!(
                            endpoint.submit(digest, &votes).await.unwrap(),
                            approval::ResultOfGrant::Denied
                        ),
                        "grant requires the current {table} even on retry"
                    );
                    assert_eq!(store.user(site.user.id).await.unwrap().unwrap(), expected);
                    assert_eq!(outbox::counts(&order).await, previous);
                }
            }
        }
        let result = endpoint.submit(digest, &votes).await.unwrap();
        assert!(matches!(
            (committed, result),
            (false, approval::ResultOfGrant::Committed(_))
                | (true, approval::ResultOfGrant::Recorded(_))
        ));
    }
    let status = worker.control.status().unwrap();
    assert_eq!((status.commits, status.recorded, status.denied), (1, 1, 4));
    let user = store.user(site.user.id).await.unwrap().unwrap();
    assert!(user.has_role(site.role.id, SystemClock.now()));
    assert!(is_genuine(&order.signer.public, &user));
    assert_eq!(user.version, site.user.version + 1);
    assert_eq!(outbox::counts(&order).await, (1, 0, 0));
    worker.stop();
    drop(peers);
    query(&format!("DROP SCHEMA {} CASCADE", order.schema))
        .execute(&order.pool)
        .await
        .unwrap();
    writer.retire(&order.pool).await;
    iams_core::conformance::observed("pg-grant-publication");
}
pub(in crate::fixture) async fn exercise(url: &str) {
    tokio::time::timeout(Duration::from_secs(35), restored(url))
        .await
        .unwrap();
    for split in [false, true] {
        tokio::time::timeout(Duration::from_secs(35), fresh(url, split))
            .await
            .unwrap();
    }
    println!(
        "PostgreSQL confined orderer, separate signer, live ACL fence and held restart passed"
    );
    println!(
        "PostgreSQL supervised Porter and scanner rejected stale boot, malformed frame and legacy action"
    );
    println!(
        "PostgreSQL online grant: both screened HTTP paths held at two, committed at three excluding K1, deduplicated at five"
    );
}

pub(in crate::fixture) async fn measure(
    url: &str,
    pool: &PgPool,
    case: measure::Case,
) -> measure::Sample {
    use measure::{Case, Start};
    let schema = measure::schema();
    let initial = measure::store(url, &schema).await;
    let (auth, route) = measure::ordinary(initial.clone(), case != Case::Existing).await;
    let mut pids = route.pids();
    let keys = std::array::from_fn(|_| KeeperSecret::generate());
    let key = SigningKey::generate(Algorithm::EdDSA);
    let mut signer = case.voters().then(Signer::start);
    let executor = signer
        .as_ref()
        .map_or([2; 32], |s| sha256(s.public.to_bytes()));
    let site = Site::new_on(&keys, executor, &key, Arc::new(auth.clone()), 14).await;
    let observation = if let Some(signer) = signer.take() {
        let dir = tempfile::tempdir().unwrap();
        let peers = std::array::from_fn(|i| {
            let path = dir.path().join(i.to_string());
            iams_server::keystore::write_private(&path, b"").unwrap();
            Peer::start(&keys[i], &site, &path, None)
        });
        pids.extend(peers.iter().map(|p| p.child.id()));
        let started = peers.each_ref().map(|p| p.ready.clone());
        let (order, store, _) = initialize(url, &site, signer, key, &started).await;
        let mut links = relays(None, &keys, &peers).await;
        pids.extend(links.pids());
        let writer = rights::Login::provision(&order).await;
        let mut worker =
            worker::Worker::launch(&order, &site, url, &writer, dir.path(), [0; 32]).await;
        pids.extend(worker.pids());
        let (gate, client) = Gateway::launch(&site, &worker, links.network.clone(), false).await;
        pids.extend(gate.supervisor.processes());
        case.setup(&links.faults);
        let start = Start::new(pids);
        if case == Case::Recovered {
            links.faults.reachable(2);
            assert_eq!(
                admission::trial(&site, Some(client.clone())).await,
                StatusCode::FORBIDDEN
            );
            assert_eq!(worker.control.status().unwrap().commits, 0);
            links.faults.reachable(5);
        }
        let status = admission::trial(&site, Some(client.clone())).await;
        let mut sample = start.finish(&client);
        let counts = links.network.counts();
        sample.timeouts = counts.timed_out;
        sample.voter_peak = counts.peak;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(counts.completed, 1);
        assert_eq!(counts.denied, u64::from(case == Case::Recovered));
        let ordered = worker.control.status().unwrap();
        assert_eq!(
            (ordered.commits, ordered.recorded, ordered.denied),
            (1, 0, 0)
        );
        assert!(
            store
                .user(site.user.id)
                .await
                .unwrap()
                .unwrap()
                .has_role(site.role.id, SystemClock.now())
        );
        drop(client);
        gate.stop().await;
        worker.stop();
        links.shutdown().await;
        drop(peers);
        measure::discard(pool, &order.schema).await;
        writer.retire(pool).await;
        sample
    } else {
        let start = Start::new(pids);
        let status = admission::trial(&site, None).await;
        let sample = start.finish(&auth);
        assert_eq!(status, StatusCode::OK);
        assert!(
            initial
                .user(site.user.id)
                .await
                .unwrap()
                .unwrap()
                .has_role(site.role.id, SystemClock.now())
        );
        sample
    };
    drop(site);
    drop(auth);
    route.stop().await;
    measure::discard(pool, &schema).await;
    observation
}
