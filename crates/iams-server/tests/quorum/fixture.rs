use iams_crypto::{Algorithm, b64, dpop::testing::App};
use iams_server::operators::quorum::{
    Access,
    receipt::Receipt,
    revoke::{EndSession, Revocation},
};
use iams_server::operators::quorum::{
    Context, Snapshot, grant_policy,
    membership::{
        Certificate, Transition,
        lease::{Installed, Lease},
    },
    private::{Facts, Provision},
};
mod admission;
mod issuance;
mod measure;
mod ordering;
mod partitions;
mod signer;
use iams_core::{
    Clock, RoleId, SystemClock, UserId,
    model::{Role, User},
};
use iams_crypto::{
    hash::sha256,
    keeper::{
        KeeperSecret,
        vote::{Checkpoint, Ready, Roster, Vote},
    },
    operator::OperatorSecret,
    random,
};
use iams_server::operators::{
    Operators,
    quorum::{Domain, Grant, Proposal, Question, Request, View},
};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    io::{self, Read, Write},
    os::{fd::OwnedFd, unix::net::UnixStream},
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};
use zeroize::Zeroizing;

fn send(to: &mut impl Write, value: &impl Serialize) -> io::Result<()> {
    let bytes = Zeroizing::new(serde_json::to_vec(value)?);
    let n = u16::try_from(bytes.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    to.write_all(&n.to_be_bytes())?;
    to.write_all(&bytes)
}
fn receive<T: DeserializeOwned>(from: &mut impl Read) -> io::Result<T> {
    let mut size = [0; 2];
    from.read_exact(&mut size)?;
    let mut data = Zeroizing::new(vec![0; u16::from_be_bytes(size) as usize]);
    from.read_exact(&mut data)?;
    serde_json::from_slice(&data).map_err(|_| io::ErrorKind::InvalidData.into())
}

struct Peer {
    ready: Ready,
    child: Child,
    line: UnixStream,
}
impl Peer {
    fn start(
        key: &KeeperSecret,
        site: &Site,
        path: &Path,
        checkpoint: Option<&Checkpoint>,
    ) -> Self {
        Self::provisioned(key, path, &site.provision(checkpoint))
    }
    fn provisioned(key: &KeeperSecret, path: &Path, provision: &Provision) -> Self {
        let (line, other) = UnixStream::pair().unwrap();
        line.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        line.set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let key_path = path.with_extension("key");
        if provision.checkpoint.is_none() {
            iams_server::keystore::write_private(&key_path, key.to_text().as_bytes()).unwrap();
        }
        let (mut supervisor, boot) = UnixStream::pair().unwrap();
        supervisor
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        supervisor
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let challenge: [u8; 32] = if provision.checkpoint.is_none() {
            provision.challenge
        } else {
            *random::bytes()
        };
        let sent = SystemClock.now();
        let child = Command::new(crate::IAMS)
            .arg("voter")
            .arg("--journal")
            .arg(path)
            .arg("--key")
            .arg(key_path)
            .arg(format!("--pin={}", provision.pin().unwrap()))
            .env_clear()
            .stdin(OwnedFd::from(boot))
            .stdout(OwnedFd::from(other))
            .spawn()
            .unwrap();
        supervisor.write_all(&challenge).unwrap();
        send(&mut supervisor, provision).unwrap();
        let ready: Ready = receive(&mut supervisor).unwrap();
        let pin = b64::decode(&provision.pin().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        assert!(ready.verifies(&key.public(), pin, challenge, sent, SystemClock.now()));
        Self { line, child, ready }
    }
    fn vote(&mut self, r: &Request) -> Option<Vote> {
        send(&mut self.line, &Question::Grant(Box::new(r.clone()))).ok()?;
        receive(&mut self.line).ok()?
    }
}
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.line.shutdown(std::net::Shutdown::Both);
        let _ = self.child.wait();
    }
}

fn intent(app: &App, access: &Access, p: &Proposal) -> String {
    app.sign(&app.header(),&serde_json::json!({"htm":"POST","htu":access.url(&p.grant),"iat":p.issued,"jti":b64::encode(p.ballot().digest),"iams_change":{"user":access.username,"role":access.role.name}}))
}

struct Site {
    login: admission::Login,
    access: Access,
    app: App,
    user: User,
    role: Role,
    ops: Operators,
    operator: OperatorSecret,
    request: Request,
    view: View,
    certificate: Certificate,
    lease: Lease,
    snapshot: Snapshot,
}
impl Site {
    fn provision(&self, checkpoint: Option<&Checkpoint>) -> Provision {
        Provision {
            domain: self.request.proposal.domain.clone(),
            recorded: self.ops.clone(),
            root: self.lease.history[0].pin().unwrap(),
            challenge: self.lease.challenge,
            lease: self.lease.clone(),
            facts: Facts::Grant(Box::new(self.snapshot.clone())),
            checkpoint: checkpoint.cloned(),
        }
    }

    async fn new(
        keys: &[KeeperSecret; 5],
        executor: [u8; 32],
        key: &iams_crypto::SigningKey,
        lease_seconds: u64,
    ) -> Self {
        Self::new_on(
            keys,
            executor,
            key,
            crate::common::default_store().await,
            lease_seconds,
        )
        .await
    }
    async fn new_on(
        keys: &[KeeperSecret; 5],
        executor: [u8; 32],
        key: &iams_crypto::SigningKey,
        raw: std::sync::Arc<dyn iams_core::Store>,
        lease_seconds: u64,
    ) -> Self {
        let operator = OperatorSecret::generate();
        let public = keys.each_ref().map(KeeperSecret::public);
        let ops: Operators = serde_json::from_value(serde_json::json!({
            "keys":[operator.public().to_string()],"needed":1,"recovery":[],
            "keepers":public.each_ref().map(ToString::to_string)
        }))
        .unwrap();
        let (login, app, user, access) = admission::prepare_on(raw).await;
        let role = access.role.clone();
        let now = SystemClock.now();
        let (grant, _) =
            Grant::derive(access.actor, &user, &role, access.digest().unwrap()).unwrap();
        let domain = Domain {
            cluster: *random::bytes(),
            epoch: 1,
            roster: Roster::new(public).unwrap().digest(),
            policy: grant_policy(&ops).unwrap(),
            executor,
            ordering: key.verifying_key().to_bytes().try_into().unwrap(),
        };
        let transition = Transition {
            from: None,
            to: domain.clone(),
            issued: now,
            expires: now + 30,
            id: *random::bytes(),
        };
        let certificate = Certificate {
            operators: vec![operator.sign(&transition.bytes())],
            old: Vec::new(),
            new: keys
                .iter()
                .map(|k| transition.ballot().sign(k, true))
                .collect(),
            transition,
        };
        assert!(certificate.verifies(None, &ops, &ops, now));
        let lease = Lease::bootstrap(
            Installed {
                certificate: certificate.clone(),
                recorded: ops.clone(),
                at: now,
            },
            key,
            *random::bytes(),
            now + lease_seconds,
        )
        .unwrap();
        let snapshot = Snapshot::attest(key, &domain, &user, access.clone(), now).unwrap();
        let view = snapshot.verify(&domain, &ops, now).unwrap();
        assert!(snapshot.verify(&domain, &ops, now + 60).is_none());
        let mut altered = snapshot.clone();
        altered.access.actor_revision += 1;
        assert!(altered.verify(&domain, &ops, now).is_none());
        altered = snapshot.clone();
        altered.grant.after[0] ^= 1;
        assert!(altered.verify(&domain, &ops, now).is_none());
        let mut changed_domain = domain.clone();
        changed_domain.epoch += 1;
        assert!(snapshot.verify(&changed_domain, &ops, now).is_none());
        let proposal = Proposal {
            domain,
            id: *random::bytes(),
            grant,
            issued: now,
            expires: now + 30,
        };
        let approvals = vec![operator.sign(&proposal.bytes())];
        let intent = intent(&app, &access, &proposal);
        Self {
            login,
            user,
            role,
            ops,
            operator,
            access,
            app,
            request: Request {
                intent,
                proposal,
                approvals,
            },
            view,
            certificate,
            lease,
            snapshot,
        }
    }
}
fn refuse_bad_provisioning(dir: &Path, site: &Site, key: &KeeperSecret) {
    let path = dir.join("denied");
    let private = dir.join("denied.key");
    iams_server::keystore::write_private(&path, b"").unwrap();
    iams_server::keystore::write_private(&private, key.to_text().as_bytes()).unwrap();
    let mut bad_pin = site.provision(None);
    let original = bad_pin.pin().unwrap();
    let Facts::Grant(facts) = &mut bad_pin.facts else {
        unreachable!()
    };
    facts.access.username = "somebody else".to_string();
    let mut missing = site.provision(None);
    missing.lease.history[0].certificate.new.pop();
    let mut changed = site.provision(None);
    let Facts::Grant(facts) = &mut changed.facts else {
        unreachable!()
    };
    facts.grant.revision += 1;
    for (pin, provision) in [
        ("-".repeat(43), site.provision(None)),
        (original, bad_pin),
        (missing.pin().unwrap(), missing),
        (changed.pin().unwrap(), changed),
    ] {
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        ours.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let (mut supervisor, boot) = UnixStream::pair().unwrap();
        supervisor
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        supervisor
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let challenge: [u8; 32] = *random::bytes();
        let child = Command::new(crate::IAMS)
            .arg("voter")
            .arg("--journal")
            .arg(&path)
            .arg("--key")
            .arg(&private)
            .arg("--pin")
            .arg(pin)
            .env_clear()
            .stdin(OwnedFd::from(boot))
            .stdout(OwnedFd::from(theirs))
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        supervisor.write_all(&challenge).unwrap();
        send(&mut supervisor, &provision).unwrap();
        supervisor.shutdown(std::net::Shutdown::Write).unwrap();
        ours.shutdown(std::net::Shutdown::Write).unwrap();
        let mut response = Vec::new();
        ours.read_to_end(&mut response).unwrap();
        let result = child.wait_with_output().unwrap();
        assert!(!result.status.success());
        assert_eq!(result.stderr, b"error: voter stopped\n");
        assert!(response.is_empty());
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
    }
}

struct Decisions {
    started: [Ready; 5],
    grants: Vec<Vote>,
    end: EndSession,
    revoked: Vec<Vote>,
}

async fn relays(
    request: Option<&Request>,
    keys: &[KeeperSecret; 5],
    peers: &[Peer; 5],
) -> partitions::Connections {
    use iams_server::link::{LinkKey, votes::Remote};
    use tokio::net::TcpListener;
    use tokio::task::JoinSet;
    let coordinator = LinkKey::generate();
    let mut servers = JoinSet::new();
    let mut remotes = Vec::new();
    let mut processes = Vec::new();
    let delays: [std::sync::Arc<std::sync::atomic::AtomicU32>; 5] = Default::default();
    for (i, peer) in peers.iter().enumerate() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = partitions::path(
            &mut servers,
            listener.local_addr().unwrap(),
            delays[i].clone(),
        )
        .await;
        let (relay, pinned) = partitions::Relay::launch(listener, &peer.line, coordinator.public());
        processes.push(relay);
        let remote = Remote::new(&coordinator, address, pinned, keys[i].public()).unwrap();
        if let (0, Some(request)) = (i, request) {
            let other = LinkKey::generate();
            // Independent checks of both directions of the TLS handshake
            // and of the vote identity behind an authenticated relay.
            for wrong in [
                Remote::new(&other, address, pinned, keys[0].public()),
                Remote::new(&coordinator, address, other.public(), keys[0].public()),
                Remote::new(&coordinator, address, pinned, keys[1].public()),
            ] {
                assert!(wrong.unwrap().ask(request).await.is_none());
            }
        }
        remotes.push(remote);
    }
    partitions::Connections::new(processes, servers, remotes, delays)
}

async fn over_tls(site: &Site, keys: &[KeeperSecret; 5], peers: &[Peer; 5]) -> Decisions {
    use iams_server::operators::quorum::collect::{Collector, Stop};
    use tokio::task::JoinSet;
    let mut connections = relays(Some(&site.request), keys, peers).await;
    let remotes = &connections.remotes;
    let mut calls = JoinSet::new();
    for (i, remote) in remotes.iter().cloned().enumerate() {
        let r = site.request.clone();
        calls.spawn(async move { (i, remote.ask(&r).await.unwrap()) });
    }
    let mut all = Vec::new();
    while let Some(result) = calls.join_next().await {
        all.push(result.unwrap());
    }
    all.sort_by_key(|(i, _)| *i);

    // Exercise both sides of a 3-2 split, all sides of a 2-2-1 split
    // and recovery through real loopback connections. No simulated yes.
    let proposal = Question::Grant(Box::new(site.request.clone()));
    for side in [0b00011, 0b11100, 0b01100, 0b10000, 0b11111] {
        connections.faults.select(side);
        let result = connections
            .network
            .ask(Context::Grants(&site.view), &proposal)
            .await;
        if side.count_ones() < 3 {
            assert_eq!(result.unwrap_err(), Stop::Insufficient);
        } else {
            assert!(
                site.view
                    .permits(&site.request, &result.unwrap().votes, SystemClock.now())
            );
        }
    }
    connections.faults.delay(0, 200);
    connections.faults.delay(1, 200);
    let result = connections
        .network
        .ask(Context::Grants(&site.view), &proposal)
        .await
        .unwrap();
    assert!(
        site.view
            .permits(&site.request, &result.votes, SystemClock.now())
    );
    connections.faults.reachable(5);
    let collector = Collector::default();
    for reachable in [5, 4, 3, 2, 1, 3] {
        let set = std::array::from_fn(|i| {
            let r = site.request.clone();
            let remote = remotes[i].clone();
            (keys[i].public(), async move {
                if i < 5 - reachable {
                    None
                } else {
                    remote.ask(&r).await
                }
            })
        });
        let responses = collector
            .collect(&site.view, &site.request, set, Duration::from_secs(4))
            .await;
        if reachable < 3 {
            assert_eq!(responses.unwrap_err(), Stop::Insufficient);
        } else {
            let responses = responses.unwrap();
            assert!(
                site.view
                    .permits(&site.request, &responses.votes, SystemClock.now())
            );
        }
    }
    // A session end can never consume a grant approval, even under the same
    // authorization snapshot. An operator must approve the separate operation.
    let end = |id| {
        let change = Revocation::new(&site.view, id, SystemClock.now()).unwrap();
        EndSession {
            approvals: vec![site.operator.sign(&change.bytes())],
            change,
        }
    };
    let duplicate = Question::Revoke(Box::new(end(site.request.proposal.id)));
    assert!(remotes[4].question(&duplicate).await.is_none());
    let end = end(*random::bytes());
    let mut unsigned = end.clone();
    unsigned.approvals.clear();
    assert!(
        remotes[4]
            .question(&Question::Revoke(Box::new(unsigned)))
            .await
            .is_none()
    );
    let q = Question::Revoke(Box::new(end.clone()));
    let set = std::array::from_fn(|i| {
        let remote = remotes[i].clone();
        let q = q.clone();
        (keys[i].public(), async move {
            if i < 2 {
                None
            } else {
                remote.question(&q).await
            }
        })
    });
    let revoked = collector
        .ask(Context::Grants(&site.view), &q, set, Duration::from_secs(4))
        .await
        .unwrap()
        .votes;
    assert!(
        !site
            .view
            .permits(&site.request, &revoked, SystemClock.now())
    );
    assert!(end.permits(&site.view, &revoked, SystemClock.now()));
    assert!(revoked.contains(&remotes[4].question(&q).await.unwrap()));
    let mut altered = end.clone();
    altered.change.revision += 1;
    assert!(!altered.permits(&site.view, &revoked, SystemClock.now()));
    connections.shutdown().await;
    for peer in peers {
        peer.line.set_nonblocking(false).unwrap();
    }
    Decisions {
        started: peers.each_ref().map(|p| p.ready.clone()),
        grants: all.into_iter().map(|(_, v)| v).collect(),
        end,
        revoked,
    }
}

async fn collect(site: &Site, keys: &[KeeperSecret; 5], votes: &[Vote]) {
    use iams_server::operators::quorum::collect::{Collector, Stop};
    let collector = Collector::default();
    let ask = |yes: usize, slow: bool| {
        std::array::from_fn(|i| {
            let response = votes[i].clone();
            (keys[i].public(), async move {
                if i < yes {
                    Some(response)
                } else if slow {
                    std::future::pending().await
                } else {
                    None
                }
            })
        })
    };
    let request = &site.request;
    let within = Duration::from_secs(3);
    for reachable in [5, 4, 3] {
        let responses = collector
            .collect(&site.view, request, ask(reachable, true), within)
            .await
            .unwrap();
        assert!(
            site.view
                .permits(request, &responses.votes, SystemClock.now())
        );
        assert_eq!(responses.votes.len(), 3);
    }
    assert_eq!(
        collector
            .collect(&site.view, request, ask(2, false), within)
            .await
            .unwrap_err(),
        Stop::Insufficient
    );
    assert_eq!(
        collector
            .collect(
                &site.view,
                request,
                ask(2, true),
                Duration::from_millis(250)
            )
            .await
            .unwrap_err(),
        Stop::Deadline
    );
    let stale = std::array::from_fn(|i| {
        let mut vote = votes[i].clone();
        vote.ballot.epoch += 1;
        (keys[i].public(), async move { Some(vote) })
    });
    assert_eq!(
        collector
            .collect(&site.view, request, stale, within)
            .await
            .unwrap_err(),
        Stop::Insufficient
    );
    let mut duplicates = ask(5, false);
    duplicates[0].0 = keys[1].public();
    assert_eq!(
        collector
            .collect(&site.view, request, duplicates, within)
            .await
            .unwrap_err(),
        Stop::Invalid
    );
    let mut late = ask(2, true);
    late[0].0 = keys[2].public();
    late[2].0 = keys[0].public();
    assert_eq!(
        collector
            .collect(&site.view, request, late, Duration::ZERO)
            .await
            .unwrap_err(),
        Stop::Deadline
    );
    // Hold every permit with a pending collection and cancel them all.
    // No sleeps or races with a timer are required to reproduce overload.
    let mut in_flight: Vec<_> = (0..16)
        .map(|_| Box::pin(collector.collect(&site.view, request, ask(0, true), within)))
        .collect();
    std::future::poll_fn(|cx| {
        for call in &mut in_flight {
            assert!(call.as_mut().poll(cx).is_pending());
        }
        std::task::Poll::Ready(())
    })
    .await;
    assert_eq!(collector.counts().in_flight, 16);
    assert_eq!(
        collector
            .collect(&site.view, request, ask(5, false), within)
            .await
            .unwrap_err(),
        Stop::Busy
    );
    drop(in_flight);
    let counts = collector.counts();
    assert_eq!(counts.peak, 16);
    assert_eq!(counts.in_flight, 0);
    assert_eq!(counts.busy, 1);
    assert_eq!(counts.completed, 3);
    assert_eq!(counts.timed_out, 2);
    assert_eq!(counts.denied, 3);
    assert!(counts.stale_replies >= 3);
    assert!(counts.total_latency > Duration::ZERO);
}

pub fn run() {
    if std::env::args().nth(1).as_deref() == Some("--measure") {
        return measure::benchmark(&std::env::var("IAMS_TEST_DATABASE_URL").unwrap());
    }
    if std::env::args().nth(1).as_deref() == Some("--online") {
        return tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(ordering::live::exercise(
                &std::env::var("IAMS_TEST_DATABASE_URL").unwrap(),
            ));
    }
    if std::env::args().nth(1).as_deref() == Some("--oidc") {
        return issuance::run(&std::env::var("IAMS_TEST_DATABASE_URL").unwrap());
    }
    let dir = tempfile::tempdir().unwrap();
    let keys = std::array::from_fn(|_| KeeperSecret::generate());
    let signer = signer::Signer::start();
    let order_key = iams_crypto::SigningKey::generate(Algorithm::EdDSA);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let site = runtime.block_on(Site::new(
        &keys,
        sha256(signer.public.to_bytes()),
        &order_key,
        // It has to run out before the grant proposal does, which is after 30 seconds. All that
        // needs it takes up to 10 seconds, and on a slow machine 15.
        20,
    ));
    refuse_bad_provisioning(dir.path(), &site, &keys[0]);
    let mut second = site.access.clone();
    second.role = site.login.alternative.clone();
    let second = Snapshot::attest(
        &order_key,
        &site.request.proposal.domain,
        &site.user,
        second,
        site.request.proposal.issued,
    )
    .unwrap();
    signer.rejected(&site, &order_key);
    signer.provision(&site, &second, &order_key);
    let path = |i: usize| dir.path().join(i.to_string());
    let mut peers: [Peer; 5] = std::array::from_fn(|i| {
        iams_server::keystore::write_private(&path(i), b"").unwrap();
        Peer::start(&keys[i], &site, &path(i), None)
    });
    let r = &site.request;
    let decisions = runtime.block_on(over_tls(&site, &keys, &peers));
    let votes = decisions.grants.clone();
    for (v, k) in votes.iter().zip(&keys) {
        assert!(v.yes && v.authentic(&k.public()))
    }
    runtime.block_on(collect(&site, &keys, &votes));
    let now = SystemClock.now();
    let apply = |votes: &[Vote]| site.view.apply(r, votes, now, &site.user, &site.role);
    assert!(apply(&votes[..2]).is_none());
    // A valid reservation cannot make up a missing vote. Conversely, even
    // all five votes cannot stand in for the orderer's signature.
    let reserve = |nonce| Receipt::reserve(&order_key, &r.proposal, now, nonce);
    assert!(signer.issue(r, &votes[..2], reserve).is_none());
    assert!(
        signer
            .issue(r, &votes, |nonce| {
                let mut altered = reserve(nonce)?;
                altered.signature[0] ^= 1;
                Some(altered)
            })
            .is_none()
    );
    assert!(apply(&votes[2..]).unwrap().has_role(site.role.id, now));
    assert!(!site.view.permits(r, &votes, r.proposal.expires));
    assert!(!site.view.permits(r, &votes, r.proposal.issued - 1));
    let mut bad = r.clone();
    bad.approvals.clear();
    assert!(peers[0].vote(&bad).is_none());
    assert!(!site.view.permits(&bad, &votes, now));
    let mut unbound = r.clone();
    unbound.intent = site
        .app
        .proof("POST", &site.access.url(&r.proposal.grant), None, now);
    assert!(peers[1].vote(&unbound).is_none());
    assert!(!site.view.permits(&unbound, &votes, now));
    // A separate observer retains a signed checkpoint before shutdown.
    let (_, _, checkpoint): (Proposal, Vote, Checkpoint) =
        serde_json::from_slice(&std::fs::read(path(0)).unwrap()).unwrap();
    assert!(checkpoint.follows(&keys[0].public(), None, &votes[0]));
    drop(peers);
    let mut restarted = Peer::start(&keys[0], &site, &path(0), Some(&checkpoint));
    assert_eq!(restarted.vote(r).unwrap(), votes[0]);
    let mut other = r.clone();
    other.proposal.id = *random::bytes();
    other.intent = intent(&site.app, &site.access, &other.proposal);
    other.approvals = vec![site.operator.sign(&other.proposal.bytes())];
    assert!(!restarted.vote(&other).unwrap().yes);
    assert!(!site.view.permits(&other, &votes, now));
    for (i, key) in keys.iter().enumerate() {
        let audit = std::fs::read_to_string(path(i)).unwrap();
        assert!(!audit.contains(&*key.to_text()));
        assert!(!audit.contains(&site.user.username));
        assert!(!audit.contains(&*site.login.token));
        assert!(!audit.contains(crate::common::PASSWORD));
        assert!(!audit.contains(site.user.password_hash.as_deref().unwrap()));
    }
    drop(restarted);
    // Somebody shortens the journal of a stopped voter, and it goes on where it was.
    let journal = |n: usize, more: &[&str]| {
        let mut command = Command::new(crate::IAMS);
        command.arg("quorum-journal").arg(path(n));
        command.arg("--key").arg(path(n).with_extension("key"));
        command.args(more).env_clear().stdin(Stdio::null());
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        command.spawn().unwrap()
    };
    let noted = dir.path().join("noted");
    let note = |checkpoint: &Checkpoint| {
        std::fs::write(&noted, serde_json::to_vec(checkpoint).unwrap()).unwrap();
        format!("--checkpoint={}", noted.display())
    };
    let stale = journal(0, &[&note(&checkpoint)])
        .wait_with_output()
        .unwrap();
    assert!(!stale.status.success() && stale.stdout.is_empty());
    let last = std::fs::read_to_string(path(0)).unwrap();
    let (_, _, checkpoint): (Proposal, Vote, Checkpoint) =
        serde_json::from_str(last.lines().last().unwrap()).unwrap();
    let done = journal(0, &[&note(&checkpoint)])
        .wait_with_output()
        .unwrap();
    assert!(done.status.success(), "{done:?}");
    let shorter: Checkpoint = serde_json::from_slice(&done.stdout).unwrap();
    assert_eq!(shorter.count, checkpoint.count + 1);
    let mut restarted = Peer::start(&keys[0], &site, &path(0), Some(&shorter));
    // It was too late for that, or the answer is still the same.
    assert!(restarted.vote(r).is_none_or(|vote| vote == votes[0]));
    drop(restarted);
    // Another one has crashed in the middle of an entry.
    use std::io::Write;
    let crashed = std::fs::File::options().append(true).open(path(1));
    crashed.unwrap().write_all(b"[{\"domain\":").unwrap();
    let repair = journal(1, &["--after-a-crash"]);
    println!("five confined voters, two/three decisions, expiry and restart passed");
    iams_core::conformance::observed("five-voters");
    crate::worker::observed_worker("release-voters", "coverage-voters");
    let repaired = std::thread::spawn(move || repair.wait_with_output().unwrap());
    if let Ok(url) = std::env::var("IAMS_TEST_DATABASE_URL") {
        runtime.block_on(async {
            tokio::time::timeout(
                Duration::from_secs(45),
                ordering::exercise(&url, &site, &decisions, &keys, signer, second, order_key),
            )
            .await
            .unwrap()
        });
        iams_core::conformance::observed("pg-ordering");
        runtime.block_on(ordering::live::exercise(&url));
        iams_core::conformance::observed("pg-live-grants");
        issuance::run(&url);
        iams_core::conformance::observed("pg-issuer");
    } else {
        eprintln!("skipped PostgreSQL quorum fixture: IAMS_TEST_DATABASE_URL unset");
    }
    let repaired = repaired.join().unwrap();
    assert!(repaired.status.success(), "{repaired:?}");
    let head: Checkpoint = serde_json::from_slice(&repaired.stdout).unwrap();
    assert!(head.authentic(&keys[1].public()) && head.at >= now + 30);
}
