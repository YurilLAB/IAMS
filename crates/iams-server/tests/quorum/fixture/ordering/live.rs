//! Cold decisions. The independent worker is provisioned with one exact
//! proposal. No vote is collected until the HTTP request crosses the filter.
use super::*;
use axum::http::StatusCode;
use iams_crypto::SigningKey;

async fn fresh(url: &str, split: bool) {
    let keys = std::array::from_fn(|_| KeeperSecret::generate());
    let key = SigningKey::generate(Algorithm::EdDSA);
    let signer = Signer::start();
    let site = Site::new(&keys, sha256(signer.public.to_bytes()), &key).await;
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
    let endpoint = worker.remote.clone();
    let mut links = relays(None, &keys, &peers).await;
    let porter = Arc::new(GrantPorter::online(
        endpoint.clone(),
        site.view.clone(),
        site.request.clone(),
        links.network.clone(),
    ));
    let (client, (task, mut child)) = channel(split, porter).await;
    let submit = || admission::submit(&site, &site.view, &site.request, client.clone());
    assert!(client.update_user(site.user.clone()).await.is_err());
    assert_eq!(links.network.counts().completed, 0);
    assert_eq!(links.network.counts().denied, 0);
    for reachable in [2, 3, 5] {
        links.reachable(reachable);
        let status = submit().await;
        let result = endpoint.outcome.lock().unwrap().take();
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
            assert_eq!(status, StatusCode::NO_CONTENT);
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
    // Even the exact previously successful bundle cannot release a
    // recorded result after an emergency hold, including across restart.
    let votes = query(&format!("SELECT votes FROM {}.receipts", order.schema))
        .fetch_one(&order.pool)
        .await
        .unwrap()
        .get::<Json<Vec<Vote>>, _>("votes")
        .0;
    let digest = site.request.proposal.ballot().digest;
    let denied = |r| assert!(matches!(r, approval::ResultOfGrant::Denied));
    denied(endpoint.submit.submit(digest, &votes[..2]).await.unwrap());
    denied(endpoint.submit.submit([0; 32], &votes).await.unwrap());
    // Newly broadened rights must stop even an already ordered result.
    let privilege = format!("UPDATE(epoch) ON {}.fence", order.schema);
    let login = &writer.writer.login;
    query(&format!("GRANT {privilege} TO {login}"))
        .execute(&order.pool)
        .await
        .unwrap();
    denied(endpoint.submit.submit(digest, &votes).await.unwrap());
    query(&format!("REVOKE {privilege} FROM {login}"))
        .execute(&order.pool)
        .await
        .unwrap();
    assert!(matches!(
        endpoint.submit.submit(digest, &votes).await.unwrap(),
        approval::ResultOfGrant::Recorded(_)
    ));
    assert_eq!(worker.control.status().unwrap().denied, 3);
    let head = worker.control.hold().unwrap();
    assert!(worker.control.status().unwrap().held);
    denied(endpoint.submit.submit(digest, &votes).await.unwrap());
    let stopped = worker.control.status().unwrap();
    assert_eq!(
        (stopped.denied, stopped.commits, stopped.recorded),
        (4, 1, 2)
    );
    worker.stop();
    let again = worker::Worker::launch(&order, &site, url, &writer, dir.path(), head).await;
    denied(again.remote.submit.submit(digest, &votes).await.unwrap());
    again.stop();
    drop(client);
    task.await.unwrap().unwrap();
    assert!(child.wait().unwrap().success());
    links.shutdown().await;
    drop(peers);
    query(&format!("DROP SCHEMA {} CASCADE", order.schema))
        .execute(&order.pool)
        .await
        .unwrap();
    writer.retire(&order.pool).await;
}
pub(in crate::fixture) async fn exercise(url: &str) {
    for split in [false, true] {
        tokio::time::timeout(Duration::from_secs(35), fresh(url, split))
            .await
            .unwrap();
    }
    println!(
        "PostgreSQL confined orderer, separate signer, live ACL fence and held restart passed"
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
    let site = Site::new_on(&keys, executor, &key, Arc::new(auth.clone())).await;
    let observation = if let Some(signer) = signer.take() {
        signer.provision(&site, &site.snapshot, &key);
        pids.push(signer.pid());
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
        let endpoint = Arc::new(Endpoint {
            order: order.clone(),
            outcome: Default::default(),
            alarms: Default::default(),
        });
        let porter = Arc::new(GrantPorter::online(
            endpoint.clone(),
            site.view.clone(),
            site.request.clone(),
            links.network.clone(),
        ));
        let (client, (task, mut child)) = channel(false, porter).await;
        pids.push(child.id());
        case.setup(&links);
        let start = Start::new(pids);
        if case == Case::Recovered {
            links.reachable(2);
            assert_eq!(
                admission::trial(&site, Some(client.clone())).await,
                StatusCode::FORBIDDEN
            );
            assert!(endpoint.outcome.lock().unwrap().is_none());
            links.reachable(5);
        }
        let status = admission::trial(&site, Some(client.clone())).await;
        let mut sample = start.finish(&client);
        let counts = links.network.counts();
        sample.timeouts = counts.timed_out;
        sample.voter_peak = counts.peak;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(counts.completed, 1);
        assert_eq!(counts.denied, u64::from(case == Case::Recovered));
        assert_eq!(
            endpoint.outcome.lock().unwrap().take(),
            Some(Outcome::Committed)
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
        task.await.unwrap().unwrap();
        assert!(child.wait().unwrap().success());
        links.shutdown().await;
        drop(peers);
        measure::discard(pool, &order.schema).await;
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
