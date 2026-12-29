//! Cold decisions. No process has seen this proposal before the HTTP
//! request enters the filter. The orderer is contacted only on quorum.
use super::*;
use axum::http::StatusCode;
use iams_crypto::SigningKey;

async fn fresh(url: &str, split: bool) {
    let keys = std::array::from_fn(|_| KeeperSecret::generate());
    let key = SigningKey::generate(Algorithm::EdDSA);
    let mut signer = Signer::start();
    let site = Site::new(&keys, sha256(signer.public.to_bytes()), &key).await;
    signer.provision(&site, &site.snapshot);
    let (order, store, _) = initialize(url, &site, signer, key).await;
    let dir = tempfile::tempdir().unwrap();
    let peers = std::array::from_fn(|i| {
        let path = dir.path().join(i.to_string());
        iams_server::keystore::write_private(&path, b"").unwrap();
        Peer::start(&keys[i], &site, &path, None)
    });
    let mut links = relays(None, &keys, &peers).await;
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
    drop(client);
    task.await.unwrap().unwrap();
    assert!(child.wait().unwrap().success());
    links.servers.shutdown().await;
    drop(peers);
    query(&format!("DROP SCHEMA {} CASCADE", order.schema))
        .execute(&order.pool)
        .await
        .unwrap();
}
pub(in crate::fixture) async fn exercise(url: &str) {
    for split in [false, true] {
        tokio::time::timeout(Duration::from_secs(35), fresh(url, split))
            .await
            .unwrap();
    }
    println!(
        "PostgreSQL online grant: both screened HTTP paths held at two, committed at three excluding K1, deduplicated at five"
    );
}
