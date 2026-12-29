//! Check the signer and the live decision register over a fresh challenge.
//! The CLI reads only the public pins and a bounded proof from stdin.
use super::*;
use iams_server::operators::quorum::order::tokens::process::{Control, Plan};
use std::{
    io::Write,
    process::{Output, Stdio},
};

fn verify(config: &Path, challenge: [u8; 32], proof: &[u8]) -> Output {
    observe(config, challenge, proof, false)
}

fn observe(config: &Path, challenge: [u8; 32], proof: &[u8], metrics: bool) -> Output {
    let mut child = Command::new(crate::IAMS)
        .env_clear()
        .arg("quorum-status")
        .args(metrics.then_some("--metrics"))
        .arg("-c")
        .arg(config)
        .arg(format!("--challenge={}", b64::encode(challenge)))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(proof).unwrap();
    child.wait_with_output().unwrap()
}

pub(super) fn profile(plan: &Plan) -> String {
    let current =
        Lease::domain_pin(&plan.lease.history.last().unwrap().certificate.transition.to).unwrap();
    format!(
        r#"[server]
keeper_quorum = true
scan_errands = true
isolation = "require"
[quorum_oidc]
version = 1
enrollment = "{}"
domain = "{}"
startup = "{}"
"#,
        b64::encode(plan.root),
        b64::encode(current),
        b64::encode(plan.startup)
    )
}

pub(super) async fn exercise(
    plan: &Plan,
    channel: &mut Control,
    pool: &PgPool,
    dir: &Path,
    links: &super::super::partitions::Connections,
) {
    let domain = &plan.lease.history.last().unwrap().certificate.transition.to;
    let current = Lease::domain_pin(domain).unwrap();
    let config = dir.join("issuer.toml");
    let document = profile(plan);
    std::fs::write(&config, &document).unwrap();
    let local = |command: &str| {
        Command::new(crate::IAMS)
            .env_clear()
            .args([command, "-c"])
            .arg(&config)
            .output()
            .unwrap()
    };
    assert!(local("check-config").status.success());
    assert!(!local("serve").status.success());
    let configured = local("quorum-status");
    assert!(configured.status.success());
    assert!(String::from_utf8(configured.stdout).unwrap().contains(
        "scope=oidc_issuer profile_configured=true live_proof=false active_epoch=unknown"
    ));
    assert!(channel.observe([0; 32]).unwrap().is_none());
    let change = format!(
        "UPDATE {}.startup SET published=published+$1 WHERE singleton",
        plan.database.schema
    );
    for delta in [1_i64, -1] {
        assert_eq!(
            query(&change)
                .bind(delta)
                .execute(pool)
                .await
                .unwrap()
                .rows_affected(),
            1
        );
        if delta == 1 {
            assert!(channel.observe(*random::bytes()).unwrap().is_none());
        }
    }
    let nonce = *random::bytes();
    let proof = channel.observe(nonce).unwrap().unwrap();
    let at = SystemClock.now();
    assert_eq!(
        proof
            .verify_issuer(plan.root, current, plan.startup, nonce, at)
            .unwrap()
            .0,
        domain.epoch
    );
    assert!(
        proof
            .verify(plan.root, current, plan.startup, nonce, at)
            .is_none()
    );
    let encoded = serde_json::to_vec(&proof).unwrap();
    let result = verify(&config, nonce, &encoded);
    assert!(result.status.success() && result.stderr.is_empty());
    let text = String::from_utf8(result.stdout).unwrap();
    assert!(text.starts_with("scope=oidc_issuer signer_and_orderer_verified=true active_epoch=1 eligible_voters=5 threshold=3 "));
    assert!(text.contains("reachability=unknown service_wide_enforcement=false"));
    assert!(text.len() < 240);
    for secret in [nonce, plan.root, current, plan.startup, plan.retry.unwrap()] {
        assert!(!text.contains(&b64::encode(secret)));
    }
    for rejected in [
        verify(&config, *random::bytes(), &encoded),
        verify(&config, nonce, &[b'x'; 4097]),
        verify(&config, nonce, b"{}"),
    ] {
        assert!(!rejected.status.success() && rejected.stdout.is_empty());
        assert_eq!(rejected.stderr, b"error: issuer readiness proof rejected\n");
    }
    for n in [0, 2, 3, 4, 5] {
        links.faults.reachable(n);
        let fresh = *random::bytes();
        let status = channel.observe(fresh).unwrap().unwrap();
        let survey = links.network.survey(&status).await.unwrap();
        let input = serde_json::to_vec(&survey).unwrap();
        let verified = verify(&config, fresh, &input);
        assert!(verified.status.success() && verified.stderr.is_empty());
        let text = String::from_utf8(verified.stdout).unwrap();
        assert!(
            text.contains(&format!(
                "responding_voters={n} threshold_observed={} service_wide_enforcement=false",
                n >= 3
            )),
            "{text}"
        );
        assert!(text.len() < 240 && !text.contains(&b64::encode(fresh)));
        let metrics = observe(&config, fresh, &input, true);
        assert!(metrics.status.success() && metrics.stderr.is_empty());
        let samples = String::from_utf8(metrics.stdout).unwrap();
        assert!(samples.contains(&format!(
            "iams_quorum_responding_voters{{scope=\"oidc_issuer\"}} {n}\n"
        )));
        assert!(!samples.contains(&b64::encode(fresh)) && samples.len() < 2048);
        assert!(!verify(&config, nonce, &input).status.success());
        let stale = observe(&config, nonce, &input, true);
        assert!(!stale.status.success() && stale.stdout.is_empty());
    }
    let counts = links.network.counts();
    assert_eq!(
        (counts.completed, counts.denied, counts.in_flight),
        (0, 0, 0)
    );
    iams_core::conformance::observed("pg-issuer-voter-status");
    std::fs::write(&config, document.replace("quorum_oidc", "quorum_grants")).unwrap();
    let crossed = verify(&config, nonce, &encoded);
    assert!(!crossed.status.success() && crossed.stdout.is_empty());
    assert_eq!(crossed.stderr, b"error: grant readiness proof rejected\n");
    let status = channel.status().unwrap();
    assert_eq!((status.prepared, status.released, status.denied), (0, 0, 0));
    iams_core::conformance::observed("pg-issuer-readiness");
}
