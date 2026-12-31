use super::super::measure::{self, Case, Sample, Start};
use super::{
    Algorithm, App, Arc, Bridge, Clock, Context, ISSUER, Installation, KeyRing, Mutex, PgPool,
    Policy, REDIRECT, Row, Schedule, Signer, SigningKey, SystemClock, T, UserId, mpsc, query,
    runtime, sha256,
};
use super::{rights::Access, screened};
use crate::common::*;
use axum::http::{Method, StatusCode, header};
use iams_crypto::jwt;
use iams_mfa::totp;
use iams_server::errands::Client;
use iams_server::operators::quorum::order::tokens::process::credentials::Supervisor;
use iams_store_postgres::{PostgresOptions, PostgresStore};
use serde_json::json;
use zeroize::Zeroizing;

/// Enrollment is prior to the fixture's initial, independently verified epoch.
pub(super) async fn enroll(t: &T) -> Zeroizing<Vec<u8>> {
    let own = access(&sign_in(t, "bob", "openid iams:account").await);
    let begin = send(
        t,
        api(Method::POST, "/account/v1/mfa/totp/enroll", &own, None),
    )
    .await;
    assert_eq!(begin.status, StatusCode::OK);
    let secret =
        Zeroizing::new(totp::decode_secret(begin.json()["secret"].as_str().unwrap()).unwrap());
    let code = totp::code_at(&secret, t.clock.now(), &Default::default());
    let confirm = send(
        t,
        api(
            Method::POST,
            "/account/v1/mfa/totp/confirm",
            &own,
            Some(json!({"code":code})),
        ),
    )
    .await;
    assert_eq!(confirm.status, StatusCode::OK);
    t.clock.set(SystemClock.now());
    secret
}

struct Realm {
    t: T,
    secret: Zeroizing<Vec<u8>>,
    worker: std::thread::JoinHandle<(super::Counts, Option<[u8; 32]>)>,
    faults: super::partitions::Faults,
    reader: Supervisor,
    writer: Supervisor,
    client: Client,
    pids: Vec<u32>,
}
async fn realm(
    url: &str,
    pool: &PgPool,
    schema: &str,
    schedule: Arc<Mutex<Schedule>>,
    split: bool,
    recover: bool,
) -> Realm {
    let raw = Arc::new(
        PostgresStore::connect(
            url,
            PostgresOptions {
                max_connections: 4,
                schema: Some(schema.into()),
                ..Default::default()
            },
        )
        .await
        .unwrap(),
    );
    let prior = setup_on(SystemClock.now() - 31, raw, |s| s).await;
    let secret = enroll(&prior).await;
    let config = prior.state.provider.config.clone();
    let log = audit_log(&prior.audit);
    let signer = Signer::issuer();
    let keys = Arc::new(KeyRing::new(SigningKey::held_elsewhere(
        signer.public.clone(),
    )));
    let service_clock = Arc::new(SystemClock);
    let authority = authority_of(&keys, &config, &service_clock, &log);
    let verifier = SigningKey::generate(Algorithm::EdDSA);
    let client = prior.store.client("portal").await.unwrap().unwrap();
    let subject = prior
        .store
        .user_by_username(prior.tenant, "bob")
        .await
        .unwrap()
        .unwrap()
        .id;
    let policy = Policy {
        subject,
        tenant: prior.tenant,
        issuer: ISSUER.into(),
        client: "portal".into(),
        client_digest: sha256(serde_json::to_vec(&client).unwrap()),
        redirect: sha256(REDIRECT.as_bytes()),
        verifier: verifier.verifying_key().to_bytes().try_into().unwrap(),
        records: authority.records_key().to_bytes().try_into().unwrap(),
        run: authority.release_mark_key().to_bytes().try_into().unwrap(),
    };
    let install = Installation::new(signer, policy);
    install.register(pool, schema).await;
    let access = Access::provision(pool, schema).await;
    if !matches!(*schedule.lock().unwrap(), Schedule::Bench(_)) {
        access.check(pool, url, schema).await;
        if matches!(*schedule.lock().unwrap(), Schedule::Direct(_)) {
            access.evidence_connection(url, schema).await;
        }
    }
    let plan = install.plan(pool, url, schema, &access, None).await;
    let probes = !matches!(*schedule.lock().unwrap(), Schedule::Bench(_));
    let hold_path = install.dir.path().join("holds");
    iams_server::keystore::write_private(&hold_path, b"").unwrap();
    let (mut holds, order_checks, writer_checks) = super::family::Supervisor::launch(
        std::path::Path::new(crate::IAMS),
        &hold_path,
        [0; 32],
        &install.view,
    )
    .unwrap();
    assert_eq!(holds.pending().unwrap(), 0);
    let (writer, credentials) =
        super::worker::credential_porter(&plan, &access, probes, writer_checks);
    assert!(!holds.checkpoint().unwrap().reporter_ready);
    let reporter = holds.take_reporter().unwrap();
    assert!(holds.take_reporter().is_err());
    let (reader, store) =
        super::worker::evidence(plan, subject, credentials, &access, split, reporter).await;
    assert!(holds.checkpoint().unwrap().reporter_ready);
    let (tx, rx) = mpsc::channel(8);
    let roster = Context::Issuer(&install.view).roster().clone();
    let domain = install.provision.domain.clone();
    let url = url.to_owned();
    let schema = schema.to_owned();
    let (ready, ids) = std::sync::mpsc::sync_channel(1);
    let worker = std::thread::spawn(move || {
        runtime().block_on(install.serve(
            url,
            schema,
            rx,
            ready,
            access,
            (holds, order_checks, recover),
        ))
    });
    let (mut pids, online) = ids
        .recv_timeout(std::time::Duration::from_secs(10))
        .unwrap();
    pids.extend(reader.processes());
    pids.extend(writer.processes());
    let faults = online.faults.clone();
    let bridge = Bridge {
        online,
        schedule,
        tx,
    };
    let authority = authority
        .with_external_release(domain, roster, verifier, Box::new(bridge))
        .unwrap();
    let setup = authority_of(&keys, &config, &prior.clock, &log);
    let t = instance_with(
        (Arc::new(store.clone()), service_clock, keys),
        (prior.tenant, prior.secret),
        (prior.audit, log),
        config,
        (setup, prior.clock),
        authority,
        |mut s| {
            // As in the program: whatever this may put into the store is laid down.
            s.provider.pages = None;
            s
        },
    );
    assert!(t.keys.active().verification_only());
    Realm {
        t,
        secret,
        worker,
        reader,
        writer,
        client: store,
        faults,
        pids,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct State {
    issued: i64,
    codes: i64,
    refresh: i64,
    results: i64,
}
impl State {
    pub(super) fn after(self, codes: i64, refresh: i64) -> Self {
        Self {
            issued: self.issued + codes + refresh,
            codes: self.codes + codes,
            refresh: self.refresh + refresh,
            results: self.results + refresh,
        }
    }
}
pub(super) async fn state(pool: &PgPool, schema: &str) -> State {
    let row=query(&format!("SELECT (SELECT count(*) FROM {schema}.releases) AS issued, (SELECT count(*) FROM {schema}.releases WHERE applied) AS applied,
      (SELECT count(*) FROM {schema}.auth_codes) AS codes,
      (SELECT count(*) FROM {schema}.refresh_tokens) AS refresh,
      (SELECT count(*) FROM {schema}.releases WHERE completion IS NOT NULL AND encrypted IS NOT NULL AND reservation IS NOT NULL) AS results"))
        .fetch_one(pool).await.unwrap();
    assert_eq!(row.get::<i64, _>("applied"), row.get::<i64, _>("issued"));
    State {
        issued: row.get("issued"),
        codes: row.get("codes"),
        refresh: row.get("refresh"),
        results: row.get("results"),
    }
}

fn verify(t: &T, r: &Resp) -> String {
    assert_eq!(r.status, StatusCode::OK);
    let value = r.json();
    let token = access(&value);
    let a = t.state.provider.verify_access_token(&token).unwrap();
    assert!(a.used_mfa() && a.cnf.is_some() && a.has_scope("openid"));
    let i: iams_oidc::claims::IdClaims = jwt::decode(
        &t.keys,
        value["id_token"].as_str().unwrap(),
        &jwt::Validation {
            issuer: ISSUER,
            audience: "portal",
            typ: jwt::TYP_ID_TOKEN,
            now: t.state.provider.clock.now(),
            leeway: 0,
        },
    )
    .unwrap();
    assert_eq!(a.sub, i.sub);
    assert_eq!(a.tid, i.tid);
    assert_eq!(i.amr, a.amr);
    let refresh = value["refresh_token"].as_str().unwrap().to_string();
    let audit = serde_json::to_string(&t.audit.records()).unwrap();
    assert!(!audit.contains(&token) && !audit.contains(&refresh) && !audit.contains(PASSWORD));
    refresh
}
fn refused(r: &Resp) {
    assert!(!r.status.is_success());
    assert!(r.header(header::LOCATION).is_empty());
    assert!(
        !r.body.contains("access_token")
            && !r.body.contains("id_token")
            && !r.body.contains("refresh_token")
    );
}

/// Somebody else tries a password for the same account. That is counted in its row, which
/// has nothing to do with what the owner may do.
async fn somebody_guesses(t: &T, pool: &PgPool, schema: &str) {
    let versions = format!("SELECT sum(version)::bigint AS versions FROM {schema}.users");
    let before: i64 = query(&versions).fetch_one(pool).await.unwrap().get(0);
    let flow = start_flow(t, "openid offline_access").await;
    let wrong = submit_password(t, &flow, "bob", "not the one of bob").await;
    assert!(wrong.header(header::LOCATION).is_empty());
    let after: i64 = query(&versions).fetch_one(pool).await.unwrap().get(0);
    assert!(after > before);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Failure {
    Login,
    Redeem,
    Refresh,
    Revoke,
    HoldBeforeWrite,
    HoldBeforeSign,
    EndCode,
    EndRefresh,
    DirectLocal,
    DirectSplit,
    ReplayCode,
    ReplayRefresh,
    LostClient,
    Reconcile,
}
async fn scenario(url: &str, pool: &PgPool, fail: Failure) {
    let schema = format!("p{}", UserId::generate()).replace('-', "");
    let replay = matches!(
        fail,
        Failure::ReplayCode | Failure::ReplayRefresh | Failure::LostClient | Failure::Reconcile
    );
    let path = if replay || matches!(fail, Failure::DirectLocal | Failure::DirectSplit) {
        Schedule::Direct
    } else {
        Schedule::Reach
    };
    let schedule = Arc::new(Mutex::new(path(3)));
    let select = |s| *schedule.lock().unwrap() = s;
    let split = matches!(
        fail,
        Failure::Login
            | Failure::Revoke
            | Failure::DirectSplit
            | Failure::EndRefresh
            | Failure::ReplayRefresh
            | Failure::Reconcile
    );
    let Realm {
        t,
        secret,
        worker,
        mut reader,
        mut writer,
        client: _,
        faults,
        pids: _,
    } = realm(
        url,
        pool,
        &schema,
        schedule.clone(),
        split,
        fail == Failure::Reconcile,
    )
    .await;
    let mut expected = state(pool, &schema).await;
    assert_eq!(expected.issued, 0);
    let direct = matches!(fail, Failure::DirectLocal | Failure::DirectSplit);
    if direct {
        // Somebody has left the page open for too long. They begin again, and nobody is told
        // about an attack.
        let old = start_flow(&t, "openid offline_access").await;
        let sql = format!(
            "UPDATE {schema}.pending_authorizations SET data=jsonb_set(data,'{{expires_at}}',
            to_jsonb((data->>'expires_at')::bigint-900)) WHERE id=$1"
        );
        let done = query(&sql).bind(&old.pending).execute(pool).await;
        assert_eq!(done.unwrap().rows_affected(), 1);
        let late = submit_password(&t, &old, "bob", PASSWORD).await;
        assert!(late.status.is_client_error(), "{}", late.body);
        assert_eq!(reader.status().unwrap().alarms, 0);
        screened::verify_scope(&t).await;
        let status = reader.status().unwrap();
        assert_eq!((status.refused, status.alarms), (4, 4));
        assert_eq!(state(pool, &schema).await, expected);
    }
    let app = App::new(Algorithm::EdDSA);
    let proof = || {
        app.proof(
            "POST",
            &format!("{ISSUER}/token"),
            None,
            t.state.provider.clock.now(),
        )
    };
    let flow = start_flow(&t, "openid offline_access").await;
    let password = submit_password(&t, &flow, "bob", PASSWORD).await;
    assert_eq!(password.status, StatusCode::OK);
    if fail == Failure::DirectLocal {
        // Reproduce a user taking longer than the five-second evidence window.
        tokio::time::sleep(std::time::Duration::from_secs(6)).await;
    }
    let lockout = iams_core::policy::LockoutPolicy::default();
    let somebody = iams_core::model::Browser::New;
    let bob = t.store.user_by_username(t.tenant, "bob").await;
    let bob = bob.unwrap().unwrap().id;
    if direct {
        // Somebody else is trying a password at this very moment.
        let now = t.state.provider.clock.now();
        let gate = t.store.reserve_login_attempt(bob, somebody, now, &lockout);
        assert_eq!(gate.await.unwrap(), iams_core::LoginGate::Reserved);
    }
    let code = totp::code_at(&secret, t.state.provider.clock.now(), &Default::default());
    if fail == Failure::Login {
        select(path(2));
    } else if fail == Failure::HoldBeforeWrite {
        select(Schedule::HoldBeforeWrite);
    }
    let second = send(
        &t,
        post_form(
            "/login/mfa",
            form(&[("pending", &flow.pending), ("code", &code)]),
            &[(header::COOKIE, flow.cookie.clone())],
        ),
    )
    .await;
    if fail == Failure::HoldBeforeWrite {
        refused(&second);
        let row = query(&format!("SELECT count(*) AS n FROM {schema}.releases WHERE NOT applied AND completion IS NOT NULL AND encrypted IS NULL")).fetch_one(pool).await.unwrap();
        assert_eq!(row.get::<i64, _>("n"), 1);
        assert_eq!(writer.status().unwrap().refused, 1);
    } else if fail == Failure::Login {
        refused(&second)
    } else {
        assert_eq!(
            second.status,
            StatusCode::SEE_OTHER,
            "case={fail:?}, clock_delta={}, reader={:?}, writer={:?}",
            t.state.provider.clock.now().abs_diff(SystemClock.now()),
            reader.status(),
            writer.status()
        );
        if direct {
            let user = t
                .store
                .user_by_username(t.tenant, "bob")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(user.attempts.failed_logins, 0);
            // That of somebody else goes on counting until it is over.
            assert_eq!(user.attempts.pending_attempts, 1);
            let over = t.store.release_login_attempt(bob, somebody).await;
            assert!(over.is_ok());
            if fail == Failure::DirectLocal {
                iams_core::conformance::observed("pg-delayed-mfa");
            }
        }
        expected.issued += 1;
        expected.codes += 1;
        screened::confirm_code(&t, pool, &schema).await;
        assert_eq!(state(pool, &schema).await, expected);
        somebody_guesses(&t, pool, &schema).await;
        let mut exchange = exchange_request(&t, &flow, second.header(header::LOCATION));
        exchange
            .headers_mut()
            .insert("dpop", proof().parse().unwrap());
        select(if fail == Failure::EndCode {
            Schedule::EndFamily
        } else if fail == Failure::HoldBeforeSign {
            Schedule::HoldBeforeSign
        } else {
            path(if fail == Failure::Redeem { 2 } else { 5 })
        });
        let pair = send(&t, exchange).await;
        if matches!(
            fail,
            Failure::Redeem | Failure::HoldBeforeSign | Failure::EndCode
        ) {
            refused(&pair)
        } else {
            let mut current = verify(&t, &pair);
            screened::confirm_refresh(&t, pool, &schema).await;
            expected.issued += 1;
            expected.refresh += 1;
            expected.results += 1;
            let alarms = reader.status().unwrap().alarms;
            let steps: &[usize] = if fail == Failure::ReplayCode {
                faults.reachable(0);
                let mut again = exchange_request(&t, &flow, second.header(header::LOCATION));
                again.headers_mut().insert("dpop", proof().parse().unwrap());
                refused(&send(&t, again).await);
                &[2]
            } else if replay
                || matches!(
                    fail,
                    Failure::DirectLocal | Failure::DirectSplit | Failure::EndRefresh
                )
            {
                &[3, 2]
            } else {
                &[5, 4, 3, 5, 2]
            };
            somebody_guesses(&t, pool, &schema).await;
            for &n in steps {
                assert_eq!(state(pool, &schema).await, expected);
                select(if n == 2 && replay {
                    // All keepers are available for a new, legitimate
                    // rotation. The offline hold must still win.
                    assert_eq!(reader.status().unwrap().alarms, alarms + 1);
                    faults.reachable(5);
                    path(5)
                } else if n == 2 && fail == Failure::EndRefresh {
                    Schedule::EndFamily
                } else if n == 2 && fail == Failure::Revoke {
                    Schedule::RevokeWhileVoting
                } else if n == 2 && fail == Failure::Refresh {
                    Schedule::Busy
                } else if n == 4 {
                    Schedule::GuessWhileVoting
                } else {
                    path(n)
                });
                let answer = try_refresh(
                    &t,
                    &current,
                    &[(header::HeaderName::from_static("dpop"), proof())],
                )
                .await;
                if n == 2 {
                    refused(&answer);
                    break;
                }
                let next = verify(&t, &answer);
                assert!(next != current);
                if matches!(fail, Failure::ReplayRefresh | Failure::Reconcile) {
                    faults.reachable(0);
                    let again = try_refresh(
                        &t,
                        &current,
                        &[(header::HeaderName::from_static("dpop"), proof())],
                    )
                    .await;
                    refused(&again);
                } else if fail == Failure::LostClient {
                    // The caller never asks for a subsequent revoke_family.
                    faults.reachable(0);
                    let hash = iams_crypto::hash::fingerprint(&current);
                    assert!(matches!(
                        t.store.consume_refresh(&hash).await,
                        Ok(iams_core::Redemption::Replayed(_))
                    ));
                }
                current = next;
                expected.issued += 1;
                expected.refresh += 1;
                expected.results += 1;
            }
        }
    }
    if fail == Failure::HoldBeforeWrite {
        // Enrollment consumed a setup code before activation. No new
        // credential row may have appeared, including one already used.
        let row = query(&format!(
            "SELECT count(*) AS codes, count(*) FILTER (WHERE NOT used) AS live,
            (SELECT count(*) FROM {schema}.refresh_tokens) AS refresh
            FROM {schema}.auth_codes"
        ))
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(row.get::<i64, _>("codes"), expected.codes);
        assert_eq!(row.get::<i64, _>("refresh"), expected.refresh);
        assert_eq!(row.get::<i64, _>("live"), 0);
    } else {
        assert_eq!(state(pool, &schema).await, expected);
    }
    let health = writer.status().unwrap();
    assert!(health.lease_current && health.epoch == 1);
    if fail == Failure::HoldBeforeWrite {
        // The proof matches. A hold is a legitimate refusal, not a forged errand.
        assert_eq!((health.accepted, health.refused, health.alarms), (0, 1, 0));
    } else if expected.issued == 0 {
        assert_eq!((health.accepted, health.refused, health.alarms), (0, 0, 0));
    } else {
        assert!(
            health.accepted >= expected.issued as u64 && health.refused >= 3 && health.alarms >= 3
        );
    }
    assert_eq!(writer.scan_failure(), None);
    drop(t);
    let (counts, incident) = worker.join().unwrap();
    assert_eq!(incident.is_some(), replay);
    if fail == Failure::Reconcile {
        let row = query(&format!(
            "SELECT count(*) AS n FROM {schema}.refresh_tokens r
            JOIN {schema}.refresh_families f USING(family_id)
            WHERE r.revoked AND f.ended AND r.family_id=$1
            AND (SELECT count(*) FROM {schema}.releases WHERE end_id IS NOT NULL) = 1"
        ))
        .bind(iams_crypto::b64::encode(incident.unwrap()))
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(row.get::<i64, _>("n"), expected.refresh);
        assert_eq!(state(pool, &schema).await, expected);
    } else if let Some(family) = incident {
        // No authoritative revocation or token release can have been
        // fabricated by the local hold, even with all five back online.
        let row = query(&format!(
            "SELECT count(*) AS n FROM {schema}.refresh_tokens r
            JOIN {schema}.refresh_families f USING(family_id)
            WHERE NOT r.revoked AND NOT f.ended AND r.family_id=$1
            AND NOT EXISTS(SELECT FROM {schema}.releases WHERE end_id IS NOT NULL)"
        ))
        .bind(iams_crypto::b64::encode(family))
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(row.get::<i64, _>("n"), expected.refresh);
    }
    let revoked = u64::from(matches!(
        fail,
        Failure::Revoke | Failure::HoldBeforeSign | Failure::HoldBeforeWrite
    ));
    let never_asked = u64::from(replay || fail == Failure::Refresh);
    assert_eq!(counts.denied, 1 - revoked - never_asked);
    let endings = u64::from(matches!(fail, Failure::EndCode | Failure::EndRefresh));
    assert_eq!(
        counts.completed,
        expected.issued as u64 + revoked + 2 * endings
    );
    assert_eq!(
        (counts.timed_out, counts.busy, counts.stale_replies),
        (0, 0, 0)
    );
    assert_eq!(counts.peak, 1);
    reader.stop().unwrap();
    assert!(reader.scan_failure().is_none());
    writer.stop().unwrap();
    query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(pool)
        .await
        .unwrap();
    Access::retire(pool, &schema).await;
    match fail {
        Failure::ReplayCode => iams_core::conformance::observed("pg-replay-code"),
        Failure::ReplayRefresh => iams_core::conformance::observed("pg-replay-refresh"),
        Failure::LostClient => iams_core::conformance::observed("pg-replay-client"),
        Failure::Reconcile => iams_core::conformance::observed("pg-replay-reconcile"),
        _ => {}
    }
}
pub(super) async fn exercise(url: &str) {
    let pool = PgPool::connect(url).await.unwrap();
    if std::env::args().nth(2).as_deref() == Some("--supervised") {
        super::supervised::exercise(url, &pool).await;
        pool.close().await;
        return;
    }
    if std::env::args().nth(2).as_deref() == Some("--reconcile") {
        scenario(url, &pool, Failure::Reconcile).await;
        pool.close().await;
        println!(
            "PostgreSQL OIDC reconciled a replay after journal restart without the JWT signer"
        );
        return;
    }
    if std::env::args().nth(2).as_deref() == Some("--replay") {
        for fail in [
            Failure::ReplayCode,
            Failure::ReplayRefresh,
            Failure::LostClient,
        ] {
            scenario(url, &pool, fail).await;
        }
        pool.close().await;
        println!("PostgreSQL OIDC replay holds survived loss of quorum, caller and restart");
        return;
    }
    if std::env::args().nth(2).as_deref() == Some("--end") {
        for fail in [Failure::EndCode, Failure::EndRefresh] {
            scenario(url, &pool, fail).await;
        }
        pool.close().await;
        println!(
            "PostgreSQL OIDC operator and three-vote family revocation and signed reconciliation passed"
        );
        return;
    }
    if std::env::args().nth(2).as_deref() == Some("--holds") {
        for fail in [Failure::HoldBeforeWrite, Failure::HoldBeforeSign] {
            scenario(url, &pool, fail).await;
        }
        pool.close().await;
        println!(
            "PostgreSQL OIDC local family holds before signing and insertion survived restart"
        );
        return;
    }
    if std::env::args().nth(2).as_deref() == Some("--direct") {
        scenario(url, &pool, Failure::DirectLocal).await;
        pool.close().await;
        println!("PostgreSQL OIDC direct verifier passed on the local entry point");
        return;
    }
    // One of these takes half a minute. Several can run at the same time, each on its own.
    let only = std::env::args().nth(2);
    let only = only.as_deref().and_then(|a| a.strip_prefix("--only="));
    let wanted = |name: String| only.is_none_or(|o| o == name);
    for fail in [
        Failure::Refresh,
        Failure::Login,
        Failure::Redeem,
        Failure::Revoke,
        Failure::EndCode,
        Failure::EndRefresh,
        Failure::HoldBeforeSign,
        Failure::HoldBeforeWrite,
        Failure::DirectLocal,
        Failure::DirectSplit,
        Failure::ReplayCode,
        Failure::ReplayRefresh,
        Failure::LostClient,
        Failure::Reconcile,
    ] {
        if !wanted(format!("{fail:?}")) {
            continue;
        }
        tokio::time::timeout(
            std::time::Duration::from_secs(75),
            scenario(url, &pool, fail),
        )
        .await
        .unwrap();
    }
    if let Some(only) = only {
        println!("only {only}");
        return pool.close().await;
    }
    super::supervised::exercise(url, &pool).await;
    pool.close().await;
    println!(
        "PostgreSQL OIDC confined orderer and screened credential Porter rejected stale plans and unrelated work"
    );
    println!("PostgreSQL OIDC local family holds before signing and insertion survived restart");
    println!(
        "PostgreSQL OIDC operator and three-vote family revocation and signed reconciliation passed"
    );
    println!("PostgreSQL OIDC direct verifier passed on local and split entry points");
    println!("PostgreSQL OIDC replay holds survived loss of quorum, caller and restart");
    println!("PostgreSQL OIDC evidence, ordering and credential roles cannot replace each other");
    println!(
        "PostgreSQL OIDC scoped evidence, wrong password and TOTP recovery passed on both entry points"
    );
    println!(
        "PostgreSQL OIDC: MFA code, DPoP exchange and rotation, independent JWT signer and blocked releases passed"
    );
}

async fn workload(t: &T, secret: &[u8], client: &Client, pids: Vec<u32>) -> (Sample, Sample) {
    let app = App::new(Algorithm::EdDSA);
    let proof = || {
        app.proof(
            "POST",
            &format!("{ISSUER}/token"),
            None,
            t.state.provider.clock.now(),
        )
    };
    let start = Start::new(pids.clone());
    let flow = start_flow(t, "openid offline_access").await;
    assert_eq!(
        submit_password(t, &flow, "bob", PASSWORD).await.status,
        StatusCode::OK
    );
    let code = totp::code_at(secret, t.state.provider.clock.now(), &Default::default());
    let second = send(
        t,
        post_form(
            "/login/mfa",
            form(&[("pending", &flow.pending), ("code", &code)]),
            &[(header::COOKIE, flow.cookie.clone())],
        ),
    )
    .await;
    assert_eq!(second.status, StatusCode::SEE_OTHER);
    let mut req = exchange_request(t, &flow, second.header(header::LOCATION));
    req.headers_mut().insert("dpop", proof().parse().unwrap());
    let pair = send(t, req).await;
    let login = start.finish(client);
    let token = verify(t, &pair);
    let start = Start::new(pids);
    let next = try_refresh(
        t,
        &token,
        &[(header::HeaderName::from_static("dpop"), proof())],
    )
    .await;
    let refresh = start.finish(client);
    assert!(token != verify(t, &next));
    (login, refresh)
}
pub(in crate::fixture) async fn measure(url: &str, pool: &PgPool, case: Case) -> (Sample, Sample) {
    let schema = measure::schema();
    let pair = if case.voters() {
        let schedule = Arc::new(Mutex::new(Schedule::Bench(case)));
        let Realm {
            t,
            secret,
            worker,
            mut reader,
            mut writer,
            client,
            faults: _,
            pids,
        } = realm(url, pool, &schema, schedule, false, false).await;
        let (mut login, mut refresh) = workload(&t, &secret, &client, pids).await;
        assert_eq!(state(pool, &schema).await.issued, 3);
        drop(t);
        drop(client);
        let (counts, incident) = worker.join().unwrap();
        assert!(incident.is_none());
        assert_eq!(counts.completed, 3);
        assert_eq!(counts.denied, if case == Case::Recovered { 3 } else { 0 });
        assert_eq!(counts.timed_out, 0);
        login.voter_peak = counts.peak;
        refresh.voter_peak = counts.peak;
        reader.stop().unwrap();
        assert!(reader.scan_failure().is_none());
        writer.stop().unwrap();
        (login, refresh)
    } else {
        let raw = measure::store(url, &schema).await;
        let prior = setup_on(SystemClock.now() - 31, raw, |s| s).await;
        let secret = enroll(&prior).await;
        let (client, route) = measure::ordinary(prior.store.clone(), case == Case::Screened).await;
        let config = prior.state.provider.config.clone();
        let log = audit_log(&prior.audit);
        let keys = Arc::new(KeyRing::new(SigningKey::generate(Algorithm::EdDSA)));
        let service_clock = Arc::new(SystemClock);
        let authority = authority_of(&keys, &config, &service_clock, &log);
        let setup = authority_of(&keys, &config, &prior.clock, &log);
        let t = instance_with(
            (Arc::new(client.clone()), service_clock, keys),
            (prior.tenant, prior.secret),
            (prior.audit, log),
            config,
            (setup, prior.clock),
            authority,
            |s| s,
        );
        let pair = workload(&t, &secret, &client, route.pids()).await;
        drop(t);
        drop(client);
        route.stop().await;
        pair
    };
    measure::discard(pool, &schema).await;
    if case.voters() {
        Access::retire(pool, &schema).await;
    }
    pair
}
