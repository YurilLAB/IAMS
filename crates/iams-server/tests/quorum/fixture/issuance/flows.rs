use super::super::ordering::SessionTask;
use super::screened;
use super::{
    Algorithm, App, Arc, Bridge, Clock, Context, ISSUER, Installation, KeyRing, Mutex, PgPool,
    Policy, REDIRECT, Row, Schedule, Signer, SigningKey, SystemClock, T, UserId, mpsc, query,
    runtime, sha256,
};
use crate::common::*;
use axum::http::{Method, StatusCode, header};
use iams_crypto::jwt;
use iams_mfa::totp;
use iams_store_postgres::{PostgresOptions, PostgresStore};
use serde_json::json;
use zeroize::Zeroizing;

/// Enrollment is prior to the fixture's initial, independently verified epoch.
async fn enroll(t: &T) -> Zeroizing<Vec<u8>> {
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

async fn realm(
    url: &str,
    pool: &PgPool,
    schema: &str,
    schedule: Arc<Mutex<Schedule>>,
    split: bool,
) -> (
    T,
    Zeroizing<Vec<u8>>,
    std::thread::JoinHandle<super::Counts>,
    SessionTask,
) {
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
    let signer = Signer::with_mode("--issuer");
    let keys = Arc::new(KeyRing::new(SigningKey::held_elsewhere(
        signer.public.clone(),
    )));
    let authority = authority_of(&keys, &config, &prior.clock, &log);
    let verifier = SigningKey::generate(Algorithm::EdDSA);
    let client = prior.store.client("portal").await.unwrap().unwrap();
    let policy = Policy {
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
    let (store, session) =
        screened::attach(split, pool, schema, &install.view, &prior, &keys).await;
    let (tx, rx) = mpsc::channel(8);
    let bridge = Bridge {
        clock: prior.clock.clone(),
        schedule,
        tx,
    };
    let roster = Context::Issuer(&install.view).roster().clone();
    let authority = authority
        .with_external_release(
            install.provision.domain.clone(),
            roster,
            verifier,
            Box::new(bridge),
        )
        .unwrap();
    let setup = authority_of(&keys, &config, &prior.clock, &log);
    let t = instance_with(
        (store, prior.clock, keys),
        (prior.tenant, prior.secret),
        (prior.audit, log),
        config,
        setup,
        authority,
        |s| s,
    );
    assert!(t.keys.active().verification_only());
    let url = url.to_owned();
    let schema = schema.to_owned();
    let worker = std::thread::spawn(move || runtime().block_on(install.serve(url, schema, rx)));
    (t, secret, worker, session)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct State {
    issued: i64,
    codes: i64,
    refresh: i64,
    results: i64,
}
async fn state(pool: &PgPool, schema: &str) -> State {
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
            now: t.clock.now(),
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

#[derive(Clone, Copy, Eq, PartialEq)]
enum Failure {
    Login,
    Redeem,
    Refresh,
    Revoke,
}
async fn scenario(url: &str, pool: &PgPool, fail: Failure) {
    let schema = format!("p{}", UserId::generate()).replace('-', "");
    let schedule = Arc::new(Mutex::new(Schedule::Reach(3)));
    let select = |s| *schedule.lock().unwrap() = s;
    let split = matches!(fail, Failure::Login | Failure::Revoke);
    let (t, secret, worker, (task, mut scanner)) =
        realm(url, pool, &schema, schedule.clone(), split).await;
    let mut expected = state(pool, &schema).await;
    assert_eq!(expected.issued, 0);
    let app = App::new(Algorithm::EdDSA);
    let proof = || app.proof("POST", &format!("{ISSUER}/token"), None, t.clock.now());
    let flow = start_flow(&t, "openid offline_access").await;
    let password = submit_password(&t, &flow, "bob", PASSWORD).await;
    assert_eq!(password.status, StatusCode::OK);
    let code = totp::code_at(&secret, t.clock.now(), &Default::default());
    if fail == Failure::Login {
        select(Schedule::Reach(2));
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
    if fail == Failure::Login {
        refused(&second)
    } else {
        assert_eq!(second.status, StatusCode::SEE_OTHER);
        expected.issued += 1;
        expected.codes += 1;
        screened::confirm_code(&t, pool, &schema).await;
        assert_eq!(state(pool, &schema).await, expected);
        let mut exchange = exchange_request(&t, &flow, second.header(header::LOCATION));
        exchange
            .headers_mut()
            .insert("dpop", proof().parse().unwrap());
        select(Schedule::Reach(if fail == Failure::Redeem { 2 } else { 5 }));
        let pair = send(&t, exchange).await;
        if fail == Failure::Redeem {
            refused(&pair)
        } else {
            let mut current = verify(&t, &pair);
            screened::confirm_refresh(&t, pool, &schema).await;
            expected.issued += 1;
            expected.refresh += 1;
            expected.results += 1;
            for n in [5, 4, 3, 5, 2] {
                assert_eq!(state(pool, &schema).await, expected);
                select(if n == 2 && fail == Failure::Revoke {
                    Schedule::RevokeWhileVoting
                } else {
                    Schedule::Reach(n)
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
                current = next;
                expected.issued += 1;
                expected.refresh += 1;
                expected.results += 1;
            }
        }
    }
    assert_eq!(state(pool, &schema).await, expected);
    drop(t);
    let counts = worker.join().unwrap();
    let revoked = u64::from(fail == Failure::Revoke);
    assert_eq!(counts.denied, 1 - revoked);
    assert_eq!(counts.completed, expected.issued as u64 + revoked);
    assert_eq!(
        (counts.timed_out, counts.busy, counts.stale_replies),
        (0, 0, 0)
    );
    assert_eq!(counts.peak, 1);
    tokio::time::timeout(std::time::Duration::from_secs(4), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(scanner.wait().unwrap().success());
    query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(pool)
        .await
        .unwrap();
}
pub(super) async fn exercise(url: &str) {
    let pool = PgPool::connect(url).await.unwrap();
    for fail in [
        Failure::Refresh,
        Failure::Login,
        Failure::Redeem,
        Failure::Revoke,
    ] {
        tokio::time::timeout(
            std::time::Duration::from_secs(75),
            scenario(url, &pool, fail),
        )
        .await
        .unwrap();
    }
    pool.close().await;
    println!(
        "PostgreSQL OIDC: MFA code, DPoP exchange and rotation, independent JWT signer and blocked releases passed"
    );
}
