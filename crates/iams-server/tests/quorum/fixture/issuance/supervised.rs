//! Real HTTP requests to the isolated experimental issuer. The parent owns
//! the disposable test installation and observes state, never handles HTTP.
use super::*;
use crate::common::{self, PASSWORD, Resp, flow_cookie, form, hidden_pending};
use axum::http::{Response, StatusCode, header};
use iams_audit::{Outline, verify_jsonl};
use iams_crypto::{hash::pkce_s256, jwt};
use iams_mfa::totp;
use iams_oidc::claims::{AccessClaims, IdClaims};
use iams_server::{
    errands,
    keystore::write_private,
    operators::quorum::{
        issuer::entry::{Enrollment, Links, Material, Plan, Prepared},
        order::tokens::process::credentials::Supervisor,
    },
};
use iams_store_postgres::{PostgresOptions, PostgresStore};
use std::net::TcpListener;

struct Browser {
    http: ureq::Agent,
    issuer: String,
    basic: String,
    device: App,
    keys: KeyRing,
    subject: UserId,
}

impl Browser {
    /// Everybody in here has the same address, and some programs are fast. Whoever hears that
    /// this was too much for now tries again, as others would. Nothing has been done until then.
    fn patiently(
        send: impl Fn() -> Result<Response<ureq::Body>, ureq::Error>,
    ) -> Result<Response<ureq::Body>, ureq::Error> {
        for _ in 0..40 {
            let answer = send();
            let is_too_much = |r: &Response<_>| r.status() == StatusCode::TOO_MANY_REQUESTS;
            if !answer.as_ref().is_ok_and(is_too_much) {
                return answer;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        send()
    }

    fn request(&self, path: &str, body: Option<String>, cookie: Option<&str>) -> Resp {
        let response = Self::patiently(|| self.once(path, body.as_deref(), cookie)).unwrap();
        let (parts, body) = response.into_parts();
        let body = body
            .into_with_config()
            .limit(128 * 1024)
            .read_to_string()
            .unwrap();
        Resp {
            status: parts.status,
            headers: parts.headers,
            body,
        }
    }

    fn once(
        &self,
        path: &str,
        body: Option<&str>,
        cookie: Option<&str>,
    ) -> Result<Response<ureq::Body>, ureq::Error> {
        let url = format!("{}{path}", self.issuer);
        if let Some(form) = body {
            let mut req = self
                .http
                .post(&url)
                .header("Content-Type", "application/x-www-form-urlencoded");
            if path == "/token" {
                let proof = self.device.proof("POST", &url, None, SystemClock.now());
                req = req
                    .header("Authorization", &self.basic)
                    .header("DPoP", proof);
            }
            if let Some(cookie) = cookie {
                req = req.header("Cookie", cookie);
            }
            req.send(form.as_bytes())
        } else {
            let mut req = self.http.get(&url);
            if let Some(cookie) = cookie {
                req = req.header("Cookie", cookie);
            }
            req.call()
        }
    }

    fn public(&self) {
        for entry in
            crate::methods::index(|module, _| module == "operators/quorum/issuer/entry/http")
        {
            let response = self.http.run(entry.options(&self.issuer, ())).unwrap();
            entry.check(response.status(), response.headers());
            assert!(
                response
                    .into_body()
                    .into_with_config()
                    .limit(1024)
                    .read_to_vec()
                    .unwrap()
                    .is_empty()
            );
        }
        let get = |p| self.request(p, None, None);
        let discovery = get("/.well-known/openid-configuration");
        assert_eq!(discovery.status, StatusCode::OK);
        let meta = discovery.json();
        assert_eq!(meta["issuer"], self.issuer);
        assert_eq!(
            meta["scopes_supported"],
            serde_json::json!(["openid", "offline_access"])
        );
        assert_eq!(meta["token_endpoint"], format!("{}/token", self.issuer));
        assert!(meta.get("revocation_endpoint").is_none());
        assert!(meta.get("introspection_endpoint").is_none());
        assert!(meta.get("userinfo_endpoint").is_none());
        assert!(!discovery.body.contains("iams:admin"));
        let jwks = get("/jwks.json");
        assert_eq!(jwks.json(), self.keys.jwks(0));
        assert!(jwks.json()["keys"][0].get("d").is_none());
        assert_eq!(get("/readyz").status, StatusCode::OK);
        assert_eq!(get("/healthz").status, StatusCode::OK);
        for path in [
            "/admin/v1/users",
            "/account/v1/me",
            "/scim/v2/Users",
            "/userinfo",
            "/logout",
        ] {
            assert_eq!(get(path).status, StatusCode::NOT_FOUND, "{path}");
        }
        for path in [
            "/token/revoke",
            "/revoke",
            "/introspect",
            "/login/passkey",
            "/session/bind",
            "/login/continue",
            "/login/code",
            "/admin/v1/users",
        ] {
            assert_eq!(
                self.request(path, Some(String::new()), None).status,
                StatusCode::NOT_FOUND,
                "{path}"
            );
        }
        assert_eq!(get("/token").status, StatusCode::METHOD_NOT_ALLOWED);
    }

    fn login(&self, secret: &[u8]) -> (Resp, String) {
        let verifier = random::token();
        let query = form(&[
            ("response_type", "code"),
            ("client_id", "portal"),
            ("redirect_uri", REDIRECT),
            ("scope", "openid offline_access"),
            ("state", "local_state"),
            ("code_challenge", &pkce_s256(&verifier)),
            ("code_challenge_method", "S256"),
        ]);
        // A browser sends all that it has, also from another service on the same computer.
        let old = ["device", "session", "here"].map(|name| {
            let value = random::token();
            format!("iams_{name}={value}")
        });
        let old = old.join("; ");
        let first = self.request(&format!("/authorize?{query}"), None, Some(&old));
        assert_eq!(first.status, StatusCode::OK, "authorize");
        assert!(!first.header(header::CONTENT_SECURITY_POLICY).is_empty());
        assert_eq!(first.headers.get_all(header::SET_COOKIE).iter().count(), 1);
        let cookie = format!("{old}; {}", flow_cookie(&first));
        let pending = hidden_pending(&first.body);
        let form_post =
            |path, pairs: &[(&str, &str)]| self.request(path, Some(form(pairs)), Some(&cookie));
        let password = form_post(
            "/login",
            &[
                ("pending", &pending),
                ("username", "bob"),
                ("password", PASSWORD),
            ],
        );
        assert_eq!(password.status, StatusCode::OK, "password");
        let code = totp::code_at(secret, SystemClock.now(), &Default::default());
        (
            form_post("/login/mfa", &[("pending", &pending), ("code", &code)]),
            verifier,
        )
    }
    /// What anybody can send who has found the address. None of it is a reason for an alarm,
    /// and everybody else can go on.
    fn strangers(&self) {
        let other = self.request("/authorize?client_id=unknown", None, None);
        assert_eq!(other.status, StatusCode::BAD_REQUEST, "{}", other.body);
        assert!(other.body.contains("Unknown application."));
        let long = |n: usize| {
            let form = form(&[
                ("pending", "x"),
                ("username", &"\"".repeat(n)),
                ("password", "x"),
            ]);
            // It may hang up before it has read all of that.
            Self::patiently(|| self.once("/login", Some(&form), None)).map(|r| r.status())
        };
        let refused = long(33_000);
        assert!(refused.is_err() || refused.is_ok_and(|s| s == StatusCode::PAYLOAD_TOO_LARGE));
        assert!(long(2_000).unwrap().is_client_error());
        // The secret of another application, by mistake.
        let secret = iams_crypto::issued::Kind::ClientSecret.generate();
        let url = format!("{}/token", self.issuer);
        let form = form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", "x"),
            ("client_id", "portal"),
            ("client_secret", &secret),
        ]);
        for (has_key, error) in [(true, "invalid_client"), (false, "invalid_dpop_proof")] {
            let send = || {
                let mut req = self
                    .http
                    .post(&url)
                    .header("Content-Type", "application/x-www-form-urlencoded");
                if has_key {
                    let proof = self.device.proof("POST", &url, None, SystemClock.now());
                    req = req.header("DPoP", proof);
                }
                req.send(form.as_bytes())
            };
            let answer = Self::patiently(send).unwrap();
            assert!(answer.status().is_client_error());
            let body = answer.into_body().read_to_string().unwrap();
            assert!(body.contains(error), "{body}");
        }
    }

    fn token(&self, body: &[(&str, &str)]) -> Resp {
        self.request("/token", Some(form(body)), None)
    }

    fn verified(&self, pair: &Resp) -> String {
        assert_eq!(pair.status, StatusCode::OK, "token");
        assert_eq!(pair.header(header::CACHE_CONTROL), "no-store");
        let result = pair.json();
        let settings = |typ, audience| jwt::Validation {
            issuer: &self.issuer,
            audience,
            typ,
            now: SystemClock.now(),
            leeway: 0,
        };
        let access: AccessClaims = jwt::decode(
            &self.keys,
            result["access_token"].as_str().unwrap(),
            &settings(jwt::TYP_ACCESS_TOKEN, &self.issuer),
        )
        .unwrap();
        let id: IdClaims = jwt::decode(
            &self.keys,
            result["id_token"].as_str().unwrap(),
            &settings(jwt::TYP_ID_TOKEN, "portal"),
        )
        .unwrap();
        assert!(access.used_mfa() && access.cnf.is_some() && id.sid.is_none());
        assert_eq!(self.subject, id.sub);
        assert_eq!(access.sub, id.sub);
        assert_eq!(access.tid, id.tid);
        assert_eq!(access.amr, id.amr);
        result["refresh_token"].as_str().unwrap().to_string()
    }

    fn exercise(&self, secret: &[u8], voters: &partitions::Faults, approve: bool) -> Vec<String> {
        self.public();
        // Both entry points exercise a refusal and a successful triple
        // excluding K1, followed by a refusal during refresh.
        voters.reachable(if approve { 3 } else { 2 });
        let (login, verifier) = self.login(secret);
        if !approve {
            assert!(!login.status.is_success() && login.header(header::LOCATION).is_empty());
            assert!(!login.body.contains("code="));
            return vec![];
        }
        assert_eq!(login.status, StatusCode::SEE_OTHER);
        let location = url::Url::parse(login.header(header::LOCATION)).unwrap();
        let get = |name: &str| {
            location
                .query_pairs()
                .find(|(k, _)| k == name)
                .unwrap()
                .1
                .into_owned()
        };
        assert_eq!(get("iss"), self.issuer);
        assert_eq!(get("state"), "local_state");
        let code = get("code");
        // An absent credential is an OAuth refusal. It must not consume
        // the real grant, create a reservation or request any votes.
        let unknown = iams_crypto::issued::Kind::RefreshToken.generate();
        for request in [
            vec![
                ("grant_type", "authorization_code"),
                ("code", "unknown-code"),
                ("redirect_uri", REDIRECT),
                ("code_verifier", &verifier),
            ],
            vec![
                ("grant_type", "refresh_token"),
                ("refresh_token", "unknown-refresh"),
            ],
            vec![
                ("grant_type", "refresh_token"),
                ("refresh_token", unknown.as_str()),
            ],
        ] {
            let denied = self.token(&request);
            assert_eq!(denied.status, StatusCode::BAD_REQUEST);
            let error = denied.json();
            assert_eq!(error["error"], "invalid_grant");
            for key in ["access_token", "id_token", "refresh_token"] {
                assert!(error.get(key).is_none());
            }
        }
        let pair = self.token(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT),
            ("code_verifier", &verifier),
        ]);
        let refresh = self.verified(&pair);
        let change =
            |token: &str| self.token(&[("grant_type", "refresh_token"), ("refresh_token", token)]);
        // Others want something at the same moment.
        let rotated = std::thread::scope(|scope| {
            for _ in 0..2 {
                scope.spawn(|| {
                    let unknown = self.token(&[
                        ("grant_type", "refresh_token"),
                        ("refresh_token", "unknown-refresh"),
                    ]);
                    assert_eq!(unknown.status, StatusCode::BAD_REQUEST);
                });
            }
            change(&refresh)
        });
        let next = self.verified(&rotated);
        assert!(refresh != next);
        voters.reachable(2);
        let refusal = change(&next);
        assert!(!refusal.status.is_success());
        assert!(
            !refusal.body.contains("access_token")
                && !refusal.body.contains("id_token")
                && !refusal.body.contains("refresh_token")
        );
        // A missing member of a known series is a replay signal. No
        // credential may be released, even after connectivity returns.
        let same_series = iams_crypto::issued::Kind::RefreshToken.next(Some(&next));
        voters.reachable(5);
        let replay = change(&same_series);
        assert!(!replay.status.is_success());
        assert!(!replay.body.contains("access_token") && !replay.body.contains("refresh_token"));
        // The code once more.
        let replay = self.token(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT),
            ("code_verifier", &verifier),
        ]);
        assert!(!replay.status.is_success() && !replay.body.contains("access_token"));
        let mut protected = vec![code, refresh, next, unknown, same_series];
        for p in [pair, rotated] {
            for name in ["access_token", "id_token"] {
                protected.push(p.json()[name].as_str().unwrap().to_string());
            }
        }
        protected
    }
}

async fn scenario(url: &str, pool: &PgPool, split: bool, approve: bool) {
    let binary = Path::new(crate::IAMS);
    let schema = format!("p{}", UserId::generate()).replace('-', "");
    let raw = Arc::new(
        PostgresStore::connect(
            url,
            PostgresOptions {
                max_connections: 4,
                schema: Some(schema.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap(),
    );
    let prior = common::setup_with_cost(
        SystemClock.now() - 31,
        raw,
        iams_core::password::PasswordHasher::recommended,
        |s| s,
    )
    .await;
    let secret = flows::enroll(&prior).await;
    let account = prior
        .store
        .user_by_username(prior.tenant, "bob")
        .await
        .unwrap()
        .unwrap();
    let client = prior.store.client("portal").await.unwrap().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let founders = Founders::new();
    let signer = Signer::issuer();
    let keys = Material {
        records: [6; 32],
        seal: [5; 32],
        typing: [4; 32],
        decoys: *random::bytes(),
        audit: common::AUDIT_KEY,
        evidence: *random::bytes(),
    };
    let dir = tempfile::tempdir().unwrap();
    let audit = dir.path().join("audit");
    let history = prior.audit.records();
    let mut bytes = Vec::new();
    for record in &history {
        serde_json::to_writer(&mut bytes, record).unwrap();
        bytes.push(b'\n');
    }
    write_private(&audit, &bytes).unwrap();
    let enrollment = Enrollment {
        cluster: founders.cluster,
        operators: founders.ops.clone(),
        issuer: issuer.clone(),
        ordering: founders
            .order
            .verifying_key()
            .to_bytes()
            .try_into()
            .unwrap(),
        signer: signer.public.to_bytes().try_into().unwrap(),
        tenant: prior.tenant,
        subject: account.id,
        client: "portal".into(),
        client_digest: sha256(serde_json::to_vec(&client).unwrap()),
        redirect: sha256(REDIRECT.as_bytes()),
        audit_head: Outline::of(&history).end(),
    };
    let mut stale = enrollment.clone();
    stale.audit_head = None;
    assert!(Prepared::new(binary, &audit, stale, &keys).is_err());
    let verifier = Prepared::new(binary, &audit, enrollment.clone(), &keys).unwrap();
    assert!(Prepared::new(binary, &audit, enrollment.clone(), &keys).is_err());
    let install = Installation::enrolled(signer, verifier.policy().clone(), founders);
    install.register(pool, &schema).await;
    // The pre-enrollment sign-in already consumed one ordinary code.
    // Measure all durable changes relative to that exact starting state.
    let before = flows::state(pool, &schema).await;
    let access = rights::Access::provision(pool, &schema).await;
    let hold_path = dir.path().join("holds");
    write_private(&hold_path, b"").unwrap();
    let (mut holds, checks, writes) =
        family::Supervisor::launch(binary, &hold_path, [0; 32], &install.view).unwrap();
    let (mut child, mut monitor, ordering, work) =
        install.worker(pool, url, &schema, &access, &checks).await;
    drop(checks);
    let mut plan = install.plan(pool, url, &schema, &access, None).await;
    let (mut writer, credentials) = worker::credential_porter(&plan, &access, false, writes);
    plan.database.writer = access.auth.writer.clone();
    plan.subject = Some(account.id);
    let (mut reader, evidence) = Supervisor::evidence(
        binary,
        &plan,
        &access.auth.password,
        credentials,
        holds.take_reporter().unwrap(),
    )
    .unwrap();
    let evidence = if split {
        evidence.set_nonblocking(true).unwrap();
        let client = errands::Client::with_screening(
            tokio::net::UnixStream::from_std(evidence).unwrap(),
            Some(errands::ONE_BY_ONE),
            |_| {},
        );
        super::super::ordering::through_back_socket(client)
            .await
            .into_std()
            .unwrap()
    } else {
        evidence
    };
    let mut connections = relays(None, &install.keys, &install.peers).await;
    let voters = connections.faults.clone();
    let collector = connections.network.clone();
    let view = install.view.clone();
    let (remote, local) = tokio::net::UnixStream::pair().unwrap();
    let task = tokio::spawn(async move { collector.collect_issuer(remote, &view).await });
    let config = dir.path().join("issuer.toml");
    std::fs::write(&config, readiness::profile(&work)).unwrap();
    let plan = Plan {
        root: work.root,
        startup: work.startup,
        signer: enrollment.signer,
        policy: work.policy,
        lease: work.lease,
    };
    let links = Links {
        listener,
        evidence,
        collector: local.into_std().unwrap(),
        ordering,
    };
    let browser = Browser {
        http: ureq::Agent::config_builder()
            .proxy(None)
            .timeout_global(Some(Duration::from_secs(20)))
            .max_redirects(0)
            .http_status_as_error(false)
            .build()
            .new_agent(),
        issuer,
        basic: common::basic(&prior),
        device: App::new(Algorithm::EdDSA),
        keys: KeyRing::new(SigningKey::held_elsewhere(install.signer.public.clone())),
        subject: account.id,
    };
    drop(prior);
    let mut workers = vec![holds.pid(), child.id()];
    workers.extend(reader.processes());
    workers.extend(writer.processes());
    let (end, protected, mut writer) = tokio::task::spawn_blocking(move || {
        let mut service = verifier
            .start(binary, &config, &plan, &mut monitor, links)
            .unwrap();
        let [a, b] = service.processes();
        assert_ne!(a, b);
        // Whoever stops the service this way stops everything at once. What has begun has to be
        // finished first, in order.
        let everybody = [workers.as_slice(), &[a, b]].concat();
        for pid in everybody {
            use rustix::process::{Pid, Signal, kill_process};
            let pid = Pid::from_raw(pid.cast_signed()).unwrap();
            for signal in [Signal::TERM, Signal::INT, Signal::HUP] {
                kill_process(pid, signal).unwrap();
            }
        }
        browser.strangers();
        let protected = browser.exercise(&secret, &voters, approve);
        let status = monitor.status().unwrap();
        assert_eq!(status.prepared, if approve { 4 } else { 1 });
        assert_eq!(status.released, if approve { 3 } else { 0 });
        let before = service.checkpoint().unwrap();
        // Something else happens after that.
        browser.strangers();
        assert_eq!(
            writer.status().unwrap().accepted,
            if approve { 3 } else { 0 }
        );
        let stopped = service.stop().unwrap();
        assert!(stopped.is_clean);
        assert_ne!(stopped.audit_head, before);
        (stopped.audit_head, protected, writer)
    })
    .await
    .unwrap();
    task.await.unwrap().unwrap();
    let counts = connections.network.counts();
    assert_eq!(counts.completed, if approve { 3 } else { 0 });
    assert_eq!(
        (counts.denied, counts.timed_out, counts.stale_replies),
        (1, 0, 0)
    );
    assert!(child.wait().unwrap().success());
    install.signer.stop();
    reader.stop().unwrap();
    assert!(reader.scan_failure().is_none());
    writer.stop().unwrap();
    assert_eq!(holds.pending().unwrap(), usize::from(approve));
    holds.stop().unwrap();
    connections.shutdown().await;
    let (log, verified) = verify_jsonl(&keys.audit, &audit).unwrap();
    assert_eq!(verified.unfinished, 0);
    assert_eq!(Outline::of(&log).end(), end);
    assert!(log.len() > history.len());
    let new = &log[history.len()..];
    assert!(!new.iter().any(|r| r.details.contains_key("tried_to")));
    let replays = new.iter().filter(|r| r.action == "http.oauth.code_replay");
    assert_eq!(replays.count(), usize::from(approve));
    assert!(Prepared::new(binary, &audit, enrollment, &keys).is_err());
    let text = std::fs::read_to_string(&audit).unwrap();
    assert!(!text.contains(PASSWORD) && protected.iter().all(|secret| !text.contains(secret)));
    let expected = if approve { before.after(1, 2) } else { before };
    assert_eq!(flows::state(pool, &schema).await, expected);
    query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(pool)
        .await
        .unwrap();
    rights::Access::retire(pool, &schema).await;
}

pub(super) async fn exercise(url: &str, pool: &PgPool) {
    // All of them, or only some, to have several running at the same time.
    let only = |i, name: &str| std::env::args().nth(i).is_none_or(|a| a == name);
    for split in [false, true] {
        for approve in [false, true] {
            if !only(3, if split { "split" } else { "local" })
                || !only(4, if approve { "yes" } else { "no" })
            {
                continue;
            }
            tokio::time::timeout(Duration::from_secs(90), scenario(url, pool, split, approve))
                .await
                .unwrap();
        }
        iams_core::conformance::observed(if split {
            "pg-issuer-split"
        } else {
            "pg-issuer-local"
        });
        println!(
            "PostgreSQL supervised HTTP issuer held at two and completed at three with split={split}"
        );
    }
}
