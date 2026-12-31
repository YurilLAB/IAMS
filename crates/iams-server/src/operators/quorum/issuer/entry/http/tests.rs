#![allow(clippy::unwrap_used)]
use super::super::tests::{ISSUER, Personal};
use super::*;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request};
use iams_core::{MemoryStore, model::Tenant, store::Store};
use serde_json::Value;
use tokio::{net::UnixStream as AsyncStream, task::JoinHandle};
use tower::ServiceExt;

struct Records(MemoryStore);
#[async_trait::async_trait]
impl errands::Errands for Records {
    async fn run(&self, name: &str, args: &[u8]) -> Option<errands::Bytes> {
        match name {
            "ping" | "user" | "client" => errands::use_store(&self.0, name, args).await,
            _ => panic!("unexpected application errand"),
        }
    }
}

// Exercise the routing and preflight code in isolation. An in-memory
// responder replaces the remote interface. The separate process suite
// verifies the real scanner and SQL session on both entry paths.
async fn start(c: &Personal) -> (Shared, JoinHandle<io::Result<()>>) {
    let store = MemoryStore::new();
    store
        .create_tenant(Tenant {
            id: c.user.tenant_id,
            name: "Acme".into(),
            slug: "acme".into(),
            created_at: 1,
        })
        .await
        .unwrap();
    store.create_user(c.user.clone()).await.unwrap();
    store.create_client(c.client.clone()).await.unwrap();
    let (front, back) = AsyncStream::pair().unwrap();
    let worker =
        tokio::spawn(async move { errands::serve_scoped(back, &Records(store), MAX).await });
    let client = errands::Client::with_screening(front, Some(errands::ONE_BY_ONE), |_| {});
    let state = application(
        &c.plan,
        &c.view,
        UnixStream::pair().unwrap().0,
        UnixStream::pair().unwrap().0,
        client,
        || {},
    )
    .unwrap();
    (state, worker)
}

async fn get_json(router: &Router, path: &str, expected: StatusCode) -> Value {
    let req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header("host", "id.example")
        .body(Body::empty())
        .unwrap();
    let response = router.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), expected, "{path}");
    let bytes = to_bytes(response.into_body(), 16_384).await.unwrap();
    if expected == StatusCode::OK {
        serde_json::from_slice(&bytes).unwrap()
    } else {
        assert!(!bytes.windows(5).any(|w| w == b"alice"));
        Value::Null
    }
}

#[tokio::test]
async fn discovery_and_key_release_are_public_only_while_the_profile_is_live() {
    let mut c = Personal::new();
    let (state, worker) = start(&c).await;
    preflight(&state.provider, &c.view).await.unwrap();
    let router = routes(state.clone(), c.plan.clone());
    let discovery = get_json(&router, DISCOVERY_PATH, StatusCode::OK).await;
    assert_eq!(discovery["issuer"], ISSUER);
    assert_eq!(
        discovery["authorization_endpoint"],
        format!("{ISSUER}{AUTHORIZE_PATH}")
    );
    assert_eq!(discovery["token_endpoint"], format!("{ISSUER}{TOKEN_PATH}"));
    assert_eq!(discovery["jwks_uri"], format!("{ISSUER}{JWKS_PATH}"));
    assert_eq!(
        discovery["grant_types_supported"],
        json!(["authorization_code", "refresh_token"])
    );
    assert_eq!(
        discovery["code_challenge_methods_supported"],
        json!(["S256"])
    );
    assert_eq!(
        discovery["scopes_supported"],
        json!(["openid", "offline_access"])
    );
    for name in [
        "userinfo_endpoint",
        "registration_endpoint",
        "revocation_endpoint",
        "introspection_endpoint",
    ] {
        assert!(discovery.get(name).is_none());
    }
    let keys = get_json(&router, JWKS_PATH, StatusCode::OK).await;
    assert_eq!(keys["keys"].as_array().unwrap().len(), 1);
    assert_eq!(keys["keys"][0]["x"], b64::encode(c.plan.signer));
    assert!(keys["keys"][0].get("d").is_none());
    assert_eq!(
        get_json(&router, "/readyz", StatusCode::OK).await["status"],
        "ready"
    );
    for path in [
        "/userinfo",
        "/admin/v1/users",
        "/scim/v2/Users",
        "/account/v1/me",
        "/metrics",
    ] {
        get_json(&router, path, StatusCode::NOT_FOUND).await;
    }

    c.plan.lease.until = SystemClock.now();
    let expired = routes(state, c.plan);
    for path in [DISCOVERY_PATH, JWKS_PATH, "/readyz", "/healthz"] {
        get_json(&expired, path, StatusCode::SERVICE_UNAVAILABLE).await;
    }
    worker.abort();
    // The last answer is good for a second.
    tokio::time::sleep(std::time::Duration::from_millis(1_050)).await;
    get_json(&router, "/readyz", StatusCode::SERVICE_UNAVAILABLE).await;
    iams_core::conformance::observed("issuer-http");
}

/// Neither the store nor the verifier hears anything of these: the one panics, and there is
/// nobody at the other end.
#[tokio::test]
async fn what_cannot_be_answered_well_is_refused_before_anything_is_used_up() {
    let c = Personal::new();
    let (state, worker) = start(&c).await;
    assert!(!state.knows_browsers);
    let router = routes(state, c.plan.clone());
    let post = async |path: &str, body: String| {
        let req = Request::post(path)
            .header("host", "id.example")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap();
        let response = router.clone().oneshot(req).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 16_384).await.unwrap();
        (status, String::from_utf8(bytes.to_vec()).unwrap())
    };
    // Without a key.
    let form = "grant_type=refresh_token&refresh_token=x&client_id=portal";
    let (status, body) = post(TOKEN_PATH, form.into()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let error: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(error["error"], "invalid_dpop_proof");
    // More than fits into a message to the verifier.
    let form = format!("pending=x&password=x&username={}", "\"".repeat(33_000));
    let (status, _) = post(LOGIN_PATH, form).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    worker.abort();
}

#[tokio::test]
async fn launch_requires_screening_and_a_ready_enrollment() {
    let mut c = Personal::new();
    let (front, _) = AsyncStream::pair().unwrap();
    assert!(
        application(
            &c.plan,
            &c.view,
            UnixStream::pair().unwrap().0,
            UnixStream::pair().unwrap().0,
            errands::Client::new(front, |_| {}),
            || {},
        )
        .is_err()
    );
    let good = c.user.clone();
    for change in 0..5 {
        let mut user = good.clone();
        match change {
            0 => user.password_hash = None,
            1 => {
                user.password_hash = Some(
                    PasswordHasher::insecure_fast_for_tests()
                        .hash("test input")
                        .unwrap(),
                )
            }
            2 => user.mfa.totp.as_mut().unwrap().counts_from = SystemClock.now() + 120,
            3 => user.mfa.totp = None,
            _ => user.for_emergencies = true,
        }
        c.sign(&mut user);
        c.user = user;
        let (state, worker) = start(&c).await;
        assert!(
            preflight(&state.provider, &c.view).await.is_err(),
            "change {change}"
        );
        drop(state);
        worker.await.unwrap().unwrap();
    }
}
