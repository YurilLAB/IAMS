//! A loopback HTTP listener with a fixed set of routes. No locally held
//! token, account, evidence or run key. The only Store is the screened
//! front of the evidence Porter. A failed launch has no fallback.
use super::*;
use crate::{
    app::{self, AppState, Shared},
    confine::{self, Needs},
    connections::{Connections, Limits},
    errands,
    operators::quorum::{readiness::Profile, wire::channels},
    ready::Readiness,
    routes::oidc,
    sites,
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{Method, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
    serve::ListenerExt,
};
use iams_audit::AuditLog;
use iams_core::password::PasswordHasher;
use iams_crypto::{KeyRing, random};
use iams_oidc::{
    Provider,
    authority::GuardedStore,
    discovery::{
        AUTHORIZE_PATH, DISCOVERY_PATH, JWKS_PATH, LOGIN_MFA_PATH, LOGIN_PATH, TOKEN_PATH,
    },
};
use serde_json::json;
use std::{
    net::{Shutdown, SocketAddr, TcpListener},
    sync::Arc,
    time::Duration,
};

/// For a form. Whatever is in it goes to the verifier in one message, where a character can
/// take six bytes.
const LONGEST_FORM: usize = 8 * 1024;

async fn discovery(State(state): State<Shared>) -> Response {
    let issuer = &state.provider.config.issuer;
    oidc::cacheable_json(json!({
        "issuer":issuer,
        "authorization_endpoint":format!("{issuer}{AUTHORIZE_PATH}"),
        "token_endpoint":format!("{issuer}{TOKEN_PATH}"),
        "jwks_uri":format!("{issuer}{JWKS_PATH}"),
        "response_types_supported":["code"],
        "response_modes_supported":["query"],
        "subject_types_supported":["public"],
        "grant_types_supported":["authorization_code","refresh_token"],
        "id_token_signing_alg_values_supported":["EdDSA"],
        "token_endpoint_auth_methods_supported":["client_secret_basic","client_secret_post"],
        "code_challenge_methods_supported":["S256"],
        "dpop_signing_alg_values_supported":iams_crypto::dpop::ALGORITHMS,
        "scopes_supported":["openid","offline_access"],
        "authorization_response_iss_parameter_supported":true,
        "request_parameter_supported":false,
        "request_uri_parameter_supported":false,
        "claims_parameter_supported":false
    }))
}

// Deliberately build from a small allowlist. Do not derive this from the
// broad public router: new endpoints must be reviewed before admission.
fn routes(state: Shared, plan: Plan) -> Router {
    let limited = middleware::from_fn_with_state(state.clone(), crate::http::rate_limit);
    let pages = Router::new()
        .route(AUTHORIZE_PATH, get(oidc::authorize))
        .route(LOGIN_PATH, post(oidc::login))
        .route(LOGIN_MFA_PATH, post(oidc::login_second_factor))
        .route_layer(limited.clone())
        .route_layer(middleware::from_fn(sites::pages));
    let applications = Router::new()
        .route(TOKEN_PATH, post(oidc::token))
        .route_layer(middleware::from_fn(with_key))
        .route_layer(limited)
        .route_layer(middleware::from_fn(sites::applications))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            sites::console,
        ));
    let routes = Router::new()
        .route(DISCOVERY_PATH, get(discovery))
        .route(JWKS_PATH, get(oidc::jwks))
        .merge(pages)
        .merge(applications)
        .layer(DefaultBodyLimit::max(LONGEST_FORM));
    app::finish(routes, state).layer(middleware::from_fn_with_state(Arc::new(plan), live))
}

/// Tokens of this profile are only for whoever has the key. An application that has none hears
/// of it before its code or refresh token is used up.
async fn with_key(req: axum::extract::Request, next: middleware::Next) -> Response {
    if req.method() != Method::POST || req.headers().contains_key("dpop") {
        return next.run(req).await;
    }
    let error = json!({
        "error": "invalid_dpop_proof",
        "error_description": "a DPoP proof is required",
    });
    (StatusCode::BAD_REQUEST, Json(error)).into_response()
}

async fn live(
    State(plan): State<Arc<Plan>>,
    req: axum::extract::Request,
    next: middleware::Next,
) -> Response {
    if plan.live() {
        let response = next.run(req).await;
        if plan.live() {
            return response;
        }
    }
    StatusCode::SERVICE_UNAVAILABLE.into_response()
}

fn application(
    plan: &Plan,
    view: &Issuance,
    questions: UnixStream,
    reports: UnixStream,
    client: errands::Client,
    lost: impl Fn() + Clone + Send + Sync + 'static,
) -> io::Result<Shared> {
    if !client.screened() {
        return Err(invalid());
    }
    let audit = Arc::new(AuditLog::held_elsewhere(Box::new(authority::Channel::new(
        reports,
        lost.clone(),
    )?)));
    let clock = Arc::new(SystemClock);
    let provider = Provider {
        keys: Arc::new(KeyRing::new(SigningKey::held_elsewhere(verification_only(
            &plan.signer,
        )?))),
        authority: Arc::new(authority::Channel::new(questions, lost)?),
        store: Arc::new(GuardedStore::new(
            Arc::new(client),
            view.records.clone(),
            audit.clone(),
            clock.clone(),
        )),
        audit,
        clock,
        hasher: PasswordHasher::recommended(),
        config: config(&plan.policy.issuer)?,
        watch: Arc::default(),
        // Whatever this may put into the store is laid down.
        pages: None,
        queues: Arc::default(),
        breached: None,
        screened: Arc::default(),
        key_keepers: Arc::default(),
        alerts: None,
    };
    let mut state = AppState::new(provider).with_rate_limit(60, 20);
    // There is nobody here who could sign that an account knows a browser.
    state.knows_browsers = false;
    state.ready = Readiness::of_the_store();
    Ok(Arc::new(state))
}

// Neither credential upgrades nor passkey sign-in can be authorized by
// this profile. Stop before serving the first request if one is required.
async fn preflight(provider: &Provider, view: &Issuance) -> io::Result<()> {
    use iams_core::model::ClientKind;
    let store = &provider.store;
    store.ping().await.map_err(|_| invalid())?;
    let user = store
        .user(view.policy.subject)
        .await
        .map_err(|_| invalid())?
        .ok_or_else(invalid)?;
    let client = store
        .client(&view.policy.client)
        .await
        .map_err(|_| invalid())?
        .ok_or_else(invalid)?;
    if !view.account(&user)
        || !view.client(&client)
        || !user.mfa.totp_enabled(SystemClock.now())
        || !user.mfa.passkeys.is_empty()
        || user
            .password_hash
            .as_deref()
            .is_none_or(|p| provider.hasher.needs_rehash(p))
        || !matches!(&client.kind,ClientKind::Confidential{secret_hash} if !provider.hasher.needs_rehash(secret_hash))
    {
        return Err(invalid());
    }
    Ok(())
}

pub fn run(path: &Path, pin: &str) -> io::Result<()> {
    let _ = rustix::thread::set_name(c"iams-q-http");
    // Service managers signal the entire group. Whoever started this one says when it ends.
    crate::keeper::ignore_signals().map_err(|_| invalid())?;
    let (questions, reports, supervisor) = channels()?;
    let profile = Profile::load(path)?;
    let mut control = Wire::new(supervisor.try_clone()?)?;
    let plan: Plan = control.receive(MAX)?;
    let view = plan.view().ok_or_else(invalid)?;
    if plan.pin().as_deref() != Some(pin)
        || !profile.issuer_matches(plan.root, plan.startup, &view.domain)
    {
        return Err(invalid());
    }
    let [socket, evidence] = control.take()?;
    let socket = TcpListener::from(socket);
    let address = socket.local_addr()?;
    let issuer = url::Url::parse(&plan.policy.issuer).map_err(|_| invalid())?;
    if !address.ip().is_loopback()
        || (issuer.scheme() == "http" && issuer.port_or_known_default() != Some(address.port()))
    {
        return Err(invalid());
    }
    socket.set_nonblocking(true)?;
    let evidence = UnixStream::from(evidence);
    evidence.peer_addr()?;
    evidence.set_nonblocking(true)?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(4)
        .build()?;
    let enter = runtime.enter();
    let listener = tokio::net::TcpListener::from_std(socket)?;
    let (stop, mut stopped) = tokio::sync::mpsc::channel(1);
    let (loss, lost) = (stop.clone(), stop.clone());
    let client = errands::Client::with_screening(
        tokio::net::UnixStream::from_std(evidence)?,
        Some(errands::ONE_BY_ONE),
        move |_| {
            let _ = loss.try_send(());
        },
    );
    let state = application(&plan, &view, questions, reports, client, move || {
        let _ = lost.try_send(());
    })?;
    let connections = Connections::new(listener, Limits::few());
    drop(enter);
    let confinement = confine::confine(&Needs::of_server()).map_err(|_| invalid())?;
    if !confinement.gaps().is_empty() {
        return Err(invalid());
    }
    runtime.block_on(preflight(&state.provider, &view))?;
    let app = routes(state, plan.clone());
    let nonce = *random::bytes();
    control.start();
    control.send(&nonce, 256)?;
    let proof: Proof = control.receive(4096)?;
    if !plan.present(&view, &proof, nonce) || !plan.live() {
        return Err(invalid());
    }
    control.send(&true, 5)?;
    let left = Duration::from_secs(plan.lease.until.saturating_sub(SystemClock.now()));
    std::thread::scope(|scope| {
        let monitor = scope.spawn(|| {
            // Only EOF is valid after startup on this endpoint.
            let end = control.accept::<()>(4);
            let _ = stop.try_send(());
            if matches!(end, Ok(None)) {
                Ok(())
            } else {
                Err(invalid())
            }
        });
        let result = runtime.block_on(async move {
            let serve = axum::serve(
                connections.tap_io(|_| {}),
                app.into_make_service_with_connect_info::<SocketAddr>(),
            );
            tokio::select! {
                exit=serve.into_future()=>exit,
                _=stopped.recv()=>Ok(()),
                _=tokio::time::sleep(left)=>Ok(()),
            }
        });
        let _ = supervisor.shutdown(Shutdown::Both);
        monitor.join().map_err(|_| invalid())??;
        result
    })
}

#[cfg(test)]
mod tests;
