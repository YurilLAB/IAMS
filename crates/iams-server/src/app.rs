//! Application state and router.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::StatusCode;
use axum::middleware;
use axum::routing::{get, post};
use iams_core::breached::Screening;
use iams_core::policy::PasswordProblem;
use iams_oidc::Provider;
use iams_oidc::discovery::{
    ALERT_PATH, ALERT_SECURE_PATH, ALERT_SIGN_OUT_PATH, AUTHORIZE_PATH, DISCOVERY_PATH,
    INTROSPECT_PATH, JWKS_PATH, LOGIN_CODE_PATH, LOGIN_MFA_PATH, LOGIN_PASSKEY_PATH, LOGIN_PATH,
    PASSKEY_CONTINUE_PATH, PASSKEY_REGISTER_PATH, REVOKE_PATH, TOKEN_PATH, USERINFO_PATH,
};
use jiff::tz::TimeZone;
use tower_http::timeout::TimeoutLayer;

use crate::http::ApiError;
use crate::limits::{ChangeBudget, Cidr, RateLimiter};
use crate::routes::{account, admin, decoys, oidc, security};
use crate::{html, http};

/// Everything handlers need.
#[derive(Debug)]
pub struct AppState {
    /// The identity provider.
    pub provider: Provider,
    /// Issuer is HTTPS: mark cookies `Secure`, use `__Host-` names, send HSTS.
    pub secure_cookies: bool,
    /// Content-Security-Policy header value.
    pub csp: String,
    /// Per-client rate limit for sensitive endpoints (`None` disables).
    pub limiter: Option<RateLimiter>,
    /// Reverse proxies allowed to set `X-Forwarded-For`.
    pub trusted_proxies: Vec<Cidr>,
    /// Limit on changes per administrator (`None` disables).
    pub admin_budget: Option<ChangeBudget>,
    /// The admin API has a listener of its own ([`admin_router`]) and is not
    /// part of [`router`].
    pub separate_admin: bool,
    /// Hand decoys to whoever looks for forgotten configuration files.
    pub bait: bool,
    /// Time zone for times shown to people.
    pub time_zone: TimeZone,
}

impl AppState {
    /// Build state around a provider.
    pub fn new(provider: Provider) -> Self {
        let secure_cookies = provider.config.issuer.starts_with("https://");
        Self {
            provider,
            secure_cookies,
            csp: html::csp(),
            limiter: None,
            trusted_proxies: Vec::new(),
            admin_budget: None,
            separate_admin: false,
            bait: false,
            time_zone: TimeZone::UTC,
        }
    }

    /// Enable per-client rate limiting.
    pub fn with_rate_limit(mut self, per_minute: u32, burst: u32) -> Self {
        self.limiter = Some(RateLimiter::new(per_minute, burst));
        self
    }

    /// Trust `X-Forwarded-For` from these networks.
    pub fn with_trusted_proxies(mut self, proxies: Vec<Cidr>) -> Self {
        self.trusted_proxies = proxies;
        self
    }

    /// Every rule that a password has to pass which an administrator chooses for
    /// somebody. The key keeper checks the ones that people choose themselves.
    pub async fn check_new_password(&self, password: &str, username: &str) -> Result<(), ApiError> {
        let policy = &self.provider.config.password_policy;
        policy
            .check(password, username)
            .map_err(|e| ApiError::bad_request(e.to_string()))?;
        match self.provider.screen_password(password).await? {
            Screening::Breached => {
                Err(ApiError::bad_request(PasswordProblem::Breached.to_string()))
            }
            // An outage elsewhere must not stop anyone replacing a password
            // that may be in the wrong hands.
            Screening::NotFound | Screening::Unavailable => Ok(()),
        }
    }

    /// Name of the cookie binding a sign-in flow to one browser.
    pub fn flow_cookie_name(&self) -> &'static str {
        if self.secure_cookies {
            "__Host-iams_flow"
        } else {
            "iams_flow"
        }
    }

    /// Name of the cookie by which a browser is recognised at the next
    /// sign-in. It doesn't sign anybody in. New browsers raise an alert, need
    /// more than a password, and share the tries that strangers have.
    pub fn device_cookie_name(&self) -> &'static str {
        if self.secure_cookies {
            "__Host-iams_device"
        } else {
            "iams_device"
        }
    }
}

/// Shared state handle.
pub type Shared = Arc<AppState>;

/// Maximum request body.
pub const BODY_LIMIT: usize = 64 * 1024;

/// Build the public router. Includes the admin API unless that has a
/// listener of its own.
pub fn router(state: Shared) -> Router {
    // Endpoints that verify secrets or create server-side state get a
    // per-client rate limit.
    let limited = Router::new()
        .route(AUTHORIZE_PATH, get(oidc::authorize))
        .route(LOGIN_PATH, post(oidc::login))
        .route(LOGIN_MFA_PATH, post(oidc::login_second_factor))
        .route(LOGIN_CODE_PATH, post(oidc::login_email_code))
        .route(LOGIN_PASSKEY_PATH, post(oidc::login_passkey))
        .route(PASSKEY_REGISTER_PATH, post(oidc::register_passkey))
        .route(PASSKEY_CONTINUE_PATH, post(oidc::continue_after_passkey))
        .route(ALERT_PATH, get(security::alert))
        .route(ALERT_SIGN_OUT_PATH, post(security::sign_out))
        .route(ALERT_SECURE_PATH, post(security::secure))
        .route(TOKEN_PATH, post(oidc::token))
        .route(REVOKE_PATH, post(oidc::revoke))
        .route(INTROSPECT_PATH, post(oidc::introspect))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            http::rate_limit,
        ));
    let mut routes = Router::new()
        .route(DISCOVERY_PATH, get(oidc::discovery))
        .route(JWKS_PATH, get(oidc::jwks))
        .route(USERINFO_PATH, get(oidc::userinfo).post(oidc::userinfo))
        .merge(limited)
        .nest("/account/v1", account::router());
    if !state.separate_admin {
        routes = routes.nest("/admin/v1", admin::router());
    }
    if state.bait {
        for path in decoys::BAIT_PATHS {
            routes = routes.route(path, get(decoys::bait));
        }
    }
    finish(routes, state)
}

/// Router for a listener that serves the admin API and nothing else.
pub fn admin_router(state: Shared) -> Router {
    finish(Router::new().nest("/admin/v1", admin::router()), state)
}

/// Health checks and the layers every listener has.
fn finish(routes: Router<Shared>, state: Shared) -> Router {
    routes
        .route("/healthz", get(|| async { "ok" }))
        .route("/readyz", get(oidc::readyz))
        .fallback(decoys::nowhere)
        .layer(middleware::map_response_with_state(
            state.clone(),
            http::security_headers,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            http::resolve_ip,
        ))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ))
        // Last, so that it applies whatever the answer is.
        .layer(middleware::from_fn(http::close_after_submission))
        .with_state(state)
}
