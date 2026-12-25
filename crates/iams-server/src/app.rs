//! Application state and router.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::StatusCode;
use axum::middleware;
use axum::routing::{get, post};
use iams_core::policy::{PasswordPolicy, PasswordProblem};
use iams_oidc::Provider;
use iams_oidc::discovery::{
    AUTHORIZE_PATH, DISCOVERY_PATH, INTROSPECT_PATH, JWKS_PATH, LOGIN_MFA_PATH, LOGIN_PASSKEY_PATH,
    LOGIN_PATH, PASSKEY_CONTINUE_PATH, PASSKEY_REGISTER_PATH, REVOKE_PATH, TOKEN_PATH,
    USERINFO_PATH,
};
use tower_http::timeout::TimeoutLayer;

use crate::http::ApiError;
use crate::limits::{Cidr, RateLimiter};
use crate::routes::{account, admin, oidc};
use crate::{html, http};

/// Everything handlers need.
#[derive(Debug)]
pub struct AppState {
    /// The identity provider.
    pub provider: Provider,
    /// Rules for new passwords.
    pub password_policy: PasswordPolicy,
    /// Issuer is HTTPS: mark cookies `Secure`, use `__Host-` names, send HSTS.
    pub secure_cookies: bool,
    /// Content-Security-Policy header value.
    pub csp: String,
    /// Per-client rate limit for sensitive endpoints (`None` disables).
    pub limiter: Option<RateLimiter>,
    /// Reverse proxies allowed to set `X-Forwarded-For`.
    pub trusted_proxies: Vec<Cidr>,
}

impl AppState {
    /// Build state around a provider.
    pub fn new(provider: Provider, password_policy: PasswordPolicy) -> Self {
        let secure_cookies = provider.config.issuer.starts_with("https://");
        Self {
            provider,
            password_policy,
            secure_cookies,
            csp: html::csp(),
            limiter: None,
            trusted_proxies: Vec::new(),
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

    /// Every rule a new password has to pass.
    pub async fn check_new_password(&self, password: &str, username: &str) -> Result<(), ApiError> {
        self.password_policy
            .check(password, username)
            .map_err(|e| ApiError::bad_request(e.to_string()))?;
        if self.provider.is_breached(password).await? {
            return Err(ApiError::bad_request(PasswordProblem::Breached.to_string()));
        }
        Ok(())
    }

    /// Name of the cookie binding a sign-in flow to one browser.
    pub fn flow_cookie_name(&self) -> &'static str {
        if self.secure_cookies {
            "__Host-iams_flow"
        } else {
            "iams_flow"
        }
    }
}

/// Shared state handle.
pub type Shared = Arc<AppState>;

/// Maximum request body.
pub const BODY_LIMIT: usize = 64 * 1024;

/// Build the router.
pub fn router(state: Shared) -> Router {
    // Endpoints that verify secrets or create server-side state get a
    // per-client rate limit.
    let limited = Router::new()
        .route(AUTHORIZE_PATH, get(oidc::authorize))
        .route(LOGIN_PATH, post(oidc::login))
        .route(LOGIN_MFA_PATH, post(oidc::login_second_factor))
        .route(LOGIN_PASSKEY_PATH, post(oidc::login_passkey))
        .route(PASSKEY_REGISTER_PATH, post(oidc::register_passkey))
        .route(PASSKEY_CONTINUE_PATH, post(oidc::continue_after_passkey))
        .route(TOKEN_PATH, post(oidc::token))
        .route(REVOKE_PATH, post(oidc::revoke))
        .route(INTROSPECT_PATH, post(oidc::introspect))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            http::rate_limit,
        ));
    Router::new()
        .route(DISCOVERY_PATH, get(oidc::discovery))
        .route(JWKS_PATH, get(oidc::jwks))
        .route(USERINFO_PATH, get(oidc::userinfo).post(oidc::userinfo))
        .route("/healthz", get(|| async { "ok" }))
        .route("/readyz", get(oidc::readyz))
        .merge(limited)
        .nest("/admin/v1", admin::router())
        .nest("/account/v1", account::router())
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
        .with_state(state)
}
