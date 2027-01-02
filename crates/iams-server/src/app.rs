//! Application state and router.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::StatusCode;
use axum::middleware;
use axum::routing::{get, post};
use iams_core::TenantId;
use iams_core::breached::Screening;
use iams_core::policy::PasswordProblem;
use iams_oidc::Provider;
use iams_oidc::authority::Source;
use iams_oidc::discovery::{
    ALERT_PATH, ALERT_SECURE_PATH, ALERT_SIGN_OUT_PATH, AUTHORIZE_PATH, DISCOVERY_PATH,
    INTROSPECT_PATH, INVITATION_ACCEPT_PATH, INVITATION_AGAIN_PATH, INVITATION_PATH, JWKS_PATH,
    LOGIN_AGAIN_PATH, LOGIN_CODE_PATH, LOGIN_CONTINUE_PATH, LOGIN_MFA_PATH, LOGIN_PASSKEY_PATH,
    LOGIN_PATH, LOGOUT_CONFIRM_PATH, LOGOUT_PATH, NOTICE_CONTINUE_PATH, PASSKEY_CONTINUE_PATH,
    PASSKEY_REGISTER_PATH, REVOKE_PATH, SAML_ANSWER_PATH, SAML_METADATA_PATH, SAML_SSO_PATH,
    SESSION_BIND_PATH, SESSION_REFRESH_PATH, TOKEN_PATH, USERINFO_PATH,
};
use jiff::tz::TimeZone;
use tower_http::timeout::TimeoutLayer;

use crate::created::NewAccounts;
use crate::http::{ApiError, Begun};
use crate::lanes::{self, Places};
use crate::limits::{Cidr, RateLimiter};
use crate::metrics::{self, Metrics};
use crate::policies::{ManagedHeader, PolicySeed};
use crate::ready::Readiness;
use crate::routes::{account, admin, decoys, invitation, oidc, saml, scim, security, session};
use crate::{html, http, sites};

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
    /// The same for what other pages send, in a hidden frame or by script.
    /// Whoever has one of them open doesn't have fewer requests for signing in.
    pub page_limiter: Option<RateLimiter>,
    /// Reverse proxies allowed to set `X-Forwarded-For`.
    pub trusted_proxies: Vec<Cidr>,
    /// Limit on changes per administrator (`None` disables).
    pub admin_budget: Option<u32>,
    /// The admin API has a listener of its own ([`admin_router`]) and is not
    /// part of [`router`].
    pub separate_admin: bool,
    /// The address of the administrator console, as browsers say it.
    pub console: Option<String>,
    /// Hand decoys to whoever looks for forgotten configuration files.
    pub bait: bool,
    /// Give browsers a cookie by which they are known at the next sign-in, and heed the
    /// cookies that they have from before.
    pub knows_browsers: bool,
    /// Time zone for times shown to people.
    pub time_zone: TimeZone,
    /// Administrators don't know of these yet.
    pub new_accounts: NewAccounts,
    /// What has to be through before the server ends.
    pub begun: Begun,
    /// How a proxy says that a computer is managed.
    pub managed_header: Option<ManagedHeader>,
    /// The rules of each organisation, for administrators to look at.
    pub policies: Vec<(TenantId, PolicySeed)>,
    /// The systems that say who works there. Without any, there is nowhere to say
    /// it.
    pub sources: Vec<Source>,
    /// Requests that got an answer.
    pub metrics: Metrics,
    /// Who waits for the store, if there are places at it.
    pub places: Option<Arc<Places>>,
    /// Whether it can do its work.
    pub ready: Readiness,
    /// The process that has the store, if that is another one.
    #[cfg(target_os = "linux")]
    pub porter: Option<crate::errands::Client>,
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
            page_limiter: None,
            trusted_proxies: Vec::new(),
            admin_budget: None,
            separate_admin: false,
            console: None,
            bait: false,
            knows_browsers: true,
            time_zone: TimeZone::UTC,
            new_accounts: NewAccounts::default(),
            begun: Begun::default(),
            sources: Vec::new(),
            managed_header: None,
            policies: Vec::new(),
            metrics: Metrics::default(),
            places: None,
            ready: Readiness::default(),
            #[cfg(target_os = "linux")]
            porter: None,
        }
    }

    /// Whoever has the store hears that an administrator is at work, and gets
    /// their token as proof. Returns whether they find that, too.
    pub async fn show_at_work(&self, token: &str) -> bool {
        #[cfg(target_os = "linux")]
        if let Some(porter) = &self.porter {
            return porter.show(token).await;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = token;
        true
    }

    /// Enable per-client rate limiting.
    pub fn with_rate_limit(mut self, per_minute: u32, burst: u32) -> Self {
        self.limiter = Some(RateLimiter::new(per_minute, burst));
        self.page_limiter = Some(RateLimiter::new(per_minute, burst));
        self
    }

    /// Requests at other instances count for the same limits.
    #[must_use]
    pub fn among_others(mut self) -> Self {
        self.limiter = self.limiter.map(RateLimiter::among_others);
        self.page_limiter = self.page_limiter.map(RateLimiter::among_others);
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

    /// Name of the cookie by which somebody who has signed in can go on to other
    /// applications.
    pub fn session_cookie_name(&self) -> &'static str {
        if self.secure_cookies {
            "__Host-iams_session"
        } else {
            "iams_session"
        }
    }

    /// Name of the one that says for a few minutes that this is still the computer
    /// where they signed in. Browsers get a new one by themselves.
    pub fn here_cookie_name(&self) -> &'static str {
        if self.secure_cookies {
            "__Host-iams_here"
        } else {
            "iams_here"
        }
    }
}

/// Shared state handle.
pub type Shared = Arc<AppState>;

/// Maximum request body.
pub const BODY_LIMIT: usize = 64 * 1024;

/// Nobody waits longer than this for an answer.
const TIME_LIMIT: Duration = Duration::from_secs(30);

/// Build the public router. Includes the admin API unless that has a
/// listener of its own.
pub fn router(state: Shared) -> Router {
    // Endpoints that verify secrets or create server-side state get a
    // per-client rate limit. What the pages of other sites send doesn't count.
    let limited = |routes: Router<Shared>| {
        routes.route_layer(middleware::from_fn_with_state(
            state.clone(),
            http::rate_limit,
        ))
    };
    let pages = Router::new()
        .route(AUTHORIZE_PATH, get(oidc::authorize))
        .route(LOGIN_PATH, post(oidc::login))
        .route(LOGIN_MFA_PATH, post(oidc::login_second_factor))
        .route(LOGIN_CODE_PATH, post(oidc::login_email_code))
        .route(LOGIN_AGAIN_PATH, post(oidc::login_again))
        .route(LOGIN_CONTINUE_PATH, post(session::go_on))
        .route(LOGOUT_PATH, get(session::logout))
        .route(LOGOUT_CONFIRM_PATH, post(session::confirm_logout))
        .route(LOGIN_PASSKEY_PATH, post(oidc::login_passkey))
        .route(PASSKEY_REGISTER_PATH, post(oidc::register_passkey))
        .route(PASSKEY_CONTINUE_PATH, post(oidc::continue_after_passkey))
        .route(NOTICE_CONTINUE_PATH, post(oidc::continue_after_notice))
        .route(ALERT_PATH, get(security::alert))
        .route(ALERT_SIGN_OUT_PATH, post(security::sign_out))
        .route(ALERT_SECURE_PATH, post(security::secure))
        .route(INVITATION_PATH, get(invitation::open))
        .route(INVITATION_AGAIN_PATH, post(invitation::again))
        .route(INVITATION_ACCEPT_PATH, post(invitation::accept));
    // Applications that only know SAML send people here, with an address or a form.
    let from_forms = Router::new()
        .route(SAML_SSO_PATH, get(saml::sso).post(saml::sso_form))
        .route(SAML_ANSWER_PATH, get(saml::answer));
    // Browsers send these by themselves, whoever has sent people to us.
    let browsers = Router::new()
        .route(SESSION_BIND_PATH, post(session::bind))
        .route(SESSION_REFRESH_PATH, post(session::refresh))
        .route(LOGOUT_PATH, post(session::post_logout));
    let from_console = middleware::from_fn_with_state(state.clone(), sites::console);
    let applications = Router::new()
        .route(TOKEN_PATH, post(oidc::token))
        .route(REVOKE_PATH, post(oidc::revoke));
    let servers = Router::new().route(INTROSPECT_PATH, post(oidc::introspect));
    let mut routes = Router::new()
        .route(DISCOVERY_PATH, get(oidc::discovery))
        .route(JWKS_PATH, get(oidc::jwks))
        .route(USERINFO_PATH, get(oidc::userinfo).post(oidc::userinfo))
        .route(SAML_METADATA_PATH, get(saml::metadata))
        .merge(limited(from_forms).route_layer(middleware::from_fn(sites::forms)))
        .merge(limited(pages).route_layer(middleware::from_fn(sites::pages)))
        .merge(limited(browsers).route_layer(middleware::from_fn(sites::browsers)))
        .merge(
            limited(applications)
                .route_layer(middleware::from_fn(sites::applications))
                .route_layer(from_console.clone()),
        )
        .merge(limited(servers).route_layer(middleware::from_fn(sites::servers)))
        .nest("/account/v1", account::router());
    if !state.separate_admin {
        routes = routes.nest("/admin/v1", admin::router().route_layer(from_console));
    }
    if !state.sources.is_empty() {
        let scim = scim::router().route_layer(middleware::from_fn(sites::servers));
        routes = routes.nest(crate::scim::PATH, scim);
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
    let from_console = middleware::from_fn_with_state(state.clone(), sites::console);
    let admin = admin::router().route_layer(from_console);
    finish(Router::new().nest("/admin/v1", admin), state)
}

/// Health checks and the layers every listener has.
pub(crate) fn finish(routes: Router<Shared>, state: Shared) -> Router {
    let routes = routes
        .route("/healthz", get(|| async { "ok" }))
        .route("/readyz", get(oidc::readyz))
        .fallback(decoys::nowhere)
        .layer(middleware::from_fn(http::contain))
        .layer(middleware::from_fn(lanes::keep))
        .layer(middleware::map_response_with_state(
            state.clone(),
            http::security_headers,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            http::resolve_ip,
        ))
        .layer(DefaultBodyLimit::max(BODY_LIMIT));
    answer_within(TIME_LIMIT, routes, state.begun.clone())
        // Last, so that it applies whatever the answer is.
        .layer(middleware::from_fn(http::close_after_submission))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            metrics::count,
        ))
        .with_state(state)
}

fn answer_within<S>(limit: Duration, routes: Router<S>, begun: Begun) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let time_limit = TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, limit);
    routes
        // Below the time limit, or that would stop it, too.
        .layer(middleware::from_fn_with_state(
            begun,
            http::finish_what_has_begun,
        ))
        .layer(time_limit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Method, Request};
    use axum::response::Response;
    use tokio::sync::Notify;
    use tower::ServiceExt;

    /// Whatever it is that somebody has sent.
    #[tokio::test]
    async fn a_mistake_costs_one_answer() {
        // Tests go on after any of them. IAMS only does after these.
        fn on_purpose() {
            assert!(!iams_fault::is_contained(), "on purpose");
        }
        async fn mistake() -> &'static str {
            tokio::task::yield_now().await;
            on_purpose();
            "this would have ended IAMS"
        }
        let begun = Begun::default();
        let inside = Router::new()
            .route("/", get(mistake).post(mistake))
            .route("/fine", get(|| async { "ok" }))
            .layer(middleware::from_fn(http::contain));
        let inside = answer_within(TIME_LIMIT, inside, begun.clone());
        // Something around the pages may have a mistake in it, too.
        let around = Router::new()
            .route("/", axum::routing::post(|| async { "ok" }))
            .layer(middleware::map_response(async |res: Response| {
                on_purpose();
                res
            }));
        let around = answer_within(TIME_LIMIT, around, begun.clone());
        let ask = async |app: &Router, method: Method, uri, accept| {
            let request = Request::builder().method(method).uri(uri);
            let request = request.header("accept", accept).body(Body::empty());
            let res = app.clone().oneshot(request.unwrap()).await.unwrap();
            let status = res.status().as_u16();
            let body = axum::body::to_bytes(res.into_body(), 100_000).await;
            (status, String::from_utf8(body.unwrap().to_vec()).unwrap())
        };
        for method in [Method::GET, Method::POST] {
            let (status, text) = ask(&inside, method.clone(), "/", "application/json").await;
            assert_eq!(status, 500);
            assert!(text.starts_with('{') && !text.contains("purpose"), "{text}");
            let (status, text) = ask(&inside, method, "/", "text/html,*/*").await;
            assert_eq!(status, 500);
            assert!(
                text.contains("<html") && !text.contains("purpose"),
                "{text}"
            );
        }
        assert_eq!(ask(&around, Method::POST, "/", "*/*").await.0, 500);
        assert_eq!(ask(&inside, Method::GET, "/fine", "*/*").await.0, 200);
        // Or IAMS would wait for it at the end.
        let finished = tokio::time::timeout(Duration::from_secs(1), begun.finished());
        assert!(finished.await.is_ok());
    }

    #[tokio::test]
    async fn the_time_limit_ends_the_waiting_and_not_the_work() {
        let (go_on, done) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let handler = {
            let (go_on, done) = (go_on.clone(), done.clone());
            move || async move {
                go_on.notified().await;
                done.notify_one();
            }
        };
        let routes = Router::new().route("/", post(handler));
        let begun = Begun::default();
        let routes = answer_within(Duration::from_millis(20), routes, begun.clone());
        let request = Request::builder().method(Method::POST).uri("/");
        let response = routes.oneshot(request.body(Body::empty()).unwrap()).await;
        assert_eq!(response.unwrap().status(), StatusCode::REQUEST_TIMEOUT);
        let finished = |within| tokio::time::timeout(within, begun.finished());
        let waited = finished(Duration::from_millis(50)).await;
        assert!(waited.is_err(), "the server would end in the middle of it");
        go_on.notify_one();
        let ended = tokio::time::timeout(Duration::from_secs(10), done.notified()).await;
        assert!(ended.is_ok(), "it was stopped in the middle");
        finished(Duration::from_secs(10)).await.unwrap();
    }
}
