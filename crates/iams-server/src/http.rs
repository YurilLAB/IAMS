//! Shared HTTP plumbing: client IP, cookies, security headers, JSON errors.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::Json;
use axum::extract::{ConnectInfo, FromRequestParts, OriginalUri, Request, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::http::request::Parts;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use iams_core::StoreError;
use iams_oidc::ProviderError;
use iams_oidc::alert::Visitor;
use iams_oidc::authority::{Possession, Refusal, Sender};
use iams_oidc::bearer::{BearerError, Presented};
use jiff::tz::TimeZone;
use serde_json::json;
use tokio::sync::RwLock;

use crate::app::Shared;
use crate::routes::oidc::RETRY_SECS;
use crate::{limits, sites, when};

/// The client address after trusted-proxy resolution (set by [`resolve_ip`]).
#[derive(Debug, Clone, Copy)]
pub struct ResolvedIp(pub IpAddr);

/// The client address for audit records: the resolved address, or the TCP
/// peer when no resolution ran.
#[derive(Debug, Clone)]
pub struct ClientIp(pub Option<String>);

impl<S: Send + Sync> FromRequestParts<S> for ClientIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let ip = parts
            .extensions
            .get::<ResolvedIp>()
            .map(|r| r.0)
            .or_else(|| {
                parts
                    .extensions
                    .get::<ConnectInfo<SocketAddr>>()
                    .map(|ConnectInfo(addr)| addr.ip())
            });
        Ok(Self(ip.map(|i| i.to_string())))
    }
}

/// A proxy has checked the certificate of the computer.
#[derive(Debug, Clone, Copy)]
struct IsManaged;

/// Everything known about who is making a request.
#[derive(Debug, Clone)]
pub struct Who(pub Visitor);

impl FromRequestParts<Shared> for Who {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, s: &Shared) -> Result<Self, Self::Rejection> {
        let ClientIp(ip) = ClientIp::from_request_parts(parts, s).await?;
        // They may be from another service on the same computer: cookies don't tell ports apart.
        let from_before = |name| cookie(&parts.headers, name).filter(|_| s.knows_browsers);
        Ok(Self(Visitor {
            ip,
            user_agent: parts
                .headers
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .map(|v| v.chars().take(512).collect()),
            device: from_before(s.device_cookie_name()),
            session: from_before(s.session_cookie_name()),
            here: from_before(s.here_cookie_name()),
            managed: parts.extensions.get::<IsManaged>().is_some(),
        }))
    }
}

/// Where a request came from, and what shows that its application has a key.
#[derive(Debug, Clone)]
pub struct SentBy(pub Sender);

impl<S: Send + Sync> FromRequestParts<S> for SentBy {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, s: &S) -> Result<Self, Self::Rejection> {
        let ClientIp(ip) = ClientIp::from_request_parts(parts, s).await?;
        let OriginalUri(uri) = OriginalUri::from_request_parts(parts, s).await?;
        let mut proofs = parts.headers.get_all("dpop").iter();
        let possession = proofs.next().map(|proof| Possession {
            // More than one is as good as a wrong one (RFC 9449, section 4.3).
            proof: match (proof.to_str(), proofs.next()) {
                (Ok(proof), None) => proof.to_string(),
                _ => String::new(),
            },
            method: parts.method.to_string(),
            path: uri.path().to_string(),
        });
        Ok(Self(Sender {
            ip,
            possession,
            by_other_site: sites::is_other_site(&parts.headers),
        }))
    }
}

/// What a request to an API brings along to show who is calling.
#[derive(Debug, Clone)]
pub struct Credentials {
    authorization: Option<String>,
    sender: Sender,
}

impl Credentials {
    /// For [`iams_oidc::Provider::authenticate_bearer`].
    pub fn presented(&self) -> Presented<'_> {
        Presented {
            authorization: self.authorization.as_deref(),
            sender: self.sender.clone(),
        }
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Credentials {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, s: &S) -> Result<Self, Self::Rejection> {
        let SentBy(sender) = SentBy::from_request_parts(parts, s).await?;
        Ok(Self {
            authorization: authorization(&parts.headers).map(String::from),
            sender,
        })
    }
}

/// Middleware: work out the real client address once per request.
pub async fn resolve_ip(State(state): State<Shared>, mut req: Request, next: Next) -> Response {
    if let Some(peer) = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(a)| a.ip())
    {
        let ip = limits::resolve_client_ip(peer, req.headers(), &state.trusted_proxies);
        if limits::is_unknown_proxy(ip, peer, req.headers())
            && state.provider.watch.is_a_proxy(&ip.to_string())
        {
            tracing::warn!(
                %ip,
                "requests come through a proxy that is not in server.trusted_proxies, so IAMS \
                 doesn't know who sends them: limits, alerts and the audit log are of little use"
            );
        }
        let from_proxy = limits::is_trusted(peer, &state.trusted_proxies);
        let header = state.managed_header.as_ref();
        if header.is_some_and(|h| h.is_in(req.headers(), from_proxy)) {
            req.extensions_mut().insert(IsManaged);
        }
        req.extensions_mut().insert(ResolvedIp(ip));
    }
    next.run(req).await
}

/// Middleware: per-client rate limit for sensitive endpoints.
pub async fn rate_limit(State(state): State<Shared>, req: Request, next: Next) -> Response {
    let ip = req.extensions().get::<ResolvedIp>().map(|r| r.0);
    let limiter = match req.extensions().get::<sites::ByAPage>() {
        Some(_) => &state.page_limiter,
        None => &state.limiter,
    };
    if let (Some(limiter), Some(ip)) = (limiter, ip)
        && let Err(wait) = limiter.check(ip)
    {
        tracing::warn!(%ip, path = %req.uri().path(), "rate limited");
        let secs = wait.as_secs().max(1);
        let mut res = ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            format!("too many requests; retry in {secs}s"),
        )
        .into_response();
        if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
            res.headers_mut().insert(header::RETRY_AFTER, v);
        }
        return res;
    }
    next.run(req).await
}

/// Read one cookie from the request.
pub fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
}

/// `Authorization` header as a string.
pub fn authorization(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
}

/// The requests that have started something, whether or not anybody waits for the answer.
#[derive(Debug, Clone, Default)]
pub struct Begun(Arc<RwLock<()>>);

impl Begun {
    /// Wait until all of them are through. New ones wait for that as well, so there should be
    /// none.
    pub async fn finished(&self) {
        drop(self.0.write().await);
    }
}

/// Middleware: a mistake in IAMS itself costs one answer, and not all of them.
pub async fn contain(req: Request, next: Next) -> Response {
    let html = |v: &HeaderValue| v.as_bytes().windows(9).any(|w| w == b"text/html");
    let is_person = req.headers().get(header::ACCEPT).is_some_and(html);
    match iams_fault::contained(next.run(req)).await {
        Ok(res) => res,
        // The report says where it was, and not as often as somebody can cause it.
        Err(_) if is_person => crate::routes::oidc::failed_page(),
        Err(_) => ApiError::failed().into_response(),
    }
}

/// Middleware: whoever hangs up doesn't stop what their request has started.
///
/// Otherwise a guess could be checked and never counted, an account changed and
/// nobody told, or a code used up with nothing to show for it: whoever sends the
/// request would choose where it ends.
pub async fn finish_what_has_begun(
    State(begun): State<Begun>,
    req: Request,
    next: Next,
) -> Response {
    if req.method().is_safe() {
        return next.run(req).await;
    }
    let one_more = begun.0.read_owned().await;
    let work = async move {
        let res = next.run(req).await;
        drop(one_more);
        res
    };
    // On a task of its own, so it isn't part of what somebody waits for any more.
    match tokio::spawn(iams_fault::contained(work)).await {
        Ok(Ok(res)) => res,
        Ok(Err(_)) => ApiError::failed().into_response(),
        Err(e) => ApiError::internal(&e).into_response(),
    }
}

/// End the connection after a request that brings something with it.
///
/// What arrives on a connection stays in its buffer until that is full or the
/// connection ends, and a reverse proxy keeps connections open to use them for
/// everyone: the passwords of many people would pile up in memory. A new
/// connection from a proxy costs next to nothing compared to a password hash.
pub async fn close_after_submission(req: Request, next: Next) -> Response {
    let submission = !req.method().is_safe();
    let mut res = next.run(req).await;
    if submission {
        let close = HeaderValue::from_static("close");
        res.headers_mut().insert(header::CONNECTION, close);
    }
    res
}

/// Adds defensive headers to every response unless a handler set them.
pub async fn security_headers(State(state): State<Shared>, mut res: Response) -> Response {
    let h = res.headers_mut();
    let mut set = |name: HeaderName, value: &str| {
        if !h.contains_key(&name)
            && let Ok(v) = HeaderValue::from_str(value)
        {
            h.insert(name, v);
        }
    };
    set(header::CACHE_CONTROL, "no-store");
    set(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    set(header::REFERRER_POLICY, "no-referrer");
    set(header::X_FRAME_OPTIONS, "DENY");
    set(header::CONTENT_SECURITY_POLICY, &state.csp);
    set(
        HeaderName::from_static("cross-origin-opener-policy"),
        "same-origin",
    );
    set(
        HeaderName::from_static("permissions-policy"),
        "camera=(), microphone=(), geolocation=()",
    );
    if state.secure_cookies {
        set(
            header::STRICT_TRANSPORT_SECURITY,
            "max-age=31536000; includeSubDomains",
        );
    }
    res
}

/// JSON API error: `{"error": "...", "message": "..."}`.
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
    challenge: Option<String>,
}

impl ApiError {
    /// Build an error.
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            challenge: None,
        }
    }

    /// HTTP status.
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// What the caller may know.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// 400.
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_request", message)
    }

    /// 403.
    pub fn forbidden() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "you do not have permission to do this",
        )
    }

    /// 403 for somebody who only has to sign in again.
    pub fn login_required() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "login_required",
            "sign in again to do this (recent authentication required)",
        )
    }

    /// 404.
    pub fn not_found(what: &str) -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("{what} not found"),
        )
    }

    /// 409.
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, "conflict", message)
    }

    /// 500. Details go to the log, never to the caller.
    pub fn internal(e: &dyn std::fmt::Display) -> Self {
        tracing::error!(error = %e, "internal error");
        Self::failed()
    }

    /// The same, if the log has it already.
    fn failed() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "internal error",
        )
    }

    /// What went wrong, if it was the caller's doing.
    pub fn client_message(&self) -> Option<&str> {
        self.status
            .is_client_error()
            .then_some(self.message.as_str())
    }

    /// From a bearer authentication failure.
    pub fn bearer(e: BearerError) -> Self {
        let status = StatusCode::from_u16(e.status()).unwrap_or(StatusCode::UNAUTHORIZED);
        let (code, message) = match e {
            BearerError::Missing => ("unauthorized", "bearer token required"),
            BearerError::InvalidToken(_) | BearerError::InactiveUser | BearerError::Revoked => {
                ("invalid_token", "token is invalid or expired")
            }
            BearerError::Possession(_) => (
                "invalid_dpop_proof",
                "this token takes a DPoP proof made with its key for this request",
            ),
            BearerError::Elsewhere => (
                "invalid_token",
                "administrators have to sign in again in another network",
            ),
            BearerError::InsufficientScope(_) => {
                ("insufficient_scope", "token lacks the required scope")
            }
        };
        Self {
            status,
            code,
            message: message.into(),
            challenge: Some(e.challenge()),
        }
    }
}

impl From<ProviderError> for ApiError {
    fn from(e: ProviderError) -> Self {
        match e {
            ProviderError::Store(s) => s.into(),
            ProviderError::Refused(Refusal::Expired) => Self::login_required(),
            ProviderError::Refused(Refusal::NotAsShown) => Self::new(
                StatusCode::BAD_REQUEST,
                "not_as_shown",
                "something else has arrived than the application says that it has shown you, so \
                 nothing was changed; tell whoever looks after IAMS",
            ),
            ProviderError::Refused(Refusal::Held(until)) => Self::new(
                StatusCode::FORBIDDEN,
                "on_hold",
                format!(
                    "there was an alarm, so no administrator can let anybody in or create \
                     anything until {}; disabling and signing out work as always",
                    when::describe(until, &TimeZone::UTC)
                ),
            ),
            ProviderError::Refused(Refusal::NotOnRecord) => Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "not_on_record",
                "the audit log does not get to its collector at the moment, and until it does, \
                 nobody can get new powers; tell whoever looks after IAMS",
            ),
            ProviderError::Busy => Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "busy",
                "too many passwords are being checked; try again in a moment",
            ),
            other => Self::internal(&other),
        }
    }
}

impl From<StoreError> for ApiError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Conflict(m) => Self::conflict(m),
            StoreError::NotFound => Self::not_found("record"),
            StoreError::Invalid(m) => Self::bad_request(m),
            StoreError::Unavailable(_) | StoreError::ReadOnly => Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                "IAMS can't reach its store at the moment; try again in some seconds",
            ),
            StoreError::Busy => Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "busy",
                "there are too many requests at the moment; try again in some seconds",
            ),
            StoreError::Ended | StoreError::Backend(_) => Self::internal(&e),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut res = (
            self.status,
            Json(json!({ "error": self.code, "message": self.message })),
        )
            .into_response();
        if let Some(c) = self.challenge.and_then(|c| HeaderValue::from_str(&c).ok()) {
            res.headers_mut().insert(header::WWW_AUTHENTICATE, c);
        }
        if self.status == StatusCode::SERVICE_UNAVAILABLE {
            let wait = HeaderValue::from_static(RETRY_SECS);
            res.headers_mut().insert(header::RETRY_AFTER, wait);
        }
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_parsing() {
        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            HeaderValue::from_static("a=1; iams_flow=xyz; b=2"),
        );
        assert_eq!(cookie(&h, "iams_flow").as_deref(), Some("xyz"));
        assert_eq!(cookie(&h, "iams"), None);
        assert_eq!(cookie(&HeaderMap::new(), "a"), None);
    }
}
