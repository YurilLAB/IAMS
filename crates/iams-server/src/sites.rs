//! What the pages of other sites may have somebody's browser do here.
//!
//! Any page can make the browsers of its visitors ask for a picture or send a
//! form, to any address. Without this, a page that people in an office open
//! could use up the requests that this office has, or make it look as if an
//! intruder sat there. Browsers say where a request comes from and what for,
//! and no page can change what they say. Programs say nothing, and very old
//! browsers don't either.

use axum::Json;
use axum::extract::{Query, Request, State};
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::http::{Method, StatusCode, Uri};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use crate::app::Shared;
use crate::routes::oidc::error_page;

/// Set on requests that may be the doing of another page, but that applications
/// need: from a hidden frame, or from a script. They have a limit of their own.
#[derive(Debug, Clone, Copy)]
pub struct ByAPage;

fn says<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a [u8]> {
    headers.get(name).map(|value| value.as_bytes())
}

/// Whether the page of another site is behind this.
pub fn is_other_site(headers: &HeaderMap) -> bool {
    let site = says(headers, "sec-fetch-site");
    matches!(site, Some(b"cross-site" | b"same-site"))
}

/// Whether the browser only wants to be ready in case somebody comes here.
fn is_in_advance(headers: &HeaderMap) -> bool {
    let purpose = says(headers, "sec-purpose").or_else(|| says(headers, "purpose"));
    purpose.is_some_and(|p| p.starts_with(b"prefetch"))
}

#[derive(Debug, Default, Deserialize)]
struct Prompt {
    #[serde(default)]
    prompt: String,
}

/// Applications look in a hidden frame whether somebody is still signed in. With
/// this, they never get a page.
fn is_without_a_page(uri: &Uri) -> bool {
    let asked: Prompt = Query::try_from_uri(uri).map_or_else(|_| Prompt::default(), |q| q.0);
    asked.prompt.split(' ').any(|p| p == "none")
}

/// Set on requests of the administrator console: another address, but not somebody
/// else's page.
#[derive(Debug, Clone, Copy)]
struct FromTheConsole;

/// What a page needs to know of an answer: the time, to sign its requests by, and
/// how long to wait.
const FOR_THE_CONSOLE: &str = "date, retry-after";

/// Middleware for what the administrator console asks for. It is the only page of
/// another address that may read an answer, and browsers ask here first.
pub async fn console(State(s): State<Shared>, mut req: Request, next: Next) -> Response {
    let console = s.console.as_deref().map(str::as_bytes);
    if console.is_none() || says(req.headers(), "origin") != console {
        return next.run(req).await;
    }
    let asks_first = says(req.headers(), "access-control-request-method").is_some();
    let mut res = if req.method() == Method::OPTIONS && asks_first {
        let mut res = StatusCode::NO_CONTENT.into_response();
        let allowed = [
            (
                header::ACCESS_CONTROL_ALLOW_METHODS,
                "GET, POST, PUT, DELETE",
            ),
            (
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                "authorization, content-type, dpop",
            ),
            (header::ACCESS_CONTROL_MAX_AGE, "600"),
        ];
        let allowed = allowed.map(|(name, value)| (name, HeaderValue::from_static(value)));
        res.headers_mut().extend(allowed);
        res
    } else {
        req.extensions_mut().insert(FromTheConsole);
        next.run(req).await
    };
    let headers = res.headers_mut();
    if let Some(Ok(origin)) = console.map(HeaderValue::from_bytes) {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
    }
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static(FOR_THE_CONSOLE),
    );
    headers.append(header::VARY, HeaderValue::from_static("origin"));
    res
}

fn refused() -> Response {
    error_page(
        StatusCode::FORBIDDEN,
        "Another website has sent you here in a way that isn't allowed. Go back to the \
         application that you want to sign in to, and start again there.",
    )
}

/// Middleware for our pages: people come to them, nothing else in a browser
/// does. What they send comes from our own pages.
pub async fn pages(mut req: Request, next: Next) -> Response {
    let headers = req.headers();
    if !req.method().is_safe() {
        if is_other_site(headers) {
            return refused();
        }
        return next.run(req).await;
    }
    if is_in_advance(headers) {
        return refused();
    }
    match says(headers, "sec-fetch-dest") {
        None | Some(b"document") => {}
        Some(b"iframe") if is_without_a_page(req.uri()) => {
            req.extensions_mut().insert(ByAPage);
        }
        Some(_) => return refused(),
    }
    next.run(req).await
}

/// The same where applications have the browser send a form when they send people here.
/// It is as good as an address: whatever is in it, people get our page.
pub async fn forms(req: Request, next: Next) -> Response {
    let is_page = matches!(
        says(req.headers(), "sec-fetch-dest"),
        None | Some(b"document")
    );
    if req.method() == Method::POST && is_page {
        return next.run(req).await;
    }
    pages(req, next).await
}

/// Middleware for what browsers send by themselves, along with what another page had
/// them do. No cookie comes along with what that sends itself.
pub async fn browsers(mut req: Request, next: Next) -> Response {
    if is_other_site(req.headers()) {
        req.extensions_mut().insert(ByAPage);
    }
    next.run(req).await
}

/// Middleware for what applications ask. Those that run in a browser use a
/// script for it, and never a form or a picture.
pub async fn applications(mut req: Request, next: Next) -> Response {
    let mode = says(req.headers(), "sec-fetch-mode");
    let by_script = matches!(mode, None | Some(b"cors" | b"same-origin"));
    if req.method() == Method::POST && !by_script {
        return forbidden();
    }
    if is_other_site(req.headers()) && req.extensions().get::<FromTheConsole>().is_none() {
        req.extensions_mut().insert(ByAPage);
    }
    next.run(req).await
}

/// The same where only servers have a reason to ask.
pub async fn servers(req: Request, next: Next) -> Response {
    if is_other_site(req.headers()) {
        return forbidden();
    }
    applications(req, next).await
}

fn forbidden() -> Response {
    let error = json!({
        "error": "invalid_request",
        "error_description": "a web page of another site can't send this",
    });
    (StatusCode::FORBIDDEN, Json(error)).into_response()
}
