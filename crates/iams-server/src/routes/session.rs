//! Going on to other applications without signing in again, and signing out.

use axum::Json;
use axum::extract::rejection::{FormRejection, QueryRejection};
use axum::extract::{Form, Query, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::response::{Html, IntoResponse, Redirect, Response};
use iams_oidc::authority::{NewSession, Presence};
use iams_oidc::discovery::{
    AUTHORIZE_PATH, LOGIN_CONTINUE_PATH, LOGOUT_PATH, SAML_PATH, SESSION_BIND_PATH,
    SESSION_REFRESH_PATH,
};
use iams_oidc::sessions::{GoOnForm, LogoutOutcome, LogoutParams};
use serde_json::{Value, json};

use crate::app::Shared;
use crate::html;
use crate::http::{Who, cookie};
use crate::routes::oidc::{bad_page_form, error_page, internal_page, login_response};

/// Longer than the authority believes it. Browsers get a new one when this is gone.
const HERE_SECS: u64 = 9 * 60;
const REGISTRATION: HeaderName = HeaderName::from_static("secure-session-registration");
const CHALLENGE: HeaderName = HeaderName::from_static("secure-session-challenge");
const PROOF: &str = "secure-session-response";
/// Which session the browser means. No page can send this.
const NAME: &str = "sec-secure-session-id";

/// `Lax`: applications on other sites send people here, and it has to come along.
fn attributes(s: &Shared) -> &'static str {
    if s.secure_cookies {
        "Path=/; Secure; HttpOnly; SameSite=Lax"
    } else {
        "Path=/; HttpOnly; SameSite=Lax"
    }
}

fn set(s: &Shared, res: &mut Response, name: &str, value: &str, max_age: Option<u64>) {
    let max_age = max_age.map_or_else(String::new, |secs| format!("; Max-Age={secs}"));
    let cookie = format!("{name}={value}; {}{max_age}", attributes(s));
    if let Ok(cookie) = HeaderValue::from_str(&cookie) {
        res.headers_mut().append(header::SET_COOKIE, cookie);
    }
}

/// The browser keeps the session until it is closed, or the session ends. If it can
/// make a key for it, it does.
pub(crate) fn begin(s: &Shared, res: &mut Response, session: &NewSession) {
    set(s, res, s.session_cookie_name(), &session.cookie, None);
    let registration = session.registration(SESSION_BIND_PATH);
    if let Some(Ok(value)) = registration.map(|r| HeaderValue::from_str(&r)) {
        res.headers_mut().insert(REGISTRATION, value);
    }
}

fn forget(s: &Shared, res: &mut Response) {
    for name in [s.session_cookie_name(), s.here_cookie_name()] {
        set(s, res, name, "", Some(0));
    }
}

/// `POST /login/continue`
pub async fn go_on(
    State(s): State<Shared>,
    Who(visitor): Who,
    headers: HeaderMap,
    form: Result<Form<GoOnForm>, FormRejection>,
) -> Response {
    let Form(form) = match form {
        Ok(f) => f,
        Err(rejection) => return bad_page_form(&rejection, "The form is incomplete."),
    };
    let flow = cookie(&headers, s.flow_cookie_name());
    let done = s.provider.submit_go_on(form, flow.as_deref(), &visitor);
    match done.await {
        Ok(outcome) => login_response(&s, outcome),
        Err(e) => internal_page(&e),
    }
}

// ---- the key of the browser ------------------------------------------------

/// A header with one text in it (RFC 9651).
fn text_in(headers: &HeaderMap, name: &str) -> Option<String> {
    let text = headers.get(name)?.to_str().ok()?.trim();
    let within = text.strip_prefix('"').and_then(|t| t.strip_suffix('"'));
    Some(within.unwrap_or(text).to_string())
}

/// What the browser has to know about its session: when it needs the cookie that says
/// that it is still here, and where to get one.
fn instructions(s: &Shared, name: &str) -> Value {
    let rule = |kind: &str, path: &str| json!({ "type": kind, "domain": "*", "path": path });
    json!({
        "session_identifier": name,
        "refresh_url": SESSION_REFRESH_PATH,
        "scope": {
            "origin": s.provider.config.issuer,
            "include_site": false,
            // The last one that fits counts.
            "scope_specification": [
                rule("exclude", "/"),
                rule("include", AUTHORIZE_PATH),
                rule("include", LOGIN_CONTINUE_PATH),
                rule("include", SAML_PATH),
            ],
        },
        "credentials": [{
            "type": "cookie",
            "name": s.here_cookie_name(),
            "attributes": attributes(s),
        }],
        // Applications send people here, wherever those are.
        "allowed_refresh_initiators": ["*"],
    })
}

/// There is no such session any more, and no reason to ask again.
fn over() -> Response {
    Json(json!({ "continue": false })).into_response()
}

/// `POST /session/bind`
pub async fn bind(State(s): State<Shared>, Who(visitor): Who, headers: HeaderMap) -> Response {
    let Some(proof) = text_in(&headers, PROOF) else {
        return over();
    };
    match s.provider.bind_session(&visitor, proof) {
        Ok(Some(bound)) => {
            let mut res = Json(instructions(&s, &bound.name)).into_response();
            set(&s, &mut res, s.session_cookie_name(), &bound.cookie, None);
            let here = (s.here_cookie_name(), &bound.here);
            set(&s, &mut res, here.0, here.1, Some(HERE_SECS));
            res
        }
        Ok(None) => over(),
        Err(e) => internal_page(&e),
    }
}

/// `POST /session/refresh`. When a page of another site has sent the browser here, no
/// cookies come along with this.
pub async fn refresh(State(s): State<Shared>, headers: HeaderMap) -> Response {
    let Some(name) = text_in(&headers, NAME) else {
        return over();
    };
    let proof = text_in(&headers, PROOF);
    match s.provider.show_here(name.clone(), proof).await {
        Ok(Some(Presence::Shown(here))) => {
            let mut res = Json(instructions(&s, &name)).into_response();
            set(&s, &mut res, s.here_cookie_name(), &here, Some(HERE_SECS));
            res
        }
        Ok(Some(Presence::Challenge(challenge))) => {
            let mut res = StatusCode::FORBIDDEN.into_response();
            let value = HeaderValue::from_str(&format!(r#""{challenge}";id="{name}""#));
            if let Ok(value) = value {
                res.headers_mut().insert(CHALLENGE, value);
            }
            res
        }
        Ok(None) => over(),
        Err(e) => internal_page(&e),
    }
}

// ---- signing out -----------------------------------------------------------

/// `GET /logout`
pub async fn logout(
    State(s): State<Shared>,
    Who(visitor): Who,
    query: Result<Query<LogoutParams>, QueryRejection>,
) -> Response {
    let Ok(Query(params)) = query else {
        return error_page(StatusCode::BAD_REQUEST, "The request is malformed.");
    };
    match s.provider.logout(&params, &visitor, false).await {
        Ok(outcome) => logout_response(&s, &params, outcome),
        Err(e) => internal_page(&e),
    }
}

/// `POST /logout`, from the page of an application. Its cookie doesn't come along
/// with that, so once more the other way.
pub async fn post_logout(
    State(s): State<Shared>,
    form: Result<Form<LogoutParams>, FormRejection>,
) -> Response {
    let Form(params) = match form {
        Ok(f) => f,
        Err(rejection) => return bad_page_form(&rejection, "The form is incomplete."),
    };
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.extend_pairs(params.pairs());
    let issuer = &s.provider.config.issuer;
    let url = format!("{issuer}{LOGOUT_PATH}?{}", query.finish());
    Redirect::to(&url).into_response()
}

/// `POST /logout/confirm`
pub async fn confirm_logout(
    State(s): State<Shared>,
    Who(visitor): Who,
    form: Result<Form<LogoutParams>, FormRejection>,
) -> Response {
    let Form(params) = match form {
        Ok(f) => f,
        Err(rejection) => return bad_page_form(&rejection, "The form is incomplete."),
    };
    match s.provider.logout(&params, &visitor, true).await {
        Ok(outcome) => logout_response(&s, &params, outcome),
        Err(e) => internal_page(&e),
    }
}

fn logout_response(s: &Shared, params: &LogoutParams, outcome: LogoutOutcome) -> Response {
    let mut res = match outcome {
        LogoutOutcome::Ask { username } => {
            return Html(html::sign_out(&username, &params.pairs())).into_response();
        }
        LogoutOutcome::Done(Some(url)) => Redirect::to(&url).into_response(),
        LogoutOutcome::Done(None) => Html(html::signed_out()).into_response(),
    };
    forget(s, &mut res);
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_in_a_header_has_quotes_or_not() {
        let with = |value: &'static str| {
            let mut headers = HeaderMap::new();
            headers.insert(PROOF, HeaderValue::from_static(value));
            text_in(&headers, PROOF)
        };
        assert_eq!(with("\"a.b.c\"").as_deref(), Some("a.b.c"));
        assert_eq!(with(" a.b.c ").as_deref(), Some("a.b.c"));
        assert_eq!(with("\"").as_deref(), Some("\""));
        assert_eq!(text_in(&HeaderMap::new(), PROOF), None);
    }
}
