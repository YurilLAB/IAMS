//! OIDC endpoints and the browser sign-in pages.

use axum::Json;
use axum::extract::rejection::{FormRejection, QueryRejection};
use axum::extract::{Form, Query, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::response::{Html, IntoResponse, Redirect, Response};
use iams_crypto::random;
use iams_oidc::ProviderError;
use iams_oidc::authorize::{AuthorizeOutcome, AuthorizeParams};
use iams_oidc::introspect::IntrospectRequest;
use iams_oidc::login::{
    AgainForm, EmailCodeForm, LoginOutcome, MSG_BUSY, PasswordForm, SecondFactorForm,
};
use iams_oidc::passkey::{ContinueForm, PasskeyForm, PasskeySetupForm};
use iams_oidc::token::{OAuthError, RevokeRequest, TokenError, TokenRequest, parse_basic};
use serde_json::json;

use crate::app::Shared;
use crate::html;
use crate::http::{ApiError, ClientIp, Credentials, SentBy, Who, authorization, cookie};
use crate::routes::{saml, security, session};
use crate::when;

/// When to come back if there are too many.
pub(crate) const RETRY_SECS: &str = "5";

pub(crate) fn cacheable_json(value: serde_json::Value) -> Response {
    let mut res = Json(value).into_response();
    res.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    res
}

/// `GET /.well-known/openid-configuration`
pub async fn discovery(State(s): State<Shared>) -> Response {
    cacheable_json(s.provider.discovery())
}

/// `GET /jwks.json`
pub async fn jwks(State(s): State<Shared>) -> Response {
    cacheable_json(s.provider.jwks())
}

pub(crate) fn error_page(status: StatusCode, message: &str) -> Response {
    (status, Html(html::error(message))).into_response()
}

pub(crate) fn internal_page(e: &ProviderError) -> Response {
    if e.is_passing() {
        // Whoever noticed that has said so once. Here it would be a line for each request.
        tracing::debug!(error = %e, "cannot answer at the moment");
        let mut res = error_page(
            StatusCode::SERVICE_UNAVAILABLE,
            "This doesn't work at the moment. Please try again in a few seconds.",
        );
        let wait = HeaderValue::from_static(RETRY_SECS);
        res.headers_mut().insert(header::RETRY_AFTER, wait);
        return res;
    }
    tracing::error!(error = %e, "internal error");
    failed_page()
}

/// The same, if the log has it already.
pub(crate) fn failed_page() -> Response {
    error_page(
        StatusCode::INTERNAL_SERVER_ERROR,
        "An internal error occurred. Please try again later.",
    )
}

fn flow_cookie(s: &Shared, value: &str, max_age: u64) -> HeaderValue {
    let secure = if s.secure_cookies { "; Secure" } else { "" };
    let v = format!(
        "{}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}",
        s.flow_cookie_name()
    );
    HeaderValue::from_str(&v).unwrap_or_else(|_| HeaderValue::from_static(""))
}

/// What a browser has in that cookie, or what it will have.
pub(crate) fn device(current: Option<String>) -> String {
    let is_good = |c: &String| {
        let is_part = |b: u8| b.is_ascii_alphanumeric() || b"-_".contains(&b);
        c.len() == 43 && c.bytes().all(is_part)
    };
    current.filter(is_good).unwrap_or_else(random::token)
}

/// Remembers this browser, see [`crate::app::AppState::device_cookie_name`].
/// `Lax`, unlike the flow cookie: applications on other sites send
/// people here, and the cookie has to come along. 400 days is the most that
/// browsers allow; it is renewed at every sign-in.
pub(crate) fn device_cookie(s: &Shared, current: Option<String>) -> Option<HeaderValue> {
    if !s.knows_browsers {
        return None;
    }
    let value = device(current);
    let secure = if s.secure_cookies { "; Secure" } else { "" };
    let max_age = 400 * 24 * 60 * 60;
    HeaderValue::from_str(&format!(
        "{}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}",
        s.device_cookie_name()
    ))
    .ok()
}

/// Somebody has come from an application, and this is what they get. `device` is what
/// they have in their cookie.
pub(crate) fn begin(
    s: &Shared,
    outcome: Result<AuthorizeOutcome, ProviderError>,
    device: Option<String>,
) -> Response {
    match outcome {
        Ok(AuthorizeOutcome::Login {
            pending: _,
            page,
            flow_secret,
            client_name,
            passkey,
            typing,
            known_as,
            not_allowed,
        }) => {
            let (passkey, known_as) = (passkey.as_ref(), known_as.as_deref());
            let why = not_allowed.as_deref();
            let page = html::login(&client_name, &page, why, passkey, &typing, known_as);
            let mut res = Html(page).into_response();
            res.headers_mut().insert(
                header::SET_COOKIE,
                flow_cookie(s, &flow_secret, s.provider.config.login_ttl),
            );
            if let Some(c) = device_cookie(s, device) {
                res.headers_mut().append(header::SET_COOKIE, c);
            }
            res
        }
        Ok(AuthorizeOutcome::GoOn(url, session)) => {
            let mut res = Redirect::to(&url).into_response();
            if let Some(session) = session {
                session::begin(s, &mut res, &session);
            }
            res
        }
        Ok(AuthorizeOutcome::Reject(msg)) => error_page(StatusCode::BAD_REQUEST, msg),
        Ok(AuthorizeOutcome::RedirectError(url)) => Redirect::to(&url).into_response(),
        Ok(AuthorizeOutcome::Statement(answer)) => saml::take_there(&answer),
        Err(e) => internal_page(&e),
    }
}

/// `GET /authorize`
pub async fn authorize(
    State(s): State<Shared>,
    Who(visitor): Who,
    query: Result<Query<AuthorizeParams>, QueryRejection>,
) -> Response {
    let Ok(Query(params)) = query else {
        return error_page(
            StatusCode::BAD_REQUEST,
            "The sign-in request is malformed (duplicate or invalid parameters).",
        );
    };
    let outcome = s.provider.authorize_from(params, &visitor).await;
    begin(&s, outcome, visitor.device)
}

pub(crate) fn login_response(s: &Shared, outcome: LoginOutcome) -> Response {
    match outcome {
        LoginOutcome::Redirect(url, session) => {
            let mut res = Redirect::to(&url).into_response();
            res.headers_mut()
                .insert(header::SET_COOKIE, flow_cookie(s, "", 0));
            if let Some(session) = session {
                session::begin(s, &mut res, &session);
            }
            res
        }
        LoginOutcome::PasswordForm {
            pending_id,
            client_name,
            error,
            passkey,
            typing,
        } => {
            let status = match error {
                Some(MSG_BUSY) => StatusCode::SERVICE_UNAVAILABLE,
                Some(_) => StatusCode::UNAUTHORIZED,
                None => StatusCode::OK,
            };
            let (passkey, client) = (passkey.as_ref(), &client_name);
            let page = html::login(client, &pending_id, error, passkey, &typing, None);
            let mut res = (status, Html(page)).into_response();
            if status == StatusCode::SERVICE_UNAVAILABLE {
                let wait = HeaderValue::from_static(RETRY_SECS);
                res.headers_mut().insert(header::RETRY_AFTER, wait);
            }
            res
        }
        LoginOutcome::UndisclosedForm {
            pending_id,
            client_name,
            error,
            passkey,
        } => {
            let status = if error.is_some() {
                StatusCode::UNAUTHORIZED
            } else {
                StatusCode::OK
            };
            let page = html::undisclosed(&client_name, &pending_id, error, passkey.as_ref());
            (status, Html(page)).into_response()
        }
        LoginOutcome::SecondFactorForm {
            pending_id,
            client_name,
            error,
            passkey,
            totp,
        } => {
            let status = if error.is_some() {
                StatusCode::UNAUTHORIZED
            } else {
                StatusCode::OK
            };
            (
                status,
                Html(html::second_factor(
                    &client_name,
                    &pending_id,
                    error,
                    passkey.as_ref(),
                    totp,
                )),
            )
                .into_response()
        }
        LoginOutcome::EmailCodeForm {
            pending_id,
            client_name,
            error,
        } => {
            let status = if error.is_some() {
                StatusCode::UNAUTHORIZED
            } else {
                StatusCode::OK
            };
            let page = html::email_code(&client_name, &pending_id, error);
            (status, Html(page)).into_response()
        }
        LoginOutcome::PasskeySetup {
            pending_id,
            client_name,
            required,
            error,
            creation,
        } => {
            let status = if error.is_some() {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::OK
            };
            (
                status,
                Html(html::passkey_setup(
                    &client_name,
                    &pending_id,
                    error,
                    &creation,
                    required,
                )),
            )
                .into_response()
        }
        LoginOutcome::PasskeyAdded {
            pending_id,
            client_name,
            codes,
            counts_from,
        } => {
            let from = counts_from.map(|at| when::describe(at, &s.time_zone));
            let page = html::passkey_added(&client_name, &pending_id, &codes, from.as_deref());
            Html(page).into_response()
        }
        LoginOutcome::Notice {
            pending_id,
            client_name,
            username,
            added,
            counts_from,
            token,
        } => {
            let page = html::notice(&html::Notice {
                client_name: &client_name,
                pending_id: &pending_id,
                username: &username,
                added: &security::named(s, &added),
                from: &when::describe(counts_from, &s.time_zone),
                token: &token,
            });
            Html(page).into_response()
        }
        LoginOutcome::Failed(msg) => error_page(StatusCode::BAD_REQUEST, msg),
        LoginOutcome::NotAllowed(why) => error_page(StatusCode::FORBIDDEN, &why),
    }
}

/// `POST /login`
pub async fn login(
    State(s): State<Shared>,
    Who(visitor): Who,
    headers: HeaderMap,
    form: Result<Form<PasswordForm>, FormRejection>,
) -> Response {
    let Form(form) = match form {
        Ok(f) => f,
        Err(rejection) => return bad_page_form(&rejection, "The sign-in form is incomplete."),
    };
    let flow = cookie(&headers, s.flow_cookie_name());
    match s
        .provider
        .submit_password(form, flow.as_deref(), visitor)
        .await
    {
        Ok(outcome) => login_response(&s, outcome),
        Err(e) => internal_page(&e),
    }
}

/// `POST /login/mfa`
pub async fn login_second_factor(
    State(s): State<Shared>,
    Who(visitor): Who,
    headers: HeaderMap,
    form: Result<Form<SecondFactorForm>, FormRejection>,
) -> Response {
    let Form(form) = match form {
        Ok(f) => f,
        Err(rejection) => {
            return bad_page_form(&rejection, "The verification form is incomplete.");
        }
    };
    let flow = cookie(&headers, s.flow_cookie_name());
    match s
        .provider
        .submit_second_factor(form, flow.as_deref(), visitor)
        .await
    {
        Ok(outcome) => login_response(&s, outcome),
        Err(e) => internal_page(&e),
    }
}

/// `POST /login/code`
pub async fn login_email_code(
    State(s): State<Shared>,
    Who(visitor): Who,
    headers: HeaderMap,
    form: Result<Form<EmailCodeForm>, FormRejection>,
) -> Response {
    let Form(form) = match form {
        Ok(f) => f,
        Err(rejection) => return bad_page_form(&rejection, "The form is incomplete."),
    };
    let flow = cookie(&headers, s.flow_cookie_name());
    match s
        .provider
        .submit_email_code(form, flow.as_deref(), visitor)
        .await
    {
        Ok(outcome) => login_response(&s, outcome),
        Err(e) => internal_page(&e),
    }
}

/// `POST /login/again`
pub async fn login_again(
    State(s): State<Shared>,
    headers: HeaderMap,
    form: Result<Form<AgainForm>, FormRejection>,
) -> Response {
    let Form(form) = match form {
        Ok(f) => f,
        Err(rejection) => return bad_page_form(&rejection, "The form is incomplete."),
    };
    let flow = cookie(&headers, s.flow_cookie_name());
    match s.provider.start_again(form, flow.as_deref()).await {
        Ok(outcome) => login_response(&s, outcome),
        Err(e) => internal_page(&e),
    }
}

/// `POST /login/passkey`
pub async fn login_passkey(
    State(s): State<Shared>,
    Who(visitor): Who,
    headers: HeaderMap,
    form: Result<Form<PasskeyForm>, FormRejection>,
) -> Response {
    let Form(form) = match form {
        Ok(f) => f,
        Err(rejection) => return bad_page_form(&rejection, "The passkey form is incomplete."),
    };
    let flow = cookie(&headers, s.flow_cookie_name());
    match s
        .provider
        .submit_passkey(form, flow.as_deref(), visitor)
        .await
    {
        Ok(outcome) => login_response(&s, outcome),
        Err(e) => internal_page(&e),
    }
}

/// `POST /login/passkey/register`
pub async fn register_passkey(
    State(s): State<Shared>,
    Who(visitor): Who,
    headers: HeaderMap,
    form: Result<Form<PasskeySetupForm>, FormRejection>,
) -> Response {
    let Form(form) = match form {
        Ok(f) => f,
        Err(rejection) => return bad_page_form(&rejection, "The passkey form is incomplete."),
    };
    let flow = cookie(&headers, s.flow_cookie_name());
    match s
        .provider
        .register_passkey(form, flow.as_deref(), visitor)
        .await
    {
        Ok(outcome) => login_response(&s, outcome),
        Err(e) => internal_page(&e),
    }
}

/// `POST /login/passkey/continue`
pub async fn continue_after_passkey(
    State(s): State<Shared>,
    Who(visitor): Who,
    headers: HeaderMap,
    form: Result<Form<ContinueForm>, FormRejection>,
) -> Response {
    let Form(form) = match form {
        Ok(f) => f,
        Err(rejection) => return bad_page_form(&rejection, "The form is incomplete."),
    };
    let flow = cookie(&headers, s.flow_cookie_name());
    match s
        .provider
        .continue_after_setup(form, flow.as_deref(), visitor)
        .await
    {
        Ok(outcome) => login_response(&s, outcome),
        Err(e) => internal_page(&e),
    }
}

/// `POST /login/notice/continue`
pub async fn continue_after_notice(
    State(s): State<Shared>,
    Who(visitor): Who,
    headers: HeaderMap,
    form: Result<Form<ContinueForm>, FormRejection>,
) -> Response {
    let Form(form) = match form {
        Ok(f) => f,
        Err(rejection) => return bad_page_form(&rejection, "The form is incomplete."),
    };
    let flow = cookie(&headers, s.flow_cookie_name());
    let done = s
        .provider
        .continue_after_notice(form, flow.as_deref(), visitor)
        .await;
    match done {
        Ok(outcome) => login_response(&s, outcome),
        Err(e) => internal_page(&e),
    }
}

fn oauth_error_response(e: TokenError) -> Response {
    match e {
        TokenError::OAuth(OAuthError {
            error,
            description,
            status,
            basic_challenge,
        }) => {
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST);
            let mut res = (
                status,
                Json(json!({ "error": error, "error_description": description })),
            )
                .into_response();
            if status == StatusCode::SERVICE_UNAVAILABLE {
                let wait = HeaderValue::from_static(RETRY_SECS);
                res.headers_mut().insert(header::RETRY_AFTER, wait);
            }
            if basic_challenge {
                res.headers_mut().insert(
                    header::WWW_AUTHENTICATE,
                    HeaderValue::from_static(r#"Basic realm="iams""#),
                );
            }
            res
        }
        TokenError::Unconfirmed {
            waiting,
            expires_in,
        } => (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "browser_not_confirmed",
                "error_description": "the owner of the account has a message by which they can \
                                      confirm this browser",
                "waiting": waiting,
                "expires_in": expires_in,
            })),
        )
            .into_response(),
        TokenError::Internal(e) => {
            tracing::error!(error = %e, "token endpoint internal error");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "server_error" })),
            )
                .into_response()
        }
    }
}

fn bad_form(rejection: &FormRejection) -> Response {
    if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({ "error": "invalid_request", "error_description": "request body too large" })),
        )
            .into_response();
    }
    (
        StatusCode::BAD_REQUEST,
        Json(json!({
            "error": "invalid_request",
            "error_description": "expected an application/x-www-form-urlencoded body without duplicate parameters"
        })),
    )
        .into_response()
}

pub(crate) fn bad_page_form(rejection: &FormRejection, message: &str) -> Response {
    let status = if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
        StatusCode::PAYLOAD_TOO_LARGE
    } else {
        StatusCode::BAD_REQUEST
    };
    error_page(status, message)
}

/// `POST /token`
pub async fn token(
    State(s): State<Shared>,
    SentBy(sender): SentBy,
    headers: HeaderMap,
    form: Result<Form<TokenRequest>, FormRejection>,
) -> Response {
    let Form(req) = match form {
        Ok(f) => f,
        Err(rejection) => return bad_form(&rejection),
    };
    let basic = authorization(&headers).and_then(parse_basic);
    match s.provider.token(req, basic, sender).await {
        Ok(tokens) => {
            let mut res = Json(tokens).into_response();
            res.headers_mut()
                .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
            res
        }
        Err(e) => oauth_error_response(e),
    }
}

/// `POST /revoke`
pub async fn revoke(
    State(s): State<Shared>,
    SentBy(sender): SentBy,
    headers: HeaderMap,
    form: Result<Form<RevokeRequest>, FormRejection>,
) -> Response {
    let Form(req) = match form {
        Ok(f) => f,
        Err(rejection) => return bad_form(&rejection),
    };
    let basic = authorization(&headers).and_then(parse_basic);
    match s.provider.revoke(req, basic, sender).await {
        Ok(()) => StatusCode::OK.into_response(),
        Err(e) => oauth_error_response(e),
    }
}

/// `GET|POST /userinfo`
pub async fn userinfo(State(s): State<Shared>, credentials: Credentials) -> Response {
    match s.provider.userinfo(credentials.presented()).await {
        Ok(Ok(claims)) => Json(claims).into_response(),
        Ok(Err(e)) => ApiError::bearer(e).into_response(),
        Err(e) => ApiError::from(e).into_response(),
    }
}

/// `POST /introspect` (RFC 7662)
pub async fn introspect(
    State(s): State<Shared>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    form: Result<Form<IntrospectRequest>, FormRejection>,
) -> Response {
    let Form(req) = match form {
        Ok(f) => f,
        Err(rejection) => return bad_form(&rejection),
    };
    let basic = authorization(&headers).and_then(parse_basic);
    match s.provider.introspect(req, basic, ip.as_deref()).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => oauth_error_response(e),
    }
}

/// `GET /readyz`: 200 if IAMS can do its work, 503 otherwise. Strangers can ask as well, so it
/// doesn't say why.
pub async fn readyz(State(s): State<Shared>) -> Response {
    let (status, says) = match s.ready.is_ready(&s.provider).await {
        true => (StatusCode::OK, "ready"),
        false => (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
    };
    (status, Json(json!({ "status": says }))).into_response()
}
