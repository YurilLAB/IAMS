//! The pages behind the "this wasn't me" link in security alerts.
//!
//! No session and no cookie: the link itself is the credential, so whoever
//! sends one of these forms must already know it. Opening the link changes
//! nothing; only the buttons do.

use axum::extract::rejection::{FormRejection, QueryRejection};
use axum::extract::{Form, Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use iams_crypto::Secret;
use iams_oidc::ProviderError;
use iams_oidc::alert::{AlertLink, Secured, SignInMethod};
use iams_oidc::authority::{Passwords, Typed};
use iams_oidc::login::MSG_OLD_PAGE;
use serde::Deserialize;

use crate::app::Shared;
use crate::html::{self, AlertContext};
use crate::http::Who;
use crate::routes::oidc::{error_page, internal_page};
use crate::when;

const MSG_EXPIRED: &str = "This link has expired or was already used. If you still need help, sign \
    in and change your password, or ask your administrator.";
const MSG_WRONG: &str = "That is not your password, or the one you had before.";
const MSG_LOCKED: &str = "Too many wrong passwords. Everyone is still signed out. Try again in an \
    hour, or ask your administrator.";

/// The secret from the link.
#[derive(Debug, Deserialize)]
pub struct LinkForm {
    t: String,
}

/// The change-password form.
#[derive(Debug, Deserialize)]
pub struct SecureForm {
    t: Secret,
    #[serde(default)]
    password: Secret,
    #[serde(default)]
    new_password: Secret,
    /// What the browser has made of both, and for which page.
    #[serde(default)]
    sealed: String,
    #[serde(default)]
    challenge: String,
    remove_added: Option<String>,
}

fn expired() -> Response {
    error_page(StatusCode::GONE, MSG_EXPIRED)
}

fn with_context<R>(
    s: &Shared,
    token: &str,
    link: &AlertLink,
    render: impl FnOnce(AlertContext<'_>) -> R,
) -> R {
    render(AlertContext {
        token,
        username: &link.user.username,
        when: &when::describe(link.at, &s.time_zone),
        is_request: link.is_about_a_request(),
    })
}

/// Sign-in methods with the time they were added, which is often how their
/// owner tells which ones are theirs.
pub(super) fn named(s: &Shared, methods: &[SignInMethod]) -> Vec<String> {
    let when = |m: &SignInMethod| when::describe(m.added_at, &s.time_zone);
    let name = |m: &SignInMethod| format!("{} (added {})", m.name, when(m));
    methods.iter().map(name).collect()
}

fn secure_page(
    s: &Shared,
    token: &str,
    link: &AlertLink,
    error: Option<&str>,
) -> Result<Html<String>, ProviderError> {
    // Messages shared with the API start in lower case.
    let error = error.map(|e| {
        let mut chars = e.chars();
        let first = chars.next().map(|c| c.to_ascii_uppercase());
        first.into_iter().chain(chars).collect::<String>()
    });
    let error = error.as_deref();
    let typing = match link.has_password() {
        true => Some(s.provider.new_typing()?),
        false => None,
    };
    let added = named(s, &link.added_methods());
    Ok(Html(with_context(s, token, link, |c| {
        html::alert_secure(c, error, typing.as_ref(), &added)
    })))
}

/// `GET /security/alert`
pub async fn alert(
    State(s): State<Shared>,
    query: Result<Query<LinkForm>, QueryRejection>,
) -> Response {
    let Ok(Query(LinkForm { t })) = query else {
        return expired();
    };
    match s.provider.open_alert_link(&t).await {
        Ok(Some(link)) => Html(with_context(&s, &t, &link, html::alert_question)).into_response(),
        Ok(None) => expired(),
        Err(e) => internal_page(&e),
    }
}

/// `POST /security/alert/sign-out`
pub async fn sign_out(
    State(s): State<Shared>,
    Who(visitor): Who,
    form: Result<Form<LinkForm>, FormRejection>,
) -> Response {
    let Ok(Form(LinkForm { t })) = form else {
        return expired();
    };
    match s.provider.sign_out_from_alert(&t, visitor).await {
        Ok(Some(link)) => match secure_page(&s, &t, &link, None) {
            Ok(page) => page.into_response(),
            Err(e) => internal_page(&e),
        },
        Ok(None) => expired(),
        Err(e) => internal_page(&e),
    }
}

/// `POST /security/alert/secure`
pub async fn secure(
    State(s): State<Shared>,
    Who(visitor): Who,
    form: Result<Form<SecureForm>, FormRejection>,
) -> Response {
    let Ok(Form(f)) = form else {
        return expired();
    };
    let link = match s.provider.open_alert_link(&f.t).await {
        Ok(Some(link)) => link,
        Ok(None) => return expired(),
        Err(e) => return internal_page(&e),
    };
    let again = |status, message: &str| match secure_page(&s, &f.t, &link, Some(message)) {
        Ok(page) => (status, page).into_response(),
        Err(e) => internal_page(&e),
    };
    let readable = Passwords {
        password: f.password,
        new_password: Some(f.new_password),
    };
    let typed = Typed::new(f.sealed, f.challenge, readable);
    let remove_added = f.remove_added.is_some();
    let secured = s
        .provider
        .secure_account(&f.t, typed, remove_added, visitor);
    let result = secured.await;
    match result {
        Ok(Secured::Done {
            removed,
            kept,
            recovery_codes_voided,
        }) => Html(html::alert_done(
            &link.user.username,
            &named(&s, &removed),
            &named(&s, &kept),
            recovery_codes_voided,
        ))
        .into_response(),
        Ok(Secured::WrongPassword) => again(StatusCode::UNAUTHORIZED, MSG_WRONG),
        Ok(Secured::Refused(problem)) => again(StatusCode::BAD_REQUEST, &problem.to_string()),
        Ok(Secured::Unreadable) => again(StatusCode::BAD_REQUEST, MSG_OLD_PAGE),
        Ok(Secured::Locked) => again(StatusCode::TOO_MANY_REQUESTS, MSG_LOCKED),
        Ok(Secured::Expired) => expired(),
        Err(e) => internal_page(&e),
    }
}
