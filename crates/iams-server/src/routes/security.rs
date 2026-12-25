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
use iams_oidc::alert::{AlertLink, Secured, SignInMethod};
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
const MSG_SAME: &str = "Choose a password you haven't been using.";

/// The secret from the link.
#[derive(Debug, Deserialize)]
pub struct LinkForm {
    t: String,
}

/// The change-password form.
#[derive(Debug, Deserialize)]
pub struct SecureForm {
    t: Secret,
    password: Secret,
    new_password: Secret,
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
    })
}

/// Sign-in methods with the time they were added, which is often how their
/// owner tells which ones are theirs.
fn named(s: &Shared, methods: &[SignInMethod]) -> Vec<String> {
    let when = |m: &SignInMethod| when::describe(m.added_at, &s.time_zone);
    let name = |m: &SignInMethod| format!("{} (added {})", m.name, when(m));
    methods.iter().map(name).collect()
}

fn secure_page(s: &Shared, token: &str, link: &AlertLink, error: Option<&str>) -> Html<String> {
    // Messages shared with the API start in lower case.
    let error = error.map(|e| {
        let mut chars = e.chars();
        let first = chars.next().map(|c| c.to_ascii_uppercase());
        first.into_iter().chain(chars).collect::<String>()
    });
    let error = error.as_deref();
    Html(with_context(s, token, link, |c| {
        html::alert_secure(
            c,
            error,
            link.has_password(),
            &named(s, &link.added_methods()),
        )
    }))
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
        Ok(Some(link)) => secure_page(&s, &t, &link, None).into_response(),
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
    let again = |status, message: &str| {
        (status, secure_page(&s, &f.t, &link, Some(message))).into_response()
    };
    if f.new_password == f.password {
        return again(StatusCode::BAD_REQUEST, MSG_SAME);
    }
    if let Err(refused) = s
        .check_new_password(&f.new_password, &link.user.username)
        .await
    {
        return match refused.client_message() {
            Some(m) => again(StatusCode::BAD_REQUEST, m),
            None => internal_page(&"password rules could not be checked"),
        };
    }
    let result = s
        .provider
        .secure_account(
            &f.t,
            &f.password,
            &f.new_password,
            f.remove_added.is_some(),
            visitor,
        )
        .await;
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
        Ok(Secured::Locked) => again(StatusCode::TOO_MANY_REQUESTS, MSG_LOCKED),
        Ok(Secured::Expired) => expired(),
        Err(e) => internal_page(&e),
    }
}
