//! The pages behind the link in an invitation.
//!
//! As with alerts, the link itself is the credential, and opening it changes
//! nothing: programs that check mail for bad links open all of them.

use axum::extract::rejection::{FormRejection, QueryRejection};
use axum::extract::{Form, Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use iams_crypto::Secret;
use iams_oidc::ProviderError;
use iams_oidc::authority::{Passwords, Typed};
use iams_oidc::invite::{Accepted, Invitation};
use iams_oidc::login::MSG_OLD_PAGE;
use serde::Deserialize;

use crate::app::Shared;
use crate::html;
use crate::http::Who;
use crate::routes::oidc::{error_page, internal_page};

const MSG_GONE: &str = "This link was already used, or the account doesn't need it any more. If you \
    have chosen a password, sign in with it. If somebody else has, tell your administrator.";

/// The secret from the link.
#[derive(Debug, Deserialize)]
pub struct LinkForm {
    t: Secret,
}

/// The form with the password.
#[derive(Debug, Deserialize)]
pub struct AcceptForm {
    t: Secret,
    #[serde(default)]
    new_password: Secret,
    /// What the browser has made of it, and for which page.
    #[serde(default)]
    sealed: String,
    #[serde(default)]
    challenge: String,
}

fn gone() -> Response {
    error_page(StatusCode::GONE, MSG_GONE)
}

/// The page to choose a password on.
async fn page(
    s: &Shared,
    token: &str,
    error: Option<(StatusCode, &str)>,
) -> Result<Response, ProviderError> {
    let user = match s.provider.open_invitation(token).await? {
        Some(Invitation {
            user,
            is_over: false,
        }) => user,
        Some(_) => {
            let over = Html(html::invitation_over(token));
            return Ok((StatusCode::GONE, over).into_response());
        }
        None => return Ok(gone()),
    };
    let tenant = s.provider.store.tenant(user.tenant_id).await?;
    let organisation = tenant.map_or_else(|| "IAMS".into(), |t| t.name);
    let typing = s.provider.new_typing()?;
    let (status, error) = error.map_or((StatusCode::OK, None), |(s, e)| (s, Some(e)));
    let page = html::invitation(token, &user.username, &organisation, error, &typing);
    Ok((status, Html(page)).into_response())
}

/// `GET /invitation`
pub async fn open(
    State(s): State<Shared>,
    query: Result<Query<LinkForm>, QueryRejection>,
) -> Response {
    let Ok(Query(LinkForm { t })) = query else {
        return gone();
    };
    let page = page(&s, &t, None).await;
    page.unwrap_or_else(|e| internal_page(&e))
}

/// `POST /invitation/again`
pub async fn again(
    State(s): State<Shared>,
    Who(visitor): Who,
    form: Result<Form<LinkForm>, FormRejection>,
) -> Response {
    let Ok(Form(LinkForm { t })) = form else {
        return gone();
    };
    match s.provider.invite_again(&t, &visitor).await {
        Ok(is_on_its_way) => Html(html::invitation_sent(is_on_its_way)).into_response(),
        Err(e) => internal_page(&e),
    }
}

/// `POST /invitation/accept`
pub async fn accept(
    State(s): State<Shared>,
    Who(visitor): Who,
    form: Result<Form<AcceptForm>, FormRejection>,
) -> Response {
    let Ok(Form(f)) = form else {
        return gone();
    };
    let readable = Passwords {
        password: Secret::default(),
        new_password: Some(f.new_password),
    };
    let typed = Typed::new(f.sealed, f.challenge, readable);
    let accepted = async {
        // Whose it was is only known before.
        let user = s.provider.open_invitation(&f.t).await?.map(|i| i.user);
        let accepted = s.provider.accept_invitation(&f.t, typed, &visitor).await?;
        let problem = match (accepted, user) {
            (Accepted::Done, Some(user)) => {
                return Ok(Html(html::invitation_done(&user.username)).into_response());
            }
            (Accepted::Refused(problem), _) => problem.to_string(),
            (Accepted::Unreadable, _) => MSG_OLD_PAGE.to_string(),
            (Accepted::Done | Accepted::Expired, _) => return page(&s, &f.t, None).await,
        };
        // Messages shared with the API start in lower case.
        let mut chars = problem.chars();
        let first = chars.next().map(|c| c.to_ascii_uppercase());
        let problem: String = first.into_iter().chain(chars).collect();
        page(&s, &f.t, Some((StatusCode::BAD_REQUEST, &problem))).await
    };
    let page: Result<Response, ProviderError> = accepted.await;
    page.unwrap_or_else(|e| internal_page(&e))
}
