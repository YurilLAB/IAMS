//! Pages for applications that only know SAML 2.0, see [`iams_oidc::saml`].

use axum::extract::rejection::{FormRejection, QueryRejection};
use axum::extract::{Form, Path, Query, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderValue};
use axum::response::{Html, IntoResponse, Redirect, Response};
use iams_oidc::authorize::AuthorizeOutcome;
use iams_oidc::discovery::{SAML_SSO_PATH, path_of};
use iams_oidc::saml::{Answer, Answered};
use iams_saml::request::{self, BadRequest};
use serde::Deserialize;

use crate::app::Shared;
use crate::html;
use crate::http::Who;
use crate::routes::oidc::{begin, device, device_cookie, error_page, internal_page};

/// What an application sends along, in the address or in a form. Whoever wants to sign it
/// may (`SigAlg`, `Signature`): it doesn't matter who has written it.
#[derive(Debug, Deserialize)]
pub struct Sent {
    #[serde(rename = "SAMLRequest")]
    request: Option<String>,
    #[serde(rename = "RelayState")]
    relay_state: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct Done {
    code: String,
    state: String,
}

const NOT_READ: &str = "The application has sent something that can't be read.";

fn unreadable(why: &BadRequest) -> Response {
    // Whoever sets it up has to know. It says nothing that they haven't sent themselves.
    let why = format!("{NOT_READ} For whoever looks after the application: {why}.");
    error_page(StatusCode::BAD_REQUEST, &why)
}

/// The page that takes the answer to the application.
pub(crate) fn take_there(answer: &Answer) -> Response {
    let mut res = Html(html::statement(answer)).into_response();
    // Without it, the application would hear that the form comes from nowhere, and some
    // refuse that.
    let policy = HeaderValue::from_static("strict-origin");
    res.headers_mut().insert(header::REFERRER_POLICY, policy);
    res
}

/// `GET /saml/{client_id}/metadata`
pub async fn metadata(State(s): State<Shared>, Path(client_id): Path<String>) -> Response {
    match s.provider.saml_metadata(&client_id).await {
        Ok(Some(document)) => {
            let kind = HeaderValue::from_static("application/samlmetadata+xml");
            ([(header::CONTENT_TYPE, kind)], document).into_response()
        }
        Ok(None) => error_page(StatusCode::NOT_FOUND, "Unknown application."),
        Err(e) => internal_page(&e),
    }
}

/// `GET /saml/{client_id}/sso`
pub async fn sso(
    State(s): State<Shared>,
    Who(visitor): Who,
    Path(client_id): Path<String>,
    query: Result<Query<Sent>, QueryRejection>,
) -> Response {
    let Ok(Query(sent)) = query else {
        return error_page(StatusCode::BAD_REQUEST, NOT_READ);
    };
    let request = match sent
        .request
        .as_deref()
        .map(request::from_address)
        .transpose()
    {
        Ok(request) => request,
        Err(why) => return unreadable(&why),
    };
    // They come back with it.
    let browser = device(visitor.device.clone());
    let begun = s
        .provider
        .begin_saml(&client_id, request, sent.relay_state, &browser, &visitor);
    let begun = begun.await;
    let is_new = visitor.device.as_ref() != Some(&browser);
    let goes_on = matches!(begun, Ok(AuthorizeOutcome::GoOn(..)));
    let mut res = begin(&s, begun, Some(browser.clone()));
    if is_new
        && goes_on
        && let Some(cookie) = device_cookie(&s, Some(browser))
    {
        res.headers_mut().append(header::SET_COOKIE, cookie);
    }
    res
}

/// `POST /saml/{client_id}/sso`: the same in a form. No cookies come along with that from
/// another site, so the browser comes once more, with an address.
pub async fn sso_form(
    Path(client_id): Path<String>,
    form: Result<Form<Sent>, FormRejection>,
) -> Response {
    let Ok(Form(sent)) = form else {
        return error_page(StatusCode::BAD_REQUEST, NOT_READ);
    };
    let Some(request) = sent.request else {
        return error_page(StatusCode::BAD_REQUEST, NOT_READ);
    };
    let request = match request::from_form(&request) {
        Ok(request) => request.for_address(),
        Err(why) => return unreadable(&why),
    };
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.append_pair("SAMLRequest", &request);
    if let Some(relay_state) = &sent.relay_state {
        query.append_pair("RelayState", relay_state);
    }
    let client_id: String = url::form_urlencoded::byte_serialize(client_id.as_bytes()).collect();
    let address = format!("{}?{}", path_of(SAML_SSO_PATH, &client_id), query.finish());
    Redirect::to(&address).into_response()
}

/// `GET /saml/{client_id}/answer`
pub async fn answer(
    State(s): State<Shared>,
    Who(visitor): Who,
    Path(client_id): Path<String>,
    query: Result<Query<Done>, QueryRejection>,
) -> Response {
    let Ok(Query(done)) = query else {
        return error_page(StatusCode::BAD_REQUEST, NOT_READ);
    };
    let browser = visitor.device.clone().unwrap_or_default();
    let answered = s
        .provider
        .answer_saml(&client_id, &done.code, &done.state, &browser, &visitor);
    match answered.await {
        Ok(Answered::With(answer)) => take_there(&answer),
        Ok(Answered::Not(why)) => error_page(StatusCode::FORBIDDEN, &why),
        Err(e) => internal_page(&e),
    }
}
