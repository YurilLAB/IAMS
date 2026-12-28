//! `/scim/v2`: where another system says who works there. [`crate::scim`] is about
//! what it says, [`iams_oidc::provisioning`] about what comes of it.
//!
//! These addresses only exist if the configuration file has such a system.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderValue};
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use iams_core::UserId;
use iams_oidc::provisioning::{Problem, Provided, Provisioner, Says};
use serde::Deserialize;
use serde_json::Value;

use crate::app::Shared;
use crate::http::{ApiError, ResolvedIp, Who, authorization};
use crate::scim::{self, Wrong};

/// The routes.
pub fn router() -> Router<Shared> {
    Router::new()
        .route("/Users", get(find).post(create))
        .route(
            "/Users/{id}",
            get(show).put(replace).patch(change).delete(remove),
        )
        .route("/ServiceProviderConfig", get(config))
        .route("/ResourceTypes", get(resource_types))
        .route("/ResourceTypes/User", get(resource_type))
        .route("/Schemas", get(schemas))
        .route("/Schemas/{id}", get(schema))
}

/// Anything but success.
#[derive(Debug)]
struct Failure {
    wrong: Wrong,
    /// Try again in so many seconds.
    wait: Option<u64>,
}

impl From<Wrong> for Failure {
    fn from(wrong: Wrong) -> Self {
        Self { wrong, wait: None }
    }
}

impl From<Problem> for Failure {
    fn from(problem: Problem) -> Self {
        let (status, kind) = match &problem {
            Problem::NoSuchUser => (StatusCode::NOT_FOUND, None),
            Problem::NameTaken(_) => (StatusCode::CONFLICT, Some("uniqueness")),
            Problem::Invalid(_) | Problem::AddressElsewhere => {
                (StatusCode::BAD_REQUEST, Some("invalidValue"))
            }
            Problem::AddressKept => (StatusCode::BAD_REQUEST, Some("mutability")),
            Problem::OffForAnotherReason | Problem::Administrator => (StatusCode::FORBIDDEN, None),
            Problem::TooMany(_) => (StatusCode::TOO_MANY_REQUESTS, None),
            Problem::Provider(_) => (StatusCode::INTERNAL_SERVER_ERROR, None),
        };
        let wait = match &problem {
            Problem::TooMany(wait) => Some(*wait),
            _ => None,
        };
        let detail = problem.to_string();
        if let Problem::Provider(e) = problem {
            // It says what others may know, and writes down the rest.
            let error = ApiError::from(e);
            let wrong = Wrong::new(error.status(), None, error.message());
            return Self { wrong, wait };
        }
        let wrong = Wrong::new(status, kind, detail);
        Self { wrong, wait }
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let mut res = answer(self.wrong.status, &self.wrong.to_json());
        let wait = self.wait.and_then(|s| s.to_string().parse().ok());
        if let Some(wait) = wait {
            res.headers_mut().insert(header::RETRY_AFTER, wait);
        }
        if self.wrong.status == StatusCode::UNAUTHORIZED {
            let bearer = HeaderValue::from_static("Bearer realm=\"scim\"");
            res.headers_mut().insert(header::WWW_AUTHENTICATE, bearer);
        }
        res
    }
}

fn answer(status: StatusCode, body: &Value) -> Response {
    let kind = [(header::CONTENT_TYPE, "application/scim+json")];
    (status, kind, body.to_string()).into_response()
}

/// Whoever has the token of a system that is in the configuration file.
struct By(Provisioner);

impl FromRequestParts<Shared> for By {
    type Rejection = Failure;

    async fn from_request_parts(parts: &mut Parts, s: &Shared) -> Result<Self, Failure> {
        let Who(visitor) = match Who::from_request_parts(parts, s).await {
            Ok(who) => who,
            Err(never) => match never {},
        };
        let token = authorization(&parts.headers)
            .and_then(|a| a.split_once(' '))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
            .map(|(_, token)| token.trim());
        if let Some(token) = token {
            let found = s.provider.provisioner(token.into(), visitor);
            if let Some(by) = found.await.map_err(Problem::from)? {
                // As many requests as it likes: it has thousands of people.
                return Ok(Self(by));
            }
        }
        let ip = parts.extensions.get::<ResolvedIp>().map(|r| r.0);
        if let (Some(limiter), Some(ip)) = (&s.limiter, ip)
            && let Err(wait) = limiter.check(ip)
        {
            let detail = "too many requests with a wrong token";
            return Err(Failure {
                wrong: Wrong::new(StatusCode::TOO_MANY_REQUESTS, None, detail),
                wait: Some(wait.as_secs().max(1)),
            });
        }
        let detail = "the token is wrong, has expired, or is not good in this network";
        Err(Wrong::new(StatusCode::UNAUTHORIZED, None, detail).into())
    }
}

fn issuer(s: &Shared) -> &str {
    &s.provider.config.issuer
}

fn id_of(id: &str) -> Result<UserId, Failure> {
    id.parse().map_err(|_| Problem::NoSuchUser.into())
}

fn shown(s: &Shared, status: StatusCode, provided: &Provided) -> Response {
    let user = scim::user(&provided.user, issuer(s));
    let mut res = answer(status, &user);
    let location = user["meta"]["location"].as_str();
    if let Some(location) = location.and_then(|l| HeaderValue::from_str(l).ok()) {
        res.headers_mut().insert(header::LOCATION, location);
    }
    res
}

#[derive(Debug, Deserialize)]
struct Filter {
    filter: Option<String>,
}

async fn find(
    State(s): State<Shared>,
    By(by): By,
    Query(Filter { filter }): Query<Filter>,
) -> Result<Response, Failure> {
    let name = scim::read_filter(filter.as_deref())?;
    let found = s.provider.provisioned_as(&by, &name).await;
    let found = found.map_err(Problem::from)?;
    let found: Vec<_> = found.iter().map(|u| scim::user(u, issuer(&s))).collect();
    Ok(answer(StatusCode::OK, &scim::list(&found)))
}

async fn show(
    State(s): State<Shared>,
    By(by): By,
    Path(id): Path<String>,
) -> Result<Response, Failure> {
    let user = s.provider.provisioned(&by, id_of(&id)?).await;
    let user = user.map_err(Problem::from)?.ok_or(Problem::NoSuchUser)?;
    Ok(answer(StatusCode::OK, &scim::user(&user, issuer(&s))))
}

async fn create(State(s): State<Shared>, By(by): By, body: Bytes) -> Result<Response, Failure> {
    let heard = scim::read_user(&body)?;
    let Some(name) = heard.username.clone() else {
        let wrong = "userName is missing";
        return Err(Wrong::new(StatusCode::BAD_REQUEST, Some("invalidValue"), wrong).into());
    };
    if let Some(problem) = heard.problem {
        return Err(problem.into());
    }
    let provided = s.provider.provide(&by, &name, heard.says).await?;
    Ok(shown(&s, StatusCode::CREATED, &provided))
}

async fn replace(
    state: State<Shared>,
    by: By,
    id: Path<String>,
    body: Bytes,
) -> Result<Response, Failure> {
    let heard = scim::read_user(&body)?;
    apply(state, by, id, heard).await
}

async fn change(
    state: State<Shared>,
    by: By,
    id: Path<String>,
    body: Bytes,
) -> Result<Response, Failure> {
    let heard = scim::read_patch(&body)?;
    apply(state, by, id, heard).await
}

async fn apply(
    State(s): State<Shared>,
    By(by): By,
    Path(id): Path<String>,
    heard: scim::Heard,
) -> Result<Response, Failure> {
    let id = id_of(&id)?;
    let user = s.provider.provisioned(&by, id).await;
    let user = user.map_err(Problem::from)?.ok_or(Problem::NoSuchUser)?;
    let says: Says = heard.about(&user.username)?;
    let provided = s.provider.change_provided(&by, id, &says).await?;
    Ok(shown(&s, StatusCode::OK, &provided))
}

async fn remove(
    State(s): State<Shared>,
    By(by): By,
    Path(id): Path<String>,
) -> Result<Response, Failure> {
    s.provider.withdraw(&by, id_of(&id)?).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn config(State(s): State<Shared>, _: By) -> Response {
    answer(StatusCode::OK, &scim::config(issuer(&s)))
}

async fn resource_types(State(s): State<Shared>, _: By) -> Response {
    let all = scim::list(&[scim::resource_type(issuer(&s))]);
    answer(StatusCode::OK, &all)
}

async fn resource_type(State(s): State<Shared>, _: By) -> Response {
    answer(StatusCode::OK, &scim::resource_type(issuer(&s)))
}

async fn schemas(State(s): State<Shared>, _: By) -> Response {
    answer(StatusCode::OK, &scim::list(&[scim::schema(issuer(&s))]))
}

async fn schema(State(s): State<Shared>, _: By, Path(id): Path<String>) -> Response {
    if !id.eq_ignore_ascii_case(scim::USER) {
        let wrong = Wrong::new(StatusCode::NOT_FOUND, None, "there is no such schema");
        return Failure::from(wrong).into_response();
    }
    answer(StatusCode::OK, &scim::schema(issuer(&s)))
}
