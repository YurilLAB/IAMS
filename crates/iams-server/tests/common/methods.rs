//! Compare the reviewed index with Axum's actual allow lists. OPTIONS
//! carries no credentials and never submits an application operation.
use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use std::collections::{BTreeMap, BTreeSet};
use tower::ServiceExt;

pub struct Route {
    path: String,
    verbs: BTreeSet<&'static str>,
}

impl Route {
    pub fn options<B>(&self, origin: &str, body: B) -> Request<B> {
        let mut request = Request::builder()
            .uri(format!("{origin}{}", self.path))
            .method(Method::OPTIONS);
        if self.verbs.is_empty() {
            // Do not ask the fallback handler to record a visitor.
            request = request.header("sec-fetch-site", "cross-site");
        }
        request.body(body).unwrap()
    }

    pub fn check(&self, status: StatusCode, headers: &HeaderMap) {
        let expected = if self.verbs.is_empty() {
            StatusCode::NOT_FOUND
        } else {
            StatusCode::METHOD_NOT_ALLOWED
        };
        assert_eq!(status, expected, "{}", self.path);
        let actual = headers
            .get_all(header::ALLOW)
            .iter()
            .flat_map(|value| value.to_str().unwrap().split(','))
            .map(str::trim)
            .collect::<BTreeSet<_>>();
        assert_eq!(actual, self.verbs, "{}", self.path);
    }
}

pub fn index(include: impl Fn(&str, &str) -> bool) -> Vec<Route> {
    let matrix = include_str!("../../../../docs/QUORUM.md");
    let section = matrix
        .split_once("### HTTP handler index")
        .unwrap()
        .1
        .split_once("## Runbook")
        .unwrap()
        .0;
    let mut all = BTreeMap::<String, BTreeSet<&'static str>>::new();
    for row in section
        .lines()
        .filter(|s| s.starts_with("| ") && !s.starts_with("| Module "))
    {
        let mut columns = row.split('|').skip(1).map(str::trim);
        let module = columns.next().unwrap();
        for item in columns.next().unwrap().split("<br>") {
            let (method, pattern) = item.split('`').nth(1).unwrap().split_once(' ').unwrap();
            if method == "FALLBACK" {
                continue;
            }
            let path = pattern
                .split('/')
                .map(|s| if s.starts_with('{') { "example" } else { s })
                .collect::<Vec<_>>()
                .join("/");
            let verbs = all.entry(path).or_default();
            if (module == "app" && matches!(pattern, "/healthz" | "/readyz"))
                || include(module, pattern)
            {
                assert!(verbs.insert(method), "duplicate {method} {pattern}");
                if method == "GET" {
                    verbs.insert("HEAD");
                }
            }
        }
    }
    for path in [
        "/authorize",
        "/healthz",
        "/admin/v1/users",
        "/scim/v2/Users",
        "/account/v1/me",
    ] {
        assert!(all.contains_key(path), "missing {path}");
    }
    all.into_iter()
        .map(|(path, verbs)| Route { path, verbs })
        .collect()
}

pub async fn check(router: &Router, include: impl Fn(&str, &str) -> bool) {
    for entry in index(include) {
        let response = router
            .clone()
            .oneshot(entry.options("", Body::empty()))
            .await
            .unwrap();
        entry.check(response.status(), response.headers());
    }
}
