//! What another system says about who works there, as it is sent: SCIM 2.0.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::*;
use iams_core::model::{User, UserStatus};
use iams_crypto::issued::Kind;
use iams_oidc::alert::{Alert, AlertSink};
use iams_oidc::authority::decoy::{Decoys, Place};
use iams_oidc::defence::{ADMINISTRATOR_LEFT, SOURCE_ELSEWHERE, TOO_MANY_LEFT};
use iams_server::AppState;
use serde_json::{Value, json};

const USERS: &str = "/scim/v2/Users";
const HERE: &str = "192.0.2.10";

#[derive(Debug, Default)]
struct Inbox(Mutex<Vec<Alert>>);

impl AlertSink for Inbox {
    fn deliver(&self, alert: Alert) {
        self.0.lock().unwrap().push(alert);
    }
}

impl Inbox {
    fn take(&self) -> Vec<(&'static str, String)> {
        let all = std::mem::take(&mut *self.0.lock().unwrap());
        all.into_iter().map(|a| (a.kind.code(), a.to)).collect()
    }
}

struct Hr {
    t: T,
    token: String,
    inbox: Arc<Inbox>,
}

async fn hr() -> Hr {
    hr_with(|s| s).await
}

async fn hr_with(customise: impl FnOnce(AppState) -> AppState) -> Hr {
    let token = Kind::ProvisioningToken.generate();
    let inbox = Arc::new(Inbox::default());
    let t = setup_with(|mut s| {
        s.sources = vec![source("hr", &token)];
        s.provider.alerts = Some(inbox.clone());
        customise(s)
    })
    .await;
    Hr { t, token, inbox }
}

impl Hr {
    async fn send(&self, method: Method, path: &str, body: Option<Value>) -> Resp {
        self.send_as(&self.token, HERE, method, path, body).await
    }

    async fn send_as(
        &self,
        token: &str,
        from: &str,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Resp {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/scim+json; charset=utf-8");
        let body = body.map_or_else(Body::empty, |b| Body::from(b.to_string()));
        send(&self.t, from_peer(request.body(body).unwrap(), from)).await
    }

    async fn new_user(&self, name: &str) -> Value {
        let email = json!([{ "type": "work", "value": format!("{name}@acme.example") }]);
        let body = json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "userName": name,
            "externalId": format!("no-{name}"),
            "displayName": name,
            "emails": email,
            "active": true,
        });
        let r = self.send(Method::POST, USERS, Some(body)).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
        let user = r.json();
        assert_eq!(r.header(header::LOCATION), user["meta"]["location"]);
        user
    }

    /// `PATCH` as Entra ID sends it.
    async fn set(&self, id: &str, path: &str, value: impl Into<Value>) -> Resp {
        let body = json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{ "op": "Replace", "path": path, "value": value.into() }],
        });
        let path = format!("{USERS}/{id}");
        self.send(Method::PATCH, &path, Some(body)).await
    }

    async fn find(&self, name: &str) -> Value {
        let query = form(&[("filter", &format!("userName eq \"{name}\""))]);
        let r = self
            .send(Method::GET, &format!("{USERS}?{query}"), None)
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        assert_eq!(r.header(header::CONTENT_TYPE), "application/scim+json");
        r.json()
    }

    async fn load(&self, id: &str) -> User {
        let user = self.t.store.user(id.parse().unwrap()).await;
        user.unwrap().unwrap()
    }

    async fn has_a_password(&self, id: &str) {
        let mut user = self.load(id).await;
        user.password_hash = Some(self.t.state.provider.hasher.hash(PASSWORD).unwrap());
        self.t.put_user(user).await;
    }

    /// Bob, who was there before.
    async fn hand_over(&self, admin: &str, name: &str) -> Resp {
        let path = format!(
            "/admin/v1/users/{}/provisioned-by",
            user_id(&self.t, name).await
        );
        let body = json!({ "source": "hr", "external_id": "no-1" });
        send(&self.t, api(Method::PUT, &path, admin, Some(body))).await
    }

    fn count(&self, action: &str) -> usize {
        let records = self.t.audit.records();
        records.iter().filter(|r| r.action == action).count()
    }
}

fn id(user: &Value) -> String {
    user["id"].as_str().unwrap().into()
}

#[track_caller]
fn refused(r: &Resp, status: u16, kind: Option<&str>) {
    assert_eq!(r.status.as_u16(), status, "{}", r.body);
    let error = r.json();
    assert_eq!(
        error["schemas"],
        json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
    );
    assert_eq!(error["status"], status.to_string());
    assert_eq!(error["scimType"].as_str(), kind, "{error}");
    assert!(error["detail"].as_str().unwrap().len() > 5);
    assert_eq!(r.header(header::CONTENT_TYPE), "application/scim+json");
}

/// From the first day to the last.
#[tokio::test]
async fn somebody_comes_and_goes() {
    let hr = hr().await;
    // First it looks whether there is anybody of this name.
    let found = hr.find("dana").await;
    assert_eq!(found["totalResults"], 0);
    assert_eq!(found["Resources"], json!([]));
    let dana = hr.new_user("dana").await;
    let mail = hr.inbox.take();
    assert_eq!(mail, [("invitation", "dana@acme.example".to_string())]);
    let found = hr.find("Dana").await;
    assert_eq!(found["totalResults"], 1);
    assert_eq!(found["Resources"][0], dana);
    let dana = id(&dana);
    let path = format!("{USERS}/{dana}");
    let r = hr.send(Method::GET, &path, None).await;
    assert_eq!(r.json(), found["Resources"][0]);

    hr.has_a_password(&dana).await;
    let tokens = sign_in(&hr.t, "dana", "openid offline_access iams:account").await;
    let me = || {
        api(
            Method::GET,
            "/account/v1/me",
            tokens["access_token"].as_str().unwrap(),
            None,
        )
    };
    assert_eq!(send(&hr.t, me()).await.status, StatusCode::OK);

    // As Entra ID says it.
    let r = hr.set(&dana, "active", "False").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["active"], false);
    assert_eq!(send(&hr.t, me()).await.status, StatusCode::UNAUTHORIZED);
    let refresh_token = tokens["refresh_token"].as_str().unwrap();
    let r = try_refresh(&hr.t, refresh_token, &[]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let f = start_flow(&hr.t, "openid").await;
    let r = submit_password(&hr.t, &f, "dana", PASSWORD).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // It is still there, but off.
    assert_eq!(hr.find("dana").await["Resources"][0]["active"], false);

    let r = hr.set(&dana, "active", true).await;
    assert_eq!(r.json()["active"], true, "{}", r.body);
    sign_in(&hr.t, "dana", "openid").await;

    let r = hr.send(Method::DELETE, &path, None).await;
    assert_eq!((r.status, r.body.as_str()), (StatusCode::NO_CONTENT, ""));
    for method in [Method::GET, Method::DELETE] {
        refused(&hr.send(method, &path, None).await, 404, None);
    }
    refused(&hr.set(&dana, "active", true).await, 404, None);
    assert_eq!(hr.find("dana").await["totalResults"], 0);
    assert_eq!(hr.load(&dana).await.status, UserStatus::Disabled);
    let body = json!({ "userName": "dana" });
    let r = hr.send(Method::POST, USERS, Some(body)).await;
    refused(&r, 409, Some("uniqueness"));
    assert!(
        r.body.contains(&dana),
        "an administrator can go on from there"
    );
    iams_core::conformance::observed("scim-lifecycle");
}

/// Okta sends whole accounts.
#[tokio::test]
async fn a_whole_account_takes_the_place_of_the_old_one() {
    let hr = hr().await;
    let dana = hr.new_user("dana").await;
    let path = format!("{USERS}/{}", id(&dana));
    let put = async |change: &dyn Fn(&mut Value)| {
        let mut body = dana.clone();
        change(&mut body);
        hr.send(Method::PUT, &path, Some(body)).await
    };
    let r = put(&|_| {}).await;
    assert_eq!((r.status, r.json()), (StatusCode::OK, dana.clone()));
    let r = put(&|u| u["displayName"] = "Dana Smith".into()).await;
    assert_eq!(r.json()["displayName"], "Dana Smith");
    refused(
        &put(&|u| u["userName"] = "dana2".into()).await,
        400,
        Some("mutability"),
    );
    let r = put(&|u| u["emails"][0]["value"] = "dana@evil.example".into()).await;
    refused(&r, 400, Some("invalidValue"));
    assert!(r.body.contains("email_domains"));
    refused(
        &put(&|u| u["active"] = "perhaps".into()).await,
        400,
        Some("invalidValue"),
    );
    // What counts gets through, whatever else is wrong.
    let r = put(&|u| {
        u["userName"] = "dana2".into();
        u["emails"][0]["value"] = "dana@evil.example".into();
        u["active"] = false.into();
    })
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let now = r.json();
    assert_eq!(
        (&now["active"], &now["userName"]),
        (&json!(false), &json!("dana"))
    );
    assert_eq!(now["emails"], dana["emails"]);
}

#[tokio::test]
async fn nobody_gets_in_without_the_token() {
    let hr = hr().await;
    let dana = id(&hr.new_user("dana").await);
    let admin = access(&sign_in(&hr.t, "admin", "openid iams:admin:users").await);
    let paths = [
        USERS.to_string(),
        format!("{USERS}?filter=userName%20eq%20%22dana%22"),
        format!("{USERS}/{dana}"),
        "/scim/v2/ServiceProviderConfig".into(),
        "/scim/v2/ResourceTypes".into(),
        "/scim/v2/ResourceTypes/User".into(),
        "/scim/v2/Schemas".into(),
        "/scim/v2/Schemas/urn:ietf:params:scim:schemas:core:2.0:User".into(),
    ];
    let other = Kind::ProvisioningToken.generate();
    for path in &paths {
        for wrong in ["", "x", &other, &admin, &hr.t.secret] {
            let r = hr.send_as(wrong, HERE, Method::GET, path, None).await;
            refused(&r, 401, None);
            assert!(r.header(header::WWW_AUTHENTICATE).starts_with("Bearer"));
        }
    }
    for (method, path) in [
        (Method::POST, &paths[0]),
        (Method::PUT, &paths[2]),
        (Method::PATCH, &paths[2]),
        (Method::DELETE, &paths[2]),
    ] {
        let body = json!({ "userName": "eve", "active": false });
        let r = hr.send_as(&other, HERE, method, path, Some(body)).await;
        refused(&r, 401, None);
    }
    assert!(hr.load(&dana).await.is_active());
    // With the token, but not from the page of another site.
    let request = Request::get(&paths[3])
        .header(header::AUTHORIZATION, format!("Bearer {}", hr.token))
        .header("sec-fetch-site", "cross-site")
        .body(Body::empty());
    let r = send(&hr.t, request.unwrap()).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // The token opens nothing else.
    for path in ["/admin/v1/users", "/account/v1/me", "/userinfo"] {
        let r = hr.send(Method::GET, path, None).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{path}");
    }

    // Who has no such system has no such addresses.
    let t = setup().await;
    for path in &paths {
        let r = send(&t, Request::get(path).body(Body::empty()).unwrap()).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test]
async fn a_stolen_token_is_no_good_elsewhere_and_is_news() {
    let hr = hr_with(|mut s| {
        s.sources[0].networks = vec!["192.0.2.0/24".into()];
        s
    })
    .await;
    let dana = id(&hr.new_user("dana").await);
    let path = format!("{USERS}/{dana}");
    for _ in 0..3 {
        let r = hr
            .send_as(&hr.token, "198.51.100.7", Method::DELETE, &path, None)
            .await;
        refused(&r, 401, None);
    }
    assert!(hr.load(&dana).await.is_active());
    assert_eq!(hr.count(SOURCE_ELSEWHERE), 3);
    // One that was left lying around for thieves is news as well.
    let decoys = Decoys::new(DECOYS.into());
    let left = decoys.secret(Kind::ClientSecret, &Place::named("old-wiki").unwrap());
    let r = hr.send_as(&left, HERE, Method::GET, USERS, None).await;
    refused(&r, 401, None);
    assert_eq!(hr.count("decoy.used"), 1);
}

/// Whoever has the right token has thousands of people to tell of.
#[tokio::test]
async fn only_wrong_tokens_run_out() {
    let hr = hr_with(|s| s.with_rate_limit(60, 5)).await;
    hr.new_user("dana").await;
    for _ in 0..60 {
        hr.find("dana").await;
    }
    let other = Kind::ProvisioningToken.generate();
    let mut last = 0;
    for _ in 0..8 {
        let r = hr.send_as(&other, HERE, Method::GET, USERS, None).await;
        last = r.status.as_u16();
        if last == 429 {
            assert!(!r.header(header::RETRY_AFTER).is_empty());
        }
    }
    assert_eq!(last, 429);
    hr.find("dana").await;
}

#[tokio::test]
async fn very_many_at_once_have_to_wait() {
    let hr = hr().await;
    let mut all = Vec::new();
    for n in 0..7 {
        all.push(id(&hr.new_user(&format!("worker{n}")).await));
    }
    for (n, user) in all.iter().enumerate() {
        let r = hr.set(user, "active", false).await;
        if n < 5 {
            assert_eq!(r.status, StatusCode::OK, "{}", r.body);
            continue;
        }
        refused(&r, 429, None);
        let wait: u64 = r.header(header::RETRY_AFTER).parse().unwrap();
        assert!((1..=3600).contains(&wait));
        assert!(hr.load(user).await.is_active());
    }
    assert_eq!(hr.count(TOO_MANY_LEFT), 2);
    hr.t.clock.advance(3600);
    assert_eq!(
        hr.set(&all[6], "active", false).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn it_says_what_it_understands() {
    let hr = hr().await;
    let get = async |path: &str| {
        let r = hr
            .send(Method::GET, &format!("/scim/v2/{path}"), None)
            .await;
        assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.body);
        r.json()
    };
    let config = get("ServiceProviderConfig").await;
    assert_eq!(config["patch"]["supported"], true);
    for no in ["bulk", "changePassword", "sort", "etag"] {
        assert_eq!(config[no]["supported"], false, "{no}");
    }
    let types = get("ResourceTypes").await;
    assert_eq!(types["totalResults"], 1);
    assert_eq!(types["Resources"][0], get("ResourceTypes/User").await);
    let schemas = get("Schemas").await;
    let schema = types["Resources"][0]["schema"].as_str().unwrap();
    let schema = get(&format!("Schemas/{schema}")).await;
    assert_eq!(schemas["Resources"][0], schema);
    let names = schema["attributes"].as_array().unwrap().iter();
    let names: Vec<_> = names.map(|a| a["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["userName", "displayName", "active", "emails"]);

    refused(
        &hr.send(Method::GET, USERS, None).await,
        400,
        Some("tooMany"),
    );
    let odd = format!("{USERS}?filter=active%20eq%20true");
    refused(
        &hr.send(Method::GET, &odd, None).await,
        400,
        Some("invalidFilter"),
    );
    for unknown in ["Users/x", "Schemas/x"] {
        let r = hr
            .send(Method::GET, &format!("/scim/v2/{unknown}"), None)
            .await;
        refused(&r, 404, None);
    }
    for (body, kind) in [
        (json!({ "displayName": "x" }), "invalidValue"),
        (json!({ "userName": "a b" }), "invalidValue"),
        (json!({ "userName": ["a", "b"] }), "invalidValue"),
        (json!([]), "invalidSyntax"),
    ] {
        let r = hr.send(Method::POST, USERS, Some(body)).await;
        refused(&r, 400, Some(kind));
    }
    assert_eq!(hr.count("provisioning.user_created"), 0);
}

#[tokio::test]
async fn administrators_say_which_accounts_it_looks_after() {
    let hr = hr().await;
    let t = &hr.t;
    let bob = user_id(t, "bob").await;
    let path = format!("{USERS}/{bob}");
    refused(&hr.send(Method::GET, &path, None).await, 404, None);
    refused(&hr.set(&bob, "active", false).await, 404, None);
    let admin = access(&sign_in(t, "admin", "openid iams:admin:users").await);
    let users = |rest: &str| format!("/admin/v1/users/{bob}{rest}");
    let source = |name: &str| json!({ "source": name });
    let r = send(
        t,
        api(
            Method::PUT,
            &users("/provisioned-by"),
            &admin,
            Some(source("other")),
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);

    hr.inbox.take();
    let r = hr.hand_over(&admin, "bob").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let by = &r.json()["provisioned_by"];
    assert_eq!(
        (&by["source"], &by["external_id"]),
        (&json!("hr"), &json!("no-1"))
    );
    assert!(hr.find("bob").await["Resources"][0]["externalId"] == "no-1");
    assert_eq!(
        hr.inbox.take(),
        [("admin_action", "admin@acme.example".to_string())]
    );
    assert_eq!(hr.set(&bob, "active", false).await.status, StatusCode::OK);

    // As long as the other system says that he has left, nobody lets him in.
    let post = async |rest: &str| send(t, api(Method::POST, &users(rest), &admin, None)).await;
    let r = post("/enable").await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
    assert!(r.body.contains(&bob) && r.body.contains("hr says"));
    // Whom an administrator has disabled as well stays out when he is back.
    assert_eq!(post("/disable").await.status, StatusCode::OK);
    let r = hr.set(&bob, "active", true).await;
    refused(&r, 403, None);
    let r = post("/enable").await;
    assert_eq!(r.json()["status"], "active", "{}", r.body);

    // Taken back, it is none of the other system's business.
    hr.set(&bob, "active", false).await;
    let r = send(
        t,
        api(Method::DELETE, &users("/provisioned-by"), &admin, None),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.json().get("provisioned_by").is_none());
    refused(&hr.set(&bob, "active", true).await, 404, None);
    assert_eq!(post("/enable").await.json()["status"], "active");
    assert_eq!(hr.count("admin.source_changed"), 2);

    // An account for emergencies must not depend on it.
    let emergencies = |on: bool| Some(json!({ "for_emergencies": on }));
    let put = async |on| {
        let request = api(
            Method::PUT,
            &users("/for-emergencies"),
            &admin,
            emergencies(on),
        );
        send(t, request).await.status
    };
    assert_eq!(put(true).await, StatusCode::OK);
    let r = hr.hand_over(&admin, "bob").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_eq!(put(false).await, StatusCode::OK);
    assert_eq!(hr.hand_over(&admin, "bob").await.status, StatusCode::OK);
    assert_eq!(put(true).await, StatusCode::BAD_REQUEST);
    // Nothing of all that has frightened the key keeper.
    assert_eq!(hr.count("system.keeper_alarm"), 0);
}

#[tokio::test]
async fn an_administrator_who_leaves_is_news() {
    let hr = hr().await;
    let admin = access(&sign_in(&hr.t, "admin", "openid iams:admin:users").await);
    assert_eq!(hr.hand_over(&admin, "helen").await.status, StatusCode::OK);
    let helen = user_id(&hr.t, "helen").await;
    let tokens = access(&sign_in(&hr.t, "helen", "openid iams:admin:users").await);
    assert_eq!(
        hr.set(&helen, "active", "False").await.status,
        StatusCode::OK
    );
    let r = send(&hr.t, api(Method::GET, "/admin/v1/users", &tokens, None)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(hr.count(ADMINISTRATOR_LEFT), 1);
    let r = hr.set(&helen, "active", true).await;
    refused(&r, 403, None);
    assert!(!hr.load(&helen).await.is_active());
    assert_eq!(hr.count("system.keeper_alarm"), 0);

    // Somebody who may do less than her can't hand her account to a system.
    let mut helper = access(&sign_in(&hr.t, "admin", "openid iams:admin:users").await);
    hr.t.clock.advance(1);
    let r = hr.hand_over(&helper, "admin").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let path = format!("/admin/v1/users/{helen}/enable");
    let r = send(&hr.t, api(Method::POST, &path, &helper, None)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    helper = access(&sign_in(&hr.t, "helen", "openid iams:admin:users").await);
    let r = hr.hand_over(&helper, "admin").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
}
