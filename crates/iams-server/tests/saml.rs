//! Applications that only know SAML, as a browser and an administrator see it: addresses,
//! forms, cookies and the API.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{HeaderName, HeaderValue, Method, Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::*;
use iams_core::model::{Card, ClientKind, OAuthClient};
use iams_core::saml::Saml;
use iams_saml::request::AuthnRequest;
use iams_saml::xml::{self, Element};
use serde_json::{Value, json};

const ACS: &str = "https://old.acme.example/acs?a=1&b=\"2\"";
const ENTITY: &str = "https://old.acme.example/metadata";
const RELAY: &str = "/start?x=1&y=<\"z\">";
const OFFICE: &str = "198.51.100.7";

async fn site() -> T {
    let t = setup_with(|mut s| {
        s.provider.config.session_max = 8 * 3600;
        s
    })
    .await;
    let saml = json!({ "entity_id": ENTITY, "attributes": { "mail": "email" } });
    t.add_client(OAuthClient {
        client_id: "old".into(),
        tenant_id: t.tenant,
        name: "Acme <Old>".into(),
        kind: ClientKind::Saml(serde_json::from_value::<Saml>(saml).unwrap()),
        redirect_uris: vec![ACS.into()],
        allowed_scopes: ["openid".to_string()].into(),
        backchannel_logout_uri: None,
        networks: Vec::new(),
        post_logout_redirect_uris: Vec::new(),
        own_sign_in: false,
        created_at: START,
        card: Card::default(),
    })
    .await;
    t
}

fn request() -> AuthnRequest {
    AuthnRequest {
        id: "_asked".into(),
        issuer: ENTITY.into(),
        answer_to: Some(ACS.into()),
        destination: Some(format!("{ISSUER}/saml/old/sso")),
        force: false,
        passive: false,
        name_format: None,
        contexts: Vec::new(),
    }
}

/// What an application puts into the address.
fn address(request: &AuthnRequest) -> String {
    let request = request.for_address();
    let fields = [("SAMLRequest", request.as_str()), ("RelayState", RELAY)];
    format!("/saml/old/sso?{}", form(&fields))
}

fn get(path: &str) -> Request<Body> {
    from_peer(Request::get(path).body(Body::empty()).unwrap(), OFFICE)
}

fn with(mut req: Request<Body>, headers: &[(&'static str, &str)]) -> Request<Body> {
    for (name, value) in headers {
        let value = HeaderValue::from_str(value).unwrap();
        req.headers_mut()
            .insert(HeaderName::from_static(name), value);
    }
    req
}

/// The browser that is sent here by the page of another site.
const FROM_THERE: [(&str, &str); 3] = [
    ("sec-fetch-site", "cross-site"),
    ("sec-fetch-mode", "navigate"),
    ("sec-fetch-dest", "document"),
];

fn cookies(r: &Resp) -> String {
    let all = r.headers.get_all(header::SET_COOKIE).iter();
    let one = |c: &HeaderValue| c.to_str().unwrap().split(';').next().unwrap().to_string();
    all.map(one).collect::<Vec<_>>().join("; ")
}

/// Bob signs in on that page. All cookies, and where he goes then.
async fn sign_in(t: &T, page: &Resp) -> (String, String) {
    let pending = hidden_pending(&page.body);
    let fields = [
        ("pending", pending.as_str()),
        ("username", "bob"),
        ("password", PASSWORD),
    ];
    let before = cookies(page);
    let extra = [(header::COOKIE, before.clone())];
    let r = send(
        t,
        from_peer(post_form("/login", form(&fields), &extra), OFFICE),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let url = r.header(header::LOCATION).to_string();
    let path = url.strip_prefix(ISSUER).unwrap().to_string();
    (format!("{before}; {}", cookies(&r)), path)
}

/// The value of a hidden field, as a browser reads it.
fn field(html: &str, name: &str) -> Option<String> {
    let start = format!("name=\"{name}\" value=\"");
    let value = html.split_once(&start)?.1.split_once('"')?.0;
    let plain = value.replace("&quot;", "\"").replace("&lt;", "<");
    Some(
        plain
            .replace("&gt;", ">")
            .replace("&#x27;", "'")
            .replace("&amp;", "&"),
    )
}

/// What goes to the application.
fn statement(r: &Resp) -> Element {
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let document = field(&r.body, "SAMLResponse").unwrap();
    let document = String::from_utf8(STANDARD.decode(document).unwrap()).unwrap();
    xml::read(&document).unwrap()
}

#[tokio::test]
async fn from_the_application_and_back() {
    let t = site().await;
    let page = send(&t, with(get(&address(&request())), &FROM_THERE)).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("Acme &lt;Old&gt;"));
    let (cookie, path) = sign_in(&t, &page).await;
    assert!(path.starts_with("/saml/old/answer?code="), "{path}");

    // Another browser gets nowhere with that.
    let other = send(&t, get(&path)).await;
    assert_eq!(other.status, StatusCode::FORBIDDEN);
    assert!(!other.body.contains("SAMLResponse"));

    let page = send(&t, with(get(&address(&request())), &FROM_THERE)).await;
    let (cookie_two, path) = sign_in(&t, &page).await;
    assert_ne!(cookie, cookie_two);
    let r = send(&t, with(get(&path), &[("cookie", &cookie_two)])).await;
    let said = statement(&r);
    assert_eq!(said.attribute("Destination"), Some(ACS));
    assert_eq!(said.attribute("InResponseTo"), Some("_asked"));
    assert_eq!(field(&r.body, "RelayState").as_deref(), Some(RELAY));
    let action =
        "<form method=\"post\" action=\"https://old.acme.example/acs?a=1&amp;b=&quot;2&quot;\">";
    assert!(r.body.contains(action), "{}", r.body);
    // Nobody keeps it, and the application hears where the form is from, but not the
    // address with the code.
    assert_eq!(r.header(header::CACHE_CONTROL), "no-store");
    assert_eq!(r.header(header::REFERRER_POLICY), "strict-origin");
    // The page may run its script, and no other.
    let script = r
        .body
        .split_once("<script>")
        .unwrap()
        .1
        .split_once("</script>")
        .unwrap()
        .0;
    let hash = STANDARD.encode(iams_crypto::hash::sha256(script));
    let policy = r.header(header::CONTENT_SECURITY_POLICY).to_string();
    assert!(policy.contains(&format!("'sha256-{hash}'")) && !policy.contains("unsafe"));
    let again = send(&t, with(get(&path), &[("cookie", &cookie_two)])).await;
    assert_eq!(again.status, StatusCode::FORBIDDEN);
    assert!(again.body.contains("only good once"));

    // The next time, nobody has to sign in.
    let r = send(
        &t,
        with(get(&address(&request())), &[("cookie", &cookie_two)]),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let path = r
        .header(header::LOCATION)
        .strip_prefix(ISSUER)
        .unwrap()
        .to_string();
    let r = send(&t, with(get(&path), &[("cookie", &cookie_two)])).await;
    assert_eq!(statement(&r).attribute("InResponseTo"), Some("_asked"));
}

/// The cookies of a browser that has only been to other applications, or has lost one.
#[tokio::test]
async fn a_browser_without_that_cookie_gets_one_along_the_way() {
    let t = site().await;
    let page = send(&t, get(&address(&request()))).await;
    let (cookie, _) = sign_in(&t, &page).await;
    let only_session: Vec<_> = cookie
        .split("; ")
        .filter(|c| c.starts_with("iams_session"))
        .collect();
    let r = send(
        &t,
        with(get(&address(&request())), &[("cookie", only_session[0])]),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let path = r
        .header(header::LOCATION)
        .strip_prefix(ISSUER)
        .unwrap()
        .to_string();
    let cookie = cookies(&r);
    assert!(cookie.contains("iams_device="), "{cookie}");
    let r = send(&t, with(get(&path), &[("cookie", &cookie)])).await;
    statement(&r);
}

/// Browsers send no cookies along with a form of another site, so there is another way
/// around.
#[tokio::test]
async fn a_request_can_come_in_a_form() {
    let t = site().await;
    let document = format!(
        "<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"_asked\" \
         Version=\"2.0\" IssueInstant=\"2026-12-28T00:00:00Z\"><saml:Issuer \
         xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">{ENTITY}</saml:Issuer>\
         </samlp:AuthnRequest>"
    );
    let document = STANDARD.encode(document);
    let fields = [("SAMLRequest", document.as_str()), ("RelayState", RELAY)];
    let post =
        |fields: &[(&str, &str)]| from_peer(post_form("/saml/old/sso", form(fields), &[]), OFFICE);
    let r = send(&t, with(post(&fields), &FROM_THERE)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(cookies(&r), "");
    let path = r.header(header::LOCATION).to_string();
    assert!(path.starts_with("/saml/old/sso?SAMLRequest="), "{path}");
    let page = send(&t, with(get(&path), &FROM_THERE)).await;
    let (cookie, path) = sign_in(&t, &page).await;
    let r = send(&t, with(get(&path), &[("cookie", &cookie)])).await;
    assert_eq!(statement(&r).attribute("InResponseTo"), Some("_asked"));
    assert_eq!(field(&r.body, "RelayState").as_deref(), Some(RELAY));

    // Not from a hidden frame, or a script.
    for dest in ["iframe", "empty", "image"] {
        let how = [("sec-fetch-site", "cross-site"), ("sec-fetch-dest", dest)];
        let r = send(&t, with(post(&fields), &how)).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{dest}");
        let r = send(&t, with(get(&address(&request())), &how)).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{dest}");
    }
    for fields in [&[("RelayState", "a")][..], &[("SAMLRequest", "a")], &[]] {
        assert_eq!(send(&t, post(fields)).await.status, StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn whoever_sets_it_up_reads_what_is_wrong() {
    let t = site().await;
    let open = async |path: &str| {
        let r = send(&t, get(path)).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{path}");
        assert!(!r.body.contains("name=\"password\""));
        r.body
    };
    assert!(
        open("/saml/old/sso")
            .await
            .contains("Open the application itself")
    );
    assert!(
        open("/saml/old/sso?SAMLRequest=%3Cx%3E")
            .await
            .contains("decoded")
    );
    let query = form(&[("SAMLRequest", &request().for_address())]);
    assert!(
        open(&format!("/saml/old/sso?{query}&{query}"))
            .await
            .contains("be read")
    );
    assert!(
        open(&format!("/saml/portal/sso?{query}"))
            .await
            .contains("Unknown application")
    );
    // It isn't for them to put anything on the page.
    let other = AuthnRequest {
        issuer: "<script>alert(1)</script>".into(),
        ..request()
    };
    assert!(!open(&address(&other)).await.contains("alert("));
    assert_eq!(
        open("/saml/old/answer").await,
        open("/saml/old/answer?code=a").await
    );
    let r = send(&t, get("/saml/old/answer?code=a&state=b.c")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // No page, and nobody is signed in: the application hears it.
    let passive = AuthnRequest {
        passive: true,
        ..request()
    };
    let r = send(&t, get(&address(&passive))).await;
    let said = statement(&r);
    assert!(said.children.iter().all(|c| c.name != "Assertion"));
}

#[tokio::test]
async fn the_metadata_is_for_everybody() {
    let t = site().await;
    let r = send(&t, get("/saml/old/metadata")).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        r.header(header::CONTENT_TYPE),
        "application/samlmetadata+xml"
    );
    let read = xml::read(&r.body).unwrap();
    assert_eq!(
        read.attribute("entityID"),
        Some(&*format!("{ISSUER}/saml/old"))
    );
    let locations = read.children[0]
        .children
        .iter()
        .filter_map(|c| c.attribute("Location"));
    let sso = format!("{ISSUER}/saml/old/sso");
    assert_eq!(locations.collect::<Vec<_>>(), [&sso, &sso]);
    for unknown in ["portal", "nobody", "<b>"] {
        let path = format!(
            "/saml/{}/metadata",
            unknown.replace('<', "%3C").replace('>', "%3E")
        );
        assert_eq!(
            send(&t, get(&path)).await.status,
            StatusCode::NOT_FOUND,
            "{unknown}"
        );
    }
}

// ---- the API ----------------------------------------------------------------

async fn admin(t: &T) -> String {
    access(&common::sign_in(t, "admin", "openid iams:admin:clients").await)
}

#[tokio::test]
async fn an_administrator_registers_one() {
    let t = site().await;
    let token = admin(&t).await;
    let call = async |method: Method, path: &str, body: Option<Value>| {
        send(
            &t,
            api(method, &format!("/admin/v1/clients{path}"), &token, body),
        )
        .await
    };
    let new = json!({
        "name": "Expenses",
        "redirect_uris": ["https://expenses.example/acs"],
        "saml": {
            "entity_id": "expenses",
            "name": "email",
            "attributes": { "groups": "roles", "level": { "text": "2" } },
        },
    });
    let r = call(Method::POST, "", Some(new.clone())).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let id = r.json()["client_id"].as_str().unwrap().to_string();
    // There is no secret, and nothing to keep.
    assert_eq!(r.json(), json!({ "client_id": id }));
    let list = call(Method::GET, "", None).await.json();
    let shown = list
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["client_id"] == *id)
        .unwrap();
    assert_eq!(shown["saml"]["name"], "email");
    assert_eq!(shown["saml"]["attributes"], new["saml"]["attributes"]);
    assert_eq!(
        (&shown["scopes"], &shown["public"]),
        (&json!(["openid"]), &json!(false))
    );
    assert_eq!(shown.get("token_endpoint_auth_method"), None);

    // What has to be typed into the application.
    let path = format!("/{id}/saml");
    let told = call(Method::GET, &path, None).await.json();
    let name = format!("{ISSUER}/saml/{id}");
    assert_eq!(told["entity_id"], name);
    assert_eq!(told["metadata"], format!("{name}/metadata"));
    assert_eq!(told["sso"], format!("{name}/sso"));
    let pem = |key: &str| told[key].as_str().unwrap().to_string();
    for key in ["certificate", "next_certificate"] {
        let pem = pem(key);
        let lines: Vec<_> = pem.lines().collect();
        assert_eq!(lines.first(), Some(&"-----BEGIN CERTIFICATE-----"));
        assert_eq!(lines.last(), Some(&"-----END CERTIFICATE-----"));
        assert!(lines.iter().all(|l| l.len() <= 64));
        let der = STANDARD.decode(lines[1..lines.len() - 1].concat()).unwrap();
        assert_eq!(der[0], 0x30);
    }
    assert_ne!(pem("certificate"), pem("next_certificate"));

    // Whatever changes takes the place of all that was there.
    let after = json!({ "entity_id": "expenses", "certificate": 2 });
    let r = call(Method::PUT, &path, Some(after)).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.body);
    let now = call(Method::GET, &path, None).await.json();
    assert_eq!(now["certificate"], told["next_certificate"]);
    let list = call(Method::GET, "", None).await.json();
    let shown = list
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["client_id"] == *id)
        .unwrap();
    assert_eq!(
        shown["saml"],
        json!({ "entity_id": "expenses", "name": "id", "certificate": 2 })
    );
    let records = t.audit.records();
    let on_record = |action: &str| records.iter().any(|r| r.action == action);
    assert!(on_record("admin.client_saml_changed"));
    // The security contacts hear of both.
    let told = records.iter().filter(|r| r.action == "access.application");
    let told: Vec<_> = told.map(|r| &*r.details["what"]).collect();
    assert_eq!(told, ["created", "saml"]);
    assert!(!on_record("system.keeper_alarm"));
}

/// The key keeper would take it for the doing of somebody who has taken over the server.
#[tokio::test]
async fn nobody_else_sees_or_changes_it() {
    let t = site().await;
    let saml = || json!({ "entity_id": ENTITY });
    // One of another organisation.
    let mut theirs = t.store.client("old").await.unwrap().unwrap();
    theirs.client_id = "theirs".into();
    let tenant = iams_core::model::Tenant {
        id: iams_core::TenantId::generate(),
        slug: "other".into(),
        name: "Other".into(),
        created_at: START,
    };
    theirs.tenant_id = tenant.id;
    t.store.create_tenant(tenant).await.unwrap();
    t.add_client(theirs).await;
    let bob = common::sign_in(&t, "bob", "openid iams:admin:clients").await;
    let (bob, admin) = (access(&bob), admin(&t).await);
    for (who, id, expected) in [
        (&bob, "old", StatusCode::FORBIDDEN),
        (&admin, "theirs", StatusCode::NOT_FOUND),
        (&admin, "nobody", StatusCode::NOT_FOUND),
    ] {
        let path = format!("/admin/v1/clients/{id}/saml");
        for (method, body) in [(Method::GET, None), (Method::PUT, Some(saml()))] {
            let r = send(&t, api(method, &path, who, body)).await;
            assert_eq!(r.status, expected, "{id}: {}", r.body);
        }
    }
    let path = "/admin/v1/clients/old/saml";
    assert!(
        send(&t, api(Method::GET, path, &admin, None))
            .await
            .status
            .is_success()
    );
}

#[tokio::test]
async fn what_makes_no_sense_is_a_mistake_and_no_alarm() {
    let t = site().await;
    let token = admin(&t).await;
    let call = async |method: Method, path: &str, body: Value| {
        let path = format!("/admin/v1/clients{path}");
        send(&t, api(method, &path, &token, Some(body))).await
    };
    let new = json!({
        "name": "Expenses",
        "redirect_uris": ["https://expenses.example/acs"],
        "saml": { "entity_id": "expenses" },
    });
    for (field, value) in [
        ("public", json!(true)),
        ("scopes", json!(["openid", "email"])),
        ("networks", json!(["203.0.113.0/24"])),
        (
            "backchannel_logout_uri",
            json!("https://expenses.example/out"),
        ),
        (
            "post_logout_redirect_uris",
            json!(["https://expenses.example/bye"]),
        ),
        ("jwks", json!({ "keys": [] })),
        ("saml", json!({ "entity_id": "a b" })),
        ("saml", json!({ "entity_id": "a", "name": "phone" })),
        ("saml", json!({ "entity_id": "a", "certificate": 0 })),
        ("saml", json!({ "entity_id": "a", "certficate": 1 })),
    ] {
        let mut new = new.clone();
        new[field] = value;
        let r = call(Method::POST, "", new).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{field}: {}", r.body);
    }
    let mut without = json!({ "name": "A", "redirect_uris": ["https://a.example/"] });
    let r = call(Method::POST, "", without.clone()).await;
    assert!(r.status == StatusCode::BAD_REQUEST && r.body.contains("scopes"));
    // One that only checks the tokens of others asks for nothing itself.
    without["scopes"] = json!([]);
    let r = call(Method::POST, "", without).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);

    let nets = json!({ "networks": ["203.0.113.0/24"] });
    for (method, path, body) in [
        (Method::PUT, "/old/networks", nets),
        (
            Method::PUT,
            "/old/backchannel-logout-uri",
            json!({ "uri": "https://old.acme.example/out" }),
        ),
        (
            Method::PUT,
            "/old/post-logout-redirect-uris",
            json!({ "uris": ["https://old.acme.example/"] }),
        ),
        (Method::PUT, "/old/jwks", json!({ "keys": [ed25519()] })),
        (Method::POST, "/old/rotate-secret", json!({})),
        (Method::PUT, "/old/saml", json!({ "entity_id": "" })),
        (
            Method::PUT,
            "/portal/saml",
            json!({ "entity_id": "portal" }),
        ),
    ] {
        let r = call(method, path, body).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{path}: {}", r.body);
    }
    let r = call(Method::PUT, "/nobody/saml", json!({ "entity_id": "a" })).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = send(
        &t,
        api(Method::GET, "/admin/v1/clients/portal/saml", &token, None),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    // This one does.
    let r = call(Method::PUT, "/old/own-sign-in", json!({ "required": true })).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.body);
    let alarms = t
        .audit
        .records()
        .into_iter()
        .filter(|r| r.action == "system.keeper_alarm");
    assert_eq!(alarms.count(), 0);
}

fn ed25519() -> Value {
    let key = iams_crypto::SigningKey::generate(iams_crypto::Algorithm::EdDSA);
    key.verifying_key().jwk().clone()
}
