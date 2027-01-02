//! One sign-in for several applications, as a browser sees it: cookies, headers,
//! pages, and what the pages of other sites can do about any of it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{HeaderName, HeaderValue, Method, Request, StatusCode, header};
use common::*;
use iams_core::model::{Card, ClientKind, OAuthClient};
use iams_crypto::dbsc::testing::Browser;
use iams_crypto::{hash, random};
use serde_json::{Value, json};

const OFFICE: &str = "198.51.100.7";
const CAFE: &str = "203.0.113.80";
const WIKI: &str = "https://wiki.acme.example/cb";
const BYE: &str = "https://wiki.acme.example/bye";

async fn site() -> T {
    site_with(false).await
}

async fn site_with(secure: bool) -> T {
    let t = setup_with(|mut s| {
        s.provider.config.session_max = 8 * 3600;
        s.secure_cookies = secure;
        s
    })
    .await;
    t.add_client(OAuthClient {
        client_id: "wiki".into(),
        tenant_id: t.tenant,
        name: "Acme Wiki".into(),
        kind: ClientKind::Public,
        redirect_uris: vec![WIKI.into()],
        allowed_scopes: ["openid".to_string()].into(),
        backchannel_logout_uri: None,
        networks: Vec::new(),
        post_logout_redirect_uris: vec![BYE.into()],
        own_sign_in: false,
        created_at: START,
        card: Card::default(),
    })
    .await;
    t
}

/// A browser at one place, with its cookies.
#[derive(Clone)]
struct Tab {
    at: &'static str,
    cookies: Vec<(String, String)>,
}

impl Tab {
    fn new() -> Self {
        Self {
            at: OFFICE,
            cookies: Vec::new(),
        }
    }

    fn cookie(&self, name: &str) -> Option<&str> {
        let found = self.cookies.iter().find(|(n, _)| n == name);
        found.map(|(_, value)| value.as_str())
    }

    fn keep(&mut self, r: &Resp) {
        for set in r.headers.get_all(header::SET_COOKIE) {
            let set = set.to_str().unwrap();
            let (name, value) = set.split(';').next().unwrap().split_once('=').unwrap();
            self.cookies.retain(|(n, _)| n != name);
            if !set.contains("Max-Age=0") {
                self.cookies.push((name.into(), value.into()));
            }
        }
    }

    async fn send(&mut self, t: &T, mut req: Request<Body>) -> Resp {
        let all = self.cookies.iter().map(|(n, v)| format!("{n}={v}"));
        let all = all.collect::<Vec<_>>().join("; ");
        if !all.is_empty() {
            let all = HeaderValue::from_str(&all).unwrap();
            req.headers_mut().insert(header::COOKIE, all);
        }
        let r = send(t, from_peer(req, self.at)).await;
        self.keep(&r);
        r
    }

    async fn open(&mut self, t: &T, path: &str) -> Resp {
        self.send(t, get(path)).await
    }

    async fn post(&mut self, t: &T, path: &str, fields: &[(&str, &str)]) -> Resp {
        self.send(t, post_form(path, form(fields), &[])).await
    }

    /// Bob signs in to the first application.
    async fn sign_in(&mut self, t: &T) -> Resp {
        let page = self.open(t, &portal("openid")).await;
        self.type_password(t, &page).await
    }

    async fn type_password(&mut self, t: &T, page: &Resp) -> Resp {
        let pending = hidden_pending(&page.body);
        let fields = [
            ("pending", pending.as_str()),
            ("username", "bob"),
            ("password", PASSWORD),
        ];
        let r = self.post(t, "/login", &fields).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
        r
    }
}

fn get(path: &str) -> Request<Body> {
    Request::get(path).body(Body::empty()).unwrap()
}

fn authorize(client: &str, redirect: &str, scope: &str, extra: &[(&str, &str)]) -> String {
    let challenge = hash::pkce_s256(&random::token());
    let mut query = vec![
        ("response_type", "code"),
        ("client_id", client),
        ("redirect_uri", redirect),
        ("scope", scope),
        ("state", "xyz"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ];
    query.extend_from_slice(extra);
    format!("/authorize?{}", form(&query))
}

fn portal(scope: &str) -> String {
    authorize("portal", REDIRECT, scope, &[])
}

fn wiki() -> String {
    authorize("wiki", WIKI, "openid", &[])
}

fn with(mut req: Request<Body>, headers: &[(&'static str, &str)]) -> Request<Body> {
    for (name, value) in headers {
        let value = HeaderValue::from_str(value).unwrap();
        let name = HeaderName::from_static(name);
        req.headers_mut().insert(name, value);
    }
    req
}

fn cookies_set(r: &Resp, name: &str) -> Vec<String> {
    let set = r.headers.get_all(header::SET_COOKIE).iter();
    let set = set.map(|c| c.to_str().unwrap().to_string());
    set.filter(|c| c.starts_with(&format!("{name}="))).collect()
}

fn header_of<'a>(r: &'a Resp, name: &str) -> &'a str {
    r.headers.get(name).map_or("", |v| v.to_str().unwrap())
}

/// Whether this word is on the page. Any three letters can be somewhere in what is encrypted
/// there.
fn names(r: &Resp, word: &str) -> bool {
    let is_other = |c: char| !c.is_ascii_alphanumeric() && !"-_".contains(c);
    r.body.split(is_other).any(|w| w == word)
}

/// Back to the application with a code, and no page in between.
fn is_in(r: &Resp) -> bool {
    r.status == StatusCode::SEE_OTHER
        && r.header(header::LOCATION).starts_with(WIKI)
        && r.header(header::LOCATION).contains("code=")
}

#[tokio::test]
async fn the_second_application_opens_without_a_page() {
    let t = site().await;
    let mut tab = Tab::new();
    let r = tab.sign_in(&t).await;
    let set = cookies_set(&r, "iams_session");
    assert_eq!(set.len(), 1);
    // Until the browser is closed, and not for scripts. Applications elsewhere
    // send people here with a link, so not `Strict`.
    let attributes = set[0].split_once(';').unwrap().1;
    assert_eq!(attributes, " Path=/; HttpOnly; SameSite=Lax");
    let before = tab.cookie("iams_session").unwrap().to_string();

    let r = tab.open(&t, &wiki()).await;
    assert!(is_in(&r), "{} {}", r.status, r.body);
    assert_eq!(r.header(header::CACHE_CONTROL), "no-store");
    assert_ne!(tab.cookie("iams_session"), Some(before.as_str()));
    // Somebody without it, or somewhere else, gets the page.
    let mut elsewhere = tab.clone();
    elsewhere.at = CAFE;
    for mut tab in [Tab::new(), elsewhere] {
        let r = tab.open(&t, &wiki()).await;
        assert_eq!(r.status, StatusCode::OK);
        assert!(r.body.contains("name=\"password\""));
        assert!(!names(&r, "bob"), "nor whose it is");
    }
}

#[tokio::test]
async fn over_https_other_names_on_the_domain_cannot_set_it() {
    let t = site_with(true).await;
    let mut tab = Tab::new();
    let r = tab.sign_in(&t).await;
    let set = cookies_set(&r, "__Host-iams_session");
    let attributes = set[0].split_once(';').unwrap().1;
    assert_eq!(attributes, " Path=/; Secure; HttpOnly; SameSite=Lax");
    // One without the prefix is nobody's.
    let value = tab.cookie("__Host-iams_session").unwrap().to_string();
    let mut planted = Tab::new();
    planted.cookies.push(("iams_session".into(), value));
    assert!(!is_in(&planted.open(&t, &wiki()).await));
    assert!(is_in(&tab.open(&t, &wiki()).await));
}

#[tokio::test]
async fn nothing_changes_for_those_who_do_not_want_sessions() {
    let t = setup().await;
    let mut tab = Tab::new();
    let r = tab.sign_in(&t).await;
    assert!(cookies_set(&r, "iams_session").is_empty());
    assert_eq!(header_of(&r, "secure-session-registration"), "");
    let again = tab.open(&t, &portal("openid")).await;
    assert_eq!(again.status, StatusCode::OK);
    assert!(!again.body.contains("Continue as"));
    assert!(again.body.contains("autofocus"));
    let found = tab.open(&t, "/.well-known/openid-configuration").await;
    let found = found.json();
    assert_eq!(found["backchannel_logout_session_supported"], false);
    // Applications can send people to sign out all the same.
    let r = tab.open(&t, "/logout").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("You are signed out"));
}

// ---- the key of the browser ------------------------------------------------

/// What browsers do by themselves after a sign-in.
async fn bind(t: &T, tab: &mut Tab, signed_in: &Resp) -> (Browser, Value) {
    let registration = header_of(signed_in, "secure-session-registration");
    let challenge = registration
        .strip_prefix("(ES256);path=\"/session/bind\";challenge=\"")
        .and_then(|rest| rest.strip_suffix('"'))
        .expect(registration);
    let browser = Browser::default();
    let proof = format!("\"{}\"", browser.register(challenge));
    let request = with(
        post_form("/session/bind", String::new(), &[]),
        &[("secure-session-response", &proof)],
    );
    let r = tab.send(t, request).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(
        r.header(header::CONTENT_TYPE)
            .starts_with("application/json")
    );
    assert_eq!(cookies_set(&r, "iams_session").len(), 1);
    let here = cookies_set(&r, "iams_here");
    let attributes = here[0].split_once(';').unwrap().1;
    assert_eq!(attributes, " Path=/; HttpOnly; SameSite=Lax; Max-Age=540");
    (browser, r.json())
}

#[tokio::test]
async fn a_browser_with_a_key_shows_that_it_has_it() {
    let t = site().await;
    let mut tab = Tab::new();
    let signed_in = tab.sign_in(&t).await;
    let (browser, told) = bind(&t, &mut tab, &signed_in).await;
    let id = told["session_identifier"].as_str().unwrap().to_string();
    let include = |path: &str| json!({ "type": "include", "domain": "*", "path": path });
    assert_eq!(
        told,
        json!({
            "session_identifier": id,
            "refresh_url": "/session/refresh",
            "scope": {
                "origin": ISSUER,
                "include_site": false,
                "scope_specification": [
                    { "type": "exclude", "domain": "*", "path": "/" },
                    include("/authorize"),
                    include("/login/continue"),
                    include("/saml"),
                ],
            },
            "credentials": [{
                "type": "cookie",
                "name": "iams_here",
                // Browsers compare them with those of the real one.
                "attributes": "Path=/; HttpOnly; SameSite=Lax",
            }],
            "allowed_refresh_initiators": ["*"],
        })
    );
    // Wherever they go with that computer.
    tab.at = CAFE;
    let r = tab.open(&t, &wiki()).await;
    assert!(is_in(&r));
    // When a page of another site has sent it here, no cookies come along with what
    // it sends by itself.
    let mut without = Tab::new();
    assert_eq!(
        header_of(&r, "secure-session-registration"),
        "",
        "it has one"
    );

    t.clock.advance(600);
    assert!(!is_in(&tab.clone().open(&t, &wiki()).await));
    let refresh = |proof: Option<String>| {
        let request = post_form("/session/refresh", String::new(), &[]);
        let request = with(request, &[("sec-secure-session-id", id.as_str())]);
        match proof {
            Some(proof) => with(request, &[("secure-session-response", &proof)]),
            None => request,
        }
    };
    let r = without.send(&t, refresh(None)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let challenge = header_of(&r, "secure-session-challenge");
    let challenge = challenge.strip_suffix(&format!("\";id=\"{id}\"")).unwrap();
    let challenge = challenge.strip_prefix('"').unwrap().to_string();
    let proof = browser.answer(&challenge);
    let r = without.send(&t, refresh(Some(proof))).await;
    assert_eq!(r.status, StatusCode::OK);
    tab.keep(&r);
    assert_eq!(r.json(), told);
    assert!(is_in(&tab.open(&t, &wiki()).await));

    // Another challenge, and nothing else, for whoever has only the cookies.
    let thief = Browser::default().answer(&challenge);
    let r = tab.clone().send(&t, refresh(Some(thief))).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(cookies_set(&r, "iams_here").is_empty());
}

#[tokio::test]
async fn browsers_stop_asking_when_it_is_over() {
    let t = site().await;
    let over = json!({ "continue": false });
    let mut nobody = Tab::new();
    for path in ["/session/bind", "/session/refresh"] {
        let r = nobody.post(&t, path, &[]).await;
        assert_eq!(
            (r.status, r.json()),
            (StatusCode::OK, over.clone()),
            "{path}"
        );
    }
    let mut tab = Tab::new();
    let signed_in = tab.sign_in(&t).await;
    let mut bound = tab.clone();
    let (_, told) = bind(&t, &mut bound, &signed_in).await;
    let name = format!("\"{}\"", told["session_identifier"].as_str().unwrap());
    let refresh = || {
        let request = post_form("/session/refresh", String::new(), &[]);
        with(request, &[("sec-secure-session-id", &name)])
    };
    let r = bound.clone().send(&t, refresh()).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = bound.clone().post(&t, "/logout/confirm", &[]).await;
    assert!(r.body.contains("You are signed out"));
    let r = bound.send(&t, refresh()).await;
    assert_eq!(r.json(), over);
    let odd = with(
        post_form("/session/bind", String::new(), &[]),
        &[("secure-session-response", "\"x.y.z\"")],
    );
    assert_eq!(tab.send(&t, odd).await.json(), over);
}

// ---- pages -----------------------------------------------------------------

#[tokio::test]
async fn a_program_on_the_computer_gets_in_when_somebody_presses_the_button() {
    let t = site().await;
    let mut tab = Tab::new();
    tab.sign_in(&t).await;
    let page = tab.open(&t, &portal("openid")).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("Continue as bob") && names(&page, "bob"));
    assert!(page.body.contains("Acme &lt;Portal&gt;"));
    // Or holding down the Enter key would do, which a page can ask for.
    assert!(!page.body.contains("autofocus"));
    let pending = hidden_pending(&page.body);
    let press = || post_form("/login/continue", form(&[("pending", &pending)]), &[]);
    // Not for the page of another site.
    let forged = with(press(), &[("sec-fetch-site", "cross-site")]);
    let r = tab.clone().send(&t, forged).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Nor in another browser, which has a session as well.
    let mut other = Tab::new();
    other.sign_in(&t).await;
    let r = other.send(&t, press()).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    let r = tab.send(&t, press()).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert!(r.header(header::LOCATION).starts_with(REDIRECT));
    assert!(cookies_set(&r, "iams_flow")[0].contains("Max-Age=0"));
    // Another account, on the same page.
    let page = tab.open(&t, &portal("openid")).await;
    let r = tab.type_password(&t, &page).await;
    assert!(r.header(header::LOCATION).contains("code="));
    // IAMS itself always takes a password.
    let page = tab.open(&t, &portal("openid iams:account")).await;
    assert!(!page.body.contains("Continue as"));
}

#[tokio::test]
async fn an_error_in_the_password_does_not_bring_the_button_back() {
    let t = site().await;
    let mut tab = Tab::new();
    tab.sign_in(&t).await;
    let page = tab.open(&t, &portal("openid")).await;
    let pending = hidden_pending(&page.body);
    let fields = [
        ("pending", pending.as_str()),
        ("username", "alice"),
        ("password", "wrong wrong wrong"),
    ];
    let r = tab.post(&t, "/login", &fields).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(!r.body.contains("Continue as"));
}

// ---- signing out -----------------------------------------------------------

#[tokio::test]
async fn signing_out_takes_a_yes_unless_the_application_shows_who_it_is_for() {
    let t = site().await;
    let mut tab = Tab::new();
    let page = tab.open(&t, &portal("openid")).await;
    // For the token, by hand.
    let verifier = random::token();
    let query = form(&[
        ("response_type", "code"),
        ("client_id", "portal"),
        ("redirect_uri", REDIRECT),
        ("scope", "openid"),
        ("state", "xyz"),
        ("code_challenge", &hash::pkce_s256(&verifier)),
        ("code_challenge_method", "S256"),
    ]);
    drop(page);
    let page = tab.open(&t, &format!("/authorize?{query}")).await;
    let r = tab.type_password(&t, &page).await;
    let flow = Flow {
        pending: String::new(),
        cookie: String::new(),
        verifier,
        page: String::new(),
    };
    let tokens = exchange(&t, &flow, r.header(header::LOCATION)).await;
    let hint = tokens["id_token"].as_str().unwrap().to_string();

    let bye = |extra: &[(&str, &str)]| {
        let mut query = vec![("client_id", "wiki"), ("post_logout_redirect_uri", BYE)];
        query.extend_from_slice(extra);
        format!("/logout?{}", form(&query))
    };
    let mut other = tab.clone();
    let r = other.open(&t, &bye(&[("state", "\"><b>x")])).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("signed in as <strong>bob</strong>"));
    assert!(
        r.body
            .contains("name=\"state\" value=\"&quot;&gt;&lt;b&gt;x\"")
    );
    assert!(!r.body.contains("<b>"));
    assert!(other.cookie("iams_session").is_some(), "nothing yet");
    let fields = [
        ("client_id", "wiki"),
        ("post_logout_redirect_uri", BYE),
        ("state", "a b"),
    ];
    // Another site can't press it for them.
    let confirm = || post_form("/logout/confirm", form(&fields), &[]);
    let forged = with(confirm(), &[("sec-fetch-site", "cross-site")]);
    let r = other.clone().send(&t, forged).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(is_in(&tab.clone().open(&t, &wiki()).await));

    // With the token, there is nothing to ask.
    let r = tab
        .clone()
        .open(&t, &bye(&[("id_token_hint", &hint)]))
        .await;
    assert_eq!(r.status, StatusCode::OK, "it is for another application");
    let mut done = tab.clone();
    let query = form(&[("id_token_hint", &hint)]);
    let r = done.open(&t, &format!("/logout?{query}")).await;
    assert!(r.body.contains("You are signed out"), "{}", r.body);
    assert!(done.cookie("iams_session").is_none());
    assert!(
        !is_in(&tab.clone().open(&t, &wiki()).await),
        "nor with a copy"
    );

    let mut again = Tab::new();
    again.sign_in(&t).await;
    let r = again.send(&t, confirm()).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.header(header::LOCATION), format!("{BYE}?state=a+b"));
    for name in ["iams_session", "iams_here"] {
        assert!(cookies_set(&r, name)[0].contains("Max-Age=0"), "{name}");
    }
}

/// The standard has applications send a form, too. Its cookie doesn't come along.
#[tokio::test]
async fn a_form_from_an_application_becomes_a_link() {
    let t = site().await;
    let fields = [
        ("client_id", "wiki"),
        ("post_logout_redirect_uri", BYE),
        ("state", "a&b=c"),
        ("ui_locales", "en"),
    ];
    let request = with(
        post_form("/logout", form(&fields), &[]),
        &[
            ("sec-fetch-site", "cross-site"),
            ("sec-fetch-mode", "navigate"),
        ],
    );
    let r = Tab::new().send(&t, request).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let to = r.header(header::LOCATION);
    let query = form(&fields[..3]);
    assert_eq!(to, format!("{ISSUER}/logout?{query}"));
    let mut tab = Tab::new();
    tab.sign_in(&t).await;
    let r = tab.open(&t, to.strip_prefix(ISSUER).unwrap()).await;
    assert!(r.body.contains("Sign out?"));
    assert!(r.body.contains("value=\"a&amp;b=c\""));
    let twice = "/logout?state=a&state=b";
    let r = tab.open(&t, twice).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

// ---- the administration ----------------------------------------------------

#[tokio::test]
async fn administrators_say_where_people_go_and_who_asks_again() {
    let t = site().await;
    let admin = access(&sign_in(&t, "admin", "openid iams:admin:clients").await);
    let call = async |method: Method, path: &str, body: Option<Value>| {
        send(&t, api(method, &format!("/admin/v1{path}"), &admin, body)).await
    };
    let new = json!({
        "name": "Shop",
        "public": true,
        "redirect_uris": ["https://shop.acme.example/cb"],
        "scopes": ["openid"],
        "post_logout_redirect_uris": ["https://shop.acme.example/"],
        "own_sign_in": true,
    });
    let mut bad = new.clone();
    bad["post_logout_redirect_uris"] = json!(["http://shop.acme.example/"]);
    let r = call(Method::POST, "/clients", Some(bad)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    let r = call(Method::POST, "/clients", Some(new)).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let id = r.json()["client_id"].as_str().unwrap().to_string();
    let shop = async || {
        let all = call(Method::GET, "/clients", None).await.json();
        let all = all["clients"].as_array().or(all.as_array()).unwrap();
        let shop = all.iter().find(|c| c["client_id"] == id);
        shop.unwrap().clone()
    };
    let now = shop().await;
    assert_eq!(now["own_sign_in"], true);
    let there = json!(["https://shop.acme.example/"]);
    assert_eq!(now["post_logout_redirect_uris"], there);

    let mut tab = Tab::new();
    tab.sign_in(&t).await;
    let open = || authorize(&id, "https://shop.acme.example/cb", "openid", &[]);
    let r = tab.open(&t, &open()).await;
    assert_eq!(r.status, StatusCode::OK, "it asks");
    let path = &format!("/clients/{id}/own-sign-in");
    let r = call(Method::PUT, path, Some(json!({ "required": false }))).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.body);
    let r = tab.open(&t, &open()).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);

    let path = &format!("/clients/{id}/post-logout-redirect-uris");
    for bad in [
        json!({ "uris": ["javascript:alert(1)"] }),
        json!({ "uris": ["https://shop.acme.example/#x"] }),
        json!({ "uris": "https://shop.acme.example/" }),
        json!({}),
    ] {
        let r = call(Method::PUT, path, Some(bad.clone())).await;
        assert!(r.status.is_client_error(), "{bad}");
    }
    assert_eq!(shop().await["post_logout_redirect_uris"], there);
    let r = call(Method::PUT, path, Some(json!({ "uris": [] }))).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.body);
    assert_eq!(shop().await["post_logout_redirect_uris"], json!([]));
    let r = call(
        Method::PUT,
        "/clients/none/own-sign-in",
        Some(json!({ "required": true })),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let changed = |action: &str| {
        let all = t.audit.records().into_iter();
        let mut found = all.filter(|r| r.action == action);
        let found = found.next_back().unwrap();
        assert_eq!(found.target.as_deref(), Some(id.as_str()));
        found.details["now"].clone()
    };
    assert_eq!(
        changed("admin.client_own_sign_in_changed"),
        "whoever has signed in to another application gets in"
    );
    assert_eq!(
        changed("admin.client_post_logout_redirect_uris_changed"),
        "after signing out, nobody is sent back"
    );

    // Not for everybody.
    let bob = access(&sign_in(&t, "bob", "openid iams:admin:clients").await);
    for (path, body) in [
        ("own-sign-in", json!({ "required": false })),
        ("post-logout-redirect-uris", json!({ "uris": [] })),
    ] {
        let path = format!("/admin/v1/clients/{id}/{path}");
        let r = send(&t, api(Method::PUT, &path, &bob, Some(body))).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
    }
}

/// Another instance needs nothing but the same keys.
#[tokio::test]
async fn any_instance_will_do() {
    let t = site().await;
    let other = another(&t, |s| s);
    let mut tab = Tab::new();
    let signed_in = tab.sign_in(&t).await;
    assert!(is_in(&tab.open(&other, &wiki()).await));
    let (_, told) = bind(&other, &mut tab, &signed_in).await;
    assert_eq!(told["continue"], Value::Null);
    let copy = tab.clone();
    assert!(is_in(&tab.open(&t, &wiki()).await));
    let r = tab.post(&other, "/logout/confirm", &[]).await;
    assert!(r.body.contains("You are signed out"));
    for t in [&t, &other] {
        assert!(!is_in(&copy.clone().open(t, &wiki()).await));
    }
}
