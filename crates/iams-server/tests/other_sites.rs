//! What the page of another site can have the browsers of its visitors do here,
//! and what goes on as before: links from applications, silent sign-ins in a
//! hidden frame, and applications that run in a browser.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{HeaderName, HeaderValue, Request, StatusCode, header};
use common::*;
use iams_audit::Record;
use iams_crypto::issued::Kind;
use iams_oidc::authority::decoy::{Decoys, Place};

const OFFICE: &str = "198.51.100.7";
const AUTHORIZE: &str = "/authorize?response_type=code&client_id=portal&scope=openid\
    &code_challenge_method=S256&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM\
    &redirect_uri=http%3A%2F%2Flocalhost%3A9000%2Fcb";

fn recorded(t: &T, action: &str) -> Vec<Record> {
    let all = t.audit.records().into_iter();
    all.filter(|r| r.action == action).collect()
}

/// What a browser adds to a request, all of it from the same office.
fn browser(mut request: Request<Body>, site: &str, mode: &str, dest: &str) -> Request<Body> {
    for (name, value) in [
        ("sec-fetch-site", site),
        ("sec-fetch-mode", mode),
        ("sec-fetch-dest", dest),
    ] {
        let name = HeaderName::try_from(name).unwrap();
        let value = HeaderValue::from_str(value).unwrap();
        request.headers_mut().insert(name, value);
    }
    from_peer(request, OFFICE)
}

fn get(path: &str) -> Request<Body> {
    Request::get(path).body(Body::empty()).unwrap()
}

async fn login_request(t: &T, password: &str) -> Request<Body> {
    let f = start_flow(t, "openid").await;
    let fields = [
        ("pending", f.pending.as_str()),
        ("username", "bob"),
        ("password", password),
    ];
    post_form("/login", form(&fields), &[(header::COOKIE, f.cookie)])
}

/// Somebody at the office signs in, with a browser that is new.
async fn the_office_is_fine(t: &T) {
    let r = send(t, from_peer(login_request(t, PASSWORD).await, OFFICE)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
}

/// A few requests are all that an address has.
async fn with_a_limit() -> T {
    setup_with(|s| s.with_rate_limit(1, 3)).await
}

/// Somebody opens a page with pictures that are said to be here.
#[tokio::test]
async fn pictures_do_not_pause_the_office() {
    let t = setup().await;
    for n in 0..25 {
        let picture = get(&format!("/x{n}.php"));
        let r = send(&t, browser(picture, "cross-site", "no-cors", "image")).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
    }
    assert_eq!(recorded(&t, "attack.source_paused").len(), 0);
    the_office_is_fine(&t).await;
    // Whoever looks around with a browser of their own is noticed.
    for n in 0..25 {
        let page = get(&format!("/x{n}.php"));
        send(&t, browser(page, "none", "navigate", "document")).await;
    }
    assert_eq!(recorded(&t, "attack.source_paused").len(), 1);
}

#[tokio::test]
async fn nothing_that_a_page_sends_uses_up_what_the_office_has() {
    let t = with_a_limit().await;
    let mut n = 0;
    let mut refused = async |request: Request<Body>, site: &str, mode: &str, dest: &str| {
        n += 1;
        let r = send(&t, browser(request, site, mode, dest)).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{n}: {site} {mode} {dest}");
    };
    let form = |path: &str| post_form(path, "a=b".into(), &[]);
    for _ in 0..3 {
        for site in ["cross-site", "same-site"] {
            refused(get(AUTHORIZE), site, "no-cors", "image").await;
            refused(get(AUTHORIZE), site, "cors", "empty").await;
            refused(get(AUTHORIZE), site, "navigate", "iframe").await;
            refused(get("/security/alert?t=x"), site, "no-cors", "image").await;
            for path in ["/token", "/revoke", "/introspect"] {
                refused(form(path), site, "navigate", "document").await;
                refused(form(path), site, "navigate", "iframe").await;
                refused(form(path), site, "no-cors", "empty").await;
            }
            for path in [
                "/login",
                "/login/mfa",
                "/login/code",
                "/login/again",
                "/login/passkey",
                "/login/passkey/register",
                "/login/passkey/continue",
                "/login/notice/continue",
                "/security/alert/sign-out",
                "/security/alert/secure",
            ] {
                refused(form(path), site, "navigate", "document").await;
                refused(form(path), site, "cors", "empty").await;
            }
        }
        // Only a server has a reason to ask about tokens.
        refused(form("/introspect"), "cross-site", "cors", "empty").await;
        // Browsers get ready for a click that may never come.
        let mut early = get(AUTHORIZE);
        let purpose = HeaderValue::from_static("prefetch;prerender");
        early.headers_mut().insert("sec-purpose", purpose);
        refused(early, "cross-site", "navigate", "document").await;
    }
    // There are still three.
    let r = send(
        &t,
        browser(get(AUTHORIZE), "cross-site", "navigate", "document"),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    for expected in [
        StatusCode::BAD_REQUEST,
        StatusCode::BAD_REQUEST,
        StatusCode::TOO_MANY_REQUESTS,
    ] {
        let r = send(
            &t,
            browser(form("/login"), "same-origin", "navigate", "document"),
        )
        .await;
        assert_eq!(r.status, expected);
    }
}

/// Applications look in a hidden frame whether somebody is signed in, some of
/// them every minute. A page can do the same without end.
#[tokio::test]
async fn hidden_frames_have_a_limit_of_their_own() {
    let t = with_a_limit().await;
    let silent = format!("{AUTHORIZE}&prompt=none");
    for expected in [StatusCode::SEE_OTHER; 3]
        .into_iter()
        .chain([StatusCode::TOO_MANY_REQUESTS; 5])
    {
        let r = send(
            &t,
            browser(get(&silent), "cross-site", "navigate", "iframe"),
        )
        .await;
        assert_eq!(r.status, expected, "{}", r.body);
        if expected == StatusCode::SEE_OTHER {
            assert!(r.header(header::LOCATION).contains("error=login_required"));
        }
    }
    let r = send(
        &t,
        browser(get(AUTHORIZE), "cross-site", "navigate", "document"),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
}

/// Scripts of any page can send this, whether they can read the answer or not.
#[tokio::test]
async fn scripts_of_other_sites_have_a_limit_of_their_own() {
    let t = with_a_limit().await;
    for path in ["/token", "/revoke"] {
        for site in ["cross-site", "same-site"] {
            for _ in 0..5 {
                let request = post_form(path, "a=b".into(), &[]);
                send(&t, browser(request, site, "cors", "empty")).await;
            }
        }
    }
    let request = || post_form("/token", "a=b".into(), &[]);
    let r = send(&t, browser(request(), "cross-site", "cors", "empty")).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    // Neither our own pages nor the application's server have fewer because of it.
    let page = browser(get(AUTHORIZE), "cross-site", "navigate", "document");
    assert_eq!(send(&t, page).await.status, StatusCode::OK);
    let r = send(&t, browser(request(), "same-origin", "cors", "empty")).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = send(&t, from_peer(request(), OFFICE)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

/// The page sends a decoy that its author has collected.
#[tokio::test]
async fn a_page_does_not_use_a_decoy_for_the_office() {
    let t = setup().await;
    let place = Place::named("old-wiki").unwrap();
    let decoys = Decoys::new(DECOYS.into());
    let secret = decoys.secret(Kind::ClientSecret, &place);
    let token = decoys.secret(Kind::RefreshToken, &place);
    let with_secret = || {
        let fields = [
            ("grant_type", "refresh_token"),
            ("client_id", "portal"),
            ("client_secret", secret.as_str()),
        ];
        post_form("/token", form(&fields), &[])
    };
    for (mode, dest) in [("navigate", "iframe"), ("no-cors", "empty")] {
        send(&t, browser(with_secret(), "cross-site", mode, dest)).await;
        assert_eq!(recorded(&t, "decoy.used").len(), 0, "{mode}");
    }
    // An application in a browser would use a script. So this may be somebody
    // with a decoy, or another such page: it is on record, and says so.
    let r = send(&t, browser(with_secret(), "cross-site", "cors", "empty")).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let fields = [
        ("grant_type", "refresh_token"),
        ("refresh_token", token.as_str()),
    ];
    let headers = [(header::AUTHORIZATION, basic(&t))];
    let with_token = post_form("/token", form(&fields), &headers);
    let r = send(&t, browser(with_token, "cross-site", "cors", "empty")).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let used = recorded(&t, "decoy.used");
    assert_eq!(used.len(), 2);
    for r in &used {
        assert_eq!(r.details["sent_by"], "the page of another site");
    }
    assert_eq!(recorded(&t, "attack.source_paused").len(), 0);
    the_office_is_fine(&t).await;
    // Without a browser it is what it looks like.
    send(&t, from_peer(with_secret(), OFFICE)).await;
    let used = recorded(&t, "decoy.used");
    assert!(!used[2].details.contains_key("sent_by"));
    assert_eq!(recorded(&t, "attack.source_paused").len(), 1);
}

#[tokio::test]
async fn ordinary_ways_to_come_here_still_work() {
    let t = setup().await;
    // A link in an application, one that was typed in, and an old browser.
    for site in ["cross-site", "same-site", "none", "same-origin"] {
        let r = send(&t, browser(get(AUTHORIZE), site, "navigate", "document")).await;
        assert_eq!(r.status, StatusCode::OK, "{site}");
    }
    assert_eq!(send(&t, get(AUTHORIZE)).await.status, StatusCode::OK);
    // A link in an e-mail that is read in a browser.
    let link = get("/security/alert?t=gone");
    let r = send(&t, browser(link, "cross-site", "navigate", "document")).await;
    assert_eq!(r.status, StatusCode::GONE);
    // Our own forms.
    let login = login_request(&t, PASSWORD).await;
    let r = send(&t, browser(login, "same-origin", "navigate", "document")).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    // An application in a browser, and a server.
    for site in [Some("cross-site"), Some("same-origin"), None] {
        let f = start_flow(&t, "openid").await;
        let r = submit_password(&t, &f, "bob", PASSWORD).await;
        let mut request = exchange_request(&t, &f, r.header(header::LOCATION));
        if let Some(site) = site {
            request = browser(request, site, "cors", "empty");
        }
        let r = send(&t, request).await;
        assert_eq!(r.status, StatusCode::OK, "{site:?}: {}", r.body);
    }
}
