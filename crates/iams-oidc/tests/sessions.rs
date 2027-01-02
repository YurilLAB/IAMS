//! One sign-in for several applications: when it is enough, when it isn't, and what
//! a stolen one is worth.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;

use common::*;
use iams_audit::{Event, Outcome};
use iams_core::TenantId;
use iams_core::model::{ClientKind, OAuthClient, Tenant, User};
use iams_crypto::dbsc::testing::Browser;
use iams_crypto::{b64, hash, random};
use iams_oidc::alert::Visitor;
use iams_oidc::authority::{
    Authority, Finished, Going, GuardedStore, NewSession, Presence, Proof, Refusal, Rules, Wish,
};
use iams_oidc::authorize::{AuthorizeOutcome, AuthorizeParams};
use iams_oidc::introspect::IntrospectRequest;
use iams_oidc::login::LoginOutcome;
use iams_oidc::logout::{Ended, SignOuts};
use iams_oidc::sessions::{GoOnForm, LogoutOutcome, LogoutParams, MSG_SESSION_OVER};
use iams_oidc::token::TokenResponse;
use parking_lot::Mutex;
use serde_json::Value;

const WIKI: &str = "https://wiki.acme.example/callback";
const OUT: &str = "https://app.acme.example/bye";
const HOUR: u64 = 3600;
const OFFICE: &str = "203.0.113.9";
const CAFE: &str = "198.51.100.7";

/// Sessions are on, and there is another application that people use.
async fn site() -> H {
    let mut h = harness().await;
    h.p.config.session_max = 8 * HOUR;
    h.apply_settings();
    add_app(&h, "wiki", |_| {}).await;
    h
}

async fn add_app(h: &H, id: &str, change: impl FnOnce(&mut OAuthClient)) {
    let mut app = h.p.store.client("web").await.unwrap().unwrap();
    app.client_id = id.into();
    app.redirect_uris = vec![WIKI.into()];
    // Each is sealed for its own application.
    app.kind = ClientKind::Confidential {
        secret_hash: h.p.hasher.hash(&h.web_secret).unwrap(),
    };
    change(&mut app);
    let app = ask(&h.setup).change_client(None, app, Proof::Setup);
    h.p.store.create_client(app.unwrap()).await.unwrap();
}

/// A browser, and its cookies.
#[derive(Clone, Default)]
struct Cookies {
    session: Option<String>,
    here: Option<String>,
    /// By which the browser knows the session that it has a key for.
    name: String,
}

impl Cookies {
    fn at(&self, ip: &str) -> Visitor {
        Visitor {
            ip: Some(ip.into()),
            session: self.session.clone(),
            here: self.here.clone(),
            ..Visitor::default()
        }
    }

    fn keep(&mut self, session: Option<NewSession>) -> Option<String> {
        let session = session.expect("a session");
        self.session = Some(session.cookie);
        session.challenge
    }
}

struct SignedIn {
    cookies: Cookies,
    challenge: Option<String>,
    tokens: TokenResponse,
}

/// Alice signs in to the first application, at the office.
async fn sign_in(h: &H, before: &Cookies) -> SignedIn {
    sign_in_as(h, "alice", before).await
}

async fn sign_in_as(h: &H, who: &str, before: &Cookies) -> SignedIn {
    let (verifier, challenge) = pkce();
    let (pending, cookie) = start(h, "web", WEB_REDIRECT, "openid", &challenge).await;
    let form = iams_oidc::login::PasswordForm {
        pending,
        username: who.into(),
        password: PASSWORD.into(),
        sealed: String::new(),
    };
    let done =
        h.p.submit_password(form, Some(&cookie), before.at(OFFICE))
            .await;
    let LoginOutcome::Redirect(url, session) = done.unwrap() else {
        panic!("not signed in");
    };
    let mut cookies = before.clone();
    let challenge = cookies.keep(session);
    let code = query_param(&url, "code").unwrap();
    let request = code_request(&code, &verifier, WEB_REDIRECT);
    let tokens = h.p.token(request, web_creds(h), None).await.unwrap();
    SignedIn {
        cookies,
        challenge,
        tokens,
    }
}

fn wiki() -> AuthorizeParams {
    params("wiki", WIKI, "openid", &pkce().1)
}

/// What becomes of a request, in one word.
async fn open(h: &H, params: AuthorizeParams, visitor: &Visitor) -> String {
    match h.p.authorize_from(params, visitor).await.unwrap() {
        AuthorizeOutcome::GoOn(url, _) => {
            assert!(query_param(&url, "code").is_some(), "{url}");
            "in".into()
        }
        AuthorizeOutcome::Login { known_as, .. } => {
            known_as.map_or("sign in".into(), |name| format!("continue as {name}"))
        }
        AuthorizeOutcome::RedirectError(url) => query_param(&url, "error").unwrap(),
        AuthorizeOutcome::Reject(why) => why.into(),
        other => panic!("{other:?}"),
    }
}

fn claims(token: &str) -> Value {
    let claims = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&b64::decode(claims).unwrap()).unwrap()
}

fn id_claims(tokens: &TokenResponse) -> Value {
    claims(tokens.id_token.as_ref().unwrap())
}

fn events(h: &H, action: &str) -> Vec<iams_audit::Record> {
    let mut records = h.audit.records();
    records.retain(|r| r.action == action);
    records
}

fn alarms(h: &H) -> Vec<String> {
    let alarms = events(h, "system.keeper_alarm");
    let tried = alarms.iter().map(|r| r.details["tried_to"].clone());
    tried.collect()
}

async fn alice(h: &H) -> User {
    h.p.store.user(h.user.id).await.unwrap().unwrap()
}

#[tokio::test]
async fn one_sign_in_is_enough_for_several_applications() {
    let h = site().await;
    let first = sign_in(&h, &Cookies::default()).await;
    let before = id_claims(&first.tokens);
    assert_eq!(before["amr"], serde_json::json!(["pwd"]));
    assert!(before["acr"].is_null(), "a password can be given to a fake");

    h.clock.advance(600);
    let (verifier, challenge) = pkce();
    let asked = params("wiki", WIKI, "openid", &challenge);
    let visitor = first.cookies.at(OFFICE);
    let AuthorizeOutcome::GoOn(url, session) = h.p.authorize_from(asked, &visitor).await.unwrap()
    else {
        panic!("has to sign in again");
    };
    assert!(url.starts_with(WIKI));
    assert_eq!(query_param(&url, "state").as_deref(), Some("st4te"));
    let code = query_param(&url, "code").unwrap();
    let mut creds = web_creds(&h).unwrap();
    creds.client_id = "wiki".into();
    let request = code_request(&code, &verifier, WIKI);
    let tokens = h.p.token(request, Some(creds), None).await.unwrap();
    let after = id_claims(&tokens);
    for same in ["sub", "sid", "amr", "auth_time"] {
        assert_eq!(after[same], before[same], "{same}");
        assert!(!after[same].is_null());
    }
    assert_eq!(after["auth_time"], START, "not when they opened this one");
    assert_eq!(after["nonce"], "n0nce");
    assert!(session.is_some_and(|s| Some(s.cookie) != first.cookies.session));

    let used = events(&h, "auth.continued");
    assert_eq!(used.len(), 1);
    assert_eq!(used[0].details["client_id"], "wiki");
    assert_eq!(used[0].details["session"], after["sid"].as_str().unwrap());
    assert_eq!(events(&h, "auth.login").len(), 1);
}

#[tokio::test]
async fn without_the_setting_every_application_asks() {
    let mut h = site().await;
    let first = sign_in(&h, &Cookies::default()).await;
    h.p.config.session_max = 0;
    h.apply_settings();
    let visitor = first.cookies.at(OFFICE);
    assert_eq!(open(&h, wiki(), &visitor).await, "sign in");
    // Nor does the authority go on, whatever the server says.
    assert!(matches!(
        go_on(&h, &h.user, &visitor),
        Err(Refusal::Expired)
    ));
    let (_, challenge) = pkce();
    let (pending, cookie) = start(&h, "web", WEB_REDIRECT, "openid", &challenge).await;
    let done = password(&h, &pending, &cookie, PASSWORD).await;
    assert!(matches!(done, LoginOutcome::Redirect(_, None)));
}

#[tokio::test]
async fn an_application_can_ask_for_another_sign_in() {
    let h = site().await;
    let cookies = sign_in(&h, &Cookies::default()).await.cookies;
    let visitor = cookies.at(OFFICE);
    h.clock.advance(100);
    let with = |change: fn(&mut AuthorizeParams)| {
        let mut params = wiki();
        change(&mut params);
        params
    };
    for (change, expected) in [
        ((|_| {}) as fn(&mut AuthorizeParams), "in"),
        (|p| p.max_age = Some("100".into()), "in"),
        (|p| p.max_age = Some("99".into()), "sign in"),
        (|p| p.max_age = Some("0".into()), "sign in"),
        (|p| p.max_age = Some("soon".into()), "invalid_request"),
        (|p| p.prompt = Some("login".into()), "sign in"),
        (|p| p.prompt = Some("consent".into()), "in"),
        (
            |p| p.prompt = Some("select_account".into()),
            "continue as alice",
        ),
        (|p| p.acr_values = Some("phr".into()), "sign in"),
        (|p| p.acr_values = Some("x phr".into()), "sign in"),
        (|p| p.acr_values = Some("x".into()), "in"),
        (|p| p.prompt = Some("none".into()), "in"),
        (|p| p.prompt = Some("none login".into()), "invalid_request"),
        (
            |p| {
                p.prompt = Some("none".into());
                p.max_age = Some("99".into());
            },
            "login_required",
        ),
        (
            |p| p.id_token_hint = Some("x.y.z".into()),
            "invalid_request",
        ),
    ] {
        let params = with(change);
        let said = format!(
            "{:?} {:?} {:?}",
            params.prompt, params.max_age, params.acr_values
        );
        assert_eq!(open(&h, params, &visitor).await, expected, "{said}");
    }
    // Nobody is there at all.
    let nobody = Cookies::default().at(OFFICE);
    let quietly = with(|p| p.prompt = Some("none".into()));
    assert_eq!(open(&h, quietly, &nobody).await, "login_required");
}

/// Whoever has used a passkey gets in where an application asks for one.
#[tokio::test]
async fn a_passkey_counts_for_applications_that_want_one() {
    let mut h = site().await;
    h.p.config.passkeys = iams_oidc::PasskeyPolicy::Offer;
    h.apply_settings();
    let key = iams_webauthn::testing::Authenticator::new(ISSUER);
    let mut user = alice(&h).await;
    user.mfa.passkeys = vec![iams_core::model::Passkey {
        credential_id: b64::encode(&key.credential_id),
        public_key: b64::encode(key.cose_key()),
        name: "phone".into(),
        sign_count: 0,
        synced: false,
        transports: Vec::new(),
        created_at: START,
        last_used_at: None,
        counts_from: 0,
    }];
    h.put_user(user).await;
    let (verifier, challenge) = pkce();
    let (pending, cookie) = start(&h, "web", WEB_REDIRECT, "openid", &challenge).await;
    let flow = h.flow(&pending).await;
    let got = key.get(&flow.webauthn_challenge);
    let form = iams_oidc::passkey::PasskeyForm {
        pending,
        credential_id: b64::encode(&key.credential_id),
        client_data: b64::encode(&got.client_data),
        authenticator_data: b64::encode(&got.authenticator_data),
        signature: b64::encode(&got.signature),
        user_handle: b64::encode(h.user.id.as_bytes()),
    };
    let mut cookies = Cookies::default();
    let done = h.p.submit_passkey(form, Some(&cookie), cookies.at(OFFICE));
    let LoginOutcome::Redirect(url, session) = done.await.unwrap() else {
        panic!("not signed in");
    };
    cookies.keep(session);
    let code = query_param(&url, "code").unwrap();
    let request = code_request(&code, &verifier, WEB_REDIRECT);
    let tokens = h.p.token(request, web_creds(&h), None).await.unwrap();
    assert_eq!(id_claims(&tokens)["acr"], "phr");
    let asked = AuthorizeParams {
        acr_values: Some("phr".into()),
        ..wiki()
    };
    assert_eq!(open(&h, asked, &cookies.at(OFFICE)).await, "in");
}

#[tokio::test]
async fn nobody_is_sent_to_an_address_that_could_be_anything() {
    let h = site().await;
    let with = |uri: &str| some_app(&h, |c| c.post_logout_redirect_uris = vec![uri.into()]);
    assert!(with(OUT).is_ok());
    for bad in [
        "javascript:alert(1)",
        "http://app.acme.example/",
        "https://a.example/#x",
    ] {
        let refused = with(bad).unwrap_err();
        assert!(
            matches!(refused, Refusal::Forbidden(_)),
            "{bad}: {refused:?}"
        );
    }
}

/// An application that knows who it wants doesn't get somebody else.
#[tokio::test]
async fn a_hint_names_who_is_expected() {
    let h = site().await;
    let first = sign_in(&h, &Cookies::default()).await;
    let visitor = first.cookies.at(OFFICE);
    let hint = first.tokens.id_token.clone().unwrap();
    let with = |hint: &str| AuthorizeParams {
        id_token_hint: Some(hint.into()),
        ..wiki()
    };
    // However old it is.
    h.clock.advance(HOUR - 1);
    assert_eq!(open(&h, with(&hint), &visitor).await, "in");
    let access = &first.tokens.access_token;
    assert_eq!(open(&h, with(access), &visitor).await, "invalid_request");

    let mut bob = User::new(h.user.tenant_id, "bob".into(), START);
    bob.password_hash = h
        .user
        .password_hash
        .clone()
        .map(|_| h.p.hasher.hash(PASSWORD).unwrap());
    let bob = h.signed(bob);
    h.p.store.create_user(bob.clone()).await.unwrap();
    let (verifier, challenge) = pkce();
    let (pending, cookie) = start(&h, "web", WEB_REDIRECT, "openid", &challenge).await;
    let form = iams_oidc::login::PasswordForm {
        pending,
        username: "bob".into(),
        password: PASSWORD.into(),
        sealed: String::new(),
    };
    let done = h.p.submit_password(form, Some(&cookie), None).await;
    let code = code_from(done.unwrap());
    let request = code_request(&code, &verifier, WEB_REDIRECT);
    let tokens = h.p.token(request, web_creds(&h), None).await.unwrap();
    let theirs = tokens.id_token.unwrap();
    let visitor = first.cookies.at(OFFICE);
    assert_eq!(open(&h, with(&theirs), &visitor).await, "sign in");
}

#[tokio::test]
async fn some_things_always_take_a_sign_in() {
    let h = site().await;
    let cookies = sign_in(&h, &Cookies::default()).await.cookies;
    let visitor = cookies.at(OFFICE);
    add_app(&h, "payroll", |c| c.own_sign_in = true).await;
    add_app(&h, "console", |c| {
        c.allowed_scopes.insert("iams:account".into());
        c.allowed_scopes.insert("iams:admin".into());
    })
    .await;
    let elsewhere = Tenant {
        id: TenantId::generate(),
        slug: "other".into(),
        name: "Other".into(),
        created_at: START,
    };
    h.p.store.create_tenant(elsewhere.clone()).await.unwrap();
    add_app(&h, "theirs", |c| c.tenant_id = elsewhere.id).await;

    let ask_for = |app: &str, scope: &str| params(app, WIKI, scope, &pkce().1);
    for (app, scope, expected) in [
        ("payroll", "openid", "sign in"),
        ("theirs", "openid", "sign in"),
        ("console", "openid iams:account", "sign in"),
        ("console", "openid iams:admin:users", "sign in"),
        // It is what it asks for that counts.
        ("console", "openid", "in"),
        ("wiki", "openid offline_access", "in"),
    ] {
        let found = open(&h, ask_for(app, scope), &visitor).await;
        assert_eq!(found, expected, "{app} {scope}");
    }

    // An account for emergencies gets no session, and one from before is over.
    let mut account = alice(&h).await;
    account.for_emergencies = true;
    h.put_user(account).await;
    assert_eq!(open(&h, wiki(), &visitor).await, "sign in");
    let (_, challenge) = pkce();
    let (pending, cookie) = start(&h, "web", WEB_REDIRECT, "openid", &challenge).await;
    let done = password(&h, &pending, &cookie, PASSWORD).await;
    assert!(matches!(done, LoginOutcome::Redirect(_, None)));
    assert!(alarms(&h).is_empty(), "{:?}", alarms(&h));
}

#[tokio::test]
async fn a_session_ends_by_itself() {
    let mut h = site().await;
    let mut cookies = sign_in(&h, &Cookies::default()).await.cookies;
    let first = cookies.clone();
    // An hour without opening anything.
    h.clock.advance(HOUR - 1);
    let AuthorizeOutcome::GoOn(_, next) =
        h.p.authorize_from(wiki(), &cookies.at(OFFICE))
            .await
            .unwrap()
    else {
        panic!("too early");
    };
    cookies.keep(next);
    h.clock.advance(1);
    assert_eq!(open(&h, wiki(), &first.at(OFFICE)).await, "sign in");
    // It doesn't go on for ever either.
    for _ in 0..7 {
        h.clock.advance(HOUR - 2);
        let done = h.p.authorize_from(wiki(), &cookies.at(OFFICE)).await;
        let AuthorizeOutcome::GoOn(_, next) = done.unwrap() else {
            panic!("too early: {}", h.p.now() - START);
        };
        cookies.keep(next);
    }
    h.clock.advance(START + 8 * HOUR - 1 - h.p.now());
    assert_eq!(open(&h, wiki(), &cookies.at(OFFICE)).await, "in");
    h.clock.advance(1);
    assert_eq!(open(&h, wiki(), &cookies.at(OFFICE)).await, "sign in");

    // Less from now on counts for those from before, too.
    let cookies = sign_in(&h, &Cookies::default()).await.cookies;
    h.clock.advance(601);
    assert_eq!(open(&h, wiki(), &cookies.at(OFFICE)).await, "in");
    h.p.config.session_max = 600;
    h.apply_settings();
    assert_eq!(open(&h, wiki(), &cookies.at(OFFICE)).await, "sign in");
}

/// A password that was typed has to be compared with newly leaked ones now and then.
#[tokio::test]
async fn a_session_does_not_get_around_the_password_check() {
    let mut h = site().await;
    h.p.config.session_max = 20 * 24 * HOUR;
    h.p.config.session_idle = 20 * 24 * HOUR;
    let rules = iams_oidc::authority::Rules::new(&h.p.config, true, None);
    h.authority.set_rules(rules);
    let cookies = sign_in(&h, &Cookies::default()).await.cookies;
    h.clock.advance(h.p.config.password_recheck - 1);
    assert_eq!(open(&h, wiki(), &cookies.at(OFFICE)).await, "in");
    h.clock.advance(1);
    assert_eq!(open(&h, wiki(), &cookies.at(OFFICE)).await, "sign in");
}

#[tokio::test]
async fn whatever_signs_somebody_out_ends_their_session() {
    let h = site().await;
    type Change = fn(&mut User, u64);
    let changes: [(&str, Change); 3] = [
        ("signed out", |u, now| u.revoke_access_tokens(now)),
        ("disabled", |u, _| {
            u.status = iams_core::model::UserStatus::Disabled;
        }),
        ("switched off", |u, _| {
            u.status = iams_core::model::UserStatus::Unused;
        }),
    ];
    for (what, change) in changes {
        let cookies = sign_in(&h, &Cookies::default()).await.cookies;
        assert_eq!(open(&h, wiki(), &cookies.at(OFFICE)).await, "in");
        h.clock.advance(10);
        let before = alice(&h).await;
        let mut after = before.clone();
        change(&mut after, h.p.now());
        h.put_user(after).await;
        assert_eq!(
            open(&h, wiki(), &cookies.at(OFFICE)).await,
            "sign in",
            "{what}"
        );
        let mut back = alice(&h).await;
        back.status = before.status;
        h.put_user(back).await;
    }
}

// ---- stolen cookies --------------------------------------------------------

#[tokio::test]
async fn a_stolen_cookie_is_worth_nothing_in_another_network() {
    let mut h = site().await;
    let cookies = sign_in(&h, &Cookies::default()).await.cookies;
    assert_eq!(open(&h, wiki(), &cookies.at("203.0.113.200")).await, "in");
    assert_eq!(open(&h, wiki(), &cookies.at(CAFE)).await, "sign in");
    let refused = events(&h, "session.refused");
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0].details["reason"], "another network");
    assert_eq!(refused[0].source_ip.as_deref(), Some(CAFE));
    assert_eq!(refused[0].details["client_id"], "wiki");
    // Unless somebody doesn't want that.
    h.p.config.session_same_network = false;
    h.apply_settings();
    assert_eq!(open(&h, wiki(), &cookies.at(CAFE)).await, "in");
    for made_up in ["", "x", "v1.AAAA"] {
        let made_up = Cookies {
            session: Some(made_up.into()),
            ..Cookies::default()
        };
        assert_eq!(open(&h, wiki(), &made_up.at(OFFICE)).await, "sign in");
    }
}

/// Alice's browser has made a key for her session.
async fn bound(h: &H) -> (Cookies, Browser) {
    let first = sign_in(h, &Cookies::default()).await;
    let browser = Browser::default();
    let proof = browser.register(&first.challenge.unwrap());
    let mut cookies = first.cookies;
    let done = h.p.bind_session(&cookies.at(OFFICE), proof).unwrap();
    let done = done.unwrap();
    cookies.session = Some(done.cookie);
    cookies.here = Some(done.here);
    cookies.name = done.name;
    (cookies, browser)
}

async fn challenged(h: &H, cookies: &Cookies) -> String {
    let answer = h.p.show_here(cookies.name.clone(), None).await.unwrap();
    match answer {
        Some(Presence::Challenge(challenge)) => challenge,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn with_a_key_it_works_everywhere_but_only_in_that_browser() {
    let h = site().await;
    let (mut cookies, browser) = bound(&h).await;
    assert_eq!(open(&h, wiki(), &cookies.at(CAFE)).await, "in");
    let continued = events(&h, "auth.continued");
    assert_eq!(continued[0].details["bound"], "true");

    // The thief has the one cookie, or both, but only for a while.
    let half = Cookies {
        here: None,
        ..cookies.clone()
    };
    assert_eq!(open(&h, wiki(), &half.at(OFFICE)).await, "sign in");
    h.clock.advance(10 * 60);
    assert_eq!(open(&h, wiki(), &cookies.at(OFFICE)).await, "sign in");
    let refused = events(&h, "session.refused");
    assert_eq!(refused.len(), 2);
    for r in refused {
        assert_eq!(r.details["reason"], "no proof that it is the same computer");
    }

    let is_shown = async |cookies: &Cookies, proof: String| {
        let name = cookies.name.clone();
        match h.p.show_here(name, Some(proof)).await.unwrap() {
            Some(Presence::Shown(here)) => Some(here),
            Some(Presence::Challenge(_)) => None,
            None => panic!("it is over"),
        }
    };
    let challenge = challenged(&h, &cookies).await;
    let thief = Browser::default();
    assert_eq!(is_shown(&cookies, thief.answer(&challenge)).await, None);
    assert_eq!(is_shown(&cookies, thief.register(&challenge)).await, None);
    assert_eq!(is_shown(&cookies, browser.answer("made up")).await, None);
    let answer = browser.answer(&challenge);
    let here = is_shown(&cookies, answer.clone()).await;
    assert!(here.is_some());
    // Whoever has seen it go by can't send it again.
    assert_eq!(is_shown(&cookies, answer).await, None);
    cookies.here = here;
    assert_eq!(open(&h, wiki(), &cookies.at(CAFE)).await, "in");

    // Browsers answer at once.
    let challenge = challenged(&h, &cookies).await;
    h.clock.advance(5 * 60);
    assert_eq!(is_shown(&cookies, browser.answer(&challenge)).await, None);
    // What another session was shown for says nothing about this one.
    let (other, another_browser) = bound(&h).await;
    let mixed = Cookies {
        here: other.here.clone(),
        ..cookies.clone()
    };
    h.clock.advance(6 * 60);
    assert_eq!(open(&h, wiki(), &mixed.at(OFFICE)).await, "sign in");
    let challenge = challenged(&h, &other).await;
    assert_eq!(is_shown(&cookies, browser.answer(&challenge)).await, None);
    let answer = another_browser.answer(&challenge);
    assert!(is_shown(&other, answer).await.is_some());
    assert!(alarms(&h).is_empty());
}

#[tokio::test]
async fn nobody_else_puts_their_key_on_a_session() {
    let h = site().await;
    let first = sign_in(&h, &Cookies::default()).await;
    let challenge = first.challenge.unwrap();
    let thief = Browser::default();
    let bind = |cookies: &Cookies, ip: &str, proof: String| {
        h.p.bind_session(&cookies.at(ip), proof).unwrap().is_some()
    };
    let cookies = &first.cookies;
    // From somewhere else, for another challenge, or with nothing to show.
    assert!(!bind(cookies, CAFE, thief.register(&challenge)));
    assert!(!bind(cookies, OFFICE, thief.register("x")));
    assert!(!bind(cookies, OFFICE, thief.answer(&challenge)));
    assert!(!bind(cookies, OFFICE, "x".into()));
    let elsewhere = "https://other.example/session/bind";
    let other = thief.register_as_before(&challenge, elsewhere);
    assert!(!bind(cookies, OFFICE, other));
    let second = sign_in(&h, &Cookies::default()).await;
    let theirs = second.challenge.clone().unwrap();
    assert!(!bind(cookies, OFFICE, thief.register(&theirs)));
    assert!(!bind(&Cookies::default(), OFFICE, thief.register(&theirs)));

    let browser = Browser::default();
    let here = format!("{ISSUER}/session/bind");
    let proof = browser.register_as_before(&challenge, &here);
    assert!(bind(cookies, OFFICE, proof));
    assert!(!bind(cookies, OFFICE, browser.register(&challenge)), "once");
    // Once there is a key, there is no other, not even with a challenge that is meant
    // for this very session: its owner has signed in once more, in the same browser.
    let (bound, browser) = bound(&h).await;
    let again = sign_in(&h, &bound).await;
    let challenge = again.challenge.unwrap();
    assert!(!bind(&bound, OFFICE, thief.register(&challenge)));
    assert!(bind(&again.cookies, OFFICE, browser.register(&challenge)));
    h.clock.advance(5 * 60);
    assert!(!bind(&second.cookies, OFFICE, thief.register(&theirs)));
    assert!(alarms(&h).is_empty());
}

// ---- pages -----------------------------------------------------------------

/// Browsers stop asking for a key that is good for nothing any more.
#[tokio::test]
async fn a_key_ends_with_its_session() {
    let h = site().await;
    let shows = async |cookies: &Cookies| {
        let answer = h.p.show_here(cookies.name.clone(), None).await;
        answer.unwrap().is_some()
    };
    let (first, _) = bound(&h).await;
    let (second, _) = bound(&h).await;
    assert!(shows(&first).await);
    let nothing = LogoutParams::default();
    let mut old = alice(&h).await;
    h.p.logout(&nothing, &first.at(OFFICE), true).await.unwrap();
    assert!(!shows(&first).await && shows(&second).await);
    // Nor does it come back with the version of the account from before.
    let now = alice(&h).await;
    old.version = now.version;
    h.p.store.update_user(old).await.unwrap();
    assert!(!shows(&first).await);
    let version = alice(&h).await.version;
    let now = User { version, ..now };
    h.p.store.update_user(now).await.unwrap();
    assert!(!shows(&first).await && shows(&second).await);
    h.clock.advance(1);
    let mut out = alice(&h).await;
    out.revoke_access_tokens(h.p.now());
    h.put_user(out).await;
    assert!(!shows(&second).await);
    let (third, _) = bound(&h).await;
    let mut disabled = alice(&h).await;
    disabled.status = iams_core::model::UserStatus::Disabled;
    h.put_user(disabled).await;
    assert!(!shows(&third).await);
    let mut back = alice(&h).await;
    back.status = iams_core::model::UserStatus::Active;
    h.put_user(back).await;
    let (last, _) = bound(&h).await;
    h.clock.advance(8 * HOUR - 1);
    assert!(
        shows(&last).await,
        "however long nobody has opened anything"
    );
    h.clock.advance(1);
    assert!(!shows(&last).await);
    // Nor is anything else that is sealed a name.
    let cookies = sign_in(&h, &Cookies::default()).await.cookies;
    for name in ["", "x", cookies.session.as_deref().unwrap()] {
        let answer = h.p.show_here(name.into(), None).await.unwrap();
        assert_eq!(answer, None);
    }

    // Too late for a key: it has been idle, or somebody has signed out.
    let first = sign_in(&h, &Cookies::default()).await;
    let challenge = first.challenge.unwrap();
    let mut rules = h.p.config.clone();
    rules.session_idle = 60;
    h.authority.set_rules(Rules::new(&rules, false, None));
    h.clock.advance(60);
    let proof = Browser::default().register(&challenge);
    let late = h.p.bind_session(&first.cookies.at(OFFICE), proof);
    assert_eq!(late.unwrap(), None);
}

/// An account is disabled, and nothing else happens to it. That ends its session and its
/// tokens, also if this is a restart later and the store has the account from before.
#[tokio::test]
async fn disabling_an_account_is_enough() {
    let mut h = site().await;
    let (cookies, _) = bound(&h).await;
    let tokens = sign_in_web(&h, "openid offline_access").await;
    let bearer = format!("Bearer {}", tokens.access_token);
    let good_for = async |h: &H| {
        let session = h.p.show_here(cookies.name.clone(), None).await.unwrap();
        let caller =
            h.p.authenticate_bearer(Some(bearer.as_str()), "openid")
                .await;
        let mut seen = vec![session.is_some(), caller.unwrap().is_ok()];
        for token in [&tokens.access_token, tokens.refresh_token.as_ref().unwrap()] {
            let request = IntrospectRequest {
                token: Some(token.as_str().into()),
                ..IntrospectRequest::default()
            };
            let answer = h.p.introspect(request, web_creds(h), None).await.unwrap();
            seen.push(answer["active"] == true);
        }
        seen
    };
    let old = alice(&h).await;
    assert_eq!(good_for(&h).await, [true; 4]);
    let mut disabled = old.clone();
    disabled.status = iams_core::model::UserStatus::Disabled;
    let disabled = h.signed(disabled);
    // The test has done that before the server listens. Later it would be on record.
    let event = Event::new("admin", "record.signed", Outcome::Success)
        .target(disabled.id)
        .detail("kind", "account")
        .detail("changes", "disabled")
        .detail("serial", disabled.card.serial);
    h.p.audit.record(h.p.now(), event).unwrap();
    h.p.store.update_user(disabled).await.unwrap();
    assert_eq!(good_for(&h).await, [false; 4]);
    let version = alice(&h).await.version;
    let old = User { version, ..old };
    h.p.store.update_user(old).await.unwrap();
    assert_eq!(good_for(&h).await, [true; 4], "nobody has told this one");
    h.p.authority = Arc::new(h.restarted());
    assert_eq!(good_for(&h).await, [false; 4]);
}

/// A thief who was first with a key of their own can't use it for what comes later.
#[tokio::test]
async fn a_key_is_good_for_one_sign_in() {
    let h = site().await;
    let first = sign_in(&h, &Cookies::default()).await;
    let thief = Browser::default();
    let proof = thief.register(&first.challenge.unwrap());
    let stolen = h.p.bind_session(&first.cookies.at(OFFICE), proof);
    let stolen = stolen.unwrap().unwrap();
    // Alice signs in again, and her browser makes another key for the same session.
    let again = sign_in(&h, &first.cookies).await;
    let proof = Browser::default().register(&again.challenge.unwrap());
    let hers = h.p.bind_session(&again.cookies.at(OFFICE), proof);
    let hers = hers.unwrap().unwrap();
    let with = |here: &str| Cookies {
        session: Some(hers.cookie.clone()),
        here: Some(here.into()),
        ..Cookies::default()
    };
    assert_eq!(open(&h, wiki(), &with(&hers.here).at(CAFE)).await, "in");
    let found = open(&h, wiki(), &with(&stolen.here).at(CAFE)).await;
    assert_eq!(found, "sign in");
}

/// Any program on somebody's computer can open their browser and wait for the code,
/// and any page can send them there. So they have to say yes.
#[tokio::test]
async fn a_program_on_the_computer_never_gets_a_code_by_itself() {
    let h = site().await;
    let cookies = sign_in(&h, &Cookies::default()).await.cookies;
    let visitor = cookies.at(OFFICE);
    let spa = || params("spa", SPA_REDIRECT, "openid", &pkce().1);
    let quietly = AuthorizeParams {
        prompt: Some("none".into()),
        ..spa()
    };
    assert_eq!(open(&h, quietly, &visitor).await, "interaction_required");
    let begin = async || match h.p.authorize_from(spa(), &visitor).await.unwrap() {
        AuthorizeOutcome::Login {
            page,
            flow_secret,
            known_as,
            ..
        } => {
            assert_eq!(known_as.as_deref(), Some("alice"));
            (page, flow_secret)
        }
        other => panic!("{other:?}"),
    };
    let press = async |pending: &str, cookie: &str, visitor: &Visitor| {
        let form = GoOnForm {
            pending: pending.into(),
        };
        h.p.submit_go_on(form, Some(cookie), visitor).await.unwrap()
    };
    let (pending, cookie) = begin().await;
    let other = press(&pending, "another browser", &visitor).await;
    assert!(matches!(other, LoginOutcome::Failed(_)));
    let done = press(&pending, &cookie, &visitor).await;
    assert!(matches!(&done, LoginOutcome::Redirect(_, Some(_))));
    code_from(done);
    let again = press(&pending, &cookie, &visitor).await;
    assert!(matches!(again, LoginOutcome::Failed(_)), "{again:?}");

    // Without a session, it is an ordinary page to sign in.
    let (pending, cookie) = begin().await;
    for visitor in [cookies.at(CAFE), Cookies::default().at(OFFICE)] {
        let done = press(&pending, &cookie, &visitor).await;
        let LoginOutcome::PasswordForm { error, .. } = done else {
            panic!("{done:?}");
        };
        assert_eq!(error, Some(MSG_SESSION_OVER));
    }
    code_from(password(&h, &pending, &cookie, PASSWORD).await);
    // Nor is there a way to it from a page further on.
    let (mut user, seed) = (alice(&h).await, iams_mfa::totp::generate_secret());
    user.mfa.totp = Some(iams_core::model::TotpEnrollment {
        sealed_secret: h.sealed_seed(user.id, &seed),
        last_used_step: None,
        enrolled_at: START,
        counts_from: 0,
    });
    h.put_user(user).await;
    let (pending, cookie) = begin().await;
    let next = password(&h, &pending, &cookie, PASSWORD).await;
    assert!(matches!(next, LoginOutcome::SecondFactorForm { .. }));
    let done = press(&pending, &cookie, &visitor).await;
    assert!(matches!(done, LoginOutcome::Failed(_)));
}

/// One that sends people here again and again would never stop.
#[tokio::test]
async fn an_application_that_goes_round_in_circles_gets_a_page() {
    let h = site().await;
    let mut cookies = sign_in(&h, &Cookies::default()).await.cookies;
    let round = async |cookies: &mut Cookies| {
        let done = h.p.authorize_from(wiki(), &cookies.at(OFFICE)).await;
        match done.unwrap() {
            AuthorizeOutcome::GoOn(_, next) => {
                cookies.keep(next);
                true
            }
            _ => false,
        }
    };
    for n in 0..30 {
        assert!(round(&mut cookies).await, "{n}");
    }
    assert!(!round(&mut cookies).await);
    h.clock.advance(HOUR - 1);
    assert!(!round(&mut cookies).await);
    h.clock.advance(1);
    // It was idle for too long by then.
    assert!(!round(&mut cookies).await);
    let mut cookies = sign_in(&h, &cookies).await.cookies;
    // Somebody who really has much to do.
    for n in 0..60 {
        assert!(round(&mut cookies).await, "{n}");
        h.clock.advance(HOUR / 25);
    }
    // And then goes round in circles after all, hours after the first time.
    let mut more = 0;
    while more < 40 && round(&mut cookies).await {
        more += 1;
    }
    assert!((1..30).contains(&more), "{more}");
    assert!(alarms(&h).is_empty());
}

// ---- signing out -----------------------------------------------------------

#[derive(Debug, Default)]
struct Told(Mutex<Vec<Ended>>);

impl SignOuts for Told {
    fn signed_out(&self, _: &User, what: Ended) {
        self.0.lock().push(what);
    }
}

fn telling(mut h: H) -> (H, Arc<Told>) {
    let told = Arc::new(Told::default());
    let key = h.authority.records_key().clone();
    let store = GuardedStore::new(h.raw.clone(), key, h.p.audit.clone(), h.clock.clone());
    h.p.store = Arc::new(store.telling(Some(told.clone())));
    (h, told)
}

#[tokio::test]
async fn signing_out_ends_the_session_and_tells_applications_which() {
    let (h, told) = telling(site().await);
    let first = sign_in(&h, &Cookies::default()).await;
    let elsewhere = sign_in(&h, &Cookies::default()).await;
    let visitor = first.cookies.at(OFFICE);
    let sid = id_claims(&first.tokens)["sid"]
        .as_str()
        .unwrap()
        .to_string();
    let asks = LogoutOutcome::Ask {
        username: "alice".into(),
    };
    // Any page can send people here.
    let nothing = LogoutParams::default();
    assert_eq!(h.p.logout(&nothing, &visitor, false).await.unwrap(), asks);
    let from_elsewhere = LogoutParams {
        id_token_hint: elsewhere.tokens.id_token.clone(),
        ..LogoutParams::default()
    };
    let done = h.p.logout(&from_elsewhere, &visitor, false).await.unwrap();
    assert_eq!(done, asks);
    assert_eq!(open(&h, wiki(), &visitor).await, "in");
    assert!(told.0.lock().is_empty());

    h.clock.advance(5);
    // The application that they are in doesn't ask twice.
    let from_there = LogoutParams {
        id_token_hint: first.tokens.id_token.clone(),
        ..LogoutParams::default()
    };
    let done = h.p.logout(&from_there, &visitor, false).await.unwrap();
    assert_eq!(done, LogoutOutcome::Done(None));
    assert_eq!(open(&h, wiki(), &visitor).await, "sign in");
    let there = elsewhere.cookies.at(OFFICE);
    assert_eq!(open(&h, wiki(), &there).await, "in", "only this browser");
    assert_eq!(*told.0.lock(), [Ended::Session(sid.clone())]);
    let account = alice(&h).await;
    assert!(account.has_ended(&sid) && account.tokens_valid_after == 0);

    // Once more, and with nobody there.
    for visitor in [&visitor, &Cookies::default().at(OFFICE)] {
        let done = h.p.logout(&nothing, visitor, false).await.unwrap();
        assert_eq!(done, LogoutOutcome::Done(None));
    }
    assert_eq!(told.0.lock().len(), 1);
    // Whoever has said yes.
    let done = h.p.logout(&nothing, &there, true).await.unwrap();
    assert_eq!(done, LogoutOutcome::Done(None));
    assert_eq!(open(&h, wiki(), &there).await, "sign in");
    assert_eq!(told.0.lock().len(), 2);
    assert!(alarms(&h).is_empty(), "{:?}", alarms(&h));
}

/// Applications know the session by its number. Whoever signs in again, because one
/// of them asked for it, is still in the same.
#[tokio::test]
async fn signing_in_again_goes_on_with_the_same_session() {
    let h = site().await;
    let first = sign_in(&h, &Cookies::default()).await;
    h.clock.advance(HOUR / 2);
    let again = sign_in(&h, &first.cookies).await;
    let sid = |s: &SignedIn| id_claims(&s.tokens)["sid"].clone();
    assert_eq!(sid(&first), sid(&again));
    assert_eq!(id_claims(&again.tokens)["auth_time"], START + HOUR / 2);
    let (nothing, visitor) = (LogoutParams::default(), again.cookies.at(OFFICE));
    h.p.logout(&nothing, &visitor, true).await.unwrap();
    for cookies in [&first.cookies, &again.cookies] {
        assert_eq!(open(&h, wiki(), &cookies.at(OFFICE)).await, "sign in");
    }
    // After signing out, it is another one.
    let later = sign_in(&h, &again.cookies).await;
    assert_ne!(sid(&later), sid(&first));
    assert_eq!(open(&h, wiki(), &later.cookies.at(OFFICE)).await, "in");
}

/// One computer, several people.
#[tokio::test]
async fn whoever_signs_in_after_somebody_else_has_a_session_of_their_own() {
    let h = site().await;
    let first = sign_in(&h, &Cookies::default()).await;
    let sid = |s: &SignedIn| id_claims(&s.tokens)["sid"].clone();
    let mut bob = User::new(h.user.tenant_id, "bob".into(), START);
    bob.password_hash = Some(h.p.hasher.hash(PASSWORD).unwrap());
    h.p.store.create_user(h.signed(bob)).await.unwrap();
    let second = sign_in_as(&h, "bob", &first.cookies).await;
    assert_ne!(sid(&first), sid(&second));
    // It is over for all who were signed in everywhere, by whatever name.
    h.clock.advance(5);
    let mut out = alice(&h).await;
    out.revoke_access_tokens(h.p.now());
    h.put_user(out).await;
    h.clock.advance(5);
    let third = sign_in(&h, &first.cookies).await;
    assert_ne!(sid(&first), sid(&third));
}

#[tokio::test]
async fn after_signing_out_people_go_where_the_application_said_beforehand() {
    let h = site().await;
    add_app(&h, "shop", |c| {
        c.post_logout_redirect_uris = vec![OUT.into()]
    })
    .await;
    let first = sign_in(&h, &Cookies::default()).await;
    let nobody = Cookies::default().at(OFFICE);
    let go = async |change: fn(&mut LogoutParams)| {
        let mut params = LogoutParams {
            client_id: Some("shop".into()),
            post_logout_redirect_uri: Some(OUT.into()),
            state: Some("a&b".into()),
            id_token_hint: None,
        };
        change(&mut params);
        match h.p.logout(&params, &nobody, false).await.unwrap() {
            LogoutOutcome::Done(to) => to,
            other => panic!("{other:?}"),
        }
    };
    let there = format!("{OUT}?state=a%26b");
    assert_eq!(go(|_| {}).await.as_deref(), Some(there.as_str()));
    assert_eq!(go(|p| p.state = None).await.as_deref(), Some(OUT));
    let long = go(|p| p.state = Some("x".repeat(1025))).await;
    assert_eq!(long.as_deref(), Some(OUT));
    for change in [
        (|p| p.client_id = Some("web".into())) as fn(&mut LogoutParams),
        |p| p.client_id = Some("nobody".into()),
        |p| p.client_id = None,
        |p| p.post_logout_redirect_uri = Some("https://evil.example/".into()),
        |p| p.post_logout_redirect_uri = Some(format!("{OUT}/")),
        |p| p.post_logout_redirect_uri = Some(WEB_REDIRECT.into()),
        |p| p.post_logout_redirect_uri = None,
    ] {
        assert_eq!(go(change).await, None);
    }
    // The hint was for another application than the one that is named.
    let params = LogoutParams {
        client_id: Some("shop".into()),
        post_logout_redirect_uri: Some(OUT.into()),
        state: None,
        id_token_hint: first.tokens.id_token.clone(),
    };
    let done = h.p.logout(&params, &nobody, false).await.unwrap();
    assert_eq!(done, LogoutOutcome::Done(None));
}

// ---- a server that somebody has taken over ---------------------------------

/// An application that anybody can add for a test, without saving it.
fn some_app(h: &H, change: impl FnOnce(&mut OAuthClient)) -> Result<OAuthClient, Refusal> {
    let mut app = OAuthClient {
        client_id: "web2".into(),
        tenant_id: h.user.tenant_id,
        name: "Web".into(),
        kind: ClientKind::Public,
        redirect_uris: vec![WIKI.into()],
        allowed_scopes: ["openid".to_string()].into(),
        backchannel_logout_uri: None,
        networks: Vec::new(),
        post_logout_redirect_uris: Vec::new(),
        own_sign_in: false,
        created_at: START,
        card: Default::default(),
    };
    change(&mut app);
    ask(&h.setup).change_client(None, app, Proof::Setup)
}

fn request_for(h: &H, client: &OAuthClient, scope: &str) -> String {
    let requested = ask(&h.authority).request(
        client.clone(),
        client.redirect_uris[0].clone(),
        vec![scope.into()],
        None,
        pkce().1,
        "flow".into(),
        Wish::default(),
    );
    requested.unwrap().request
}

fn go_on(h: &H, user: &User, visitor: &Visitor) -> Result<Finished, Refusal> {
    let web = some_app(h, |_| {}).unwrap();
    go_on_to(h, request_for(h, &web, "openid"), user, visitor)
}

fn go_on_to(h: &H, request: String, user: &User, visitor: &Visitor) -> Result<Finished, Refusal> {
    ask(&h.authority).go_on(
        request,
        visitor.session.clone().unwrap(),
        visitor.here.clone(),
        Box::new(user.clone()),
        hash::fingerprint(&random::token()),
        visitor.ip.clone(),
        false,
    )
}

#[tokio::test]
async fn a_server_in_other_hands_gets_no_further_than_a_thief() {
    let h = site().await;
    let first = sign_in(&h, &Cookies::default()).await;
    let visitor = first.cookies.at(OFFICE);
    let mut bob = User::new(h.user.tenant_id, "bob".into(), START);
    bob.password_hash = Some(h.p.hasher.hash(PASSWORD).unwrap());
    let bob = h.signed(bob);
    assert!(go_on(&h, &h.user, &visitor).is_ok());
    // With a request from another day.
    let app = some_app(&h, |_| {}).unwrap();
    let request = request_for(&h, &app, "openid");
    assert!(go_on_to(&h, request.clone(), &h.user, &visitor).is_ok());
    h.clock.advance(HOUR / 2);
    let late = go_on_to(&h, request, &h.user, &visitor);
    assert!(matches!(late, Err(Refusal::Expired)), "{late:?}");
    // For somebody else.
    let refused = go_on(&h, &bob, &visitor).unwrap_err();
    assert_eq!(refused, Refusal::Forbidden("go on as somebody else".into()));
    let mut made_up = h.user.clone();
    made_up.for_emergencies = true;
    assert!(matches!(
        go_on(&h, &made_up, &visitor),
        Err(Refusal::Forbidden(_))
    ));
    // Whatever else is sealed is no session, and a session is nothing else.
    let web = h.p.store.client("web").await.unwrap().unwrap();
    let sealed = request_for(&h, &web, "openid");
    let with = |session: &str, here: Option<&str>| {
        Cookies {
            session: Some(session.into()),
            here: here.map(str::to_string),
            ..Cookies::default()
        }
        .at(OFFICE)
    };
    assert!(matches!(
        go_on(&h, &h.user, &with(&sealed, None)),
        Err(Refusal::Expired)
    ));
    let session = visitor.session.clone().unwrap();
    let as_request = ask(&h.authority).go_on(
        session.clone(),
        session.clone(),
        None,
        Box::new(h.user.clone()),
        "x".into(),
        visitor.ip.clone(),
        false,
    );
    assert!(matches!(as_request, Err(Refusal::Forbidden(_))));
    let (bound, _) = bound(&h).await;
    let session = bound.session.unwrap();
    for here in [&session, &first.challenge.unwrap()] {
        let done = go_on(&h, &h.user, &with(&session, Some(here)));
        assert!(matches!(done, Err(Refusal::Expired)));
    }
}

/// Whoever has taken over the server can use what comes by for applications one after
/// the other. Not very often, whatever they do with it, and it is on record. It is no
/// alarm: people can do the same with an old copy of their own cookie.
#[tokio::test]
async fn copies_of_a_session_are_counted() {
    let mut h = site().await;
    h.p.config.session_idle = 2 * HOUR;
    h.apply_settings();
    let visitor = sign_in(&h, &Cookies::default()).await.cookies.at(OFFICE);
    for n in 0..100 {
        assert!(go_on(&h, &h.user, &visitor).is_ok(), "{n}");
    }
    assert!(alarms(&h).is_empty());
    assert!(events(&h, "session.overused").is_empty());
    for _ in 0..50 {
        let refused = go_on(&h, &h.user, &visitor).unwrap_err();
        assert_eq!(refused, Refusal::Expired);
        let web = some_app(&h, |_| {}).unwrap();
        let request = request_for(&h, &web, "openid");
        let session = visitor.session.clone().unwrap();
        let ip = visitor.ip.clone();
        let user = Box::new(h.user.clone());
        let going = ask(&h.authority).can_go_on(request, session, None, user, ip, false);
        assert_eq!(going, Ok(Going::SignIn));
    }
    // Once is enough to say so.
    let told = events(&h, "session.overused");
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].target, Some(h.user.id.to_string()));
    assert_eq!(told[0].details["username"], "alice");
    assert_eq!(told[0].source_ip.as_deref(), Some(OFFICE));
    assert_eq!(alarms(&h), [""; 0]);
    assert_eq!(events(&h, "auth.continued").len(), 100);
    // Others have nothing to do with that.
    let other = sign_in(&h, &Cookies::default()).await.cookies.at(OFFICE);
    assert!(go_on(&h, &h.user, &other).is_ok());
    // It is over after an hour, and then begins anew.
    h.clock.advance(HOUR - 1);
    assert!(go_on(&h, &h.user, &visitor).is_err());
    h.clock.advance(1);
    for n in 0..100 {
        assert!(go_on(&h, &h.user, &visitor).is_ok(), "{n}");
    }
    assert!(go_on(&h, &h.user, &visitor).is_err());
    assert_eq!(events(&h, "session.overused").len(), 2);
}

/// The count is in the cookie. Whoever sends an old copy of their own again and again
/// gets past that, and has not taken anything over.
#[tokio::test]
async fn an_old_copy_of_ones_own_cookie_is_no_alarm() {
    let h = site().await;
    let visitor = sign_in(&h, &Cookies::default()).await.cookies.at(OFFICE);
    for n in 0..100 {
        assert_eq!(open(&h, wiki(), &visitor).await, "in", "{n}");
    }
    for _ in 0..30 {
        assert_eq!(open(&h, wiki(), &visitor).await, "sign in");
        let silent = AuthorizeParams {
            prompt: Some("none".into()),
            ..wiki()
        };
        assert_eq!(open(&h, silent, &visitor).await, "login_required");
    }
    assert_eq!(alarms(&h), [""; 0]);
    assert_eq!(events(&h, "session.overused").len(), 1);
    // They get in with a password, as somebody without a cookie does.
    sign_in(&h, &Cookies::default()).await;
}

/// From another network, it is a stolen one, and that is what the log says.
#[tokio::test]
async fn too_many_copies_do_not_hide_that_they_come_from_elsewhere() {
    let h = site().await;
    let cookies = sign_in(&h, &Cookies::default()).await.cookies;
    for _ in 0..101 {
        open(&h, wiki(), &cookies.at(OFFICE)).await;
    }
    let before = events(&h, "session.refused").len();
    assert_eq!(open(&h, wiki(), &cookies.at(CAFE)).await, "sign in");
    assert_eq!(events(&h, "session.refused").len(), before + 1);
}

#[tokio::test]
async fn whoever_has_a_session_can_end_that_one_and_nothing_else() {
    let h = site().await;
    let first = sign_in(&h, &Cookies::default()).await;
    let session = first.cookies.session.clone().unwrap();
    let sid = id_claims(&first.tokens)["sid"]
        .as_str()
        .unwrap()
        .to_string();
    let (now, ends) = (h.p.now(), START + 8 * HOUR);
    let change = |user: &User, session: &str, change: &dyn Fn(&mut User)| {
        let mut after = user.clone();
        change(&mut after);
        let proof = Proof::Session {
            session: session.into(),
        };
        let before = Some(Box::new(user.clone()));
        ask(&h.authority).change_user(before, Box::new(after), proof)
    };
    let alice = alice(&h).await;
    let mut bob = User::new(h.user.tenant_id, "bob".into(), START);
    bob.password_hash = Some(h.p.hasher.hash(PASSWORD).unwrap());
    let bob = h.signed(bob);
    let only = |u: &mut User| u.end_session(&sid, ends, now);
    for (user, session) in [(&bob, session.as_str()), (&alice, "v1.AAAA")] {
        let done = change(user, session, &only);
        assert!(matches!(done, Err(Refusal::Forbidden(_))), "{done:?}");
    }
    assert_eq!(alarms(&h), ["end the session of somebody else"]);
    // Whatever else the server says, this is what happens.
    let ended = change(&alice, &session, &only).unwrap();
    assert_eq!(ended.ended_sessions.len(), 1);
    assert!(ended.has_ended(&sid) && ended.tokens_valid_after == 0);
    type Change<'a> = &'a dyn Fn(&mut User);
    let others: [(&str, Change<'_>); 6] = [
        ("another one", &|u| u.end_session("another", ends, now)),
        ("one more", &|u| {
            u.end_session(&sid, ends, now);
            u.end_session("another", ends, now);
        }),
        ("for longer", &|u| u.end_session(&sid, ends + 1, now)),
        ("some day", &|u| u.end_session(&sid, ends, now + HOUR)),
        ("everywhere", &|u| u.revoke_access_tokens(now)),
        ("and a name", &|u| u.display_name = Some("x".into())),
    ];
    for (what, how) in others {
        let done = change(&alice, &session, how).unwrap();
        let facts = |u: &User| {
            let (ended, name) = (u.ended_sessions.clone(), u.display_name.clone());
            (ended, name, u.tokens_valid_after)
        };
        assert_eq!(facts(&done), facts(&ended), "{what}");
    }
    // Not even the one who has done so takes it back, however it is shown.
    let revived = change(&ended, &session, &|u| u.ended_sessions.clear());
    assert!(revived.unwrap().has_ended(&sid));
    let visitor = first.cookies.at(OFFICE);
    for shown in [&alice, &*ended] {
        assert!(matches!(go_on(&h, shown, &visitor), Err(Refusal::Expired)));
    }
}

#[tokio::test]
async fn what_has_ended_stays_that_way_after_a_restart_and_elsewhere() {
    let h = site().await;
    let first = sign_in(&h, &Cookies::default()).await;
    let there = sign_in(&h, &Cookies::default()).await;
    let old = alice(&h).await;
    h.clock.advance(5);
    let nothing = LogoutParams::default();
    let visitor = first.cookies.at(OFFICE);
    h.p.logout(&nothing, &visitor, true).await.unwrap();
    let new = alice(&h).await;
    let web = h.p.store.client("wiki").await.unwrap().unwrap();
    let going = |authority: &dyn Authority, user: &User, visitor: &Visitor| {
        let request = authority.request(
            web.clone(),
            WIKI.into(),
            vec!["openid".into()],
            None,
            pkce().1,
            "flow".into(),
            Wish::default(),
        );
        let session = visitor.session.clone().unwrap();
        let user = Box::new(user.clone());
        let ip = visitor.ip.clone();
        let done = authority.go_on(
            request.unwrap().request,
            session,
            None,
            user,
            "x".into(),
            ip,
            false,
        );
        match done {
            Ok(_) => "in",
            Err(Refusal::Expired) => "sign in",
            Err(Refusal::Outdated) => "outdated",
            Err(e) => panic!("{e}"),
        }
    };
    let restarted = h.restarted();
    let (other, _) = h.elsewhere();
    for authority in [ask(&restarted), ask(&other)] {
        assert_eq!(going(authority, &new, &visitor), "sign in");
        // Any instance knows the sessions of the others.
        assert_eq!(going(authority, &new, &there.cookies.at(OFFICE)), "in");
    }
    // Somebody has put back the account from before. The log doesn't say which
    // session it was, so none of them count.
    assert_eq!(going(ask(&restarted), &old, &visitor), "sign in");
    let there = there.cookies.at(OFFICE);
    assert_eq!(going(ask(&restarted), &old, &there), "sign in");
    // This one knows that the store has a newer one, and wants to see that.
    assert_eq!(going(ask(&h.authority), &old, &there), "outdated");
    assert_eq!(going(ask(&h.authority), &new, &there), "in");
}

/// Another instance hears of it before the store can tell it anything else.
#[tokio::test]
async fn other_instances_hear_that_a_session_has_ended() {
    let h = site().await;
    let visitor = sign_in(&h, &Cookies::default()).await.cookies.at(OFFICE);
    let old = alice(&h).await;
    h.clock.advance(5);
    let (other, log) = h.elsewhere();
    let ends = |authority: &dyn Authority| {
        let session = authority.session_of(visitor.session.clone().unwrap());
        let session = session.unwrap().unwrap();
        let mut after = old.clone();
        after.end_session(&session.id, session.ends, h.p.now());
        let proof = Proof::Session {
            session: visitor.session.clone().unwrap(),
        };
        let ended = authority.change_user(Some(Box::new(old.clone())), Box::new(after), proof);
        ended.unwrap();
    };
    ends(ask(&other));
    let told = ask(&other).tell_keepers(None, vec![]).unwrap();
    assert!(go_on(&h, &old, &visitor).is_ok(), "nobody has told it");
    let message = told.message.expect("something to tell").1;
    let heard = ask(&h.authority).hear_keepers(vec![message], None);
    assert_eq!(heard.unwrap().strange, 0);
    let late = go_on(&h, &old, &visitor);
    assert!(matches!(late, Err(Refusal::Expired)), "{late:?}");
    let changes = log.records().pop().unwrap().details["changes"].clone();
    assert_eq!(changes, "signed out in one browser");

    // Two at the same moment, from the same record. Nobody has saved either yet.
    h.clock.advance(2);
    let (one, two) = (Cookies::default(), Cookies::default());
    let (one, two) = (sign_in(&h, &one).await, sign_in(&h, &two).await);
    let before = alice(&h).await;
    let ends = |there: &SignedIn| {
        let sid = id_claims(&there.tokens)["sid"]
            .as_str()
            .unwrap()
            .to_string();
        let mut after = before.clone();
        after.end_session(&sid, h.p.now() + 8 * HOUR, h.p.now());
        let proof = Proof::Session {
            session: there.cookies.session.clone().unwrap(),
        };
        let before = Some(Box::new(before.clone()));
        let ended = ask(&h.authority).change_user(before, Box::new(after), proof);
        (sid, ended.unwrap())
    };
    let ((first, _), (second, both)) = (ends(&one), ends(&two));
    assert!(both.has_ended(&first) && both.has_ended(&second));
}

/// There is no end to signing in and out, but to what an account can remember.
#[tokio::test]
async fn very_many_sign_outs_end_everything_before_them() {
    let h = site().await;
    let first = sign_in(&h, &Cookies::default()).await;
    let nothing = LogoutParams::default();
    let mut ended = Vec::new();
    for n in 0..31 {
        h.clock.advance(1);
        let one = sign_in(&h, &Cookies::default()).await.cookies.at(OFFICE);
        h.clock.advance(1);
        if n == 30 {
            assert_eq!(open(&h, wiki(), &first.cookies.at(OFFICE)).await, "in");
        }
        h.p.logout(&nothing, &one, true).await.unwrap();
        ended.push(one);
    }
    let account = alice(&h).await;
    assert!(account.ended_sessions.len() <= 30, "{account:?}");
    assert_eq!(account.tokens_valid_after, h.p.now());
    for (n, visitor) in ended.iter().enumerate() {
        assert_eq!(open(&h, wiki(), visitor).await, "sign in", "{n}");
    }
    assert_eq!(open(&h, wiki(), &first.cookies.at(OFFICE)).await, "sign in");
    let next = sign_in(&h, &Cookies::default()).await.cookies.at(OFFICE);
    assert_eq!(open(&h, wiki(), &next).await, "in");
    assert!(alarms(&h).is_empty(), "{:?}", alarms(&h));
}
