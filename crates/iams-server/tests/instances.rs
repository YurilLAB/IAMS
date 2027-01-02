//! Two instances against one database: whatever one of them has seen, somebody
//! can't do at the other one.

#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::*;
use iams_core::model::{ClientKind, OAuthClient, User, UserStatus};
use iams_core::{Clock, UserId};
use iams_crypto::client_key::ClientKey;
use iams_crypto::dpop::testing::App;
use iams_crypto::{Algorithm, SigningKey};
use iams_oidc::alert::{Alert, AlertKind};
use iams_oidc::authority::{Proof, Refusal};
use iams_oidc::defence::Watch;
use iams_server::AppState;
use iams_server::config::{EmailConfig, SmtpSecurity};
use iams_server::instances::Exchange;
use iams_server::mail::{Mailer, Post};
use iams_server::others::{Others, Saved};
use serde_json::json;

const ACCOUNTS: u32 = 10;

/// As the program sets it up if there is a database.
fn one_of_several(mut s: AppState) -> AppState {
    s.provider.config.attack_accounts = ACCOUNTS;
    let key = s.provider.authority.watch_key().unwrap();
    s.provider.watch = Arc::new(Watch::among_others(key));
    s.admin_budget = Some(5);
    s.with_rate_limit(60, 20).among_others()
}

/// They tell each other what is new, as they do every second.
async fn meet(all: &mut [(&T, &mut Exchange)]) {
    for _ in 0..2 {
        for (t, exchange) in &mut *all {
            exchange.go(&t.state).await.unwrap();
        }
    }
}

async fn wrong_password(t: &T, name: &str, ip: &str) -> StatusCode {
    let page = start_flow(t, "openid").await;
    let form = form(&[
        ("pending", &page.pending),
        ("username", name),
        ("password", "not the right one"),
    ]);
    let request = post_form("/login", form, &[(header::COOKIE, page.cookie)]);
    send(t, from_peer(request, ip)).await.status
}

fn recorded(t: &T, action: &str) -> usize {
    let records = t.audit.records();
    records.iter().filter(|r| r.action == action).count()
}

fn is_attacked(t: &T) -> bool {
    t.state.provider.watch.under_attack(t.clock.now())
}

#[tokio::test]
async fn an_attack_on_both_is_seen_by_both_and_told_once() {
    let one = setup_with(one_of_several).await;
    let two = another(&one, one_of_several);
    let (mut a, mut b) = (Exchange::default(), Exchange::default());
    // Whoever has a load balancer in front of them has no idea who gets what.
    for n in 0..ACCOUNTS {
        let at = if n % 2 == 0 { &one } else { &two };
        wrong_password(at, &format!("guess{n}"), &format!("203.0.113.{n}")).await;
    }
    assert!(!is_attacked(&one) && !is_attacked(&two));
    meet(&mut [(&one, &mut a), (&two, &mut b)]).await;
    assert!(is_attacked(&one) && is_attacked(&two));
    let told = |action| (recorded(&one, action), recorded(&two, action));
    let (started, elsewhere) = (told("attack.started"), told("attack.noticed_elsewhere"));
    assert_eq!(started.0 + started.1, 1, "one of them writes to people");
    assert_eq!(elsewhere.0 + elsewhere.1, 1);

    // Whoever has left it to the other one has heard that it was done.
    for t in [&one, &two] {
        t.clock.advance(60);
    }
    meet(&mut [(&one, &mut a), (&two, &mut b)]).await;
    for t in [&one, &two] {
        t.state.provider.calm_down().await.unwrap();
    }
    let again = told("attack.started");
    assert_eq!(again.0 + again.1, 1);

    // One that starts now, or has started again, knows as much.
    let three = another(&one, one_of_several);
    assert!(!is_attacked(&three));
    let mut c = Exchange::default();
    meet(&mut [(&three, &mut c)]).await;
    assert!(is_attacked(&three));

    // It goes on at one of them, and so for all.
    for t in [&one, &two, &three] {
        t.clock.advance(20 * 60);
    }
    for n in 0..ACCOUNTS {
        wrong_password(&two, &format!("more{n}"), &format!("198.51.100.{n}")).await;
    }
    let mut all = [(&one, &mut a), (&two, &mut b), (&three, &mut c)];
    meet(&mut all).await;
    for t in [&one, &two, &three] {
        t.clock.advance(20 * 60);
        assert!(is_attacked(t));
    }
    // It is over for all of them, and said once.
    for t in [&one, &two, &three] {
        t.clock.advance(11 * 60);
        t.state.provider.calm_down().await.unwrap();
        assert!(!is_attacked(t));
    }
    let ended = [&one, &two, &three].map(|t| recorded(t, "attack.ended"));
    assert_eq!(ended.iter().sum::<usize>(), 1);

    // Nobody can read in the store who has tried what.
    let all = one.raw.told_instances(0, 0, 1000).await.unwrap();
    assert!(all.len() >= 3);
    let bodies: String = all.into_iter().map(|m| m.body).collect();
    for secret in ["guess", "203.0.113", "Failed", "source"] {
        assert!(!bodies.contains(secret), "{secret}");
    }
}

#[tokio::test]
async fn whoever_is_paused_at_one_is_paused_at_the_others() {
    let one = setup_with(one_of_several).await;
    let two = another(&one, one_of_several);
    let (mut a, mut b) = (Exchange::default(), Exchange::default());
    let paused = |t: &T, ip: &str| {
        let now = t.clock.now();
        t.state.provider.watch.paused_until(Some(ip), now).is_some()
    };
    // Ten accounts from one address, half of them here.
    for n in 0..5 {
        wrong_password(&one, &format!("a{n}"), "203.0.113.9").await;
        wrong_password(&two, &format!("b{n}"), "203.0.113.9").await;
    }
    assert!(!paused(&one, "203.0.113.9") && !paused(&two, "203.0.113.9"));
    meet(&mut [(&one, &mut a), (&two, &mut b)]).await;
    assert!(paused(&one, "203.0.113.9") && paused(&two, "203.0.113.9"));
    assert!(!paused(&one, "203.0.113.8") && !paused(&two, "203.0.113.8"));
    let said = [&one, &two].map(|t| recorded(t, "attack.source_paused"));
    assert_eq!(said.iter().sum::<usize>(), 1);

    // Somebody who looks for a way in asks for ten pages here and ten there.
    let provider = |t: &T| t.state.provider.clone();
    for n in 0..11 {
        for (t, name) in [(&one, "x"), (&two, "y")] {
            let path = format!("/{name}{n}.php");
            let looked = provider(t);
            looked.wandered(&path, Some("198.51.100.7")).await.unwrap();
        }
    }
    meet(&mut [(&one, &mut a), (&two, &mut b)]).await;
    assert!(paused(&one, "198.51.100.7") && paused(&two, "198.51.100.7"));
}

#[tokio::test]
async fn a_request_counts_once_wherever_it_is_sent() {
    let one = setup_with(one_of_several).await;
    let two = another(&one, one_of_several);
    // An application whose tokens go with a key.
    let app = App::new(Algorithm::ES256);
    let flow = start_flow(&one, "openid iams:admin:users").await;
    let r = submit_password(&one, &flow, "admin", PASSWORD).await;
    let mut request = exchange_request(&one, &flow, r.header(header::LOCATION));
    let url = format!("{ISSUER}/token");
    let proof = app.proof("POST", &url, None, one.clock.now());
    let headers = request.headers_mut();
    headers.insert("dpop", proof.parse().unwrap());
    let token = access(&send(&one, request).await.json());
    let path = "/admin/v1/users";
    let ask = |proof: &str| {
        let mut request = api(Method::GET, path, &token, None);
        let headers = request.headers_mut();
        headers.insert("dpop", proof.parse().unwrap());
        let authorization = format!("DPoP {token}");
        headers.insert(header::AUTHORIZATION, authorization.parse().unwrap());
        request
    };
    let url = format!("{ISSUER}{path}");
    let proof = app.proof("GET", &url, Some(&token), one.clock.now());
    assert_eq!(send(&one, ask(&proof)).await.status, StatusCode::OK);
    for t in [&two, &one] {
        let copied = send(t, ask(&proof)).await;
        assert_eq!(copied.status, StatusCode::UNAUTHORIZED, "{}", copied.body);
    }
    let fresh = app.proof("GET", &url, Some(&token), one.clock.now());
    assert_eq!(send(&two, ask(&fresh)).await.status, StatusCode::OK);

    // An application that signs in with one.
    let key = SigningKey::generate(Algorithm::ES256);
    let registered = ClientKey::from_jwk(key.verifying_key().jwk()).unwrap();
    one.add_client(OAuthClient {
        client_id: "keyed".into(),
        kind: ClientKind::Keys {
            keys: vec![registered.jwk().to_string()],
        },
        ..one.store.client("portal").await.unwrap().unwrap()
    })
    .await;
    let now = one.clock.now();
    let claims = json!({
        "iss": "keyed", "sub": "keyed", "aud": ISSUER, "jti": "one", "iat": now, "exp": now + 60,
    });
    let assertion = iams_crypto::jwt::encode(&key, "JWT", &claims);
    let ask = || {
        let kind = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
        let form = form(&[
            ("client_assertion_type", kind),
            ("client_assertion", &assertion),
            ("token", "x"),
        ]);
        post_form("/introspect", form, &[])
    };
    let first = send(&one, ask()).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    let copied = send(&two, ask()).await;
    assert_eq!(copied.status, StatusCode::UNAUTHORIZED, "{}", copied.body);
}

#[tokio::test]
async fn an_administrator_has_one_budget_for_all() {
    let one = setup_with(one_of_several).await;
    let two = another(&one, one_of_several);
    let token = access(&sign_in(&one, "admin", "openid iams:admin:users").await);
    let create = async |t: &T, name: String| {
        let body = json!({ "username": name });
        let request = api(Method::POST, "/admin/v1/users", &token, Some(body));
        send(t, request).await.status
    };
    for n in 0..5 {
        let at = if n % 2 == 0 { &one } else { &two };
        assert_eq!(create(at, format!("user{n}")).await, StatusCode::CREATED);
    }
    // Nor does it help to start one again.
    let three = another(&one, one_of_several);
    for (n, t) in [&one, &two, &three].into_iter().enumerate() {
        let made = create(t, format!("more{n}")).await;
        assert_eq!(made, StatusCode::TOO_MANY_REQUESTS);
    }
}

#[tokio::test]
async fn requests_at_one_count_at_the_others() {
    let one = setup_with(one_of_several).await;
    let two = another(&one, one_of_several);
    let (mut a, mut b) = (Exchange::default(), Exchange::default());
    let ask = async |t: &T, ip: &str| {
        let request = post_form("/token", form(&[("grant_type", "x")]), &[]);
        send(t, from_peer(request, ip)).await.status
    };
    for _ in 0..20 {
        assert_ne!(
            ask(&one, "203.0.113.9").await,
            StatusCode::TOO_MANY_REQUESTS
        );
    }
    assert_eq!(
        ask(&one, "203.0.113.9").await,
        StatusCode::TOO_MANY_REQUESTS
    );
    // Others can still come, and those who are far from the limit are left alone.
    ask(&one, "203.0.113.8").await;
    meet(&mut [(&one, &mut a), (&two, &mut b)]).await;
    let mut left = 0;
    while ask(&two, "203.0.113.9").await != StatusCode::TOO_MANY_REQUESTS {
        left += 1;
    }
    assert!((1..=8).contains(&left), "{left}");
    assert_ne!(
        ask(&two, "203.0.113.8").await,
        StatusCode::TOO_MANY_REQUESTS
    );

    // One that starts a minute later hears of it too, but by then it is no
    // reason to turn anybody away.
    for (wait, expected) in [(0, 1..=8), (60, 20..=20)] {
        one.clock.advance(wait);
        let three = another(&one, one_of_several);
        meet(&mut [(&three, &mut Exchange::default())]).await;
        let mut left = 0;
        while ask(&three, "203.0.113.9").await != StatusCode::TOO_MANY_REQUESTS {
            left += 1;
        }
        assert!(expected.contains(&left), "{wait} {left}");
    }
}

/// One has claimed that it will write to people, and is gone before it did. Or
/// somebody who can write to the database has claimed it.
#[tokio::test]
async fn somebody_says_it_even_if_the_one_who_wanted_to_does_not() {
    let one = setup_with(one_of_several).await;
    let two = another(&one, one_of_several);
    let mut b = Exchange::default();
    // The first one never gets to tell the other instances anything.
    for n in 0..ACCOUNTS {
        for t in [&one, &two] {
            wrong_password(t, &format!("guess{n}"), &format!("203.0.113.{n}")).await;
        }
    }
    let (started, elsewhere) = ("attack.started", "attack.noticed_elsewhere");
    assert_eq!((recorded(&one, started), recorded(&two, started)), (1, 0));
    assert_eq!(recorded(&two, elsewhere), 1);
    let calm_down = async |t: &T, secs| {
        t.clock.advance(secs);
        t.state.provider.calm_down().await.unwrap();
    };
    calm_down(&two, 59).await;
    assert_eq!(recorded(&two, started), 0);
    calm_down(&two, 1).await;
    calm_down(&two, 5).await;
    assert_eq!(recorded(&two, started), 1);
    b.go(&two.state).await.unwrap();

    // Nobody can tell from the database what it would have to claim.
    let now = one.clock.now();
    for what in ["attack started", "attack ended"] {
        let is_free = one.raw.first_time(what, "", now + 60, now).await.unwrap();
        assert!(is_free, "{what}");
    }
}

#[tokio::test]
async fn a_mailbox_gets_no_more_from_several_than_from_one() {
    let one = setup_with(one_of_several).await;
    let two = another(&one, one_of_several);
    let mailer = |t: &T| {
        // Nobody listens there, but that is not what this is about.
        let config = EmailConfig {
            security_contacts: Vec::new(),
            audit_log_mail_days: 7,
            smtp_host: "127.0.0.1".into(),
            smtp_port: Some(1),
            security: SmtpSecurity::None,
            username: None,
            password_env: "IAMS_SMTP_PASSWORD".into(),
            from: "iams@acme.example".into(),
            sign_in_alerts: iams_oidc::SignInAlerts::NewDevice,
            time_zone: "Australia/Sydney".into(),
        };
        let (audit, clock) = (t.state.provider.audit.clone(), t.clock.clone());
        Mailer::new(&config, ISSUER, audit, clock).unwrap()
    };
    let (at_one, at_two) = (mailer(&one), mailer(&two));
    let exchange = |mailer: &Mailer| Exchange::new(Some(Post::Here(mailer.clone())));
    let (mut a, mut b) = (exchange(&at_one), exchange(&at_two));
    let user = UserId::generate();
    let sent = |mailer: &Mailer| {
        let alert = || Alert {
            to: "alice@acme.example".into(),
            user,
            tenant: one.tenant,
            username: "alice".into(),
            organisation: "Acme".into(),
            kind: AlertKind::NewSignIn,
            at: START,
            ip: None,
            from_known_network: false,
            user_agent: None,
            link: String::new(),
        };
        (0..30).filter(|_| mailer.take(alert())).count()
    };
    assert_eq!(sent(&at_one), 20);
    for _ in 0..2 {
        meet(&mut [(&one, &mut a), (&two, &mut b)]).await;
    }
    assert_eq!(sent(&at_two), 0);
}

/// The database is out of reach for a while, and somebody writes nonsense to it.
#[tokio::test]
async fn nothing_is_lost_or_believed() {
    let one = setup_with(one_of_several).await;
    let two = another(&one, one_of_several);
    let (mut a, mut b) = (Exchange::default(), Exchange::default());
    let now = one.clock.now();
    for body in ["", "x", "{\"signs\":[\"Attack\"]}"] {
        one.raw.tell_instances(body, now).await.unwrap();
    }
    meet(&mut [(&one, &mut a), (&two, &mut b)]).await;
    assert!(!is_attacked(&one) && !is_attacked(&two));

    // What one instance has said can't be said again to those who were there.
    for n in 0..ACCOUNTS {
        wrong_password(&one, &format!("guess{n}"), &format!("203.0.113.{n}")).await;
    }
    meet(&mut [(&one, &mut a), (&two, &mut b)]).await;
    assert!(is_attacked(&two));
    for t in [&one, &two] {
        t.clock.advance(31 * 60);
        t.state.provider.calm_down().await.unwrap();
        assert!(!is_attacked(t));
    }
    let said = one.raw.told_instances(0, 0, 1000).await.unwrap();
    for message in said {
        let now = one.clock.now();
        one.raw.tell_instances(&message.body, now).await.unwrap();
    }
    meet(&mut [(&one, &mut a), (&two, &mut b)]).await;
    assert!(!is_attacked(&one) && !is_attacked(&two));
}

/// An instance, what it knows of the others, and what the store has got from it.
type Teller<'a> = (&'a T, &'a mut Others, Vec<(UserId, u64)>);

/// What their key keepers have for each other, as every few seconds.
async fn tell_keepers(all: &mut [Teller<'_>]) {
    for (t, others, saved) in &mut *all {
        let (keeper, now) = (&*t.state.provider.authority, t.clock.now());
        others
            .go(&keeper, &*t.raw, std::mem::take(saved), now)
            .await;
    }
    for (t, others, _) in &mut *all {
        let (keeper, now) = (&*t.state.provider.authority, t.clock.now());
        others.go(&keeper, &*t.raw, vec![], now).await;
    }
}

/// Somebody who can write to the database has kept what was in it.
async fn put_back(t: &T, mut old: User) {
    let now = t.raw.user(old.id).await.unwrap().unwrap();
    old.version = now.version;
    t.raw.update_user(old).await.unwrap();
}

/// Bob was dismissed, by way of one instance. Somebody puts the old record back
/// into the database, which is as genuine as the new one, and tries the other
/// instance.
#[tokio::test]
async fn an_account_that_was_disabled_stays_so_at_every_instance() {
    let one = setup_with(one_of_several).await;
    let [two, unaware] = [(); 2].map(|()| another(&one, one_of_several));
    let (mut a, mut b) = (Others::default(), Others::default());
    let gets_in = async |t: &T, name: &str| {
        let flow = start_flow(t, "openid").await;
        let answer = submit_password(t, &flow, name, PASSWORD).await;
        answer.status == StatusCode::SEE_OTHER
    };
    assert!(gets_in(&two, "bob").await);
    let id: UserId = user_id(&one, "bob").await.parse().unwrap();
    let old = one.raw.user(id).await.unwrap().unwrap();
    let token = access(&sign_in(&one, "admin", "openid iams:admin:users").await);
    let path = format!("/admin/v1/users/{id}/disable");
    let answer = send(&one, api(Method::POST, &path, &token, None)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    tell_keepers(&mut [(&one, &mut a, vec![]), (&two, &mut b, vec![])]).await;
    assert_eq!(recorded(&two, "record.signed_elsewhere"), 1);
    assert_eq!(recorded(&one, "record.signed_elsewhere"), 0);

    put_back(&one, old.clone()).await;
    assert!(gets_in(&unaware, "bob").await, "or this test is no use");
    put_back(&one, old).await;
    for t in [&one, &two] {
        assert!(!gets_in(t, "bob").await);
    }
    // Others are not affected.
    assert!(gets_in(&two, "admin").await);
    // Even if the first one never saves it again, another does.
    let status = async || one.raw.user(id).await.unwrap().unwrap().status;
    two.state.provider.catch_up().await.unwrap();
    assert_eq!(
        status().await,
        UserStatus::Active,
        "that one may still do it"
    );
    two.clock.advance(31);
    two.state.provider.catch_up().await.unwrap();
    assert_eq!(status().await, UserStatus::Disabled);

    // One that starts later finds it out, and one that starts again still knows.
    let new = another(&one, one_of_several);
    tell_keepers(&mut [(&new, &mut Others::default(), vec![])]).await;
    assert_eq!(recorded(&new, "record.signed_elsewhere"), 1);
    // Hearing it again changes nothing.
    tell_keepers(&mut [(&two, &mut Others::default(), vec![])]).await;
    assert_eq!(recorded(&two, "record.signed_elsewhere"), 1);
}

/// Somebody has taken over the server of one instance. Administrators at the other one
/// can't let anybody in either, as they would share the same store.
#[tokio::test]
async fn an_alarm_at_one_holds_things_up_at_the_others() {
    let hold = |mut s: AppState| {
        s.provider.config.alarm_hold = 4 * 3600;
        one_of_several(s)
    };
    let one = setup_with(hold).await;
    let two = another(&one, hold);
    let (mut a, mut b) = (Others::default(), Others::default());
    let token = access(&sign_in(&two, "admin", "openid iams:admin:users").await);
    let create = async |name: &str| {
        let body = json!({ "username": name, "email": format!("{name}@acme.example") });
        let request = api(Method::POST, "/admin/v1/users", &token, Some(body));
        let answer = send(&two, request).await;
        (answer.status, answer.body)
    };
    let (status, body) = create("carol").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let eve = User::new(one.tenant, "eve".into(), one.clock.now());
    let authority = &one.state.provider.authority;
    let made = authority.change_user(None, Box::new(eve), Proof::Nothing);
    assert!(matches!(made, Err(Refusal::Forbidden(_))), "{made:?}");
    assert_eq!(
        create("dave").await.0,
        StatusCode::CREATED,
        "nobody has told it"
    );
    for _ in 0..2 {
        tell_keepers(&mut [(&one, &mut a, vec![]), (&two, &mut b, vec![])]).await;
        assert_eq!(recorded(&two, "system.keeper_alarm_elsewhere"), 1);
    }
    let (status, body) = create("frank").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("on_hold"), "{body}");
    assert_eq!(recorded(&one, "system.keeper_alarm"), 1);
    assert_eq!(recorded(&one, "system.keeper_alarm_elsewhere"), 0);
    assert_eq!(recorded(&two, "system.keeper_alarm"), 0);
}

/// Bob has another password because somebody knows the old one.
#[tokio::test]
async fn a_replaced_password_is_no_use_at_any_instance() {
    let one = setup_with(one_of_several).await;
    let [two, unaware] = [(); 2].map(|()| another(&one, one_of_several));
    let (mut a, mut b) = (Others::default(), Others::default());
    let id: UserId = user_id(&one, "bob").await.parse().unwrap();
    let old = one.raw.user(id).await.unwrap().unwrap();
    let token = access(&sign_in(&one, "bob", "openid iams:account").await);
    let new = "correct horse battery staple, or so";
    let body = json!({ "current_password": PASSWORD, "new_password": new });
    let answer = send(
        &one,
        api(Method::POST, "/account/v1/password", &token, Some(body)),
    )
    .await;
    assert!(
        answer.status.is_success(),
        "{} {}",
        answer.status,
        answer.body
    );
    // Whoever has the store to itself says what it has got.
    let mut saved = Saved::default();
    saved.add(&one.raw.user(id).await.unwrap().unwrap());
    let saved = saved.take();
    assert_eq!(saved.len(), 1);
    tell_keepers(&mut [(&one, &mut a, saved), (&two, &mut b, vec![])]).await;

    // Right after signing out, nobody can sign in with any password.
    for t in [&one, &two, &unaware] {
        t.clock.advance(5);
    }
    put_back(&one, old).await;
    for (t, gets_in) in [(&two, false), (&unaware, true)] {
        let flow = start_flow(t, "openid").await;
        let answer = submit_password(t, &flow, "bob", PASSWORD).await;
        assert_eq!(answer.status == StatusCode::SEE_OTHER, gets_in);
    }
}

#[tokio::test]
async fn a_replaced_secret_is_no_use_at_any_instance() {
    let one = setup_with(one_of_several).await;
    let two = another(&one, one_of_several);
    let (mut a, mut b) = (Others::default(), Others::default());
    let ask = async |t: &T| {
        let headers = [(header::AUTHORIZATION, basic(&one))];
        let fields = [("grant_type", "refresh_token"), ("refresh_token", "x")];
        let answer = send(t, post_form("/token", form(&fields), &headers)).await;
        answer.json()["error"].as_str().unwrap().to_string()
    };
    assert_eq!(ask(&two).await, "invalid_grant");
    let old = one.raw.client("portal").await.unwrap().unwrap();
    one.clock.advance(1);
    let token = access(&sign_in(&one, "admin", "openid iams:admin:clients").await);
    let path = "/admin/v1/clients/portal/rotate-secret";
    let answer = send(&one, api(Method::POST, path, &token, None)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    one.raw.update_client(old).await.unwrap();
    assert_eq!(ask(&two).await, "invalid_grant", "nobody has told it");
    tell_keepers(&mut [(&one, &mut a, vec![]), (&two, &mut b, vec![])]).await;
    assert_eq!(ask(&two).await, "invalid_client");
}

/// An application has learnt too much about people, or could be entered with a key that
/// somebody has copied there. Now it has other settings, and somebody puts the old ones back.
#[tokio::test]
async fn replaced_settings_for_saml_are_no_use_at_any_instance() {
    let one = setup_with(one_of_several).await;
    let two = another(&one, one_of_several);
    let (mut a, mut b) = (Others::default(), Others::default());
    let saml = json!({ "entity_id": "https://old.example/", "attributes": { "mail": "email" } });
    let old = OAuthClient {
        client_id: "old".into(),
        name: "Old".into(),
        kind: ClientKind::Saml(serde_json::from_value(saml).unwrap()),
        redirect_uris: vec!["https://old.example/acs".into()],
        allowed_scopes: ["openid".to_string()].into(),
        ..one.raw.client("portal").await.unwrap().unwrap()
    };
    one.add_client(old).await;
    let old = one.raw.client("old").await.unwrap().unwrap();
    let is_known = async |t: &T| {
        let request = Request::get("/saml/old/metadata").body(Body::empty());
        let answer = send(t, request.unwrap()).await;
        answer.status == StatusCode::OK
    };
    assert!(is_known(&one).await && is_known(&two).await);
    one.clock.advance(1);
    let token = access(&sign_in(&one, "admin", "openid iams:admin:clients").await);
    let less = json!({ "entity_id": "https://old.example/", "certificate": 2 });
    let change = api(
        Method::PUT,
        "/admin/v1/clients/old/saml",
        &token,
        Some(less),
    );
    let answer = send(&one, change).await;
    assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.body);
    let new = one.raw.client("old").await.unwrap().unwrap();
    one.raw.update_client(old).await.unwrap();
    assert!(!is_known(&one).await);
    assert!(is_known(&two).await, "nobody has told it");
    tell_keepers(&mut [(&one, &mut a, vec![]), (&two, &mut b, vec![])]).await;
    assert!(!is_known(&two).await);
    one.raw.update_client(new).await.unwrap();
    assert!(is_known(&one).await && is_known(&two).await);
}

/// Somebody who can write to the database removes what the key keepers say.
#[tokio::test]
async fn nobody_comes_between_the_key_keepers() {
    let one = setup_with(one_of_several).await;
    let two = another(&one, one_of_several);
    let (mut a, mut b) = (Others::default(), Others::default());
    let now = one.clock.now();
    for body in ["", "x", "{\"from\":\"me\"}"] {
        one.raw.tell_keepers(body, now).await.unwrap();
        one.raw.show_keeper(body, body, now).await.unwrap();
    }
    let count = |t: &T| t.state.provider.authority.count_instances().unwrap().there;
    tell_keepers(&mut [(&one, &mut a, vec![]), (&two, &mut b, vec![])]).await;
    assert_eq!((count(&one), count(&two)), (2, 2));

    let id = user_id(&one, "bob").await;
    let token = access(&sign_in(&one, "admin", "openid iams:admin:users").await);
    let path = format!("/admin/v1/users/{id}/disable");
    let answer = send(&one, api(Method::POST, &path, &token, None)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    tell_keepers(&mut [(&one, &mut a, vec![])]).await;
    // Longer than anything is kept.
    let gone = one.raw.purge_expired(now + 99 * 24 * 3600).await.unwrap();
    assert!(gone >= 5, "{gone}");
    let missing = |t: &T| recorded(t, "system.messages_missing");
    // The first one goes on saying what it has said.
    for (wait, expected) in [(60, 0), (60, 1), (60, 1)] {
        for t in [&one, &two] {
            t.clock.advance(wait);
        }
        tell_keepers(&mut [(&one, &mut a, vec![]), (&two, &mut b, vec![])]).await;
        assert_eq!((missing(&two), missing(&one)), (expected, 0), "{wait}");
    }
    // It is told to people.
    let told = two.state.provider.audit.take_bundles();
    assert!(format!("{told:?}").contains("system.messages_missing"));

    // The second one has said that something is missing, and the first one says it again. So
    // whoever has removed it has won half a minute.
    tell_keepers(&mut [(&one, &mut a, vec![]), (&two, &mut b, vec![])]).await;
    assert_eq!(recorded(&two, "record.signed_elsewhere"), 1);
    assert_eq!((missing(&two), missing(&one)), (1, 0));
}

/// The second instance gets its answers from a copy of the database that isn't up to date, or
/// its porter was taken over. So it doesn't know that Bob was dismissed, nor that it has
/// missed something. The first one does.
#[tokio::test]
async fn an_instance_that_hears_nothing_is_reported_by_the_others() {
    let one = setup_with(one_of_several).await;
    let two = another(&one, one_of_several);
    let (mut a, mut b) = (Others::default(), Others::default());
    tell_keepers(&mut [(&one, &mut a, vec![]), (&two, &mut b, vec![])]).await;
    let behind = |t: &T| {
        let there = t.state.provider.authority.count_instances().unwrap();
        (there.there, there.behind)
    };
    assert_eq!((behind(&one), behind(&two)), ((2, 0), (2, 0)));

    let id = user_id(&one, "bob").await;
    let token = access(&sign_in(&one, "admin", "openid iams:admin:users").await);
    let path = format!("/admin/v1/users/{id}/disable");
    let answer = send(&one, api(Method::POST, &path, &token, None)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);

    // It can still show that it is there, and nothing else gets through.
    let elsewhere: &dyn iams_core::Store = &iams_core::MemoryStore::new();
    for _ in 0..3 {
        for t in [&one, &two] {
            t.clock.advance(61);
        }
        tell_keepers(&mut [(&one, &mut a, vec![])]).await;
        let (keeper, now) = (&*two.state.provider.authority, two.clock.now());
        b.go(&keeper, elsewhere, vec![], now).await;
        for sign in elsewhere.keepers().await.unwrap() {
            one.raw.show_keeper("two", &sign, now).await.unwrap();
        }
    }
    tell_keepers(&mut [(&one, &mut a, vec![])]).await;
    let reported = |t: &T| recorded(t, "system.instance_behind");
    assert_eq!((reported(&one), reported(&two)), (1, 0));
    assert_eq!(behind(&one), (2, 1));
    let told = one.state.provider.audit.take_bundles();
    assert!(format!("{told:?}").contains("system.instance_behind"));
    assert_eq!(recorded(&two, "record.signed_elsewhere"), 0);
    assert_eq!(recorded(&two, "system.messages_missing"), 0);

    // Once it has the right one again, it hears everything, and people hear of that, too.
    for _ in 0..2 {
        for t in [&one, &two] {
            t.clock.advance(5);
        }
        tell_keepers(&mut [(&one, &mut a, vec![]), (&two, &mut b, vec![])]).await;
    }
    assert_eq!(recorded(&two, "record.signed_elsewhere"), 1);
    assert_eq!(recorded(&one, "system.instance_caught_up"), 1);
    assert_eq!((behind(&one), reported(&one)), ((2, 0), 1));
}
