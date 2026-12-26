//! Attacks on many accounts from many addresses, stolen passwords in new
//! browsers, and decoys: what IAMS notices and does by itself, and what goes on
//! as before for everybody else.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::{Arc, Mutex};

use common::*;
use iams_audit::{Outcome, Record};
use iams_core::model::{Browser, LoginStage, User};
use iams_crypto::issued::Kind;
use iams_crypto::{b64, hash, hpke};
use iams_oidc::alert::{Alert, AlertKind, AlertSink, Visitor};
use iams_oidc::authority::decoy::{Decoys, Place};
use iams_oidc::authority::{Refusal, Sender, TYPED_PASSWORD, Typing};
use iams_oidc::authorize::AuthorizeOutcome;
use iams_oidc::bearer::{BearerError, Presented};
use iams_oidc::defence::NewBrowserCode;
use iams_oidc::introspect::IntrospectRequest;
use iams_oidc::login::{
    EmailCodeForm, LoginOutcome, MSG_BAD_CREDENTIALS, MSG_BAD_EMAIL_CODE, MSG_EXPIRED,
    MSG_HELD_BACK, MSG_NEEDS_SCRIPT, MSG_PAUSED, MSG_TOO_MANY, PasswordForm,
};
use iams_oidc::token::{BasicCredentials, TokenRequest, TokenResponse};
use serde_json::json;

const HOUR: u64 = 3600;
const HOME: &str = "203.0.113.9";
const SOMEWHERE: &str = "198.51.100.7";

#[derive(Debug, Default)]
struct Inbox(Mutex<Vec<Alert>>);

impl AlertSink for Inbox {
    fn deliver(&self, alert: Alert) {
        self.0.lock().unwrap().push(alert);
    }
}

impl Inbox {
    fn kinds(&self) -> Vec<&'static str> {
        let all = self.0.lock().unwrap();
        all.iter().map(|a| a.kind.code()).collect()
    }

    /// The code in the latest message.
    fn code(&self) -> String {
        match &self.0.lock().unwrap().last().unwrap().kind {
            AlertKind::SignInCode { code } => code.to_string(),
            other => panic!("not a code: {other:?}"),
        }
    }
}

async fn site(code: NewBrowserCode) -> (H, Arc<Inbox>) {
    let mut h = harness().await;
    let inbox = Arc::new(Inbox::default());
    h.p.alerts = Some(inbox.clone());
    h.p.config.new_browser_code = code;
    (h, inbox)
}

fn from(ip: &str, device: &str) -> Visitor {
    Visitor {
        ip: Some(ip.into()),
        user_agent: None,
        device: (!device.is_empty()).then(|| device.into()),
    }
}

struct Flow {
    id: String,
    cookie: String,
    verifier: String,
    typing: Typing,
}

async fn begin(h: &H) -> Flow {
    let (verifier, challenge) = pkce();
    let params = params("web", WEB_REDIRECT, "openid offline_access", &challenge);
    match h.p.authorize(params).await.unwrap() {
        AuthorizeOutcome::Login {
            pending,
            flow_secret,
            typing,
            ..
        } => Flow {
            id: pending.id,
            cookie: flow_secret,
            verifier,
            typing,
        },
        other => panic!("{other:?}"),
    }
}

fn encrypt(typing: &Typing, password: &str) -> String {
    let key = b64::decode(&typing.key).unwrap();
    let text = json!({ "password": password }).to_string();
    let challenge = typing.challenge.as_bytes();
    let sealed = hpke::testing::seal(&key, TYPED_PASSWORD, challenge, text.as_bytes());
    b64::encode(sealed)
}

/// Like a browser: encrypted.
async fn enter(h: &H, f: &Flow, name: &str, password: &str, who: Visitor) -> LoginOutcome {
    let form = PasswordForm {
        pending: f.id.clone(),
        username: name.into(),
        password: "".into(),
        sealed: encrypt(&f.typing, password),
    };
    let done = h.p.submit_password(form, Some(&f.cookie), who);
    done.await.unwrap()
}

/// Like a tool that knows nothing about IAMS.
async fn enter_readable(h: &H, name: &str, password: &str, who: Visitor) -> LoginOutcome {
    let f = begin(h).await;
    let form = PasswordForm {
        pending: f.id,
        username: name.into(),
        password: password.into(),
        sealed: String::new(),
    };
    let done = h.p.submit_password(form, Some(&f.cookie), who);
    done.await.unwrap()
}

async fn enter_code(h: &H, f: &Flow, code: &str, who: Visitor) -> LoginOutcome {
    let form = EmailCodeForm {
        pending: f.id.clone(),
        code: code.into(),
    };
    let done = h.p.submit_email_code(form, Some(&f.cookie), who);
    done.await.unwrap()
}

/// A try with a password, from the beginning.
async fn try_it(h: &H, name: &str, password: &str, who: Visitor) -> LoginOutcome {
    let f = begin(h).await;
    enter(h, &f, name, password, who).await
}

async fn tokens(h: &H, f: &Flow, outcome: LoginOutcome) -> TokenResponse {
    let request = code_request(&code_from(outcome), &f.verifier, WEB_REDIRECT);
    h.p.token(request, web_creds(h), None).await.unwrap()
}

/// The message on the first page.
fn says(outcome: &LoginOutcome) -> &'static str {
    match outcome {
        LoginOutcome::PasswordForm { error, .. } => error.unwrap(),
        LoginOutcome::Failed(message) => message,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn is_in(outcome: &LoginOutcome) -> bool {
    matches!(outcome, LoginOutcome::Redirect(_))
}

fn asks_for_code(outcome: &LoginOutcome) -> bool {
    matches!(outcome, LoginOutcome::EmailCodeForm { error: None, .. })
}

async fn alice(h: &H) -> User {
    h.p.store.user(h.user.id).await.unwrap().unwrap()
}

async fn change(h: &H, change: impl FnOnce(&mut User)) {
    let mut user = alice(h).await;
    change(&mut user);
    h.put_user(user).await;
}

fn recorded(h: &H, action: &str) -> Vec<Record> {
    let all = h.audit.records().into_iter();
    all.filter(|r| r.action == action).collect()
}

fn last_reason(h: &H) -> String {
    let last = recorded(h, "auth.password").pop().unwrap();
    last.details["reason"].clone()
}

/// One wrong password for each of many accounts, each from another address.
async fn spray(h: &H, accounts: usize) {
    for n in 0..accounts {
        let ip = format!("192.0.2.{n}");
        try_it(h, &format!("user{n}"), "Summer2026!", from(&ip, "")).await;
    }
}

// ---------------------------------------------------------------------------
// New browsers
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_stolen_password_is_not_enough_in_a_new_browser() {
    let (h, inbox) = site(NewBrowserCode::Always).await;
    let f = begin(&h).await;
    let asked = enter(&h, &f, "alice", PASSWORD, from(HOME, "laptop")).await;
    assert!(asks_for_code(&asked), "{asked:?}");
    assert_eq!(inbox.kinds(), ["sign_in_code"]);
    // Nobody has signed in yet.
    assert!(alice(&h).await.known_devices.is_empty());
    assert!(recorded(&h, "auth.login").is_empty());
    let code = inbox.code();
    assert!(code.len() == 8 && code.bytes().all(|b| b.is_ascii_digit()));

    // As people type it, or their phone does.
    let spaced = format!(" {} {}", &code[..4], &code[4..]);
    let done = enter_code(&h, &f, &spaced, from(HOME, "laptop")).await;
    tokens(&h, &f, done).await;
    // They know already, so there is no second message about it.
    assert_eq!(inbox.kinds(), ["sign_in_code"]);
    assert_eq!(recorded(&h, "auth.email_code").len(), 1);

    // From now on this browser is known, and only this one, for this account.
    assert!(is_in(
        &try_it(&h, "alice", PASSWORD, from(SOMEWHERE, "laptop")).await
    ));
    for other in ["thief", ""] {
        let asked = try_it(&h, "alice", PASSWORD, from(HOME, other)).await;
        assert!(asks_for_code(&asked), "{other}");
    }
    // A wrong password doesn't get that far.
    let sent = inbox.kinds().len();
    let r = try_it(&h, "alice", "wrong", from(HOME, "thief")).await;
    assert_eq!(says(&r), MSG_BAD_CREDENTIALS);
    assert_eq!(inbox.kinds().len(), sent);
}

#[tokio::test]
async fn a_code_is_for_one_sign_in_in_one_browser() {
    let (h, inbox) = site(NewBrowserCode::Always).await;
    let start = async |device| {
        let f = begin(&h).await;
        let asked = enter(&h, &f, "alice", PASSWORD, from(HOME, device)).await;
        assert!(asks_for_code(&asked), "{asked:?}");
        (f, inbox.code())
    };
    let (mine, my_code) = start("mine").await;
    let (theirs, their_code) = start("theirs").await;
    assert_ne!(my_code, their_code);
    let r = enter_code(&h, &theirs, &my_code, from(HOME, "theirs")).await;
    assert!(
        matches!(r, LoginOutcome::EmailCodeForm { error: Some(m), .. } if m == MSG_BAD_EMAIL_CODE)
    );
    // Without the cookie of the browser that began, the flow is nothing.
    let form = EmailCodeForm {
        pending: mine.id.clone(),
        code: my_code.as_str().into(),
    };
    let r =
        h.p.submit_email_code(form, Some(&theirs.cookie), from(HOME, "theirs"));
    assert_eq!(says(&r.await.unwrap()), MSG_EXPIRED);
    assert!(is_in(
        &enter_code(&h, &mine, &my_code, from(HOME, "mine")).await
    ));
    let again = enter_code(&h, &mine, &my_code, from(HOME, "mine")).await;
    assert_eq!(says(&again), MSG_EXPIRED);

    // Too late.
    let (late, code) = start("late").await;
    h.clock.advance(h.p.config.login_ttl + 1);
    let r = enter_code(&h, &late, &code, from(HOME, "late")).await;
    assert_eq!(says(&r), MSG_EXPIRED);
    // The password was changed, or everybody signed out, in the meantime.
    let (f, code) = start("slow").await;
    h.clock.advance(5);
    let now = h.p.now();
    change(&h, |u| u.revoke_access_tokens(now)).await;
    let known = alice(&h).await.known_devices.len();
    let r = enter_code(&h, &f, &code, from(HOME, "slow")).await;
    assert_eq!(says(&r), MSG_EXPIRED);
    // Nor is it a browser that has signed in.
    assert_eq!(alice(&h).await.known_devices.len(), known);
}

/// Whoever reads the store must not be able to find the code by trying all of
/// them.
#[tokio::test]
async fn the_store_does_not_give_the_code_away() {
    let (h, inbox) = site(NewBrowserCode::Always).await;
    let f = begin(&h).await;
    enter(&h, &f, "alice", PASSWORD, from(HOME, "laptop")).await;
    let code = inbox.code();
    let pending = h.raw.pending(&f.id).await.unwrap().unwrap();
    let LoginStage::EmailCode { code: kept, .. } = &pending.stage else {
        panic!("{pending:?}");
    };
    let all = serde_json::to_string(&pending).unwrap();
    assert!(!all.contains(&code) && !all.contains(&f.cookie));
    for guess in [code.clone(), format!("iams-email-code::{code}")] {
        assert_ne!(*kept, hash::fingerprint(&guess));
    }
    let with_cookie = format!("iams-email-code:{}:{code}", f.cookie);
    assert_eq!(*kept, hash::fingerprint(&with_cookie));
}

#[tokio::test]
async fn codes_cannot_be_guessed() {
    let (h, inbox) = site(NewBrowserCode::Always).await;
    let mut wrong = 0;
    let mut end = None;
    'flows: for _ in 0..10 {
        let f = begin(&h).await;
        let r = enter(&h, &f, "alice", PASSWORD, from(HOME, "thief")).await;
        if !asks_for_code(&r) {
            assert_eq!(says(&r), MSG_BAD_CREDENTIALS, "locked");
            break;
        }
        let right = inbox.code();
        let guess = if right == "00000000" {
            "00000001"
        } else {
            "00000000"
        };
        // Starting over doesn't help.
        for _ in 0..2 {
            let r = enter_code(&h, &f, guess, from(HOME, "thief")).await;
            wrong += 1;
            if let LoginOutcome::Failed(m) = r {
                end = Some(m);
                continue 'flows;
            }
        }
    }
    assert_eq!((wrong, end), (5, Some(MSG_TOO_MANY)));
    assert!(alice(&h).await.is_locked(Browser::New, START));
    assert!(!alice(&h).await.is_locked(Browser::Known, START));
    // Even the right one is no use now.
    h.clock.advance(1);
    let r = try_it(&h, "alice", PASSWORD, from(HOME, "thief")).await;
    assert_eq!(says(&r), MSG_BAD_CREDENTIALS);
}

/// Many requests at the same time get no more guesses than one after another.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn codes_cannot_be_guessed_in_parallel() {
    let (h, _inbox) = site(NewBrowserCode::Always).await;
    let h = Arc::new(h);
    let mut flows = Vec::new();
    for _ in 0..4 {
        let f = begin(&h).await;
        let r = enter(&h, &f, "alice", PASSWORD, from(HOME, "thief")).await;
        assert!(asks_for_code(&r));
        flows.push(Arc::new(f));
    }
    let mut tries = Vec::new();
    for n in 0..60 {
        let (h, f) = (h.clone(), flows[n % 4].clone());
        tries.push(tokio::spawn(async move {
            enter_code(&h, &f, &format!("{n:08}"), from(HOME, "thief")).await
        }));
    }
    for t in tries {
        assert!(!is_in(&t.await.unwrap()));
    }
    assert!(recorded(&h, "auth.email_code").len() <= 5);
}

#[tokio::test]
async fn who_needs_no_code() {
    // Nobody can be written to: as before.
    let (mut h, inbox) = site(NewBrowserCode::Always).await;
    change(&h, |u| u.email = None).await;
    assert!(is_in(&try_it(&h, "alice", PASSWORD, from(HOME, "a")).await));
    change(&h, |u| u.email = Some("alice@acme.example".into())).await;
    let sink = h.p.alerts.take();
    assert!(is_in(&try_it(&h, "alice", PASSWORD, from(HOME, "b")).await));
    h.p.alerts = sink;
    // Switched off, or only for bad times.
    for setting in [NewBrowserCode::Never, NewBrowserCode::DuringAttacks] {
        h.p.config.new_browser_code = setting;
        let new = format!("{setting:?}");
        let r = try_it(&h, "alice", PASSWORD, from(HOME, &new)).await;
        assert!(is_in(&r), "{r:?}");
    }
    assert_eq!(inbox.kinds(), ["new_sign_in", "new_sign_in"]);
}

/// Up to now, anybody could lock anybody out by typing wrong passwords.
#[tokio::test]
async fn strangers_cannot_lock_the_owner_out() {
    let (h, _inbox) = site(NewBrowserCode::Never).await;
    assert!(is_in(
        &try_it(&h, "alice", PASSWORD, from(HOME, "home")).await
    ));
    for _ in 0..12 {
        try_it(&h, "alice", "wrong", from(SOMEWHERE, "")).await;
    }
    assert!(alice(&h).await.is_locked(Browser::New, START));
    let r = try_it(&h, "alice", PASSWORD, from(SOMEWHERE, "")).await;
    assert_eq!(says(&r), MSG_BAD_CREDENTIALS);
    // The owner doesn't notice any of it.
    assert!(is_in(
        &try_it(&h, "alice", PASSWORD, from(HOME, "home")).await
    ));
    // Which doesn't give the strangers new tries either.
    assert!(alice(&h).await.is_locked(Browser::New, START));
    // A stolen laptop is no way around the limit.
    for _ in 0..5 {
        try_it(&h, "alice", "wrong", from(HOME, "home")).await;
    }
    let r = try_it(&h, "alice", PASSWORD, from(HOME, "home")).await;
    assert_eq!(says(&r), MSG_BAD_CREDENTIALS);
}

// ---------------------------------------------------------------------------
// During an attack
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_attack_on_many_accounts_is_noticed_and_answered() {
    let (h, inbox) = site(NewBrowserCode::DuringAttacks).await;
    assert!(is_in(
        &try_it(&h, "alice", PASSWORD, from(HOME, "home")).await
    ));
    spray(&h, 29).await;
    assert!(recorded(&h, "attack.started").is_empty());
    assert!(is_in(
        &enter_readable(&h, "alice", PASSWORD, from(HOME, "work")).await
    ));
    spray(&h, 30).await;
    let started = recorded(&h, "attack.started");
    assert_eq!(started.len(), 1, "said once");
    assert_eq!(started[0].details["accounts"], "30");
    assert!(h.p.audit.take_notable().contains(&started[0]));

    // People go on with the browsers they know, even without JavaScript.
    assert!(is_in(
        &try_it(&h, "alice", PASSWORD, from(HOME, "home")).await
    ));
    assert!(is_in(
        &enter_readable(&h, "alice", PASSWORD, from(HOME, "home")).await
    ));
    // A form that was sent without a browser gets nowhere, and doesn't even
    // learn whether the password is right.
    for password in [PASSWORD, "wrong"] {
        let r = enter_readable(&h, "alice", password, from(SOMEWHERE, "")).await;
        assert_eq!(says(&r), MSG_NEEDS_SCRIPT);
        assert_eq!(last_reason(&h), "readable_during_attack");
    }
    assert_eq!(alice(&h).await.attempts.failed_logins, 0);
    // A stolen password isn't enough any more.
    let sent = inbox.kinds().len();
    let r = try_it(&h, "alice", PASSWORD, from(SOMEWHERE, "")).await;
    assert!(asks_for_code(&r), "{r:?}");
    assert_eq!(inbox.kinds()[sent..], ["sign_in_code"]);
    // Nobody can be asked for a code without an address. They wait.
    change(&h, |u| u.email = None).await;
    let r = try_it(&h, "alice", PASSWORD, from(SOMEWHERE, "")).await;
    assert_eq!(says(&r), MSG_HELD_BACK);
    let held = recorded(&h, "auth.held_back").pop().unwrap();
    assert_eq!(held.actor, h.user.id.to_string());
    assert!(h.p.audit.take_notable().contains(&held));
    assert_eq!(alice(&h).await.attempts, Default::default());

    // It ends by itself.
    h.clock.advance(HOUR / 2 - 1);
    h.p.calm_down().unwrap();
    assert!(recorded(&h, "attack.ended").is_empty());
    h.clock.advance(1);
    h.p.calm_down().unwrap();
    h.p.calm_down().unwrap();
    let ended = recorded(&h, "attack.ended");
    assert_eq!(ended.len(), 1);
    assert_eq!(ended[0].details["wrong_passwords"], "30");
    assert!(is_in(
        &enter_readable(&h, "alice", PASSWORD, from(SOMEWHERE, "")).await
    ));
}

#[tokio::test]
async fn an_attack_can_be_ignored() {
    let (mut h, _inbox) = site(NewBrowserCode::DuringAttacks).await;
    h.p.config.attack_accounts = 0;
    spray(&h, 60).await;
    for n in 0..30 {
        h.p.wandered(&format!("/{n}.php"), Some(HOME)).unwrap();
    }
    assert!(recorded(&h, "attack.started").is_empty());
    assert!(recorded(&h, "attack.source_paused").is_empty());
    assert!(is_in(
        &enter_readable(&h, "alice", PASSWORD, from(HOME, "")).await
    ));
}

#[tokio::test]
async fn one_address_that_tries_many_accounts_is_paused() {
    let (h, _inbox) = site(NewBrowserCode::Never).await;
    assert!(is_in(
        &try_it(&h, "alice", PASSWORD, from(SOMEWHERE, "home")).await
    ));
    for n in 0..10 {
        let r = try_it(&h, &format!("user{n}"), "Summer2026!", from(SOMEWHERE, "")).await;
        assert_eq!(says(&r), MSG_BAD_CREDENTIALS);
    }
    let paused = recorded(&h, "attack.source_paused").pop().unwrap();
    assert_eq!(paused.source_ip.as_deref(), Some(SOMEWHERE));
    // The same answer for everything, and nothing is checked.
    for (name, password) in [("alice", PASSWORD), ("alice", "wrong"), ("nobody", "wrong")] {
        let r = try_it(&h, name, password, from(SOMEWHERE, "")).await;
        assert_eq!(says(&r), MSG_PAUSED);
        assert_eq!(last_reason(&h), "source_paused");
    }
    assert_eq!(alice(&h).await.attempts, Default::default());
    // Colleagues at the same address who have been here before are not
    // affected, and neither is anybody elsewhere.
    assert!(is_in(
        &try_it(&h, "alice", PASSWORD, from(SOMEWHERE, "home")).await
    ));
    assert!(is_in(&try_it(&h, "alice", PASSWORD, from(HOME, "")).await));
    h.clock.advance(HOUR);
    assert!(is_in(
        &try_it(&h, "alice", PASSWORD, from(SOMEWHERE, "")).await
    ));
}

#[tokio::test]
async fn looking_for_holes_has_consequences() {
    let (h, _inbox) = site(NewBrowserCode::Never).await;
    for n in 0..20 {
        let path = format!("/backup-{n}.zip");
        h.p.wandered(&path, Some(SOMEWHERE)).unwrap();
    }
    let r = try_it(&h, "alice", PASSWORD, from(SOMEWHERE, "")).await;
    assert_eq!(says(&r), MSG_PAUSED);
    assert!(is_in(&try_it(&h, "alice", PASSWORD, from(HOME, "")).await));
}

// ---------------------------------------------------------------------------
// Decoys
// ---------------------------------------------------------------------------

/// An account that nobody uses, with a password that lies around somewhere.
async fn decoy_account(h: &H) -> User {
    let mut user = User::new(h.user.tenant_id, "backup-admin".into(), START);
    user.id = h.p.authority.decoy_account().unwrap();
    user.email = Some("backup@acme.example".into());
    user.password_hash = Some(h.p.hasher.hash("backup-2019!xy").unwrap());
    let user = h.signed(user);
    h.p.store.create_user(user.clone()).await.unwrap();
    user
}

#[tokio::test]
async fn a_decoy_account_tells_on_whoever_tries_it() {
    let (h, inbox) = site(NewBrowserCode::Never).await;
    let decoy = decoy_account(&h).await;
    assert!(is_in(&try_it(&h, "alice", PASSWORD, from(HOME, "")).await));
    let sent = inbox.kinds().len();
    let r = try_it(&h, "backup-admin", "backup-2019!xy", from(SOMEWHERE, "")).await;
    // They think that the password is an old one.
    assert_eq!(says(&r), MSG_BAD_CREDENTIALS);
    let used = recorded(&h, "decoy.used").pop().unwrap();
    assert_eq!(used.outcome, Outcome::Denied);
    assert_eq!(used.source_ip.as_deref(), Some(SOMEWHERE));
    assert_eq!(used.target, Some(decoy.id.to_string()));
    assert_eq!(used.details["password"], "right");
    assert!(h.p.audit.take_notable().contains(&used));
    assert_eq!(last_reason(&h), "decoy");
    // What they have collected elsewhere is of no use to them for a day.
    let r = try_it(&h, "alice", PASSWORD, from(SOMEWHERE, "")).await;
    assert_eq!(says(&r), MSG_PAUSED);
    h.clock.advance(24 * HOUR - 1);
    let r = try_it(&h, "alice", PASSWORD, from(SOMEWHERE, "")).await;
    assert_eq!(says(&r), MSG_PAUSED);
    assert!(is_in(&try_it(&h, "alice", PASSWORD, from(HOME, "")).await));

    // Knowing the name is suspicious, too.
    let r = try_it(&h, "backup-admin", "wrong", from("192.0.2.1", "")).await;
    assert_eq!(says(&r), MSG_BAD_CREDENTIALS);
    let used = recorded(&h, "decoy.used").pop().unwrap();
    assert_eq!(used.details["password"], "wrong");
    // Nobody writes to it.
    let kinds = inbox.kinds();
    assert!(
        kinds[sent..].iter().all(|k| *k == "new_sign_in"),
        "{kinds:?}"
    );
    assert!(recorded(&h, "auth.login").len() == 2);
}

/// Whether a password is right shows neither in the answer nor in what is
/// counted afterwards.
#[tokio::test]
async fn a_decoy_account_behaves_like_any_other() {
    let (h, _inbox) = site(NewBrowserCode::Never).await;
    let decoy = decoy_account(&h).await;
    for n in 0..6 {
        let password = ["backup-2019!xy", "wrong"][n % 2];
        for (net, name, password) in [(2, "backup-admin", password), (3, "alice", "wrong")] {
            let ip = format!("192.0.{net}.{n}");
            let r = try_it(&h, name, password, from(&ip, "")).await;
            assert_eq!(says(&r), MSG_BAD_CREDENTIALS);
        }
        let now = h.p.store.user(decoy.id).await.unwrap().unwrap();
        assert_eq!(now.attempts, alice(&h).await.attempts, "{n}");
    }
    let now = h.p.store.user(decoy.id).await.unwrap().unwrap();
    assert!(now.is_locked(Browser::New, START));
    // Nor does the store say so.
    let words = serde_json::to_string(&now).unwrap();
    assert!(!words.contains("decoy"), "{words}");
}

#[tokio::test]
async fn a_decoy_secret_tells_on_whoever_tries_it_anywhere() {
    let decoys = Decoys::new(DECOYS.into());
    let place = Place::named("old-wiki").unwrap();
    let secret = decoys.secret(Kind::ClientSecret, &place);
    let refresh = decoys.secret(Kind::RefreshToken, &place);
    let sender = || Sender {
        ip: Some(SOMEWHERE.into()),
        possession: None,
    };
    let creds = |client: &str, secret: &str| {
        Some(BasicCredentials {
            client_id: client.into(),
            client_secret: secret.into(),
        })
    };
    let some_request = || TokenRequest {
        grant_type: Some("refresh_token".into()),
        refresh_token: Some("x".into()),
        ..TokenRequest::default()
    };
    let check = |h: &H, what: &str| {
        let used = recorded(h, "decoy.used");
        assert_eq!(used.len(), 1, "{what}");
        assert_eq!(used[0].details["left_at"], "old-wiki", "{what}");
        assert_eq!(used[0].source_ip.as_deref(), Some(SOMEWHERE), "{what}");
        let paused = recorded(h, "attack.source_paused");
        assert_eq!(paused.len(), 1, "{what}");
        assert!(!format!("{used:?}").contains(&secret[8..]));
    };

    // As the secret of an application, whether that exists or not.
    for client in ["web", "spa", "no-such-client"] {
        let h = harness().await;
        let answers = [Kind::ClientSecret.generate(), secret.clone()].map(|s| {
            let sent = h.p.token(some_request(), creds(client, &s), sender());
            async { format!("{:?}", sent.await.unwrap_err()) }
        });
        let [ordinary, decoy] = answers;
        assert_eq!(ordinary.await, decoy.await, "they can't tell");
        check(&h, client);
    }
    // As somebody's session.
    let h = harness().await;
    let request = TokenRequest {
        refresh_token: Some(refresh.as_str().into()),
        ..some_request()
    };
    let r = h.p.token(request, web_creds(&h), sender()).await;
    assert_eq!(oauth_error(r), "invalid_grant");
    check(&h, "refresh token");
    // As an API key.
    let h = harness().await;
    let header = format!("Bearer {secret}");
    let presented = Presented {
        authorization: Some(&header),
        sender: sender(),
    };
    let r = h.p.authenticate_bearer(presented, "iams:account").await;
    assert!(matches!(r.unwrap(), Err(BearerError::InvalidToken(_))));
    check(&h, "bearer token");
    // To ask what a token is worth, or to end it.
    let h = harness().await;
    let request = IntrospectRequest::default();
    let r =
        h.p.introspect(request, creds("web", &secret), Some(SOMEWHERE));
    r.await.unwrap_err();
    check(&h, "introspection");
    let h = harness().await;
    let r = h.p.revoke(
        Default::default(),
        creds("web", &secret),
        Some(SOMEWHERE.into()),
    );
    r.await.unwrap_err();
    check(&h, "revocation");
}

#[tokio::test]
async fn ordinary_mistakes_are_no_decoys() {
    let h = harness().await;
    let other_site = Decoys::new([9; 32].into());
    let place = Place::named("wiki").unwrap();
    for secret in [
        "hunter2".to_string(),
        Kind::ClientSecret.generate(),
        other_site.secret(Kind::ClientSecret, &place),
        String::new(),
    ] {
        let creds = BasicCredentials {
            client_id: "web".into(),
            client_secret: secret.as_str().into(),
        };
        let r =
            h.p.token(TokenRequest::default(), Some(creds), Some(HOME.to_string()));
        assert_eq!(oauth_error(r.await), "invalid_client");
    }
    assert!(recorded(&h, "decoy.used").is_empty());
    assert!(recorded(&h, "attack.source_paused").is_empty());
}

#[tokio::test]
async fn bait_says_who_took_it() {
    let h = harness().await;
    let secret = h.p.authority.bait(HOME.into()).unwrap();
    assert_eq!(secret, h.p.authority.bait(HOME.into()).unwrap());
    assert_ne!(secret, h.p.authority.bait(SOMEWHERE.into()).unwrap());
    // Tried later, from another address.
    assert!(
        h.p.authority
            .check_decoy(secret, Some(SOMEWHERE.into()))
            .unwrap()
    );
    let used = recorded(&h, "decoy.used").pop().unwrap();
    assert_eq!(used.details["left_at"], "handed out to 203.0.113.9");
    assert_eq!(used.source_ip.as_deref(), Some(SOMEWHERE));
    assert!(h.p.authority.bait("not an address".into()).is_err());
}

// ---------------------------------------------------------------------------
// After a break-in
// ---------------------------------------------------------------------------

#[tokio::test]
async fn everybody_can_be_signed_out() {
    let (mut h, inbox) = site(NewBrowserCode::Never).await;
    let f = begin(&h).await;
    let done = enter(&h, &f, "alice", PASSWORD, from(HOME, "a")).await;
    let old = tokens(&h, &f, done).await;
    let link = inbox.0.lock().unwrap()[0].link.clone();
    let link = link.split_once("?t=").unwrap().1.to_string();
    let not_redeemed = begin(&h).await;
    let code = code_from(enter(&h, &not_redeemed, "alice", PASSWORD, from(HOME, "a")).await);
    assert!(h.p.open_alert_link(&link).await.unwrap().is_some());

    h.clock.advance(60);
    h.p.config.sign_ins_since = h.p.now();
    let refresh = || TokenRequest {
        grant_type: Some("refresh_token".into()),
        refresh_token: old.refresh_token.clone().map(Into::into),
        ..TokenRequest::default()
    };
    let redeem = || code_request(&code, &not_redeemed.verifier, WEB_REDIRECT);
    // First with an authority that knows nothing about it: the server refuses.
    let bearer = format!("Bearer {}", old.access_token);
    let r = h.p.userinfo(Some(bearer.as_str())).await.unwrap();
    assert!(matches!(r, Err(BearerError::Revoked)), "{r:?}");
    let request = IntrospectRequest {
        token: Some(old.access_token.as_str().into()),
        ..Default::default()
    };
    let r = h.p.introspect(request, web_creds(&h), None).await.unwrap();
    assert_eq!(r["active"], false);
    let r = h.p.token(redeem(), web_creds(&h), None).await;
    assert_eq!(oauth_error(r), "invalid_grant");

    h.apply_settings();
    assert!(h.p.open_alert_link(&link).await.unwrap().is_none());
    let r = h.p.token(refresh(), web_creds(&h), None).await;
    assert_eq!(oauth_error(r), "invalid_grant");
    // Signing in works as always, and what it gives.
    let f = begin(&h).await;
    let done = enter(&h, &f, "alice", PASSWORD, from(HOME, "a")).await;
    let new = tokens(&h, &f, done).await;
    let bearer = format!("Bearer {}", new.access_token);
    assert!(h.p.userinfo(Some(bearer.as_str())).await.unwrap().is_ok());
    let request = TokenRequest {
        refresh_token: new.refresh_token.map(Into::into),
        ..refresh()
    };
    h.clock.advance(1);
    h.p.token(request, web_creds(&h), None).await.unwrap();
}

/// A server that has been taken over can't forget about it: the authority goes
/// by its own settings.
#[tokio::test]
async fn the_authority_knows_who_was_signed_out() {
    let (mut h, _inbox) = site(NewBrowserCode::Never).await;
    let f = begin(&h).await;
    let done = enter(&h, &f, "alice", PASSWORD, from(HOME, "a")).await;
    let old = tokens(&h, &f, done).await;
    h.clock.advance(60);
    h.p.config.sign_ins_since = h.p.now();
    h.apply_settings();
    // The server goes on as if nothing had happened.
    h.p.config.sign_ins_since = 0;
    let request = TokenRequest {
        grant_type: Some("refresh_token".into()),
        refresh_token: old.refresh_token.map(Into::into),
        ..TokenRequest::default()
    };
    let r = h.p.token(request, web_creds(&h), None).await;
    let refused = format!("{r:?}");
    assert!(r.is_err(), "{refused}");

    let bearer = format!("Bearer {}", old.access_token);
    let caller = h.p.authenticate_bearer(Some(bearer.as_str()), "openid");
    let caller = caller.await.unwrap().unwrap();
    let mut after = alice(&h).await;
    after.revoke_access_tokens(h.p.now());
    let before = Some(Box::new(alice(&h).await));
    let r =
        h.p.authority
            .change_user(before, Box::new(after), caller.proof(vec![], None));
    assert!(matches!(r, Err(Refusal::Expired)), "{r:?}");
}
