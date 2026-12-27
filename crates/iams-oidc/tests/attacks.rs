//! Attacks on many accounts from many addresses, stolen passwords in new
//! browsers, and decoys: what IAMS notices and does by itself, and what goes on
//! as before for everybody else.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use common::*;
use iams_audit::{Outcome, Record};
use iams_core::UserId;
use iams_core::breached::{Near, PasswordScreen};
use iams_core::model::{Browser, LoginStage, Passkey, TotpEnrollment, User, UserStatus};
use iams_crypto::issued::Kind;
use iams_crypto::{b64, hash, hpke};
use iams_mfa::totp;
use iams_oidc::PasskeyPolicy;
use iams_oidc::alert::{Alert, AlertKind, AlertSink, Visitor};
use iams_oidc::authority::decoy::{Decoys, Place};
use iams_oidc::authority::{DECOY_BUT_RIGHT, Refusal, Sender, TOO_MANY, TYPED_PASSWORD, Typing};
use iams_oidc::authorize::AuthorizeOutcome;
use iams_oidc::bearer::{BearerError, Presented};
use iams_oidc::defence::{Entered, NewBrowserCode, sign};
use iams_oidc::introspect::IntrospectRequest;
use iams_oidc::login::{
    AgainForm, EmailCodeForm, LoginOutcome, MSG_BAD_CODE, MSG_BAD_CREDENTIALS, MSG_BAD_EMAIL_CODE,
    MSG_BUSY, MSG_EXPIRED, MSG_HELD_BACK, MSG_NEEDS_SCRIPT, MSG_PAUSED, MSG_TOO_MANY, PasswordForm,
    SecondFactorForm,
};
use iams_oidc::passkey::{MSG_BAD_PASSKEY, PasskeyForm};
use iams_oidc::queue::{Queue, Queues};
use iams_oidc::token::{BasicCredentials, TokenRequest, TokenResponse};
use iams_webauthn::testing::Authenticator;
use serde_json::json;
use tokio::task::JoinHandle;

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

/// The page that everybody gets in a new browser during an attack.
fn says_nothing(outcome: &LoginOutcome) -> bool {
    matches!(outcome, LoginOutcome::UndisclosedForm { error: None, .. })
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
    assert!(matches!(pending.stage, LoginStage::EmailCode { .. }));
    let all = serde_json::to_string(&pending).unwrap();
    assert!(!all.contains(&code) && !all.contains(&f.cookie));
    let with_cookie = format!("iams-email-code:{}:{code}", f.cookie);
    for guess in [
        code.clone(),
        format!("iams-email-code::{code}"),
        with_cookie,
    ] {
        assert!(!all.contains(&hash::fingerprint(&guess)));
    }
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

/// What strangers have tried still counts after a restart, but not against her.
#[tokio::test]
async fn restarts_do_not_keep_the_owner_out() {
    let (mut h, _inbox) = site(NewBrowserCode::Never).await;
    assert!(is_in(
        &try_it(&h, "alice", PASSWORD, from(HOME, "home")).await
    ));
    for _ in 0..4 {
        for _ in 0..12 {
            try_it(&h, "alice", "wrong", from(SOMEWHERE, "")).await;
        }
        h.clock.advance(1);
        h.p.authority = Arc::new(h.restarted());
        let r = try_it(&h, "alice", PASSWORD, from(SOMEWHERE, "")).await;
        assert_eq!(says(&r), MSG_BAD_CREDENTIALS);
        assert!(is_in(
            &try_it(&h, "alice", PASSWORD, from(HOME, "home")).await
        ));
    }
}

/// The key keeper gives strangers only so many tries, too. They come to the end of
/// them if an administrator lifts one lockout after the other.
#[tokio::test]
async fn what_strangers_use_up_is_not_the_owners() {
    let (h, _inbox) = site(NewBrowserCode::Never).await;
    let secret = with_app(&h).await;
    let sign_in = async |who: Visitor| {
        h.clock.advance(30);
        let f = begin(&h).await;
        let r = enter(&h, &f, "alice", PASSWORD, who.clone()).await;
        if !matches!(r, LoginOutcome::SecondFactorForm { .. }) {
            return r;
        }
        let code = totp::code_at(&secret, h.p.now(), &h.p.config.totp);
        enter_second(&h, &f, &code, who).await
    };
    assert!(is_in(&sign_in(from(HOME, "home")).await));
    for _ in 0..3 {
        for _ in 0..5 {
            try_it(&h, "alice", "wrong", from(SOMEWHERE, "")).await;
        }
        let now = h.p.now();
        change(&h, |u| u.unlock(now)).await;
        h.clock.advance(1);
    }
    assert_eq!(
        says(&sign_in(from(SOMEWHERE, "")).await),
        MSG_BAD_CREDENTIALS
    );
    assert_eq!(last_reason(&h), TOO_MANY);
    assert!(is_in(&sign_in(from(HOME, "home")).await));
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
    assert!(says_nothing(&r), "{r:?}");
    assert_eq!(inbox.kinds()[sent..], ["sign_in_code"]);
    // Nobody can be asked for a code without an address.
    change(&h, |u| u.email = None).await;
    let r = try_it(&h, "alice", PASSWORD, from(SOMEWHERE, "")).await;
    assert!(says_nothing(&r), "{r:?}");
    let held = recorded(&h, "auth.held_back").pop().unwrap();
    assert_eq!(held.actor, h.user.id.to_string());
    assert!(h.p.audit.take_notable().contains(&held));
    assert_eq!(alice(&h).await.attempts, Default::default());

    // It ends by itself.
    h.clock.advance(HOUR / 2 - 1);
    h.p.calm_down().await.unwrap();
    assert!(recorded(&h, "attack.ended").is_empty());
    h.clock.advance(1);
    h.p.calm_down().await.unwrap();
    h.p.calm_down().await.unwrap();
    let ended = recorded(&h, "attack.ended");
    assert_eq!(ended.len(), 1);
    // And one that was right, but led nowhere.
    assert_eq!(ended[0].details["wrong_passwords"], "31");
    // Whoever had the password then still has it. The owner puts that right by
    // signing in as ever.
    let r = enter_readable(&h, "alice", PASSWORD, from(SOMEWHERE, "")).await;
    assert_eq!(says(&r), MSG_HELD_BACK);
    let r = enter_readable(&h, "alice", PASSWORD, from(HOME, "home")).await;
    assert!(is_in(&r));
    let r = enter_readable(&h, "alice", PASSWORD, from(SOMEWHERE, "")).await;
    assert!(is_in(&r));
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

/// A passkey can't be guessed, so nobody has to be kept from trying.
#[tokio::test]
async fn a_passkey_works_where_passwords_are_paused() {
    let (mut h, _inbox) = site(NewBrowserCode::Always).await;
    passkeys_are_on(&mut h).await;
    let key = with_passkey(&h).await;
    for n in 0..10 {
        let name = format!("user{n}");
        try_it(&h, &name, "Summer2026!", from(SOMEWHERE, "")).await;
    }
    for _ in 0..5 {
        try_it(&h, "alice", "wrong", from(HOME, "")).await;
    }
    let r = try_it(&h, "alice", PASSWORD, from(SOMEWHERE, "")).await;
    assert_eq!(says(&r), MSG_PAUSED);
    assert!(alice(&h).await.is_locked(Browser::New, h.p.now()));
    let f = begin(&h).await;
    let r = use_passkey(&h, &f, &key, from(SOMEWHERE, "phone")).await;
    assert!(is_in(&r), "{r:?}");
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
    let (h, inbox) = site(NewBrowserCode::DuringAttacks).await;
    let decoy = decoy_account(&h).await;
    assert!(is_in(
        &try_it(&h, "alice", PASSWORD, from(HOME, "home")).await
    ));
    let sent = inbox.kinds().len();
    // Whoever knows no more than the name may have it from a list of usual ones.
    let r = try_it(&h, "backup-admin", "wrong", from("192.0.2.1", "")).await;
    assert_eq!(says(&r), MSG_BAD_CREDENTIALS);
    let used = recorded(&h, "decoy.used").pop().unwrap();
    assert_eq!(used.details["password"], "wrong");
    assert_eq!(recorded(&h, "attack.started").len(), 0);
    assert_eq!(recorded(&h, "attack.source_paused").len(), 1);

    let r = try_it(&h, "backup-admin", "backup-2019!xy", from(SOMEWHERE, "")).await;
    // They think that the password is an old one.
    assert_eq!(says(&r), MSG_BAD_CREDENTIALS);
    let used = recorded(&h, "decoy.used").pop().unwrap();
    assert_eq!(used.outcome, Outcome::Denied);
    assert_eq!(used.source_ip.as_deref(), Some(SOMEWHERE));
    assert_eq!(used.target, Some(decoy.id.to_string()));
    assert_eq!(used.details["password"], "right");
    assert!(h.p.audit.take_notable().contains(&used));
    assert_eq!(last_reason(&h), DECOY_BUT_RIGHT);
    // That one was left somewhere, and somebody has been there: everybody is on
    // guard at once.
    let started = recorded(&h, "attack.started").pop().unwrap();
    assert_eq!(started.details["sign"], sign::DECOY);

    // What they have collected elsewhere is of no use to them for a day. When
    // that begins says nothing about what it was that gave them away.
    let paused = recorded(&h, "attack.source_paused").pop().unwrap();
    assert_eq!(paused.source_ip.as_deref(), Some(SOMEWHERE));
    let begins: u64 = paused.details["from"].parse().unwrap();
    let after = begins - h.p.now();
    assert!((120..720).contains(&after), "{after}");
    let r = try_it(&h, "alice", PASSWORD, from(SOMEWHERE, "")).await;
    assert!(says_nothing(&r), "{r:?}");
    h.clock.advance(after);
    let r = try_it(&h, "alice", PASSWORD, from(SOMEWHERE, "")).await;
    assert_eq!(says(&r), MSG_PAUSED);
    h.clock.advance(24 * HOUR - 1);
    let r = try_it(&h, "alice", PASSWORD, from(SOMEWHERE, "")).await;
    assert_eq!(says(&r), MSG_PAUSED);
    // Nobody who has been there before is affected, or anywhere else.
    let r = try_it(&h, "alice", PASSWORD, from(SOMEWHERE, "home")).await;
    assert!(is_in(&r));
    h.p.calm_down().await.unwrap();
    assert!(is_in(&try_it(&h, "alice", PASSWORD, from(HOME, "")).await));

    // Nobody writes to it.
    let messages = inbox.0.lock().unwrap();
    let to_decoy = |a: &&Alert| a.username == "backup-admin";
    assert_eq!(messages.iter().skip(sent).filter(to_decoy).count(), 0);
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
            // The first right one is enough to put everybody on guard.
            match (n, name) {
                (0, "backup-admin") => assert_eq!(says(&r), MSG_BAD_CREDENTIALS),
                _ => assert!(says_nothing(&r), "{r:?}"),
            }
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
    let sender = || Sender::from(Some(SOMEWHERE.to_string()));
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
            .check_decoy(secret, Some(SOMEWHERE.into()), false)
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

// ---------------------------------------------------------------------------
// What an attacker learns, and what the owner hears
// ---------------------------------------------------------------------------

const MINUTE: u64 = 60;
const DAY: u64 = 24 * HOUR;

/// A colleague with nothing but a password.
async fn bob(h: &H) -> User {
    let mut bob = User::new(h.user.tenant_id, "bob".into(), START);
    bob.password_hash = Some(h.p.hasher.hash(PASSWORD).unwrap());
    let bob = h.signed(bob);
    h.p.store.create_user(bob.clone()).await.unwrap();
    bob
}

/// Gives alice an authenticator app.
async fn with_app(h: &H) -> Vec<u8> {
    let secret = totp::generate_secret();
    let sealed_secret = h.sealed_seed(h.user.id, &secret);
    change(h, |u| {
        u.mfa.totp = Some(TotpEnrollment {
            sealed_secret,
            last_used_step: None,
            enrolled_at: START,
        });
    })
    .await;
    secret.to_vec()
}

/// Anybody can have one, and alice isn't asked.
async fn passkeys_are_on(h: &mut H) {
    h.p.config.passkeys = PasskeyPolicy::Offer;
    h.apply_settings();
    change(h, |u| u.mfa.passkey_offer_after = u64::MAX).await;
}

fn registered(key: &Authenticator) -> Passkey {
    Passkey {
        credential_id: b64::encode(&key.credential_id),
        public_key: b64::encode(key.cose_key()),
        name: "phone".into(),
        sign_count: 0,
        synced: false,
        transports: Vec::new(),
        created_at: START,
        last_used_at: None,
    }
}

async fn with_passkey(h: &H) -> Authenticator {
    let key = Authenticator::new(ISSUER);
    change(h, |u| u.mfa.passkeys = vec![registered(&key)]).await;
    key
}

async fn use_passkey(h: &H, f: &Flow, key: &Authenticator, who: Visitor) -> LoginOutcome {
    use_passkey_of(h.user.id, h, f, key, who).await
}

async fn use_passkey_of(
    owner: UserId,
    h: &H,
    f: &Flow,
    key: &Authenticator,
    who: Visitor,
) -> LoginOutcome {
    let pending = h.raw.pending(&f.id).await.unwrap().unwrap();
    let got = key.get(&pending.webauthn_challenge);
    let form = PasskeyForm {
        pending: f.id.clone(),
        credential_id: b64::encode(&key.credential_id),
        client_data: b64::encode(&got.client_data),
        authenticator_data: b64::encode(&got.authenticator_data),
        signature: b64::encode(&got.signature),
        user_handle: b64::encode(owner.as_bytes()),
    };
    let done = h.p.submit_passkey(form, Some(&f.cookie), who);
    done.await.unwrap()
}

async fn enter_second(h: &H, f: &Flow, code: &str, who: Visitor) -> LoginOutcome {
    let form = SecondFactorForm {
        pending: f.id.clone(),
        code: code.into(),
    };
    let done = h.p.submit_second_factor(form, Some(&f.cookie), who);
    done.await.unwrap()
}

fn address(n: usize) -> String {
    format!("198.51.{}.{}", 101 + n / 250, 1 + n % 250)
}

/// So many wrong passwords that everybody is on guard.
async fn attack(h: &H) {
    spray(h, 30).await;
    assert!(!recorded(h, "attack.started").is_empty());
}

async fn wait(h: &H, secs: u64) {
    for _ in 0..secs / MINUTE {
        h.clock.advance(MINUTE);
        h.p.calm_down().await.unwrap();
    }
}

/// Everything that a page shows, but not what is random on every page.
fn shown(h: &H, f: &Flow, outcome: &LoginOutcome) -> String {
    let mut text = format!("{outcome:?}").replace(&f.id, "PENDING");
    if let LoginOutcome::UndisclosedForm {
        passkey: Some(p), ..
    }
    | LoginOutcome::PasswordForm {
        passkey: Some(p), ..
    } = outcome
    {
        text = text.replace(&p.challenge, "CHALLENGE");
    }
    if let LoginOutcome::PasswordForm { typing, .. } = outcome {
        text = text.replace(&typing.challenge, "TYPING");
    }
    assert!(!text.contains(&h.user.id.to_string()));
    text
}

/// Everything that somebody gets to see who enters this, and then goes on with
/// one code after the other until it is over.
async fn whole_story(h: &H, name: &str, password: &str, ip: &str) -> Vec<String> {
    let f = begin(h).await;
    let who = || from(ip, "thief");
    let mut story = vec![shown(h, &f, &enter(h, &f, name, password, who()).await)];
    for code in [
        "000000",
        "00000000",
        "AAAA-BBBB-CCCC-DDDD",
        "",
        "1",
        "2",
        "3",
    ] {
        let r = enter_code(h, &f, code, who()).await;
        story.push(shown(h, &f, &r));
    }
    story
}

#[tokio::test]
async fn an_attack_does_not_find_out_which_passwords_are_right() {
    let (h, _inbox) = site(NewBrowserCode::Always).await;
    bob(&h).await;
    for (name, change) in [
        (
            "carol",
            (|u| u.status = UserStatus::Disabled) as fn(&mut User),
        ),
        ("dave", |u| u.email = Some("dave@acme.example".into())),
        ("erin", |u| u.mfa.recovery_hashes = vec!["x".into()]),
    ] {
        let mut user = User::new(h.user.tenant_id, name.into(), START);
        user.password_hash = Some(h.p.hasher.hash(PASSWORD).unwrap());
        change(&mut user);
        h.p.store.create_user(h.signed(user)).await.unwrap();
    }
    with_app(&h).await;
    decoy_account(&h).await;
    attack(&h).await;
    let nobody = whole_story(&h, "nobody", "wrong", "192.0.2.100").await;
    assert!(nobody[0].starts_with("UndisclosedForm"), "{nobody:?}");
    assert!(nobody[1].contains(MSG_BAD_CODE), "{nobody:?}");
    assert!(
        nobody.last().unwrap().contains(MSG_TOO_MANY)
            || nobody.last().unwrap().contains(MSG_EXPIRED)
    );
    let tries = [
        ("alice", PASSWORD),
        ("alice", "wrong"),
        ("bob", PASSWORD),
        ("bob", PASSWORD),
        ("bob", "wrong"),
        ("carol", PASSWORD),
        ("dave", PASSWORD),
        ("dave", "wrong"),
        ("erin", PASSWORD),
        ("backup-admin", "backup-2019!xy"),
        ("backup-admin", "wrong"),
        ("", "wrong"),
    ];
    for (n, (name, password)) in tries.into_iter().enumerate() {
        let story = whole_story(&h, name, password, &address(n)).await;
        assert_eq!(story, nobody, "{name} {password}");
    }
    // Nor when the account is locked: after ten more, all of them are.
    for n in 0..10 {
        for name in ["alice", "bob", "dave"] {
            try_it(&h, name, "wrong", from(&address(100 + n), "")).await;
        }
    }
    for name in ["alice", "bob", "dave"] {
        let story = whole_story(&h, name, PASSWORD, &address(200)).await;
        assert_eq!(story, nobody, "{name}, locked");
    }
}

/// The page after the password is open while the server starts again. What lies
/// behind a right password doesn't count after that, but nobody hears of it.
#[tokio::test]
async fn a_restart_does_not_say_which_passwords_were_right() {
    let (mut h, inbox) = site(NewBrowserCode::Always).await;
    passkeys_are_on(&mut h).await;
    attack(&h).await;
    let key = Authenticator::new(ISSUER);
    let mut stories = Vec::new();
    let mut secret = None;
    // First with a code by e-mail, then with an app and a passkey.
    for n in 0..4 {
        if n == 2 {
            secret = Some(with_app(&h).await);
            change(&h, |u| u.mfa.passkeys = vec![registered(&key)]).await;
        }
        let password = [PASSWORD, "wrong"][n % 2];
        let device = format!("new {n}");
        let (f, who) = (begin(&h).await, || from(&address(n), &device));
        let r = enter(&h, &f, "alice", password, who()).await;
        assert!(says_nothing(&r), "{r:?}");
        let pending = h.raw.pending(&f.id).await.unwrap().unwrap();
        let LoginStage::Undisclosed { ticket, .. } = pending.stage else {
            panic!("{:?}", pending.stage)
        };
        assert_eq!(ticket.is_some(), n % 2 == 0);
        h.clock.advance(1);
        h.p.authority = Arc::new(h.restarted());
        // The page has a challenge from before that, too.
        let r = use_passkey(&h, &f, &key, who()).await;
        let mut story = vec![shown(&h, &f, &r)];
        assert!(story[0].contains(MSG_BAD_PASSKEY), "{story:?}");
        let right = match &secret {
            None => inbox.code(),
            Some(secret) => totp::code_at(secret, h.p.now(), &h.p.config.totp),
        };
        for code in [right, "000000".into()] {
            let r = enter_code(&h, &f, &code, who()).await;
            story.push(shown(&h, &f, &r));
        }
        assert!(story[1].contains(MSG_BAD_CODE), "{story:?}");
        stories.push(story);
        // Alice needs no password with her passkey, and has a new challenge.
        if n >= 2 {
            tokens(&h, &f, use_passkey(&h, &f, &key, who()).await).await;
        }
    }
    assert!(stories.iter().all(|s| *s == stories[0]), "{stories:#?}");

    // Where passkeys are only for the second step, there is nothing before it.
    h.p.config.passkeys = PasskeyPolicy::Off;
    h.apply_settings();
    h.clock.advance(h.p.config.lockout.lock_secs);
    let (f, who) = (begin(&h).await, || from(HOME, "new"));
    enter(&h, &f, "alice", PASSWORD, who()).await;
    let pending = h.raw.pending(&f.id).await.unwrap().unwrap();
    let LoginStage::Undisclosed { ticket, .. } = pending.stage else {
        panic!("{:?}", pending.stage)
    };
    assert!(ticket.is_some());
    h.clock.advance(1);
    h.p.authority = Arc::new(h.restarted());
    for _ in 0..2 {
        let r = use_passkey(&h, &f, &key, who()).await;
        assert!(shown(&h, &f, &r).contains(MSG_BAD_PASSKEY), "{r:?}");
    }
    assert!(recorded(&h, "system.keeper_alarm").is_empty());
}

/// A list of leaked passwords that is far away.
#[derive(Debug, Default)]
struct Slow {
    has_answered: Mutex<bool>,
    answer: Condvar,
}

impl PasswordScreen for Slow {
    fn near(&self, prefix: u32) -> std::io::Result<Option<Near>> {
        let has_answered = self.has_answered.lock().unwrap();
        let long = Duration::from_secs(20);
        let waited = self
            .answer
            .wait_timeout_while(has_answered, long, |done| !*done);
        drop(waited.unwrap());
        Ok(Some(Near::of(&[PASSWORD], prefix)))
    }
    fn edition(&self) -> std::io::Result<Option<String>> {
        Ok(Some("monday".into()))
    }
}

/// Only right passwords are looked up, so the time that it takes must not show.
#[tokio::test]
async fn nobody_waits_for_the_list_of_leaked_passwords_during_an_attack() {
    let (mut h, _inbox) = site(NewBrowserCode::Always).await;
    let list = Arc::new(Slow::default());
    h.p.breached = Some(list.clone());
    h.apply_settings();
    attack(&h).await;
    let answer = try_it(&h, "alice", PASSWORD, from(SOMEWHERE, ""));
    let answer = tokio::time::timeout(Duration::from_secs(10), answer).await;
    assert!(says_nothing(&answer.expect("it waits")));
    assert!(recorded(&h, "auth.breached_password").is_empty());
    *list.has_answered.lock().unwrap() = true;
    list.answer.notify_all();
    let is_known = async || recorded(&h, "auth.breached_password").len() == 1;
    until("it is found all the same", is_known).await;
}

#[tokio::test]
async fn people_get_in_with_a_new_browser_during_an_attack() {
    let (mut h, inbox) = site(NewBrowserCode::Always).await;
    passkeys_are_on(&mut h).await;
    attack(&h).await;
    let new = |n: u32| from(HOME, &format!("new {n}"));
    // With a code by e-mail.
    let f = begin(&h).await;
    assert!(says_nothing(
        &enter(&h, &f, "alice", PASSWORD, new(1)).await
    ));
    let done = enter_code(&h, &f, &inbox.code(), new(1)).await;
    tokens(&h, &f, done).await;
    // With an app, although somebody mistypes the password first.
    let secret = with_app(&h).await;
    let f = begin(&h).await;
    assert!(says_nothing(&enter(&h, &f, "alice", "wrong", new(2)).await));
    let code = totp::code_at(&secret, h.p.now(), &h.p.config.totp);
    let r = enter_code(&h, &f, &code, new(2)).await;
    assert!(matches!(r, LoginOutcome::UndisclosedForm { error: Some(m), .. } if m == MSG_BAD_CODE));
    let again = AgainForm {
        pending: f.id.clone(),
    };
    let r = h.p.start_again(again, Some(&f.cookie)).await.unwrap();
    let LoginOutcome::PasswordForm {
        error: None,
        typing,
        ..
    } = r
    else {
        panic!("{r:?}")
    };
    let f = Flow { typing, ..f };
    assert!(says_nothing(
        &enter(&h, &f, "alice", PASSWORD, new(2)).await
    ));
    tokens(&h, &f, enter_code(&h, &f, &code, new(2)).await).await;
    // With a passkey as the second step, by itself, and after a wrong password.
    let key = with_passkey(&h).await;
    for (n, password) in [(6, Some(PASSWORD)), (7, Some("wrong")), (8, None)] {
        let f = begin(&h).await;
        if let Some(password) = password {
            let r = enter(&h, &f, "alice", password, new(n)).await;
            assert!(says_nothing(&r), "{r:?}");
            // The page has a button for it, right or wrong.
            assert!(
                matches!(r, LoginOutcome::UndisclosedForm { passkey, .. } if passkey.is_some())
            );
        }
        tokens(&h, &f, use_passkey(&h, &f, &key, new(n)).await).await;
    }
    // Bob has mistyped his name, and it is his passkey that counts.
    let key_of_bob = Authenticator::new(ISSUER);
    let mut bob = bob(&h).await;
    bob.mfa.passkeys = vec![registered(&key_of_bob)];
    bob.mfa.passkey_offer_after = u64::MAX;
    h.put_user(bob.clone()).await;
    let f = begin(&h).await;
    assert!(says_nothing(
        &enter(&h, &f, "alice", PASSWORD, new(11)).await
    ));
    let r = use_passkey_of(bob.id, &h, &f, &key_of_bob, new(11)).await;
    tokens(&h, &f, r).await;
    let used = recorded(&h, "auth.passkey").pop().unwrap();
    assert_eq!(used.actor, bob.id.to_string());
    // Where passkeys are only for the second step, that is the one.
    h.p.config.passkeys = PasskeyPolicy::Off;
    h.apply_settings();
    for (n, password, is_right) in [(9, PASSWORD, true), (10, "wrong", false)] {
        let f = begin(&h).await;
        assert!(says_nothing(
            &enter(&h, &f, "alice", password, new(n)).await
        ));
        let r = use_passkey(&h, &f, &key, new(n)).await;
        assert_eq!(is_in(&r), is_right, "{r:?}");
    }
    // The passkey of somebody else is none.
    let f = begin(&h).await;
    enter(&h, &f, "alice", PASSWORD, new(5)).await;
    let other = Authenticator::new(ISSUER);
    let r = use_passkey(&h, &f, &other, new(5)).await;
    let is_common = |r: &LoginOutcome| matches!(r, LoginOutcome::UndisclosedForm { error: Some(m), .. } if *m == MSG_BAD_PASSKEY);
    assert!(is_common(&r), "{r:?}");
}

/// People in the browser they always use don't notice that there is an attack.
#[tokio::test]
async fn an_attack_changes_nothing_in_browsers_that_are_known() {
    let (mut h, _inbox) = site(NewBrowserCode::Never).await;
    passkeys_are_on(&mut h).await;
    let home = || from(HOME, "home");
    assert!(is_in(&try_it(&h, "alice", PASSWORD, home()).await));
    h.p.config.new_browser_code = NewBrowserCode::Always;
    attack(&h).await;
    let r = try_it(&h, "alice", "wrong", home()).await;
    assert_eq!(says(&r), MSG_BAD_CREDENTIALS);
    assert!(is_in(&try_it(&h, "alice", PASSWORD, home()).await));
    with_app(&h).await;
    let r = try_it(&h, "alice", PASSWORD, home()).await;
    assert!(matches!(r, LoginOutcome::SecondFactorForm { .. }), "{r:?}");
}

#[tokio::test]
async fn the_common_page_is_only_for_its_own_stage() {
    let (h, _inbox) = site(NewBrowserCode::Always).await;
    with_app(&h).await;
    let f = begin(&h).await;
    let again = AgainForm {
        pending: f.id.clone(),
    };
    let r = h.p.start_again(again.clone(), Some(&f.cookie)).await;
    assert_eq!(says(&r.unwrap()), MSG_EXPIRED);
    // Whoever is at the second step can't put it off either.
    enter(&h, &f, "alice", PASSWORD, from(HOME, "")).await;
    let r = h.p.start_again(again, Some(&f.cookie)).await;
    assert_eq!(says(&r.unwrap()), MSG_EXPIRED);
    // The way to the second step is closed for those who come from that page.
    attack(&h).await;
    let f = begin(&h).await;
    enter(&h, &f, "alice", PASSWORD, from(HOME, "")).await;
    let r = enter_second(&h, &f, "000000", from(HOME, "")).await;
    assert_eq!(says(&r), MSG_EXPIRED);
    // Another password takes going back, and a code without the right password
    // is on record.
    let f = begin(&h).await;
    enter(&h, &f, "alice", "wrong", from(HOME, "")).await;
    let r = enter(&h, &f, "alice", PASSWORD, from(HOME, "")).await;
    assert_eq!(says(&r), MSG_EXPIRED);
    enter_code(&h, &f, "12345678", from(HOME, "")).await;
    let tried = recorded(&h, "auth.code_for_nothing");
    assert_eq!(tried.len(), 1);
    assert_eq!(tried[0].actor, h.user.id.to_string());
    // Going back and forth is no way to more tries.
    let mut f = begin(&h).await;
    let mut tries = 0;
    let end = loop {
        // Each time another name from another network, so that no other limit
        // ends it.
        let (name, ip) = (format!("somebody{tries}"), format!("10.{tries}.0.1"));
        let r = enter(&h, &f, &name, "wrong", from(&ip, "")).await;
        assert!(says_nothing(&r), "{r:?}");
        tries += 1;
        let again = AgainForm {
            pending: f.id.clone(),
        };
        match h.p.start_again(again, Some(&f.cookie)).await.unwrap() {
            LoginOutcome::PasswordForm { typing, .. } if tries < 50 => f.typing = typing,
            other => break other,
        }
    };
    assert_eq!(tries, h.p.config.max_attempts_per_login);
    assert_eq!(says(&end), MSG_TOO_MANY);
}

#[tokio::test]
async fn a_password_found_in_an_attack_is_no_good_afterwards() {
    let (h, _inbox) = site(NewBrowserCode::Always).await;
    let bob = bob(&h).await;
    let get_in = async |ip: &str, device: &str| try_it(&h, "bob", PASSWORD, from(ip, device)).await;
    assert!(is_in(&get_in(HOME, "bob's").await));
    assert!(is_in(&get_in(HOME, "his phone").await));
    attack(&h).await;
    for _ in 0..3 {
        assert!(says_nothing(&get_in("192.0.2.200", "").await));
    }
    assert_eq!(recorded(&h, "auth.held_back").len(), 1, "said once");
    let held = recorded(&h, "auth.held_back").pop().unwrap();
    assert_eq!(held.details["username"], "bob");
    // Days later, the thief is still a thief.
    for _ in 0..3 {
        wait(&h, DAY).await;
        assert!(!recorded(&h, "attack.ended").is_empty());
        assert_eq!(says(&get_in("192.0.2.200", "").await), MSG_HELD_BACK);
    }
    // Strangers can't bring this about, because it takes the password.
    assert_eq!(alice(&h).await.held_back, None);
    // Bob turns up, and everything is as before.
    let load = async || h.p.store.user(bob.id).await.unwrap().unwrap();
    assert!(load().await.held_back.is_some());
    assert!(is_in(&get_in(HOME, "bob's").await));
    assert_eq!(load().await.held_back, None);
    assert!(is_in(&get_in(HOME, "his tablet").await));

    // An administrator can help, even while somebody goes on trying.
    attack_again(&h).await;
    assert!(says_nothing(&get_in("192.0.2.200", "").await));
    assert!(load().await.held_back.is_some());
    h.p.unlock(bob.id).await.unwrap();
    assert_eq!(load().await.held_back, None);
    // So does a new password.
    assert!(says_nothing(&get_in("192.0.2.200", "").await));
    let mut changed = load().await;
    let hash = h.p.hasher.hash("another one 77").unwrap();
    changed.change_password(hash, h.p.now(), false);
    assert_eq!(changed.held_back, None);
}

async fn attack_again(h: &H) {
    let before = recorded(h, "attack.started").len();
    for n in 0..30 {
        let (name, ip) = (format!("again{n}"), address(n));
        try_it(h, &name, "Autumn2026!", from(&ip, "")).await;
    }
    assert_eq!(recorded(h, "attack.started").len(), before + 1);
}

/// Where nobody is asked for codes, a password is enough as before. All that
/// the page then says is how to go on.
#[tokio::test]
async fn an_attack_changes_nothing_where_codes_are_switched_off() {
    let (h, _inbox) = site(NewBrowserCode::Never).await;
    bob(&h).await;
    attack(&h).await;
    assert!(is_in(&try_it(&h, "bob", PASSWORD, from(HOME, "")).await));
    assert!(says_nothing(
        &try_it(&h, "bob", "wrong", from(HOME, "")).await
    ));
}

#[tokio::test]
async fn an_attack_is_not_over_while_it_goes_on() {
    let (h, _inbox) = site(NewBrowserCode::Always).await;
    bob(&h).await;
    attack(&h).await;
    // Then one a minute for two hours, each from another address, by a tool that
    // knows nothing about IAMS.
    for minute in 0..120 {
        let (name, who) = (format!("name{minute}"), from(&address(minute), ""));
        let r = enter_readable(&h, &name, "Spring2026!", who).await;
        assert_eq!(says(&r), MSG_NEEDS_SCRIPT, "in minute {minute}");
        wait(&h, MINUTE).await;
    }
    let r = enter_readable(&h, "bob", PASSWORD, from("192.0.2.1", "")).await;
    assert_eq!(says(&r), MSG_NEEDS_SCRIPT);
    assert!(recorded(&h, "attack.ended").is_empty());
    wait(&h, HOUR).await;
    assert_eq!(recorded(&h, "attack.ended").len(), 1);
}

#[tokio::test]
async fn an_attack_does_not_hide_behind_people_who_sign_in_as_ever() {
    let (h, _inbox) = site(NewBrowserCode::Never).await;
    for n in 0..60 {
        let (name, visitor) = (format!("person{n}"), from(&address(n), &format!("own {n}")));
        let entered = Entered {
            tenant: h.user.tenant_id,
            name: &name,
            is_account: true,
            visitor: &visitor,
        };
        h.p.watch.fine(entered, false, h.p.now());
    }
    for _ in 0..200 {
        let r = try_it(&h, "alice", PASSWORD, from(HOME, "home")).await;
        assert!(is_in(&r));
    }
    attack(&h).await;
}

/// People at the same address have signed in all day, or the intruder has some
/// accounts of their own.
#[tokio::test]
async fn no_address_is_above_suspicion() {
    let (h, _inbox) = site(NewBrowserCode::Never).await;
    let own = |n: usize| (format!("own{n}"), from(SOMEWHERE, &format!("own {n}")));
    for is_new in [true, false] {
        for n in 0..12 {
            let (name, visitor) = own(n);
            let entered = Entered {
                tenant: h.user.tenant_id,
                name: &name,
                is_account: true,
                visitor: &visitor,
            };
            h.p.watch.fine(entered, is_new, h.p.now());
        }
    }
    for n in 0..13 {
        try_it(&h, &format!("user{n}"), "Summer2026!", from(SOMEWHERE, "")).await;
    }
    assert_eq!(recorded(&h, "attack.source_paused").len(), 1);
}

/// 29 accounts in twenty minutes, all day.
#[tokio::test]
async fn a_slow_attack_is_noticed() {
    let (h, _inbox) = site(NewBrowserCode::Never).await;
    let mut tried = 0;
    while recorded(&h, "attack.started").is_empty() {
        for _ in 0..29 {
            tried += 1;
            let ip = address(tried);
            try_it(
                &h,
                &format!("victim{tried}"),
                &format!("Guess {tried}"),
                from(&ip, ""),
            )
            .await;
        }
        let r = try_it(&h, "alice", PASSWORD, from(HOME, "home")).await;
        assert!(is_in(&r));
        assert!(tried < 100, "{tried} accounts, and nobody has noticed");
        wait(&h, 20 * MINUTE).await;
    }
    let started = recorded(&h, "attack.started").pop().unwrap();
    assert_eq!(started.details["sign"], sign::SLOWLY);
}

/// Nobody shares a typing error with nine others.
#[tokio::test]
async fn the_same_wrong_password_on_many_accounts_gives_an_attack_away() {
    let (h, _inbox) = site(NewBrowserCode::Always).await;
    let mut names = Vec::new();
    for n in 0..12 {
        let mut user = User::new(h.user.tenant_id, format!("staff{n}"), START);
        user.password_hash = Some(h.p.hasher.hash(PASSWORD).unwrap());
        h.p.store.create_user(h.signed(user)).await.unwrap();
        names.push(format!("staff{n}"));
    }
    let count = || recorded(&h, "attack.started").len();
    // Names that don't exist are no accounts, and an empty field no password.
    for (n, name) in names.iter().enumerate() {
        let gone = format!("former-{name}");
        try_it(&h, &gone, "Winter-2026!", from(&address(n), "")).await;
        try_it(&h, name, "", from(&address(50 + n), "")).await;
        wait(&h, 90 * MINUTE).await;
    }
    assert_eq!(count(), 0);
    // Nor is it an attack if they do it where they always sign in: perhaps they
    // all had the same one to begin with.
    for (n, name) in names.iter().enumerate() {
        let desk = || from(&address(n), &format!("desk {n}"));
        assert!(is_in(&try_it(&h, name, PASSWORD, desk()).await));
        try_it(&h, name, "Welcome-2026!", desk()).await;
    }
    assert_eq!(count(), 0);
    // One account every two hours, and other passwords in between.
    for (n, name) in names.iter().take(10).enumerate() {
        assert_eq!(count(), 0, "after {n}");
        try_it(&h, name, &format!("only here {n}"), from(&address(n), "")).await;
        try_it(&h, name, "Winter-2026!", from(&address(100 + n), "")).await;
        wait(&h, 2 * HOUR).await;
    }
    let started = recorded(&h, "attack.started").pop().unwrap();
    assert_eq!(started.details["sign"], sign::SAME_PASSWORD);
    // Nothing of it is written down.
    let all = format!("{:?}", h.audit.records());
    assert!(!all.contains("Winter-2026"));
}

#[tokio::test]
async fn the_owner_hears_that_somebody_has_the_password() {
    let (h, inbox) = site(NewBrowserCode::Always).await;
    let secret = with_app(&h).await;
    let told = || {
        inbox
            .kinds()
            .iter()
            .filter(|k| **k == "stopped_after_password")
            .count()
    };
    let stop = async |n: usize| {
        let r = try_it(&h, "alice", PASSWORD, from(&address(n), "")).await;
        assert!(matches!(r, LoginOutcome::SecondFactorForm { .. }), "{r:?}");
    };
    for day in 1..=3 {
        for n in 0..3 {
            stop(10 * day + n).await;
        }
        // They could still go on.
        wait(&h, h.p.config.login_ttl - MINUTE).await;
        assert_eq!(told(), day - 1);
        wait(&h, 2 * MINUTE).await;
        assert_eq!(told(), day, "once a day");
        stop(10 * day + 5).await;
        wait(&h, DAY).await;
        assert_eq!(told(), day);
    }
    let alert = inbox.0.lock().unwrap().last().unwrap().clone();
    assert!(!alert.link.is_empty());
    assert!(alert.ip.is_some());

    // The owner themselves takes a while, or begins again.
    let f = begin(&h).await;
    enter(&h, &f, "alice", PASSWORD, from(HOME, "laptop")).await;
    let f = begin(&h).await;
    enter(&h, &f, "alice", PASSWORD, from(HOME, "laptop")).await;
    wait(&h, 2 * MINUTE).await;
    let code = totp::code_at(&secret, h.p.now(), &h.p.config.totp);
    assert!(is_in(
        &enter_second(&h, &f, &code, from(HOME, "laptop")).await
    ));
    wait(&h, DAY).await;
    assert_eq!(told(), 3);
    // Known browsers are no news.
    try_it(&h, "alice", PASSWORD, from(HOME, "laptop")).await;
    wait(&h, DAY).await;
    assert_eq!(told(), 3);
    // Nor is a password that is another one by now.
    stop(50).await;
    wait(&h, MINUTE).await;
    let (hash, now) = (h.p.hasher.hash("another one").unwrap(), h.p.now());
    change(&h, |u| {
        u.change_password(hash, now, false);
        u.revoke_access_tokens(now);
    })
    .await;
    wait(&h, DAY).await;
    assert_eq!(told(), 3);
}

/// Whoever gets a code by e-mail knows already.
#[tokio::test]
async fn the_owner_hears_it_once() {
    let (h, inbox) = site(NewBrowserCode::Always).await;
    try_it(&h, "alice", PASSWORD, from(SOMEWHERE, "")).await;
    wait(&h, DAY).await;
    assert_eq!(inbox.kinds(), ["sign_in_code"]);
}

/// A list of passwords that are right, and an app on every account: nobody gets
/// in, and nothing is wrong. That is an attack all the same.
#[tokio::test]
async fn right_passwords_that_lead_nowhere_count() {
    let (h, _inbox) = site(NewBrowserCode::Always).await;
    for n in 0..30 {
        let mut user = User::new(h.user.tenant_id, format!("staff{n}"), START);
        user.password_hash = Some(h.p.hasher.hash(PASSWORD).unwrap());
        user.email = Some(format!("staff{n}@acme.example"));
        h.p.store.create_user(h.signed(user)).await.unwrap();
        let r = try_it(&h, &format!("staff{n}"), PASSWORD, from(&address(n), "")).await;
        assert!(asks_for_code(&r));
    }
    assert!(recorded(&h, "attack.started").is_empty());
    wait(&h, h.p.config.login_ttl + MINUTE).await;
    assert_eq!(recorded(&h, "attack.started").len(), 1);
}

// ---------------------------------------------------------------------------
// Codes
// ---------------------------------------------------------------------------

/// Tries codes for a day, as many as it can. With `quietly`, the wrong answer
/// that locks the account is a password. Returns how many codes were checked.
async fn guess_codes_for_a_day(h: &H, secret: &[u8], quietly: bool) -> usize {
    let thief = || from("192.0.2.1", "");
    let end = h.p.now() + DAY;
    let mut checked = 0;
    while h.p.now() < end {
        let f = begin(h).await;
        let r = enter(h, &f, "alice", PASSWORD, thief()).await;
        if !matches!(r, LoginOutcome::SecondFactorForm { .. }) {
            h.clock.advance(15 * MINUTE);
            continue;
        }
        for _ in 0..if quietly { 4 } else { 5 } {
            // Any but the right ones.
            let right = totp::code_at(secret, h.p.now(), &h.p.config.totp);
            let code = if right.starts_with('0') {
                "999999"
            } else {
                "000000"
            };
            enter_second(h, &f, code, thief()).await;
            checked += 1;
        }
        if quietly {
            try_it(h, "alice", "wrong", thief()).await;
        }
    }
    checked
}

/// Whoever has the password can try codes, and the owner should know, whatever
/// the last try was.
#[tokio::test]
async fn trying_codes_is_never_a_secret() {
    let (h, inbox) = site(NewBrowserCode::Always).await;
    let secret = with_app(&h).await;
    let checked = guess_codes_for_a_day(&h, &secret, true).await;
    let kinds = inbox.kinds();
    let told = kinds.iter().filter(|k| **k == "second_factor_lockout");
    assert!(told.count() >= checked / 4, "{checked} codes: {kinds:?}");
}

#[tokio::test]
async fn trying_codes_from_the_mail_is_no_secret_either() {
    let (h, inbox) = site(NewBrowserCode::Always).await;
    let f = begin(&h).await;
    enter(&h, &f, "alice", PASSWORD, from(SOMEWHERE, "")).await;
    for _ in 0..4 {
        enter_code(&h, &f, "1", from(SOMEWHERE, "")).await;
    }
    try_it(&h, "alice", "wrong", from(SOMEWHERE, "")).await;
    assert_eq!(inbox.kinds(), ["sign_in_code", "second_factor_lockout"]);
}

/// NIST SP 800-63B: no more than 100 wrong ones in a row for one account.
#[tokio::test]
async fn codes_cannot_be_tried_forever() {
    let (h, _inbox) = site(NewBrowserCode::Always).await;
    let secret = with_app(&h).await;
    for (day, most) in [(1, 35), (2, 10), (3, 10)] {
        let checked = guess_codes_for_a_day(&h, &secret, day % 2 == 0).await;
        assert!(checked <= most, "{checked} on day {day}");
    }
}

/// The pauses get longer for whoever has the password, and for nobody else.
#[tokio::test]
async fn longer_pauses_never_keep_the_owner_out() {
    let (mut h, _inbox) = site(NewBrowserCode::Never).await;
    passkeys_are_on(&mut h).await;
    let secret = with_app(&h).await;
    let sign_in = async |device: &str| {
        let f = begin(&h).await;
        let r = enter(&h, &f, "alice", PASSWORD, from(HOME, device)).await;
        if !matches!(r, LoginOutcome::SecondFactorForm { .. }) {
            return r;
        }
        h.clock.advance(MINUTE);
        let code = totp::code_at(&secret, h.p.now(), &h.p.config.totp);
        enter_second(&h, &f, &code, from(HOME, device)).await
    };
    assert!(is_in(&sign_in("home").await));
    // Strangers with wrong passwords: always as long as before.
    for _ in 0..10 {
        for _ in 0..5 {
            try_it(&h, "alice", "wrong", from(SOMEWHERE, "")).await;
        }
        let user = alice(&h).await;
        let until = user.attempts.locked_until.unwrap();
        assert_eq!(until - h.p.now(), h.p.config.lockout.lock_secs);
        h.clock.advance(h.p.config.lockout.lock_secs);
    }
    // A thief with the password, and codes.
    let thief = async || {
        let f = begin(&h).await;
        enter(&h, &f, "alice", PASSWORD, from(SOMEWHERE, "")).await;
        for _ in 0..5 {
            enter_second(&h, &f, "1", from(SOMEWHERE, "")).await;
        }
        alice(&h).await.attempts.locked_until.unwrap() - h.p.now()
    };
    for pause in [900, 900, 900, HOUR, 4 * HOUR, DAY, DAY] {
        assert_eq!(thief().await, pause);
        // The owner has their own tries in the browser they use.
        assert!(is_in(&sign_in("home").await));
        h.clock.advance(pause - MINUTE);
    }
    assert_eq!(thief().await, DAY);
    // A passkey has nothing to do with any of this.
    let key = with_passkey(&h).await;
    let f = begin(&h).await;
    let r = use_passkey(&h, &f, &key, from(HOME, "phone")).await;
    assert!(is_in(&r), "{r:?}");
    change(&h, |u| u.mfa.passkeys.clear()).await;
    // A new password ends it: the thief's is no good any more.
    let mut user = alice(&h).await;
    assert!(user.is_locked(Browser::New, h.p.now()));
    user.change_password("x".into(), h.p.now(), false);
    assert!(!user.is_locked(Browser::New, h.p.now()));
    // In a browser that is known, wrong codes take no longer than ever.
    h.clock.advance(DAY);
    for _ in 0..6 {
        let f = begin(&h).await;
        enter(&h, &f, "alice", PASSWORD, from(HOME, "home")).await;
        for _ in 0..5 {
            enter_second(&h, &f, "1", from(HOME, "home")).await;
        }
        let user = alice(&h).await;
        let until = user.known_attempts.locked_until.unwrap();
        assert_eq!(until - h.p.now(), h.p.config.lockout.lock_secs);
        h.clock.advance(h.p.config.lockout.lock_secs);
    }
    assert!(is_in(&sign_in("home").await));
}

// ---------------------------------------------------------------------------
// More than can be checked
// ---------------------------------------------------------------------------

/// More than would have their turn within two seconds.
const CROWD: usize = 60;

async fn until(what: &str, is_so: impl AsyncFn() -> bool) {
    for _ in 0..3000 {
        if is_so().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("this takes too long: {what}");
}

/// Until each of the crowd is in line or was sent away. Then the line is as long
/// as it gets.
async fn until_full<T>(queue: &Queue, crowd: &[JoinHandle<T>]) {
    let is_settled = async || {
        let sent_away = crowd.iter().filter(|t| t.is_finished()).count();
        sent_away > 0 && sent_away + queue.waiting().1 == CROWD
    };
    until("the crowd", is_settled).await;
}

#[tokio::test]
async fn when_too_many_come_owners_go_first_and_nothing_is_counted() {
    let (mut h, _inbox) = site(NewBrowserCode::Never).await;
    h.p.config.attack_accounts = 0;
    let one = std::num::NonZeroUsize::MIN;
    h.p.queues = Arc::new(Queues::new(one, one));
    let h = Arc::new(h);
    assert!(is_in(
        &try_it(&h, "alice", PASSWORD, from(HOME, "home")).await
    ));
    let busy = h.p.queues.passwords.turn(None).await.unwrap();
    let (before, records) = (alice(&h).await, h.audit.records().len());
    // Some wait. The next ones are told at once.
    let mut strangers = Vec::new();
    for n in 0..CROWD {
        let (h, f) = (h.clone(), begin(&h).await);
        let who = from(&address(n), "");
        strangers.push(tokio::spawn(async move {
            enter(&h, &f, "nobody", "wrong", who).await
        }));
    }
    until_full(&h.p.queues.passwords, &strangers).await;
    let f = begin(&h).await;
    for name in ["alice", "nobody"] {
        for password in [PASSWORD, "wrong"] {
            for _ in 0..10 {
                let r = enter(&h, &f, name, password, from(SOMEWHERE, "")).await;
                assert_eq!(says(&r), MSG_BUSY);
            }
        }
    }
    assert_eq!(alice(&h).await, before, "nothing has been counted");
    assert_eq!(h.audit.records().len(), records);
    let owner = {
        let h = h.clone();
        tokio::spawn(async move { try_it(&h, "alice", PASSWORD, from(HOME, "home")).await })
    };
    let is_first = async || h.p.queues.passwords.waiting().0 == 1;
    until("the owner is in line", is_first).await;
    drop(busy);
    assert!(is_in(&owner.await.unwrap()));
    let mut order = Vec::new();
    let mut sent_away = 0;
    for r in strangers {
        sent_away += usize::from(says(&r.await.unwrap()) == MSG_BUSY);
    }
    assert!((1..CROWD).contains(&sent_away), "{sent_away}");
    for r in &h.audit.records()[records..] {
        if r.action == "auth.password" {
            order.push(r.outcome);
        }
    }
    // One or two others may be faster with what comes after their turn.
    let owner_was = order.iter().position(|o| *o == Outcome::Success);
    assert!(owner_was.unwrap() < 3, "{order:?}");
    // How many fit into the line depends on how fast this machine is.
    assert_eq!(order.len(), CROWD - sent_away + 1, "{order:?}");
    // The page that said so is still good.
    let r = enter(&h, &f, "alice", PASSWORD, from(SOMEWHERE, "")).await;
    assert!(is_in(&r), "{r:?}");
}

#[tokio::test]
async fn a_whole_network_of_addresses_is_no_way_around_the_limit() {
    let (mut h, _inbox) = site(NewBrowserCode::Never).await;
    h.p.config.network_tries_per_minute = 10;
    h.p.config.attack_accounts = 0;
    passkeys_are_on(&mut h).await;
    let key = Authenticator::new(ISSUER);
    let inside = |n: usize| format!("2001:db8:77:{n:x}::1");
    assert!(is_in(
        &try_it(&h, "alice", PASSWORD, from(&inside(0), "home")).await
    ));
    let mut checked = 0;
    for n in 0..200 {
        let r = try_it(&h, &format!("user{n}"), "wrong", from(&inside(n * 64), "")).await;
        checked += usize::from(says(&r) != MSG_BUSY);
    }
    assert!((39..=40).contains(&checked), "{checked}");
    // The owner lives there, too.
    assert!(is_in(
        &try_it(&h, "alice", PASSWORD, from(&inside(1), "home")).await
    ));
    change(&h, |u| u.mfa.passkeys = vec![registered(&key)]).await;
    let f = begin(&h).await;
    assert!(is_in(
        &use_passkey(&h, &f, &key, from(&inside(2), "")).await
    ));
    // Nobody else is affected, and it is over in a minute.
    let r = try_it(&h, "nobody", "wrong", from("2001:db8:78::1", "")).await;
    assert_ne!(says(&r), MSG_BUSY);
    h.clock.advance(MINUTE);
    let r = try_it(&h, "nobody", "wrong", from(&inside(3), "")).await;
    assert_ne!(says(&r), MSG_BUSY);
}

/// Whoever sends wrong secrets of applications keeps neither people nor
/// applications waiting.
#[tokio::test]
async fn wrong_secrets_use_up_nothing_but_their_own_share() {
    let (mut h, _inbox) = site(NewBrowserCode::Never).await;
    let one = std::num::NonZeroUsize::MIN;
    h.p.queues = Arc::new(Queues::new(one, one));
    let h = Arc::new(h);
    let ask = async |secret: &str| {
        let creds = BasicCredentials {
            client_id: "web".into(),
            client_secret: secret.into(),
        };
        let request = code_request("no code", &pkce().0, WEB_REDIRECT);
        oauth_error(h.p.token(request, Some(creds), None).await)
    };
    // The secret is right, though the code is not.
    assert_eq!(ask(&h.web_secret).await, "invalid_grant");
    let _busy = h.p.queues.secrets.turn(None).await.unwrap();
    let waiting: Vec<_> = (0..CROWD)
        .map(|n| {
            let h = h.clone();
            tokio::spawn(async move {
                let creds = BasicCredentials {
                    client_id: "web".into(),
                    client_secret: format!("wrong {n}").as_str().into(),
                };
                let request = code_request("no code", &pkce().0, WEB_REDIRECT);
                h.p.token(request, Some(creds), None).await
            })
        })
        .collect();
    until_full(&h.p.queues.secrets, &waiting).await;
    assert_eq!(ask("wrong").await, "temporarily_unavailable");
    assert_eq!(ask(&h.web_secret).await, "invalid_grant");
    assert!(is_in(&try_it(&h, "alice", PASSWORD, from(HOME, "")).await));
    drop(waiting);
}
