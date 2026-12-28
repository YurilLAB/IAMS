//! An alarm of the key keeper says that somebody may have taken over the server. So
//! nobody can set one off through a server that is still itself: not by pressing a
//! button twice, not by doing two things at the same time, and not by trying.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use iams_core::MemoryStore;
use iams_core::model::{TotpEnrollment, User};
use iams_core::password::PasswordHasher;
use iams_oidc::alert::{Alert, AlertKind, AlertSink, Secured, Visitor};
use iams_oidc::authority::{Passwords, Typed, Typing};
use iams_oidc::authorize::AuthorizeOutcome;
use iams_oidc::defence::NewBrowserCode;
use iams_oidc::login::{EmailCodeForm, LoginOutcome, MSG_EXPIRED, PasswordForm, SecondFactorForm};
use iams_oidc::{Provider, ProviderError};
use parking_lot::Mutex;

const HOME: &str = "203.0.113.9";
const NEW: &str = "something new entirely";

#[derive(Debug, Default)]
struct Inbox(Mutex<Vec<Alert>>);

impl AlertSink for Inbox {
    fn deliver(&self, alert: Alert) {
        self.0.lock().push(alert);
    }
}

impl Inbox {
    fn code(&self) -> String {
        let all = self.0.lock();
        let code = all.iter().rev().find_map(|a| match &a.kind {
            AlertKind::SignInCode { code } => Some(code.to_string()),
            _ => None,
        });
        code.expect("a code")
    }

    /// What is in the latest link.
    fn token(&self) -> String {
        let all = self.0.lock();
        let (_, token) = all.last().unwrap().link.split_once("?t=").unwrap();
        token.to_string()
    }
}

fn mail(h: &mut H) -> Arc<Inbox> {
    let inbox = Arc::new(Inbox::default());
    h.p.alerts = Some(inbox.clone());
    inbox
}

fn alarms(h: &H) -> Vec<String> {
    let records = h.audit.records().into_iter();
    let alarms = records.filter(|r| r.action == "system.keeper_alarm");
    alarms.map(|r| r.details["tried_to"].clone()).collect()
}

fn count(h: &H, action: &str) -> usize {
    let records = h.audit.records();
    records.iter().filter(|r| r.action == action).count()
}

fn with(device: &str) -> Visitor {
    Visitor {
        ip: Some(HOME.into()),
        device: Some(device.into()),
        ..Visitor::default()
    }
}

struct Flow {
    pending: String,
    cookie: String,
    typing: Typing,
}

async fn begin(h: &H) -> Flow {
    let (_, challenge) = pkce();
    let params = params("web", WEB_REDIRECT, "openid", &challenge);
    let AuthorizeOutcome::Login {
        pending,
        flow_secret: cookie,
        typing,
        ..
    } = h.p.authorize(params).await.unwrap()
    else {
        panic!("no page");
    };
    Flow {
        pending: pending.id,
        cookie,
        typing,
    }
}

async fn enter(p: &Provider, f: &Flow, pw: &str, who: Visitor) -> LoginOutcome {
    enter_as("alice", p, f, pw, who).await
}

async fn enter_as(name: &str, p: &Provider, f: &Flow, pw: &str, who: Visitor) -> LoginOutcome {
    let form = PasswordForm {
        pending: f.pending.clone(),
        username: name.into(),
        password: "".into(),
        sealed: encrypt(&f.typing, pw),
    };
    p.submit_password(form, Some(&f.cookie), who).await.unwrap()
}

async fn enter_code(
    p: &Provider,
    f: &Flow,
    code: &str,
    who: Visitor,
) -> Result<LoginOutcome, ProviderError> {
    let form = EmailCodeForm {
        pending: f.pending.clone(),
        code: code.into(),
    };
    p.submit_email_code(form, Some(&f.cookie), who).await
}

/// Alice has an authenticator app, which counts from then on.
async fn add_app(h: &H, counts_from: u64) {
    let sealed_secret = h.sealed_seed(h.user.id, &[1; 20]);
    let mut user = alice(h).await;
    user.mfa.totp = Some(TotpEnrollment {
        sealed_secret,
        last_used_step: None,
        enrolled_at: h.clock_now(),
        counts_from,
    });
    h.put_user(user).await;
}

async fn alice(h: &H) -> User {
    h.p.store.user(h.user.id).await.unwrap().unwrap()
}

trait Now {
    fn clock_now(&self) -> u64;
}

impl Now for H {
    fn clock_now(&self) -> u64 {
        iams_core::Clock::now(&*self.clock)
    }
}

/// Somebody signs in at another computer, up to the page for the code from the mail.
/// Before they type it, they add an authenticator app here.
#[tokio::test]
async fn an_app_added_before_the_code_from_the_mail_is_typed() {
    let mut h = harness().await;
    h.p.config.new_browser_code = NewBrowserCode::Always;
    let inbox = mail(&mut h);
    let f = begin(&h).await;
    let page = enter(&h.p, &f, PASSWORD, with("new")).await;
    assert!(matches!(page, LoginOutcome::EmailCodeForm { .. }));
    add_app(&h, 0).await;
    let done = enter_code(&h.p, &f, &inbox.code(), with("new")).await;
    // The code is not enough any more, so they begin again.
    let done = done.unwrap();
    assert!(
        matches!(done, LoginOutcome::Failed(MSG_EXPIRED)),
        "{done:?}"
    );
    assert_eq!(alarms(&h), [""; 0]);
    assert_eq!(count(&h, "auth.login"), 0);

    // They have to show the app now, and then it works.
    let f = begin(&h).await;
    let page = enter(&h.p, &f, PASSWORD, with("new")).await;
    assert!(
        matches!(page, LoginOutcome::SecondFactorForm { .. }),
        "{page:?}"
    );
}

/// The same while the page doesn't say whether the password was right. Neither does
/// it say so now.
#[tokio::test]
async fn an_app_added_during_an_attack_gives_nothing_away() {
    let mut h = harness().await;
    h.p.config.new_browser_code = NewBrowserCode::Always;
    let inbox = mail(&mut h);
    for n in 0..30 {
        let f = begin(&h).await;
        let who = Visitor {
            ip: Some(format!("192.0.2.{n}")),
            ..with(&format!("tool {n}"))
        };
        enter_as(&format!("guess{n}"), &h.p, &f, "Summer2026!", who).await;
    }
    assert_eq!(count(&h, "attack.started"), 1);
    let f = begin(&h).await;
    enter(&h.p, &f, PASSWORD, with("new")).await;
    add_app(&h, 0).await;
    let right = enter_code(&h.p, &f, &inbox.code(), with("new")).await;
    let g = begin(&h).await;
    enter(&h.p, &g, "wrong", with("new")).await;
    let wrong = enter_code(&h.p, &g, "00000000", with("new")).await;
    let error = |done| match done {
        Ok(LoginOutcome::UndisclosedForm { error, .. }) => error,
        other => panic!("{other:?}"),
    };
    let (right, wrong) = (error(right), error(wrong));
    assert!(right.is_some());
    assert_eq!(right, wrong);
    assert_eq!(alarms(&h), [""; 0]);
}

/// The server has looked at the account, and a moment later the key keeper does.
/// Whichever moment it is, an app that begins to count in between sets off nothing,
/// and whoever has the app gets in.
#[tokio::test]
async fn an_app_that_begins_to_count_during_a_sign_in() {
    let mut with_factor = 0;
    for before in 0..25 {
        let mut h = harness().await;
        mail(&mut h);
        let f = begin(&h).await;
        let from = h.clock_now() + 100;
        add_app(&h, from).await;
        h.clock.set(from - before);
        // A second goes by between any two looks.
        h.clock.tick(1);
        let done = enter(&h.p, &f, PASSWORD, with("laptop")).await;
        h.clock.tick(0);
        assert_eq!(alarms(&h), [""; 0], "{before}: {done:?}");
        if matches!(done, LoginOutcome::Redirect(_, _)) {
            continue;
        }
        assert!(
            matches!(done, LoginOutcome::SecondFactorForm { .. }),
            "{before}: {done:?}"
        );
        with_factor += 1;
        h.clock.set(from + 100);
        let code = iams_mfa::totp::code_at(&[1; 20], h.clock_now(), &h.p.config.totp);
        let form = SecondFactorForm {
            pending: f.pending.clone(),
            code: code.into(),
        };
        let done =
            h.p.submit_second_factor(form, Some(&f.cookie), with("laptop"));
        let done = done.await.unwrap();
        assert!(matches!(done, LoginOutcome::Redirect(_, _)), "{done:?}");
        assert_eq!(alarms(&h), [""; 0]);
    }
    assert!((2..24).contains(&with_factor), "{with_factor}");
}

/// In a store that takes a while, like a database.
async fn slow() -> H {
    let store = MemoryStore::default().with_write_delay(Duration::from_millis(100));
    harness_with_store(PasswordHasher::insecure_fast_for_tests(), store).await
}

/// "This wasn't me", with a new password: whoever presses that button twice sends the
/// same thing twice, and the second one may come while the first is being saved.
#[tokio::test(flavor = "multi_thread")]
async fn the_button_for_a_new_password_pressed_twice() {
    let mut h = slow().await;
    let inbox = mail(&mut h);
    let f = begin(&h).await;
    enter(&h.p, &f, PASSWORD, with("thief")).await;
    let token = inbox.token();
    let press = |after: u64| {
        let (p, token) = (&h.p, &token);
        async move {
            tokio::time::sleep(Duration::from_millis(after)).await;
            let typed = Typed::Readable(Passwords {
                password: PASSWORD.into(),
                new_password: Some(NEW.into()),
            });
            let done = p.secure_account(token, typed, true, with("laptop"));
            done.await.unwrap()
        }
    };
    let all: [Secured; 4] = tokio::join!(press(0), press(0), press(10), press(40)).into();
    let done = all.iter().filter(|d| matches!(d, Secured::Done { .. }));
    assert_eq!(done.count(), 1, "{all:?}");
    assert_eq!(alarms(&h), [""; 0]);
}

/// The passwords are hashed with other settings since the last start. Whoever signs in
/// gets a new hash, and may do so in two windows at once.
#[tokio::test(flavor = "multi_thread")]
async fn two_sign_ins_that_both_renew_the_hash() {
    let h = slow().await;
    let mut user = alice(&h).await;
    let old = PasswordHasher::new(128, 2, 1).unwrap();
    user.password_hash = Some(old.hash(PASSWORD).unwrap());
    h.put_user(user).await;
    let before = alice(&h).await.password_hash;
    let sign_in = |after: u64| {
        let h = &h;
        async move {
            let f = begin(h).await;
            tokio::time::sleep(Duration::from_millis(after)).await;
            enter(&h.p, &f, PASSWORD, with("laptop")).await
        }
    };
    let all: [LoginOutcome; 4] =
        tokio::join!(sign_in(0), sign_in(30), sign_in(60), sign_in(90)).into();
    let is_in = |done: &&LoginOutcome| matches!(done, LoginOutcome::Redirect(_, _));
    assert_eq!(all.iter().filter(is_in).count(), 4, "{all:?}");
    assert_ne!(alice(&h).await.password_hash, before);
    assert_eq!(alarms(&h), [""; 0]);
}

/// Strangers lock the account, and the owner lifts that with the link from a mail and a
/// new password, as often as they like.
#[tokio::test]
async fn an_owner_who_takes_the_account_back_again_and_again() {
    let mut h = harness().await;
    let inbox = mail(&mut h);
    let f = begin(&h).await;
    enter(&h.p, &f, PASSWORD, with("somewhere")).await;
    let mut now = PASSWORD.to_string();
    for n in 0..12 {
        h.clock.advance(2);
        for m in 0..5 {
            let f = begin(&h).await;
            enter(&h.p, &f, &format!("guess {n} {m}"), with("thief")).await;
        }
        let next = format!("{NEW} {n}");
        let typed = Typed::Readable(Passwords {
            password: now.as_str().into(),
            new_password: Some(next.as_str().into()),
        });
        let token = inbox.token();
        let done = h.p.secure_account(&token, typed, false, with("laptop"));
        let done = done.await.unwrap();
        assert!(matches!(done, Secured::Done { .. }), "{n}: {done:?}");
        now = next;
    }
    assert_eq!(alarms(&h), [""; 0]);
}
