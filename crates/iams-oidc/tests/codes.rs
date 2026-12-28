//! Codes that come by e-mail: what the page says about them, and who gets the
//! last ones. And what the log says about somebody whom nobody knows.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use common::*;
use iams_audit::{Outcome, Record};
use iams_core::model::{Browser, Passkey, User};
use iams_core::password::PasswordHasher;
use iams_crypto::{b64, hpke};
use iams_oidc::PasskeyPolicy;
use iams_oidc::alert::{Alert, AlertKind, AlertSink, Secured, Visitor};
use iams_oidc::authority::{Passwords, TYPED_PASSWORD, Typed, Typing};
use iams_oidc::authorize::AuthorizeOutcome;
use iams_oidc::defence::NewBrowserCode;
use iams_oidc::login::{
    EmailCodeForm, LoginOutcome, MSG_BAD_CODE, MSG_BUSY, MSG_NO_CODE, PasswordForm,
};
use iams_oidc::passkey::PasskeyForm;
use iams_webauthn::testing::Authenticator;
use parking_lot::Mutex;
use serde_json::json;

const HOME: &str = "203.0.113.9";
/// In the same network.
const KITCHEN: &str = "203.0.113.77";
const SOMEWHERE: &str = "198.51.100.7";

/// Takes messages, unless it has had enough.
#[derive(Debug, Default)]
struct Inbox {
    all: Mutex<Vec<Alert>>,
    is_full: AtomicBool,
}

#[async_trait::async_trait]
impl AlertSink for Inbox {
    fn deliver(&self, alert: Alert) {
        self.all.lock().push(alert);
    }

    async fn try_deliver(&self, alert: Alert) -> bool {
        let takes_it = !self.is_full.load(Ordering::SeqCst);
        if takes_it {
            self.deliver(alert);
        }
        takes_it
    }
}

impl Inbox {
    /// The latest message, which has a code in it.
    fn last(&self) -> (String, bool) {
        let all = self.all.lock();
        let alert = all.last().expect("a message");
        let AlertKind::SignInCode { code } = &alert.kind else {
            panic!("not a code: {alert:?}");
        };
        (code.to_string(), alert.from_known_network)
    }

    fn count(&self, kind: &str) -> usize {
        let all = self.all.lock();
        all.iter().filter(|a| a.kind.code() == kind).count()
    }

    fn fills_up(&self, is_full: bool) {
        self.is_full.store(is_full, Ordering::SeqCst);
    }
}

async fn site() -> (H, Arc<Inbox>) {
    let mut h = harness().await;
    let inbox = Arc::new(Inbox::default());
    h.p.alerts = Some(inbox.clone());
    h.p.config.new_browser_code = NewBrowserCode::Always;
    (h, inbox)
}

fn from(ip: &str, device: &str) -> Visitor {
    Visitor {
        ip: Some(ip.into()),
        user_agent: None,
        device: Some(device.into()),
        ..Visitor::default()
    }
}

struct Flow {
    id: String,
    cookie: String,
    challenge: Option<String>,
    typing: Typing,
}

async fn begin(h: &H) -> Flow {
    let (_, challenge) = pkce();
    let params = params("web", WEB_REDIRECT, "openid", &challenge);
    match h.p.authorize(params).await.unwrap() {
        AuthorizeOutcome::Login {
            pending,
            flow_secret,
            passkey,
            typing,
            ..
        } => Flow {
            id: pending.id,
            cookie: flow_secret,
            challenge: passkey.map(|p| p.challenge),
            typing,
        },
        other => panic!("{other:?}"),
    }
}

/// Like a browser: encrypted.
async fn enter(h: &H, f: &Flow, name: &str, password: &str, who: Visitor) -> LoginOutcome {
    let key = b64::decode(&f.typing.key).unwrap();
    let text = json!({ "password": password }).to_string();
    let challenge = f.typing.challenge.as_bytes();
    let sealed = hpke::testing::seal(&key, TYPED_PASSWORD, challenge, text.as_bytes());
    let form = PasswordForm {
        pending: f.id.clone(),
        username: name.into(),
        password: "".into(),
        sealed: b64::encode(sealed),
    };
    let done = h.p.submit_password(form, Some(&f.cookie), who);
    done.await.unwrap()
}

/// Like a browser without JavaScript.
async fn enter_readable(h: &H, f: &Flow, password: &str, who: Visitor) -> LoginOutcome {
    let form = PasswordForm {
        pending: f.id.clone(),
        username: "alice".into(),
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

fn is_in(outcome: &LoginOutcome) -> bool {
    matches!(outcome, LoginOutcome::Redirect(_, _))
}

fn asks_for_code(outcome: &LoginOutcome) -> bool {
    matches!(outcome, LoginOutcome::EmailCodeForm { error: None, .. })
}

async fn alice(h: &H) -> User {
    h.p.store.user(h.user.id).await.unwrap().unwrap()
}

fn recorded(h: &H, action: &str) -> Vec<Record> {
    let all = h.audit.records().into_iter();
    all.filter(|r| r.action == action).collect()
}

fn passwords(h: &H) -> Vec<Record> {
    recorded(h, "auth.password")
}

/// Somebody tries wrong passwords for many accounts, so that new browsers get
/// the page that doesn't say whether the password was right.
async fn attack(h: &H) {
    for n in 0..30 {
        let f = begin(h).await;
        let who = from(&format!("192.0.2.{n}"), &format!("tool {n}"));
        enter(h, &f, &format!("guess{n}"), "Summer2026!", who).await;
    }
    assert_eq!(recorded(h, "attack.started").len(), 1);
}

fn says_nothing(outcome: &LoginOutcome) -> bool {
    matches!(outcome, LoginOutcome::UndisclosedForm { error: None, .. })
}

#[tokio::test]
async fn a_code_that_was_not_sent_is_not_promised() {
    let (h, inbox) = site().await;
    inbox.fills_up(true);
    let f = begin(&h).await;
    let page = enter(&h, &f, "alice", PASSWORD, from(SOMEWHERE, "new")).await;
    assert!(
        matches!(page, LoginOutcome::Failed(MSG_NO_CODE)),
        "{page:?}"
    );
    // Nobody can go on there and guess the code that nobody has got.
    assert!(h.p.store.pending(&f.id).await.unwrap().is_none());
    assert!(!is_in(
        &enter_code(&h, &f, "00000000", from(SOMEWHERE, "new")).await
    ));
    // The owner has done nothing wrong.
    assert_eq!(alice(&h).await.attempts.failed_logins, 0);

    // Once there is room again, everything is as before.
    inbox.fills_up(false);
    let f = begin(&h).await;
    let page = enter(&h, &f, "alice", PASSWORD, from(SOMEWHERE, "new")).await;
    assert!(asks_for_code(&page));
    let (code, _) = inbox.last();
    assert!(is_in(
        &enter_code(&h, &f, &code, from(SOMEWHERE, "new")).await
    ));
}

/// Even if not a single message goes out.
#[tokio::test]
async fn known_browsers_and_passkeys_take_no_code() {
    let (mut h, inbox) = site().await;
    h.p.config.passkeys = PasskeyPolicy::Offer;
    h.apply_settings();
    let key = Authenticator::new(ISSUER);
    let mut user = alice(&h).await;
    user.mfa.passkey_offer_after = u64::MAX;
    h.put_user(user).await;
    let f = begin(&h).await;
    enter(&h, &f, "alice", PASSWORD, from(HOME, "laptop")).await;
    let (code, _) = inbox.last();
    assert!(is_in(
        &enter_code(&h, &f, &code, from(HOME, "laptop")).await
    ));

    inbox.fills_up(true);
    let f = begin(&h).await;
    let page = enter(&h, &f, "alice", PASSWORD, from(SOMEWHERE, "laptop")).await;
    assert!(is_in(&page), "{page:?}");

    let mut user = alice(&h).await;
    user.mfa.passkeys.push(Passkey {
        credential_id: b64::encode(&key.credential_id),
        public_key: b64::encode(key.cose_key()),
        name: "Phone".into(),
        sign_count: 0,
        synced: false,
        transports: Vec::new(),
        created_at: START,
        last_used_at: None,
        counts_from: 0,
    });
    h.put_user(user).await;
    let f = begin(&h).await;
    let got = key.get(f.challenge.as_deref().unwrap());
    let form = PasskeyForm {
        pending: f.id.clone(),
        credential_id: b64::encode(&key.credential_id),
        client_data: b64::encode(&got.client_data),
        authenticator_data: b64::encode(&got.authenticator_data),
        signature: b64::encode(&got.signature),
        user_handle: b64::encode(h.user.id.as_bytes()),
    };
    let visitor = from(SOMEWHERE, "somebody else's");
    let done = h.p.submit_passkey(form, Some(&f.cookie), visitor).await;
    assert!(is_in(&done.unwrap()));
}

/// The password was right, and that would be the only reason to say that there is
/// no code. So nobody hears it during an attack: they get what everybody gets,
/// to the end.
#[tokio::test]
async fn during_an_attack_no_page_tells_that_there_is_no_code() {
    let (h, inbox) = site().await;
    attack(&h).await;
    let story = async |name: &str, password: &str, n: u32| {
        let f = begin(&h).await;
        let who = || from(&format!("198.51.100.{n}"), &format!("thief {n}"));
        let mut pages = vec![enter(&h, &f, name, password, who()).await];
        while h.p.store.pending(&f.id).await.unwrap().is_some() {
            pages.push(enter_code(&h, &f, "00000000", who()).await);
        }
        // Everything but what is random on every page.
        let as_text = |page: &LoginOutcome| {
            let text = format!("{page:?}").replace(&f.id, "PENDING");
            match page {
                LoginOutcome::UndisclosedForm {
                    passkey: Some(p), ..
                } => text.replace(&p.challenge, "CHALLENGE"),
                _ => text,
            }
        };
        pages.iter().map(as_text).collect::<Vec<_>>().join("\n")
    };
    let nobody = story("nobody", "wrong", 1).await;
    assert!(nobody.starts_with("UndisclosedForm"), "{nobody}");
    let tries = nobody.matches(MSG_BAD_CODE).count() + 1;
    assert_eq!(tries, h.p.config.max_attempts_per_login as usize);
    inbox.fills_up(true);
    let refused = story("alice", PASSWORD, 2).await;
    assert_eq!(inbox.count("sign_in_code"), 0, "there was none");
    assert_eq!(refused, nobody);
    // It was no wrong password that led there.
    let entered = passwords(&h).pop().unwrap();
    assert_eq!(entered.outcome, Outcome::Success);
    inbox.fills_up(false);
    let unlocked = h.p.unlock(h.user.id).await.unwrap();
    assert!(!unlocked.is_locked(Browser::New, h.p.now()));
    assert_eq!(story("alice", PASSWORD, 3).await, nobody);
    assert_eq!(inbox.count("sign_in_code"), 1, "now there was one");
    assert_eq!(story("alice", "wrong", 4).await, nobody);
}

/// Nor is the answer another one if the owner has signed everybody out in this
/// second, so that the sign-in is over as soon as the password was checked.
#[tokio::test]
async fn during_an_attack_no_page_tells_that_the_account_has_changed() {
    for is_old in [false, true] {
        let (h, inbox) = site().await;
        if is_old {
            // Replaced once somebody has shown the password.
            let old = PasswordHasher::new(128, 2, 1).unwrap();
            let mut user = alice(&h).await;
            user.password_hash = Some(old.hash(PASSWORD).unwrap());
            h.put_user(user).await;
            h.clock.advance(1);
        }
        attack(&h).await;
        let link = h.p.authority.alert_link(h.user.id, "new_sign_in".into());
        let owner = from(HOME, "phone");
        let done = h.p.sign_out_from_alert(&link.unwrap(), owner).await;
        assert!(done.unwrap().is_some());
        for password in [PASSWORD, "wrong"] {
            let f = begin(&h).await;
            let page = enter(&h, &f, "alice", password, from(SOMEWHERE, "new")).await;
            assert!(says_nothing(&page), "{page:?}");
        }
        assert_eq!(inbox.count("sign_in_code"), 0);
    }
}

/// Somebody who has gone through all codes of the hour must not get to try the
/// password without the owner hearing of it.
#[tokio::test]
async fn the_owner_hears_that_somebody_has_the_password_although_there_was_no_code() {
    for is_attacked in [false, true] {
        let (mut h, inbox) = site().await;
        // Short enough for the attack to last until the end.
        h.p.config.login_ttl = 300;
        if is_attacked {
            attack(&h).await;
        }
        // Whether there is room for a code, and for the message that says that
        // somebody has stopped.
        let try_it = async |has_room: bool, has_room_later: bool| {
            inbox.fills_up(!has_room);
            let f = begin(&h).await;
            let page = enter(&h, &f, "alice", PASSWORD, from(SOMEWHERE, "thief")).await;
            assert_eq!(says_nothing(&page), is_attacked, "{page:?}");
            assert_eq!(asks_for_code(&page), has_room && !is_attacked, "{page:?}");
            inbox.fills_up(!has_room_later);
            h.clock.advance(h.p.config.login_ttl + 1);
            h.p.calm_down().await.unwrap();
            (
                inbox.count("sign_in_code"),
                inbox.count("stopped_after_password"),
            )
        };
        assert_eq!(try_it(true, true).await, (1, 0), "they know");
        assert_eq!(try_it(false, false).await, (1, 0));
        assert_eq!(try_it(false, true).await, (1, 1), "that was no message");
        assert_eq!(try_it(false, true).await, (1, 1), "once a day");
    }
}

/// Pressing the button twice must not send a second code: only one of them
/// would work.
#[tokio::test]
async fn pressing_the_button_twice_sends_one_code() {
    // What is encrypted counts once in any case. During an attack, nothing else
    // is taken from new browsers.
    for (is_attacked, is_encrypted) in [(false, false), (false, true), (true, true)] {
        // On a busy machine, one press can be through before the other begins,
        // which is then too late. That doesn't happen every time.
        let mut together = false;
        for _ in 0..10 {
            let (h, inbox) = site().await;
            if is_attacked {
                attack(&h).await;
            }
            let f = begin(&h).await;
            let who = || from(SOMEWHERE, "new");
            let press = async || match is_encrypted {
                true => enter(&h, &f, "alice", PASSWORD, who()).await,
                false => enter_readable(&h, &f, PASSWORD, who()).await,
            };
            let (one, two) = tokio::join!(press(), press());
            let is_next = |page: &LoginOutcome| match is_attacked {
                true => says_nothing(page),
                false => asks_for_code(page),
            };
            assert!(is_next(&one) || is_next(&two), "{one:?} {two:?}");
            together |= is_next(&one) && is_next(&two);
            assert_eq!(inbox.count("sign_in_code"), 1);
            let (code, _) = inbox.last();
            let done = enter_code(&h, &f, &code, who()).await;
            assert!(is_in(&done), "{done:?}");
            if together || is_encrypted {
                break;
            }
        }
        // Both were right, and lead to the same step.
        assert!(together || is_encrypted);
    }
}

#[tokio::test]
async fn networks_that_the_owner_has_used_are_known() {
    let (h, inbox) = site().await;
    let ask_from = async |ip: &str| {
        let f = begin(&h).await;
        let page = enter(&h, &f, "alice", PASSWORD, from(ip, "new")).await;
        assert!(asks_for_code(&page));
        f
    };
    let f = ask_from(HOME).await;
    let (code, known) = inbox.last();
    assert!(!known, "whoever has the password can ask from anywhere");
    ask_from(HOME).await;
    assert!(!inbox.last().1, "asking changes nothing");
    let done = enter_code(&h, &f, &code, from(HOME, "laptop")).await;
    assert!(is_in(&done));

    for (ip, expected) in [(HOME, true), (KITCHEN, true), (SOMEWHERE, false)] {
        ask_from(ip).await;
        assert_eq!(inbox.last().1, expected, "{ip}");
    }
    // Whoever reads the store doesn't learn where people are.
    let stored = serde_json::to_string(&alice(&h).await).unwrap();
    assert!(!stored.contains("203.0.113"), "{stored}");

    // "This wasn't me": from now on, only the one that says so.
    let link = inbox.all.lock().last().unwrap().link.clone();
    let token = link.split_once("?t=").unwrap().1;
    let owner = from("192.0.2.50", "phone");
    let signed_out = h.p.sign_out_from_alert(token, owner).await.unwrap();
    assert!(signed_out.is_some());
    // That ends whatever began in the same second.
    h.clock.advance(1);
    for (ip, expected) in [(HOME, false), ("192.0.2.1", true)] {
        ask_from(ip).await;
        assert_eq!(inbox.last().1, expected, "{ip}");
    }
}

/// A server that is too busy looks at no password, so it neither sends a code
/// nor says anything about the password, during an attack or not.
#[tokio::test]
async fn whoever_is_sent_away_has_used_up_no_code() {
    for is_attacked in [false, true] {
        let (mut h, inbox) = site().await;
        h.p.config.network_tries_per_minute = 1;
        if is_attacked {
            attack(&h).await;
        }
        let asks = |page: &LoginOutcome| match is_attacked {
            true => says_nothing(page),
            false => asks_for_code(page),
        };
        let who = || from("2001:db8::1", "new");
        let f = begin(&h).await;
        assert!(asks(&enter(&h, &f, "alice", PASSWORD, who()).await));
        assert_eq!(inbox.count("sign_in_code"), 1);
        let f = begin(&h).await;
        for password in [PASSWORD, "wrong", PASSWORD] {
            let page = enter(&h, &f, "alice", password, who()).await;
            let is_busy = matches!(
                page,
                LoginOutcome::PasswordForm { error: Some(m), .. } if m == MSG_BUSY
            );
            assert!(is_busy, "{page:?}");
        }
        assert_eq!(inbox.count("sign_in_code"), 1);
        h.clock.advance(60);
        assert!(asks(&enter(&h, &f, "alice", PASSWORD, who()).await));
        let (code, _) = inbox.last();
        assert_eq!(inbox.count("sign_in_code"), 2);
        let done = enter_code(&h, &f, &code, who()).await;
        assert!(is_in(&done), "{done:?}");
    }
}

/// "This wasn't me", with and without a new password: the browser that it comes
/// from goes on being known, and the thief has neither browser nor network left.
#[tokio::test]
async fn only_the_places_of_the_thief_are_forgotten() {
    for with_new_password in [false, true] {
        let (h, inbox) = site().await;
        let laptop = || from(HOME, "laptop");
        for who in [laptop(), from(SOMEWHERE, "thief")] {
            let f = begin(&h).await;
            enter(&h, &f, "alice", PASSWORD, who.clone()).await;
            let (code, _) = inbox.last();
            assert!(is_in(&enter_code(&h, &f, &code, who).await));
        }
        let before = alice(&h).await;
        assert_eq!(
            (before.known_devices.len(), before.known_networks.len()),
            (2, 2)
        );
        h.clock.advance(60);
        let link = inbox.all.lock().last().unwrap().link.clone();
        let token = link.split_once("?t=").unwrap().1;
        let mut password = PASSWORD;
        if with_new_password {
            password = "a brand new passphrase";
            let typed = Typed::Readable(Passwords {
                password: PASSWORD.into(),
                new_password: Some(password.into()),
            });
            let done = h.p.secure_account(token, typed, true, laptop()).await;
            assert!(matches!(done.unwrap(), Secured::Done { .. }));
        } else {
            let done = h.p.sign_out_from_alert(token, laptop()).await;
            assert!(done.unwrap().is_some());
        }
        let after = alice(&h).await;
        assert_eq!(
            (after.known_devices.len(), after.known_networks.len()),
            (1, 1)
        );
        h.clock.advance(60);
        let sign_in = async |who: Visitor| {
            let f = begin(&h).await;
            enter(&h, &f, "alice", password, who).await
        };
        assert!(is_in(&sign_in(from("192.0.2.50", "laptop")).await));
        for (who, expected) in [
            (from(SOMEWHERE, "thief"), false),
            (from(KITCHEN, "new"), true),
        ] {
            assert!(asks_for_code(&sign_in(who).await));
            assert_eq!(inbox.last().1, expected);
        }
    }
}

/// Nor can the thief put them back with a copy of what the store had before, to
/// get at the last codes of the hour.
#[tokio::test]
async fn a_network_that_was_forgotten_cannot_be_put_back() {
    let (mut h, inbox) = site().await;
    for who in [from(HOME, "laptop"), from(SOMEWHERE, "thief")] {
        let f = begin(&h).await;
        enter(&h, &f, "alice", PASSWORD, who.clone()).await;
        let (code, _) = inbox.last();
        assert!(is_in(&enter_code(&h, &f, &code, who).await));
    }
    let id = h.user.id;
    let row = async |h: &H| h.raw.user(id).await.unwrap().unwrap();
    let is_known = async |h: &H, ip: &str| {
        let f = begin(h).await;
        assert!(asks_for_code(
            &enter(h, &f, "alice", PASSWORD, from(ip, "new")).await
        ));
        inbox.last().1
    };
    let before = row(&h).await;
    assert!(is_known(&h, SOMEWHERE).await);
    h.clock.advance(60);
    let link = inbox.all.lock().last().unwrap().link.clone();
    let token = link.split_once("?t=").unwrap().1;
    let done = h.p.sign_out_from_alert(token, from(HOME, "laptop")).await;
    assert!(done.unwrap().is_some());

    for restart in [false, true] {
        if restart {
            h.p.authority = Arc::new(h.restarted());
        }
        h.clock.advance(60);
        let good = row(&h).await;
        let mut now = good.clone();
        now.known_networks.extend(before.known_networks.clone());
        h.raw.update_user(now).await.unwrap();
        assert!(!is_known(&h, SOMEWHERE).await);
        assert!(is_known(&h, KITCHEN).await);
        // Or the whole account.
        let mut old = before.clone();
        old.version = row(&h).await.version;
        h.raw.update_user(old).await.unwrap();
        let codes = inbox.count("sign_in_code");
        let f = begin(&h).await;
        enter(&h, &f, "alice", PASSWORD, from(SOMEWHERE, "new")).await;
        // Nobody can sign in with an older version, unless there was a restart.
        let is_taken = inbox.count("sign_in_code") > codes;
        assert_eq!(is_taken, restart);
        assert!(!is_taken || !inbox.last().1);
        let version = row(&h).await.version;
        let good = User { version, ..good };
        h.raw.update_user(good).await.unwrap();
    }
}

/// People type their password into the wrong field, press Enter, and it is in
/// the log for years.
#[tokio::test]
async fn what_somebody_typed_as_a_user_name_is_not_on_record() {
    let (h, _) = site().await;
    let slip = "Tr0ub4dor&3 and more";
    let try_it = async |name: &str, who: Visitor| {
        let f = begin(&h).await;
        enter(&h, &f, name, "whatever", who).await;
        passwords(&h).pop().unwrap()
    };
    let first = try_it(slip, from(HOME, "a")).await;
    assert_eq!(first.details["reason"], "unknown_user");
    assert!(first.actor.starts_with("tr\u{2026} ("), "{}", first.actor);
    // One can still see that somebody goes on trying the same name.
    assert_eq!(try_it(slip, from(SOMEWHERE, "b")).await.actor, first.actor);
    let other = try_it("Tr0ub4dor&4", from(HOME, "a")).await;
    assert_ne!(other.actor, first.actor);
    assert_eq!(try_it("alice", from(HOME, "a")).await.actor, {
        h.user.id.to_string()
    });

    // The same where nobody looks at the password at all.
    for n in 0..60 {
        try_it(&format!("user{n}"), from(HOME, "a")).await;
    }
    let refused = try_it(slip, from(HOME, "a")).await;
    assert_eq!(refused.details["reason"], "source_paused");
    assert_eq!(refused.outcome, Outcome::Denied);
    assert_eq!(refused.actor, first.actor);
    // Accounts that exist have names that everybody may see.
    let refused = try_it("ALICE", from(HOME, "a")).await;
    assert_eq!(
        (refused.outcome, &*refused.actor),
        (Outcome::Denied, "alice")
    );

    // Nor where it could not be read.
    let f = begin(&h).await;
    let form = PasswordForm {
        pending: f.id.clone(),
        username: slip.into(),
        password: "".into(),
        sealed: "bm90aGluZw".into(),
    };
    let who = from(SOMEWHERE, "c");
    h.p.submit_password(form, Some(&f.cookie), who)
        .await
        .unwrap();
    let last = passwords(&h).pop().unwrap();
    assert_eq!(
        (&*last.details["reason"], &last.actor),
        ("unreadable", &first.actor)
    );

    // Nor on the page that everybody gets during an attack.
    attack(&h).await;
    let f = begin(&h).await;
    let who = || from(SOMEWHERE, "d");
    assert!(says_nothing(&enter(&h, &f, slip, "whatever", who()).await));
    assert_eq!(passwords(&h).pop().unwrap().actor, first.actor);
    enter_code(&h, &f, "123456", who()).await;
    assert_eq!(recorded(&h, "auth.code_for_nothing").len(), 1);

    let log = format!("{:?}", h.audit.records());
    assert!(!log.to_lowercase().contains("tr0ub"), "it is in the log");
}
