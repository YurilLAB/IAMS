//! Passwords that the browser encrypts for the authority: the server passes
//! them on without being able to read them.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::io;
use std::sync::{Arc, Mutex};

use common::*;
use iams_audit::Outcome;
use iams_core::breached::{LookupHash, Near, PasswordScreen};
use iams_core::model::{User, UserStatus};
use iams_core::password::PasswordHasher;
use iams_core::policy::PasswordProblem;
use iams_crypto::{b64, hpke, random};
use iams_oidc::authority::{
    Passwords, Proof, Refusal, Replacing, Shown, TOO_MANY, TYPED_PASSWORD, Typed, Typing, Which,
};
use iams_oidc::authorize::AuthorizeOutcome;
use iams_oidc::login::{
    LoginOutcome, MSG_BAD_CREDENTIALS, MSG_OLD_PAGE, MSG_TOO_MANY, PasswordForm,
};
use serde_json::json;

/// The sign-in page, in the browser that opened it.
struct Page {
    pending: String,
    cookie: String,
    typing: Typing,
}

async fn open(h: &H) -> Page {
    let (_, challenge) = pkce();
    let params = params("web", WEB_REDIRECT, "openid", &challenge);
    match h.p.authorize(params).await.unwrap() {
        AuthorizeOutcome::Login {
            pending,
            flow_secret,
            typing,
            ..
        } => Page {
            pending: pending.id,
            cookie: flow_secret,
            typing,
        },
        other => panic!("expected the first page, got {other:?}"),
    }
}

/// What `password.js` does.
fn encrypt(for_page: &Typing, password: &str) -> String {
    let text = format!("{}   ", json!({ "password": password }));
    encrypt_text(for_page, text.as_bytes())
}

fn encrypt_text(for_page: &Typing, text: &[u8]) -> String {
    let key = b64::decode(&for_page.key).unwrap();
    let challenge = for_page.challenge.as_bytes();
    b64::encode(hpke::testing::seal(&key, TYPED_PASSWORD, challenge, text))
}

async fn submit(h: &H, page: &Page, username: &str, sealed: String) -> LoginOutcome {
    let form = PasswordForm {
        pending: page.pending.clone(),
        username: username.into(),
        password: "".into(),
        sealed,
    };
    let submitted = h.p.submit_password(form, Some(&page.cookie), None);
    submitted.await.unwrap()
}

/// The page that comes back, and its message.
fn again(outcome: LoginOutcome, page: &Page) -> (Page, &'static str) {
    match outcome {
        LoginOutcome::PasswordForm {
            pending_id,
            error,
            typing,
            ..
        } => {
            let next = Page {
                pending: pending_id,
                cookie: page.cookie.clone(),
                typing,
            };
            (next, error.unwrap())
        }
        other => panic!("expected the first page, got {other:?}"),
    }
}

async fn alice(h: &H) -> User {
    h.p.store.user(h.user.id).await.unwrap().unwrap()
}

/// Attempts that bring her closer to being locked out.
async fn counted(h: &H) -> u32 {
    let user = alice(h).await;
    user.attempts.failed_logins + user.attempts.pending_attempts
}

/// Outcome, reason and the way it was sent for each password in the audit log.
fn log(h: &H) -> Vec<(Outcome, String, String)> {
    let all = h.audit.records().into_iter();
    let ours = all.filter(|r| r.action == "auth.password");
    let detail = |r: &iams_audit::Record, name| r.details.get(name).cloned().unwrap_or_default();
    ours.map(|r| (r.outcome, detail(&r, "reason"), detail(&r, "sent")))
        .collect()
}

#[tokio::test]
async fn an_encrypted_password_signs_in() {
    let h = harness().await;
    let page = open(&h).await;
    let (next, message) = {
        let wrong = encrypt(&page.typing, "not my password");
        again(submit(&h, &page, "alice", wrong).await, &page)
    };
    assert_eq!(message, MSG_BAD_CREDENTIALS);
    assert_eq!(counted(&h).await, 1);
    assert_ne!(next.typing.challenge, page.typing.challenge);

    let right = encrypt(&next.typing, PASSWORD);
    code_from(submit(&h, &next, "alice", right).await);
    assert_eq!(counted(&h).await, 0);
    // Without JavaScript it still works, and the log tells the difference.
    let page = open(&h).await;
    code_from(password(&h, &page.pending, &page.cookie, PASSWORD).await);
    let encrypted = |outcome, reason: &str| (outcome, reason.into(), "encrypted".into());
    let expected = [
        encrypted(Outcome::Failure, "bad_password"),
        encrypted(Outcome::Success, ""),
        (Outcome::Success, "".into(), "readable".into()),
    ];
    assert_eq!(log(&h), expected);
}

#[tokio::test]
async fn any_password_survives_the_trip() {
    let h = harness().await;
    let long = "\u{1f511}\"\\\n".repeat(140);
    for typed in ["pässwörter \"in quotes\" \\ and more", " spaces  ", &long] {
        let mut user = alice(&h).await;
        user.password_hash = Some(h.p.hasher.hash(typed).unwrap());
        h.put_user(user).await;
        let page = open(&h).await;
        let sealed = encrypt(&page.typing, typed);
        code_from(submit(&h, &page, "alice", sealed).await);
    }
    // More than is ever hashed.
    let page = open(&h).await;
    let sealed = encrypt(&page.typing, &"x".repeat(1025));
    let (_, message) = again(submit(&h, &page, "alice", sealed).await, &page);
    assert_eq!(message, MSG_BAD_CREDENTIALS);
}

/// Whoever finds a sign-in in a log can't use it.
#[tokio::test]
async fn a_copy_is_worth_nothing() {
    let h = harness().await;
    let hers = open(&h).await;
    let sealed = encrypt(&hers.typing, PASSWORD);
    let mine = open(&h).await;
    let (mine, message) = again(submit(&h, &mine, "alice", sealed.clone()).await, &mine);
    assert_eq!(message, MSG_OLD_PAGE);
    // Not even in her own browser, once the page has been used.
    let typo = submit(&h, &hers, "alicia", sealed.clone()).await;
    let (hers, message) = again(typo, &hers);
    assert_eq!(message, MSG_BAD_CREDENTIALS);
    let (hers, message) = again(submit(&h, &hers, "alice", sealed.clone()).await, &hers);
    assert_eq!(message, MSG_OLD_PAGE);
    // Nobody has guessed anything, so it doesn't count.
    assert_eq!(counted(&h).await, 0);
    assert_eq!(log(&h).last().unwrap().1, "unreadable");
    // The page that came back works.
    let sealed = encrypt(&hers.typing, PASSWORD);
    code_from(submit(&h, &hers, "alice", sealed).await);

    // Nor does it tell whether there is such an account, or go on for ever.
    let mut page = mine;
    let mut messages = Vec::new();
    loop {
        match submit(&h, &page, "nobody", "AAAA".into()).await {
            LoginOutcome::Failed(message) => {
                assert_eq!(message, MSG_TOO_MANY);
                break;
            }
            other => {
                let (next, message) = again(other, &page);
                messages.push(message);
                page = next;
            }
        }
    }
    assert!(messages.iter().all(|m| *m == MSG_OLD_PAGE));
}

/// The authority has forgotten which pages were used, so it takes none from
/// before.
#[tokio::test]
async fn after_a_restart_an_open_page_is_shown_again() {
    let mut h = harness().await;
    let used = open(&h).await;
    let copy = encrypt(&used.typing, PASSWORD);
    code_from(submit(&h, &used, "alice", copy.clone()).await);
    let page = open(&h).await;
    h.p.authority = Arc::new(h.restarted());
    let typed = h.p.authority.check_password(
        Some(Box::new(alice(&h).await)),
        Which::Current,
        Typed::Encrypted {
            challenge: used.typing.challenge.clone(),
            message: copy,
        },
        "a browser".into(),
        None,
        Shown::Nothing,
    );
    assert_eq!(typed.unwrap_err(), Refusal::Wrong("unreadable".into()));

    let sealed = encrypt(&page.typing, PASSWORD);
    let (page, message) = again(submit(&h, &page, "alice", sealed).await, &page);
    assert_eq!(message, MSG_OLD_PAGE);
    assert_eq!(counted(&h).await, 0);
    let sealed = encrypt(&page.typing, PASSWORD);
    code_from(submit(&h, &page, "alice", sealed).await);
}

#[tokio::test]
async fn rubbish_is_never_a_password() {
    let h = harness().await;
    let mut user = alice(&h).await;
    user.password_hash = Some(h.p.hasher.hash("").unwrap());
    h.put_user(user).await;
    let texts: [&[u8]; 8] = [
        b"",
        b"{}",
        b"{\"new_password\":\"\"}",
        b"\"\"",
        b"{\"password\":null}",
        b"{\"password\":\"\"} {}",
        b"{\"password\":\"\xFF\"}",
        b"{\"pass",
    ];
    for text in texts {
        let page = open(&h).await;
        let sealed = encrypt_text(&page.typing, text);
        let (_, message) = again(submit(&h, &page, "alice", sealed).await, &page);
        let text = String::from_utf8_lossy(text);
        assert_eq!(message, MSG_OLD_PAGE, "{text}");
    }
    // Not made for any page in particular.
    let page = open(&h).await;
    let anywhere = Typing {
        key: page.typing.key.clone(),
        challenge: String::new(),
    };
    let sealed = encrypt(&anywhere, "");
    let (_, message) = again(submit(&h, &page, "alice", sealed).await, &page);
    assert_eq!(message, MSG_OLD_PAGE);
    // Every bit of the message counts, and so does its length.
    let page = open(&h).await;
    let right = encrypt(&page.typing, "");
    let mut bytes = b64::decode(&right).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    for wrong in [b64::encode(&bytes), right[..80].into(), "?".into()] {
        let page = open(&h).await;
        let (_, message) = again(submit(&h, &page, "alice", wrong).await, &page);
        assert_eq!(message, MSG_OLD_PAGE);
    }
}

#[tokio::test]
async fn there_is_a_new_key_every_day() {
    let h = harness().await;
    let day = 24 * 60 * 60;
    let ttl = h.p.config.login_ttl;
    // Challenges that end just before and just after midnight.
    let midnight = (START / day + 1) * day;
    h.clock.set(midnight - ttl - 1);
    let before = open(&h).await;
    h.clock.set(midnight - ttl);
    let after = open(&h).await;
    let same = open(&h).await;
    assert_ne!(before.typing.key, after.typing.key);
    assert_eq!(same.typing.key, after.typing.key);
    let old_key = before.typing.key.clone();
    // Whoever has opened the page before that can still sign in.
    h.clock.set(midnight - 2);
    for page in [after, before] {
        let sealed = encrypt(&page.typing, PASSWORD);
        code_from(submit(&h, &page, "alice", sealed).await);
    }
    // The old key is no good for a new page.
    let page = open(&h).await;
    let mixed = Typing {
        key: old_key,
        challenge: page.typing.challenge.clone(),
    };
    let sealed = encrypt(&mixed, PASSWORD);
    let (_, message) = again(submit(&h, &page, "alice", sealed).await, &page);
    assert_eq!(message, MSG_OLD_PAGE);
}

/// Accounts that can't sign in give the same answer.
#[tokio::test]
async fn it_does_not_say_who_can_sign_in() {
    let h = harness().await;
    let mut locked = alice(&h).await;
    locked.status = UserStatus::Disabled;
    h.put_user(locked).await;
    for name in ["alice", "nobody", "\u{0}"] {
        let page = open(&h).await;
        let sealed = encrypt(&page.typing, PASSWORD);
        let (_, message) = again(submit(&h, &page, name, sealed).await, &page);
        assert_eq!(message, MSG_BAD_CREDENTIALS, "{name:?}");
    }
    let reasons: Vec<_> = log(&h).into_iter().map(|(_, reason, _)| reason).collect();
    let right = "disabled, right password";
    assert_eq!(reasons, [right, "unknown_user", "unknown_user"]);
}

#[tokio::test]
async fn outdated_hashes_are_replaced_without_showing_the_new_one() {
    let h = harness().await;
    let old = PasswordHasher::new(128, 2, 1).unwrap();
    let mut user = alice(&h).await;
    user.password_hash = Some(old.hash(PASSWORD).unwrap());
    h.put_user(user).await;
    let page = open(&h).await;
    let sealed = encrypt(&page.typing, PASSWORD);
    code_from(submit(&h, &page, "alice", sealed).await);
    let stored = alice(&h).await.password_hash.unwrap();
    assert!(!h.p.hasher.needs_rehash(&stored));
    assert!(stored.starts_with("$iams$"), "{stored}");

    // The server never gets to see one that could be cracked.
    let mut user = alice(&h).await;
    user.password_hash = Some(old.hash(PASSWORD).unwrap());
    let user = Some(Box::new(h.signed(user)));
    let typed = PASSWORD.into();
    let checked = h.p.authority.check_password(
        user,
        Which::Current,
        typed,
        "f".into(),
        None,
        Shown::Nothing,
    );
    assert!(checked.unwrap().upgraded.unwrap().starts_with("$iams$"));
}

/// Keeps what it was asked.
#[derive(Debug, Default)]
struct List {
    asked: Mutex<Vec<u32>>,
    leaked: Vec<&'static str>,
}

impl PasswordScreen for List {
    fn near(&self, prefix: u32) -> io::Result<Option<Near>> {
        self.asked.lock().unwrap().push(prefix);
        let mut near = Near::of(&self.leaked, prefix);
        near.values.extend([0, 1, u64::MAX]);
        Ok(Some(near))
    }
}

#[tokio::test]
async fn leaks_are_found_without_knowing_the_password() {
    for (leaked, expected) in [(vec![PASSWORD], 1), (vec!["password"], 0)] {
        let mut h = harness().await;
        let list = Arc::new(List {
            leaked,
            ..List::default()
        });
        h.p.breached = Some(list.clone());
        h.apply_settings();
        let page = open(&h).await;
        let sealed = encrypt(&page.typing, PASSWORD);
        code_from(submit(&h, &page, "alice", sealed).await);
        assert_eq!(
            *list.asked.lock().unwrap(),
            [LookupHash::of(PASSWORD).prefix()]
        );
        let records = h.audit.records();
        let flagged = records
            .iter()
            .filter(|r| r.action == "auth.breached_password");
        assert_eq!(flagged.count(), expected);
    }
}

/// Somebody in the server has a direct line to the authority.
#[tokio::test]
async fn an_intruder_learns_no_more_than_the_server() {
    let mut h = harness().await;
    let asks = h.p.authority.clone();
    let check = |typed: Typed| {
        let user = Some(Box::new(h.user.clone()));
        asks.check_password(
            user,
            Which::Current,
            typed,
            "f".into(),
            None,
            Shown::Nothing,
        )
    };
    // Without a list there is no reason to look anything up.
    assert!(check(PASSWORD.into()).unwrap().leak.is_none());
    h.p.breached = Some(Arc::new(List::default()));
    h.apply_settings();
    let check = |typed: Typed| {
        let user = Some(Box::new(h.user.clone()));
        asks.check_password(
            user,
            Which::Current,
            typed,
            "f".into(),
            None,
            Shown::Nothing,
        )
    };
    let prefix = LookupHash::of(PASSWORD).prefix();
    let everything = || Near::of(&[PASSWORD], prefix);
    // One question for each password that was right.
    let leak = check(PASSWORD.into()).unwrap().leak.unwrap();
    assert_eq!(leak.prefix, prefix);
    assert_eq!(asks.is_leaked(leak.id.clone(), everything()), Ok(true));
    let again = asks.is_leaked(leak.id, everything());
    assert_eq!(again, Err(Refusal::Expired));
    let made_up = asks.is_leaked(random::token(), everything());
    assert_eq!(made_up, Err(Refusal::Expired));
    // No list of the intruder's own, or it could be spelled out bit by bit:
    // does the next one begin with 0, and the next ten with one of these?
    let alarms = |h: &H| {
        let all = h.audit.records();
        all.iter()
            .filter(|r| r.action == "system.keeper_alarm")
            .count()
    };
    for (bits, values) in [(0, vec![0]), (1, vec![0]), (10, (0..512).collect())] {
        let leak = check(PASSWORD.into()).unwrap().leak.unwrap();
        let answer = asks.is_leaked(leak.id, Near { bits, values });
        assert!(matches!(answer, Err(Refusal::Forbidden(_))), "{answer:?}");
    }
    assert_eq!(alarms(&h), 1, "one a minute is enough");
    // Nor half of all the passwords that they can think of.
    let mut long = everything();
    long.values.extend(0..10_000);
    let leak = check(PASSWORD.into()).unwrap().leak.unwrap();
    let answer = asks.is_leaked(leak.id, long);
    assert!(matches!(answer, Err(Refusal::Failed(_))), "{answer:?}");
    let leak = check(PASSWORD.into()).unwrap().leak.unwrap();
    h.clock.advance(120);
    let late = asks.is_leaked(leak.id, everything());
    assert_eq!(late, Err(Refusal::Expired));
    // Answers to nonsense are no, not a crash.
    let leak = check(PASSWORD.into()).unwrap().leak.unwrap();
    let nonsense = Near {
        bits: u32::MAX,
        values: vec![0; 9],
    };
    assert_eq!(asks.is_leaked(leak.id, nonsense), Ok(false));

    // What they have recorded works once at most, and not for long.
    let page = open(&h).await;
    let typed = Typed::Encrypted {
        challenge: page.typing.challenge.clone(),
        message: encrypt(&page.typing, PASSWORD),
    };
    let unreadable = Refusal::Wrong("unreadable".into());
    check(typed.clone()).unwrap();
    assert_eq!(check(typed).unwrap_err(), unreadable);
    let page = open(&h).await;
    let typed = Typed::Encrypted {
        challenge: page.typing.challenge.clone(),
        message: encrypt(&page.typing, PASSWORD),
    };
    h.clock.advance(h.p.config.login_ttl);
    assert_eq!(check(typed).unwrap_err(), unreadable);
    // Challenges of their own are none.
    let challenge = b64::encode(random::token());
    assert!(asks.typing_key(challenge.clone()).is_err());
    let message = encrypt(&page.typing, PASSWORD);
    let typed = Typed::Encrypted { challenge, message };
    assert_eq!(check(typed).unwrap_err(), unreadable);

    // Nothing of it shows where questions are logged.
    let typed: Typed = PASSWORD.into();
    assert!(!format!("{typed:?}").contains(PASSWORD));
}

const NEW: &str = "another sturdy passphrase";

/// Replace `old` by `new`, both encrypted for the authority.
fn replace(h: &H, user: &User, old: &str, new: &str) -> Result<Replacing, Refusal> {
    let typing = h.p.new_typing().unwrap();
    let text = json!({ "password": old, "new_password": new }).to_string();
    let typed = Typed::Encrypted {
        message: encrypt_text(&typing, text.as_bytes()),
        challenge: typing.challenge,
    };
    let user = Box::new(user.clone());
    h.p.authority
        .check_new_password(user, true, typed, "f".into(), Shown::Nothing)
}

/// The rules are the authority's own, since nobody else sees the password.
#[tokio::test]
async fn a_new_password_has_to_follow_the_rules() {
    let mut h = harness().await;
    h.p.config.password_policy.min_len = 14;
    h.p.breached = Some(Arc::new(List::default()));
    h.apply_settings();
    let alice = alice(&h).await;
    for (new, problem) in [
        ("", PasswordProblem::TooShort(14)),
        ("thirteen char", PasswordProblem::TooShort(14)),
        ("this is alice's own", PasswordProblem::ContainsUsername),
        (PASSWORD, PasswordProblem::Same),
    ] {
        let answer = replace(&h, &alice, PASSWORD, new).unwrap();
        assert_eq!(answer.new.unwrap_err(), problem, "{new}");
    }
    // Only for somebody who knows the old one.
    let wrong = Refusal::Wrong("bad_password".into());
    for new in [NEW, "short"] {
        let answer = replace(&h, &alice, "not my password", new);
        assert_eq!(answer.unwrap_err(), wrong);
    }
    let new = replace(&h, &alice, PASSWORD, NEW).unwrap().new.unwrap();
    assert_eq!(new.leak.unwrap().prefix, LookupHash::of(NEW).prefix());
    // Nobody can crack this one.
    assert!(new.hash.starts_with("$iams$"), "{}", new.hash);
}

#[tokio::test]
async fn a_new_password_is_for_one_account() {
    let h = harness().await;
    let before = alice(&h).await;
    let answer = replace(&h, &before, PASSWORD, NEW).unwrap();
    let hash = answer.new.unwrap().hash;
    let mut after = before.clone();
    after.change_password(hash.clone(), START, true);
    let proof = Proof::Ticket {
        ticket: answer.ticket,
        flow: "f".into(),
    };
    let alice = h.p.save_user(&before, after, proof).await.unwrap();
    // The one before it is proof as well, if it is allowed to be.
    let ticket = replace(&h, &alice, PASSWORD, "yet another passphrase");
    ticket.unwrap();
    let typed: Typed = PASSWORD.into();
    let user = Box::new(alice.clone());
    let asks = &h.p.authority;
    let answer = asks.check_new_password(user, false, typed, "f".into(), Shown::Nothing);
    assert_eq!(
        answer.unwrap_err(),
        Refusal::Wrong("bad_password".into()),
        "not for the account API"
    );
    replace(&h, &alice, NEW, "yet another passphrase").unwrap();

    // It opens no other account.
    let mallory = User::new(alice.tenant_id, "mallory".into(), START);
    let mut mallory = User {
        password_hash: Some(h.p.hasher.hash(PASSWORD).unwrap()),
        ..mallory
    };
    mallory = h.signed(mallory);
    let answer = replace(&h, &mallory, PASSWORD, NEW).unwrap();
    let hers = User {
        password_hash: Some(hash),
        ..mallory.clone()
    };
    let change = |after: User| {
        let proof = Proof::Ticket {
            ticket: answer.ticket.clone(),
            flow: "f".into(),
        };
        asks.change_user(Some(Box::new(mallory.clone())), Box::new(after), proof)
    };
    let refused = change(hers);
    assert!(matches!(refused, Err(Refusal::Failed(_))), "{refused:?}");
    // Nor can a server that has seen somebody sign in choose a password of its
    // own for them.
    let made_up = User {
        password_hash: Some(h.p.hasher.hash("the intruder's own").unwrap()),
        ..mallory.clone()
    };
    let refused = change(made_up);
    assert!(matches!(refused, Err(Refusal::Forbidden(_))), "{refused:?}");
    let honest = User {
        password_hash: Some(answer.new.unwrap().hash),
        ..mallory.clone()
    };
    change(honest).unwrap();
}

/// Checking two passwords at once is one guess, and there are only so many.
#[tokio::test]
async fn changing_a_password_is_no_way_to_guess_it() {
    let h = harness().await;
    let alice = alice(&h).await;
    let most = (h.p.config.lockout.max_failures * 2).max(10);
    for _ in 0..most {
        let answer = replace(&h, &alice, "not my password", NEW);
        assert_eq!(answer.unwrap_err(), Refusal::Wrong("bad_password".into()));
    }
    for _ in 0..most {
        let answer = replace(&h, &alice, PASSWORD, NEW);
        assert_eq!(answer.unwrap_err(), Refusal::Wrong(TOO_MANY.into()));
    }
    let answer = replace(&h, &alice, PASSWORD, NEW);
    assert!(matches!(answer, Err(Refusal::Forbidden(_))), "{answer:?}");

    // What nobody can read is none, and works once.
    h.clock.advance(3600);
    let typing = h.p.new_typing().unwrap();
    let both = json!({ "password": PASSWORD, "new_password": NEW }).to_string();
    let typed = Typed::Encrypted {
        message: encrypt_text(&typing, both.as_bytes()),
        challenge: typing.challenge,
    };
    let check = || {
        let user = Box::new(alice.clone());
        let asks = &h.p.authority;
        asks.check_new_password(user, false, typed.clone(), "f".into(), Shown::Nothing)
    };
    check().unwrap();
    assert_eq!(check().unwrap_err(), Refusal::Wrong("unreadable".into()));
    let typed = Typed::Readable(Passwords {
        password: PASSWORD.into(),
        new_password: Some(NEW.into()),
    });
    let shown = format!("{typed:?}");
    assert!(!shown.contains(PASSWORD) && !shown.contains(NEW), "{shown}");
}
