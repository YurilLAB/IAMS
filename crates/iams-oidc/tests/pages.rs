//! The first page of a sign-in takes up no room until somebody enters something.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use iams_crypto::SealKey;
use iams_oidc::login::{LoginOutcome, MSG_BAD_CREDENTIALS, MSG_EXPIRED, MSG_TOO_MANY};
use iams_oidc::pages::Pages;
use iams_oidc::passkey::ContinueForm;

async fn open(h: &H) -> (String, String) {
    let (_, challenge) = pkce();
    start(h, "web", WEB_REDIRECT, "openid", &challenge).await
}

fn says(page: &LoginOutcome) -> &'static str {
    match page {
        LoginOutcome::PasswordForm { error, .. } => error.unwrap(),
        LoginOutcome::Failed(message) => message,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn a_page_that_is_only_open_takes_up_no_room() {
    let h = harness().await;
    let mut pages = Vec::new();
    for _ in 0..50 {
        pages.push(open(&h).await);
    }
    for (page, _) in &pages {
        assert!(h.stored(page).await.is_none());
        // Nor does it say what is in it.
        assert!(page.starts_with("v1.") && !page.contains("st4te"));
    }
    // Somebody who takes their time comes back to theirs, however many others there were.
    let (page, cookie) = &pages[0];
    code_from(password(&h, page, cookie, PASSWORD).await);
}

#[tokio::test]
async fn whoever_has_entered_something_takes_up_room() {
    let h = harness().await;
    let (page, cookie) = open(&h).await;
    let wrong = password(&h, &page, &cookie, "wrong").await;
    assert_eq!(says(&wrong), MSG_BAD_CREDENTIALS);
    let stored = h.stored(&page).await.unwrap();
    assert_eq!(stored.attempts, 1);
}

/// The browser goes back to it, or an intruder sends the same one again and again.
#[tokio::test]
async fn a_page_counts_once() {
    let h = harness().await;
    let (page, cookie) = open(&h).await;
    for _ in 1..h.p.config.max_attempts_per_login {
        let wrong = password(&h, &page, &cookie, "wrong").await;
        assert_eq!(says(&wrong), MSG_BAD_CREDENTIALS);
    }
    let last = password(&h, &page, &cookie, "wrong").await;
    assert_eq!(says(&last), MSG_TOO_MANY);
    let more = password(&h, &page, &cookie, PASSWORD).await;
    assert_eq!(says(&more), MSG_EXPIRED);

    h.clock.advance(h.p.config.lockout.lock_secs + 1);
    let (page, cookie) = open(&h).await;
    code_from(password(&h, &page, &cookie, PASSWORD).await);
    let again = password(&h, &page, &cookie, PASSWORD).await;
    assert_eq!(says(&again), MSG_EXPIRED);
}

#[tokio::test]
async fn pressing_the_button_twice_does_no_harm() {
    let h = harness().await;
    for _ in 0..10 {
        let (page, cookie) = open(&h).await;
        let press = || password(&h, &page, &cookie, "wrong");
        let (one, two) = tokio::join!(press(), press());
        assert_eq!([says(&one), says(&two)], [MSG_BAD_CREDENTIALS; 2]);
        assert_eq!(h.stored(&page).await.unwrap().attempts, 2);
        h.clock.advance(h.p.config.lockout.lock_secs + 1);
    }
}

#[tokio::test]
async fn nobody_else_can_use_or_spoil_a_page() {
    let h = harness().await;
    let (page, cookie) = open(&h).await;
    let (_, another) = open(&h).await;
    for cookie in [another.as_str(), "", "x"] {
        let theirs = password(&h, &page, cookie, PASSWORD).await;
        assert_eq!(says(&theirs), MSG_EXPIRED);
    }
    // Nor in any other way, and they can't make it count for the owner.
    let form = ContinueForm {
        pending: page.clone(),
    };
    let theirs = h.p.continue_after_notice(form, Some(&another), None).await;
    assert_eq!(says(&theirs.unwrap()), MSG_EXPIRED);
    assert!(h.stored(&page).await.is_none());
    // One that nobody has made here.
    let flow = h.flow(&page).await;
    let made_up = Pages::new(&[7; 32]).send(&flow).unwrap();
    // One for something else.
    let shared = h.p.authority.watch_key().unwrap();
    let text = serde_json::to_vec(&flow).unwrap();
    let other = SealKey::new(&shared).seal(b"iams/first-page/v1", &text);
    let mut changed = page.clone().into_bytes();
    let middle = changed.len() / 2;
    changed[middle] = if changed[middle] == b'A' { b'B' } else { b'A' };
    let changed = String::from_utf8(changed).unwrap();
    // The ID of what isn't in the store.
    for page in [&made_up, &other, &changed, &flow.id, &page[..100]] {
        let theirs = password(&h, page, &cookie, PASSWORD).await;
        assert_eq!(says(&theirs), MSG_EXPIRED);
    }
    code_from(password(&h, &page, &cookie, PASSWORD).await);
}

#[tokio::test]
async fn a_page_does_not_last_for_ever() {
    let h = harness().await;
    let (page, cookie) = open(&h).await;
    h.clock.advance(h.p.config.login_ttl - 1);
    code_from(password(&h, &page, &cookie, PASSWORD).await);
    let (page, cookie) = open(&h).await;
    h.clock.advance(h.p.config.login_ttl);
    let late = password(&h, &page, &cookie, PASSWORD).await;
    assert_eq!(says(&late), MSG_EXPIRED);
    assert!(h.stored(&page).await.is_none());

    // Nor does one with which somebody has begun, even if nobody has cleared it away.
    let (page, cookie) = open(&h).await;
    let wrong = password(&h, &page, &cookie, "wrong").await;
    assert_eq!(says(&wrong), MSG_BAD_CREDENTIALS);
    h.clock.advance(h.p.config.login_ttl);
    let late = password(&h, &page, &cookie, PASSWORD).await;
    assert_eq!(says(&late), MSG_EXPIRED);
    assert!(h.stored(&page).await.is_some());
}

/// The next request may get to another one.
#[tokio::test]
async fn every_instance_can_read_it() {
    let mut h = harness().await;
    let (page, cookie) = open(&h).await;
    let shared = h.p.authority.watch_key().unwrap();
    h.p.pages = Some(std::sync::Arc::new(Pages::new(&shared)));
    code_from(password(&h, &page, &cookie, PASSWORD).await);
}

/// The restricted profile has no place for anything but what it knows.
#[tokio::test]
async fn without_the_key_they_are_in_the_store() {
    let mut h = harness().await;
    h.p.pages = None;
    let (page, cookie) = open(&h).await;
    assert!(h.stored(&page).await.is_some());
    code_from(password(&h, &page, &cookie, PASSWORD).await);
}
