//! Looking up leaked passwords at sign-in: once is enough, but never too
//! seldom.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::io;
use std::sync::{Arc, Mutex};

use common::*;
use iams_audit::Outcome;
use iams_core::breached::{PasswordScreen, Screening};
use iams_oidc::login::{LoginOutcome, PasswordForm};
use iams_oidc::token::{TokenError, TokenRequest, TokenResponse};

const OTHER: &str = "another fine passphrase";
const DAY: u64 = 24 * 60 * 60;

/// A list that keeps count.
#[derive(Debug)]
struct Counted(Mutex<State>);

#[derive(Debug)]
struct State {
    lookups: Vec<String>,
    edition: Option<&'static str>,
    leaked: Vec<&'static str>,
    down: bool,
    broken: bool,
}

impl PasswordScreen for Counted {
    fn screen(&self, password: &str) -> io::Result<Screening> {
        let mut s = self.0.lock().unwrap();
        s.lookups.push(password.into());
        Ok(match (s.down, s.leaked.contains(&password)) {
            (true, _) => Screening::Unavailable,
            (_, true) => Screening::Breached,
            (_, false) => Screening::NotFound,
        })
    }
    fn edition(&self) -> io::Result<Option<String>> {
        let s = self.0.lock().unwrap();
        if s.broken {
            return Err(io::Error::other("gone"));
        }
        Ok(s.edition.map(Into::into))
    }
}

impl Counted {
    fn set(&self, change: impl FnOnce(&mut State)) {
        change(&mut self.0.lock().unwrap());
    }
    fn lookups(&self) -> usize {
        self.0.lock().unwrap().lookups.len()
    }
}

async fn setup() -> (H, Arc<Counted>) {
    let mut h = harness().await;
    let list = Arc::new(Counted(Mutex::new(State {
        lookups: Vec::new(),
        edition: Some("monday"),
        leaked: Vec::new(),
        down: false,
        broken: false,
    })));
    h.p.breached = Some(list.clone());
    h.apply_settings();
    (h, list)
}

async fn enter(h: &H, password: &str) -> LoginOutcome {
    let (_, challenge) = pkce();
    let (id, cookie) = start(h, "web", WEB_REDIRECT, "openid", &challenge).await;
    let form = PasswordForm {
        pending: id,
        username: "alice".into(),
        password: password.into(),
    };
    h.p.submit_password(form, Some(&cookie), None)
        .await
        .unwrap()
}

async fn sign_in(h: &H, password: &str) {
    code_from(enter(h, password).await);
}

async fn refresh(h: &H, t: &TokenResponse) -> Result<TokenResponse, TokenError> {
    let request = TokenRequest {
        grant_type: Some("refresh_token".into()),
        refresh_token: t.refresh_token.as_deref().map(Into::into),
        ..TokenRequest::default()
    };
    h.p.token(request, web_creds(h), None).await
}

/// Outcomes of the breach check in the audit log.
fn flagged(h: &H) -> Vec<Outcome> {
    let all = h.audit.records();
    let ours = all.iter().filter(|r| r.action == "auth.breached_password");
    ours.map(|r| r.outcome).collect()
}

async fn set_password(h: &H, password: &str) {
    let hash = h.p.hash_secret(password).await.unwrap();
    let mut u = h.p.store.user(h.user.id).await.unwrap().unwrap();
    u.change_password(hash, START, false);
    h.put_user(u).await;
}

#[tokio::test]
async fn the_same_password_is_looked_up_once() {
    let (h, list) = setup().await;
    for _ in 0..5 {
        sign_in(&h, PASSWORD).await;
    }
    assert_eq!(list.lookups(), 1);
    assert!(flagged(&h).is_empty());
}

#[tokio::test]
async fn a_leaked_password_is_flagged_every_time_all_the_same() {
    let (h, list) = setup().await;
    list.set(|s| s.leaked.push(PASSWORD));
    for _ in 0..3 {
        sign_in(&h, PASSWORD).await;
    }
    assert_eq!(list.lookups(), 1);
    assert_eq!(flagged(&h), [Outcome::Success; 3]);
}

#[tokio::test]
async fn a_new_list_means_a_new_lookup() {
    let (h, list) = setup().await;
    sign_in(&h, PASSWORD).await;
    // Leaked, and the list on this server is replaced.
    list.set(|s| s.leaked.push(PASSWORD));
    sign_in(&h, PASSWORD).await;
    assert!(flagged(&h).is_empty(), "not on Monday's list");
    list.set(|s| s.edition = Some("tuesday"));
    sign_in(&h, PASSWORD).await;
    assert_eq!((list.lookups(), flagged(&h).len()), (2, 1));
}

#[tokio::test]
async fn a_new_password_means_a_new_lookup() {
    let (h, list) = setup().await;
    list.set(|s| s.leaked.push(OTHER));
    sign_in(&h, PASSWORD).await;
    set_password(&h, OTHER).await;
    sign_in(&h, OTHER).await;
    assert_eq!((list.lookups(), flagged(&h).len()), (2, 1));
    set_password(&h, PASSWORD).await;
    sign_in(&h, PASSWORD).await;
    assert_eq!((list.lookups(), flagged(&h).len()), (3, 1));
}

#[tokio::test]
async fn no_answer_is_never_remembered_as_one() {
    let (h, list) = setup().await;
    list.set(|s| (s.down, s.leaked) = (true, vec![PASSWORD]));
    sign_in(&h, PASSWORD).await;
    sign_in(&h, PASSWORD).await;
    assert_eq!((list.lookups(), flagged(&h).len()), (2, 0));
    list.set(|s| s.down = false);
    sign_in(&h, PASSWORD).await;
    assert_eq!(flagged(&h), [Outcome::Success]);
    // A list that cannot say what it is based on is asked every time.
    list.set(|s| s.edition = None);
    let before = list.lookups();
    sign_in(&h, PASSWORD).await;
    sign_in(&h, PASSWORD).await;
    assert_eq!(list.lookups(), before + 2);
}

#[tokio::test]
async fn a_missing_list_is_reported_even_if_the_answer_was_known() {
    let (h, list) = setup().await;
    sign_in(&h, PASSWORD).await;
    list.set(|s| s.broken = true);
    sign_in(&h, PASSWORD).await;
    assert_eq!(flagged(&h), [Outcome::Failure]);
}

#[tokio::test]
async fn wrong_passwords_are_not_looked_up() {
    let (h, list) = setup().await;
    enter(&h, "not the password").await;
    assert_eq!(list.lookups(), 0);
}

#[tokio::test]
async fn an_answer_is_good_for_a_day() {
    let (h, list) = setup().await;
    sign_in(&h, PASSWORD).await;
    h.clock.advance(DAY - 1);
    sign_in(&h, PASSWORD).await;
    assert_eq!(list.lookups(), 1);
    h.clock.advance(1);
    sign_in(&h, PASSWORD).await;
    assert_eq!(list.lookups(), 2);
}

#[tokio::test]
async fn old_answers_do_not_stay_in_memory() {
    let (h, _) = setup().await;
    sign_in(&h, PASSWORD).await;
    let held = || format!("{:?}", h.p.screened);
    h.p.purge_expired().await.unwrap();
    assert!(held().contains("accounts: 1"), "{}", held());
    h.clock.advance(DAY);
    // The authorization code of that sign-in has expired as well.
    assert_eq!(h.p.purge_expired().await.unwrap(), 1);
    assert!(held().contains("accounts: 0"), "{}", held());
}

/// A password can only be compared with new leaks while it is being typed, so
/// nobody may avoid that for ever by staying signed in.
#[tokio::test]
async fn staying_signed_in_does_not_avoid_the_check() {
    let (h, list) = setup().await;
    let mut t = sign_in_web(&h, "openid offline_access").await;
    // Leaks the day after.
    list.set(|s| (s.edition, s.leaked) = (Some("tuesday"), vec![PASSWORD]));
    for _ in 0..13 {
        h.clock.advance(DAY);
        t = refresh(&h, &t).await.unwrap();
    }
    assert!(flagged(&h).is_empty(), "nobody typed it");
    h.clock.advance(DAY);
    assert_eq!(oauth_error(refresh(&h, &t).await), "invalid_grant");
    sign_in(&h, PASSWORD).await;
    assert_eq!(flagged(&h), [Outcome::Success]);
}

/// Also for people who were signed in before the setting was changed.
#[tokio::test]
async fn a_shorter_recheck_applies_to_everyone() {
    let (mut h, _) = setup().await;
    h.p.config.password_recheck = 20 * DAY;
    h.apply_settings();
    let t = sign_in_web(&h, "openid offline_access").await;
    h.clock.advance(5 * DAY);
    let t = refresh(&h, &t).await.unwrap();
    h.p.config.password_recheck = 5 * DAY;
    h.apply_settings();
    assert_eq!(oauth_error(refresh(&h, &t).await), "invalid_grant");
}

/// The recheck never makes a sign-in last longer, and without a list there
/// is nothing to check.
#[tokio::test]
async fn the_recheck_only_ever_shortens_a_sign_in() {
    let (mut h, _) = setup().await;
    h.p.config.password_recheck = 300 * DAY;
    h.apply_settings();
    let long = sign_in_web(&h, "openid offline_access").await;
    h.p.config.password_recheck = DAY;
    h.p.breached = None;
    h.apply_settings();
    let unchecked = sign_in_web(&h, "openid offline_access").await;
    h.clock.advance(29 * DAY);
    let unchecked = refresh(&h, &unchecked).await.unwrap();
    h.clock.advance(DAY);
    assert_eq!(oauth_error(refresh(&h, &unchecked).await), "invalid_grant");
    h.p.config.password_recheck = 300 * DAY;
    h.apply_settings();
    assert_eq!(oauth_error(refresh(&h, &long).await), "invalid_grant");
}
