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

const OTHER: &str = "another fine passphrase";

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
    h.p.store.update_user(u).await.unwrap();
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
