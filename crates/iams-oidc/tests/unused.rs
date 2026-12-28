//! Accounts that nobody uses are switched off, and nothing else is.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::{Arc, Mutex};

use common::*;
use iams_audit::Record;
use iams_core::model::{Browser, Opening, User, UserStatus};
use iams_core::{Clock, UserId};
use iams_oidc::alert::{Alert, AlertKind, AlertSink, Visitor};
use iams_oidc::authority::off;
use iams_oidc::login::{LoginOutcome, MSG_BAD_CREDENTIALS};
use iams_oidc::token::TokenRequest;
use iams_oidc::unused::WARNING_SECS;

const HOUR: u64 = 3600;
const DAY: u64 = 24 * HOUR;

#[derive(Debug, Default)]
struct Inbox(Mutex<Vec<Alert>>);

impl AlertSink for Inbox {
    fn deliver(&self, alert: Alert) {
        self.0.lock().unwrap().push(alert);
    }
}

impl Inbox {
    /// What has come since the last time, without mail about sign-ins.
    fn take(&self) -> Vec<(String, AlertKind)> {
        let all = std::mem::take(&mut *self.0.lock().unwrap()).into_iter();
        all.filter(|a| a.kind != AlertKind::NewSignIn)
            .map(|a| (a.username, a.kind))
            .collect()
    }
}

async fn site() -> (H, Arc<Inbox>) {
    let mut h = harness().await;
    let inbox = Arc::new(Inbox::default());
    h.p.alerts = Some(inbox.clone());
    (h, inbox)
}

/// IAMS is running all the time.
fn pass(h: &H, secs: u64) {
    for step in std::iter::repeat_n(DAY, (secs / DAY) as usize).chain([secs % DAY]) {
        h.clock.advance(step);
        h.p.authority.notices().unwrap();
    }
}

async fn load(h: &H, id: UserId) -> User {
    h.p.store.user(id).await.unwrap().unwrap()
}

async fn alice(h: &H) -> User {
    load(h, h.user.id).await
}

async fn try_it(h: &H, password: &str) -> LoginOutcome {
    let (_, challenge) = pkce();
    let (pending, cookie) = start(h, "web", WEB_REDIRECT, "openid", &challenge).await;
    common::password(h, &pending, &cookie, password).await
}

fn is_in(outcome: &LoginOutcome) -> bool {
    matches!(outcome, LoginOutcome::Redirect(_, _))
}

fn says(outcome: &LoginOutcome) -> &'static str {
    match outcome {
        LoginOutcome::PasswordForm { error, .. } => error.unwrap(),
        LoginOutcome::Failed(message) => message,
        other => panic!("{other:?}"),
    }
}

fn recorded(h: &H, action: &str) -> Vec<Record> {
    let all = h.audit.records().into_iter();
    all.filter(|r| r.action == action).collect()
}

fn last_reason(h: &H) -> String {
    recorded(h, "auth.password").last().unwrap().details["reason"].clone()
}

async fn sweep(h: &H) -> (Vec<String>, Vec<(String, u64)>) {
    let done = h.p.switch_off_unused().await.unwrap();
    let off = done.switched_off.into_iter().map(|u| u.username);
    let soon = done.warned.into_iter().map(|(u, at)| (u.username, at));
    (off.collect(), soon.collect())
}

async fn another(h: &H, name: &str) -> User {
    let mut user = User::new(h.user.tenant_id, name.into(), h.clock.now());
    user.email = Some(format!("{name}@acme.example"));
    user.password_hash = Some(h.p.hasher.hash(PASSWORD).unwrap());
    let user = h.signed(user);
    h.p.store.create_user(user.clone()).await.unwrap();
    user
}

#[tokio::test]
async fn after_45_days_the_right_password_is_no_good() {
    let (h, _) = site().await;
    pass(&h, 45 * DAY - 1);
    let before = alice(&h).await;
    assert!(before.last_use.is_none());
    // A second later, before anybody has switched it off.
    pass(&h, 1);
    let r = try_it(&h, PASSWORD).await;
    assert_eq!(says(&r), MSG_BAD_CREDENTIALS);
    assert_eq!(last_reason(&h), off::UNUSED_BUT_RIGHT);
    let r = try_it(&h, "wrong").await;
    assert_eq!(says(&r), MSG_BAD_CREDENTIALS);
    assert_eq!(last_reason(&h), off::UNUSED);
    assert!(recorded(&h, "auth.login").is_empty());
}

#[tokio::test]
async fn using_it_in_time_keeps_it() {
    let (h, _) = site().await;
    for _ in 0..3 {
        pass(&h, 45 * DAY - 1);
        assert_eq!(sweep(&h).await.0, [""; 0]);
        assert!(is_in(&try_it(&h, PASSWORD).await));
        assert_eq!(alice(&h).await.last_use.unwrap().at, h.clock.now());
    }
    // Wrong passwords are not a use.
    pass(&h, 45 * DAY);
    try_it(&h, "wrong").await;
    assert!(!is_in(&try_it(&h, PASSWORD).await));
}

/// They get the whole time to sign in for the first time.
#[tokio::test]
async fn a_new_account_is_not_an_unused_one() {
    let (h, _) = site().await;
    pass(&h, 100 * DAY);
    let bob = another(&h, "bob").await;
    pass(&h, 45 * DAY - 1);
    assert_eq!(sweep(&h).await.0, ["alice"]);
    assert!(load(&h, bob.id).await.is_active());
    pass(&h, 61);
    assert_eq!(sweep(&h).await.0, ["bob"]);
}

/// Somebody whose phone app stays signed in uses their account as well.
#[tokio::test]
async fn so_does_an_application_that_stays_signed_in() {
    let (mut h, _) = site().await;
    h.p.config.refresh_token_ttl = 400 * DAY;
    h.apply_settings();
    let mut tokens = sign_in_web(&h, "openid offline_access").await;
    let refresh = async |token: Option<String>| {
        let request = TokenRequest {
            grant_type: Some("refresh_token".into()),
            refresh_token: token.map(Into::into),
            ..TokenRequest::default()
        };
        h.p.token(request, web_creds(&h), None::<String>).await
    };
    for _ in 0..3 {
        pass(&h, 40 * DAY);
        assert_eq!(sweep(&h).await.0, [""; 0]);
        tokens = refresh(tokens.refresh_token).await.unwrap();
        assert_eq!(alice(&h).await.last_use.unwrap().at, h.clock.now());
    }
    // It has stopped doing so.
    pass(&h, 45 * DAY);
    let r = refresh(tokens.refresh_token).await;
    assert_eq!(oauth_error(r), "invalid_grant");
}

#[tokio::test]
async fn its_owner_hears_of_it_a_week_before_and_when_it_happens() {
    let (h, inbox) = site().await;
    let tokens = sign_in_web(&h, "openid offline_access").await;
    inbox.take();
    let off_at = START + 45 * DAY;
    pass(&h, 45 * DAY - WARNING_SECS - 1);
    assert_eq!(sweep(&h).await, (vec![], vec![]));
    pass(&h, 1);
    assert_eq!(sweep(&h).await.1, [("alice".into(), off_at)]);
    let soon = AlertKind::SwitchedOffSoon { at: off_at };
    assert_eq!(inbox.take(), [("alice".into(), soon)]);
    for _ in 0..6 {
        pass(&h, DAY);
        assert_eq!(sweep(&h).await, (vec![], vec![]), "once is enough");
    }
    assert!(alice(&h).await.is_active());

    pass(&h, DAY + HOUR);
    assert_eq!(sweep(&h).await.0, ["alice"]);
    assert_eq!(inbox.take(), [("alice".into(), AlertKind::SwitchedOff)]);
    let off = alice(&h).await;
    assert_eq!(off.status, UserStatus::Unused);
    assert_eq!(off.tokens_valid_after, h.clock.now());
    let hash = iams_crypto::hash::fingerprint(&tokens.refresh_token.unwrap());
    assert!(h.p.store.refresh(&hash).await.unwrap().unwrap().revoked);
    let event = recorded(&h, "account.unused").pop().unwrap();
    assert_eq!(event.target, Some(off.id.to_string()));
    assert_eq!(sweep(&h).await, (vec![], vec![]));
    assert_eq!(recorded(&h, "account.unused").len(), 1);
    // The key keeper has it on record, too.
    let signed = recorded(&h, "record.signed").pop().unwrap();
    assert!(signed.details["changes"].contains("nobody uses it"));

    // Their password still means something to them, or to a thief.
    for _ in 0..3 {
        try_it(&h, PASSWORD).await;
    }
    assert_eq!(last_reason(&h), off::UNUSED_BUT_RIGHT);
    assert_eq!(inbox.take(), [("alice".into(), AlertKind::TriedWhileOff)]);
    pass(&h, DAY + 1);
    try_it(&h, "wrong").await;
    assert!(inbox.take().is_empty());
    try_it(&h, PASSWORD).await;
    assert_eq!(inbox.take().len(), 1, "another day");
}

#[tokio::test]
async fn a_warning_is_for_one_date() {
    let (h, inbox) = site().await;
    pass(&h, 40 * DAY);
    sweep(&h).await;
    assert_eq!(inbox.take().len(), 1);
    try_it(&h, PASSWORD).await;
    let off_at = h.clock.now() + 45 * DAY;
    pass(&h, 37 * DAY);
    assert_eq!(sweep(&h).await, (vec![], vec![]), "they have come back");
    pass(&h, DAY);
    assert_eq!(sweep(&h).await.1, [("alice".into(), off_at)]);
    assert_eq!(inbox.take().len(), 1);
}

#[tokio::test]
async fn enabling_it_again_gives_it_the_whole_time() {
    let (h, _) = site().await;
    pass(&h, 46 * DAY);
    sweep(&h).await;
    for _ in 0..6 {
        try_it(&h, PASSWORD).await;
    }
    let off = alice(&h).await;
    assert!(off.is_locked(Browser::New, h.clock.now()));
    let mut on = off.clone();
    Opening::Enable.apply(&mut on, h.clock.now());
    h.put_user(on).await;
    // Whatever they have tried before they asked for help is forgiven.
    assert!(is_in(&try_it(&h, PASSWORD).await));

    // Nobody comes after all.
    pass(&h, 46 * DAY);
    sweep(&h).await;
    let mut on = alice(&h).await;
    assert_eq!(on.status, UserStatus::Unused);
    Opening::Enable.apply(&mut on, h.clock.now());
    h.put_user(on).await;
    pass(&h, 44 * DAY);
    assert_eq!(sweep(&h).await.0, [""; 0]);
    pass(&h, DAY + HOUR);
    assert_eq!(sweep(&h).await.0, ["alice"]);
}

#[tokio::test]
async fn one_for_emergencies_stays_on_and_its_use_is_reported() {
    let (h, inbox) = site().await;
    let mut user = alice(&h).await;
    user.for_emergencies = true;
    h.put_user(user).await;
    pass(&h, 400 * DAY);
    assert_eq!(sweep(&h).await, (vec![], vec![]));
    assert!(inbox.take().is_empty());
    assert!(recorded(&h, "emergency.used").is_empty());
    try_it(&h, "wrong").await;
    assert!(recorded(&h, "emergency.used").is_empty());
    assert!(is_in(&try_it(&h, PASSWORD).await));
    let used = recorded(&h, "emergency.used").pop().unwrap();
    assert_eq!(used.details["username"], "alice");
    assert_eq!(used.target, Some(h.user.id.to_string()));
    assert!(h.p.audit.take_notable().contains(&used));
}

#[tokio::test]
async fn without_the_rule_nothing_is_switched_off() {
    let (mut h, inbox) = site().await;
    h.p.config.unused_after = 0;
    h.apply_settings();
    pass(&h, 1000 * DAY);
    assert_eq!(sweep(&h).await, (vec![], vec![]));
    assert!(is_in(&try_it(&h, PASSWORD).await));
    // It is written down all the same, for whoever wants to know.
    assert!(alice(&h).await.last_use.is_some());
    assert!(inbox.take().is_empty());
}

/// A computer that was off for the summer, or whose clock is wrong.
#[tokio::test]
async fn a_jump_in_time_switches_nobody_off() {
    let (h, inbox) = site().await;
    try_it(&h, PASSWORD).await;
    h.clock.advance(300 * DAY);
    assert_eq!(sweep(&h).await, (vec![], vec![]));
    assert!(is_in(&try_it(&h, PASSWORD).await));
    let bob = another(&h, "bob").await;
    h.clock.advance(300 * DAY);
    assert_eq!(sweep(&h).await, (vec![], vec![]));
    // From here on it counts.
    pass(&h, 40 * DAY);
    assert_eq!(sweep(&h).await.1.len(), 2);
    pass(&h, 6 * DAY);
    assert_eq!(sweep(&h).await.0.len(), 2);
    assert!(!load(&h, bob.id).await.is_active());
    assert_eq!(inbox.take().len(), 4);
}

/// Nobody uses a decoy, so it goes the way of all the others, or it would stand
/// out. It does its job all the same.
#[tokio::test]
async fn a_decoy_still_raises_the_alarm() {
    let (h, _) = site().await;
    let mut decoy = User::new(h.user.tenant_id, "backup-admin".into(), START);
    decoy.id = h.p.authority.decoy_account().unwrap();
    decoy.password_hash = Some(h.p.hasher.hash(PASSWORD).unwrap());
    let decoy = h.signed(decoy);
    h.p.store.create_user(decoy.clone()).await.unwrap();
    pass(&h, 46 * DAY);
    let (off, _) = sweep(&h).await;
    assert_eq!(off.len(), 2);
    assert_eq!(load(&h, decoy.id).await.status, UserStatus::Unused);

    let (_, challenge) = pkce();
    let (pending, cookie) = start(&h, "web", WEB_REDIRECT, "openid", &challenge).await;
    let form = iams_oidc::login::PasswordForm {
        pending,
        username: "backup-admin".into(),
        password: PASSWORD.into(),
        sealed: String::new(),
    };
    let visitor = Visitor::from(Some("198.51.100.7".to_string()));
    let r = h.p.submit_password(form, Some(&cookie), visitor).await;
    assert_eq!(says(&r.unwrap()), MSG_BAD_CREDENTIALS);
    let used = recorded(&h, "decoy.used").pop().unwrap();
    assert_eq!(used.details["password"], "right");
}

/// Guessing doesn't become easier because the account is off.
#[tokio::test]
async fn guesses_are_counted_as_ever() {
    let (h, _) = site().await;
    for status in [UserStatus::Disabled, UserStatus::Unused] {
        let mut user = alice(&h).await;
        user.unlock(START);
        user.status = status;
        h.put_user(user).await;
        for _ in 0..5 {
            try_it(&h, "wrong").await;
        }
        assert!(alice(&h).await.is_locked(Browser::New, START));
        try_it(&h, PASSWORD).await;
        assert_eq!(last_reason(&h), "locked", "{status:?}");
    }
    assert!(recorded(&h, "system.keeper_alarm").is_empty());
}

/// More than are looked at together, and two instances that do it at the same moment.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn everybody_is_told_once() {
    let (h, inbox) = site().await;
    const MANY: usize = 60;
    for n in 0..MANY {
        let mut user = User::new(h.user.tenant_id, format!("user{n}"), START);
        user.email = Some("someone@acme.example".into());
        h.p.store.create_user(h.signed(user)).await.unwrap();
    }
    let all = MANY + 1;
    for (days, told) in [(39, all), (7, 2 * all)] {
        pass(&h, days * DAY);
        let (a, b) = tokio::join!(h.p.switch_off_unused(), h.p.switch_off_unused());
        let (a, b) = (a.unwrap(), b.unwrap());
        let done = |u: &iams_oidc::unused::Unused| u.switched_off.len() + u.warned.len();
        // Whoever comes second leaves it to the other, or to the next time.
        let missed = all - done(&a) - done(&b);
        let next = h.p.switch_off_unused().await.unwrap();
        assert_eq!(done(&next), missed);
        assert_eq!(inbox.0.lock().unwrap().len(), told);
    }
    assert_eq!(recorded(&h, "account.unused").len(), all);
}

/// Signing in while it is being switched off: one of the two happens.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_is_switched_off_who_has_just_come_back() {
    let (h, _) = site().await;
    for _ in 0..20 {
        pass(&h, 45 * DAY - 1);
        let (signed_in, swept) = tokio::join!(try_it(&h, PASSWORD), async {
            pass(&h, 1 + 60);
            h.p.switch_off_unused().await.unwrap()
        });
        let mut user = alice(&h).await;
        if is_in(&signed_in) && swept.switched_off.is_empty() {
            assert!(user.is_active() && user.last_use.is_some());
        } else {
            if swept.switched_off.is_empty() {
                // They got in each other's way. Nobody gets in, and the next
                // time it is written down as well.
                assert!(user.is_active());
                assert!(!is_in(&try_it(&h, PASSWORD).await));
                assert_eq!(sweep(&h).await.0, ["alice"]);
                user = alice(&h).await;
            }
            assert_eq!(user.status, UserStatus::Unused);
        }
        // Versions are numbered by the second, and `put_user` doesn't know of
        // those that were signed in this one.
        pass(&h, 60);
        let mut on = user;
        Opening::Enable.apply(&mut on, h.clock.now());
        h.put_user(on).await;
    }
    assert!(recorded(&h, "system.keeper_alarm").is_empty());
}
