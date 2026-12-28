//! Somebody who has got into an account wants to stay: with a passkey, an
//! authenticator app or recovery codes of their own. What they add in a browser
//! that is new to the account waits, and the owner hears about it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::{Arc, Mutex};

use common::*;
use iams_core::model::{Passkey, TotpEnrollment, User};
use iams_crypto::{b64, hash, random};
use iams_mfa::{recovery, totp};
use iams_oidc::PasskeyPolicy;
use iams_oidc::alert::{Alert, AlertKind, AlertSink, Secured, Visitor};
use iams_oidc::authority::{
    Authority, Caller, PasskeyProof, Passwords, Proof, Refusal, Sender, Shown, Typed, Which, Wish,
};
use iams_oidc::authorize::AuthorizeOutcome;
use iams_oidc::defence::NewBrowserCode;
use iams_oidc::login::{LoginOutcome, MSG_TOO_NEW, PasswordForm, SecondFactorForm};
use iams_oidc::passkey::{ContinueForm, MSG_BAD_PASSKEY, PasskeyForm, PasskeySetupForm};
use iams_webauthn::testing::Authenticator;

const HOUR: u64 = 60 * 60;
const DAY: u64 = 24 * HOUR;

#[derive(Debug, Default)]
struct Inbox(Mutex<Vec<Alert>>);

impl AlertSink for Inbox {
    fn deliver(&self, alert: Alert) {
        self.0.lock().unwrap().push(alert);
    }
}

impl Inbox {
    fn last(&self) -> Alert {
        self.0.lock().unwrap().last().unwrap().clone()
    }
}

/// Alice has had her account for a month and always signs in with her laptop.
async fn setup() -> (H, Arc<Inbox>) {
    let mut h = harness().await;
    let inbox = Arc::new(Inbox::default());
    h.p.alerts = Some(inbox.clone());
    h.p.config.passkeys = PasskeyPolicy::Offer;
    h.p.config.unused_after = 0;
    h.apply_settings();
    let f = begin(&h).await;
    assert!(is_offer(&password_in(&h, &f, "laptop").await));
    code_from(go_on(&h, &f).await);
    let mut user = alice(&h).await;
    user.mfa.passkey_offer_after = u64::MAX;
    h.p.store.update_user(user).await.unwrap();
    h.clock.advance(60 * DAY);
    (h, inbox)
}

fn from(device: &str) -> Visitor {
    Visitor {
        ip: Some("203.0.113.9".into()),
        user_agent: Some("Firefox/1".into()),
        device: Some(device.into()),
        ..Visitor::default()
    }
}

struct Flow {
    id: String,
    cookie: String,
}

async fn begin(h: &H) -> Flow {
    let (_, challenge) = pkce();
    let (id, cookie) = start(h, "web", WEB_REDIRECT, "openid", &challenge).await;
    Flow { id, cookie }
}

async fn alice(h: &H) -> User {
    h.p.store.user(h.user.id).await.unwrap().unwrap()
}

async fn password_in(h: &H, f: &Flow, device: &str) -> LoginOutcome {
    let form = PasswordForm {
        pending: f.id.clone(),
        username: "alice".into(),
        password: PASSWORD.into(),
        sealed: String::new(),
    };
    let done = h.p.submit_password(form, Some(&f.cookie), from(device));
    done.await.unwrap()
}

async fn code_in(h: &H, f: &Flow, code: &str, device: &str) -> LoginOutcome {
    let form = SecondFactorForm {
        pending: f.id.clone(),
        code: code.into(),
    };
    let done =
        h.p.submit_second_factor(form, Some(&f.cookie), from(device));
    done.await.unwrap()
}

async fn use_passkey(h: &H, f: &Flow, key: &Authenticator, device: &str) -> LoginOutcome {
    let pending = h.raw.pending(&f.id).await.unwrap().unwrap();
    let got = key.get(&pending.webauthn_challenge);
    let form = PasskeyForm {
        pending: f.id.clone(),
        credential_id: b64::encode(&key.credential_id),
        client_data: b64::encode(&got.client_data),
        authenticator_data: b64::encode(&got.authenticator_data),
        signature: b64::encode(&got.signature),
        user_handle: b64::encode(h.user.id.as_bytes()),
    };
    let done = h.p.submit_passkey(form, Some(&f.cookie), from(device));
    done.await.unwrap()
}

fn is_offer(page: &LoginOutcome) -> bool {
    matches!(page, LoginOutcome::PasskeySetup { .. })
}

/// What it said about the passkey: the codes, and when it begins to work.
async fn add_passkey(h: &H, f: &Flow, key: &Authenticator, device: &str) -> LoginOutcome {
    let pending = h.raw.pending(&f.id).await.unwrap().unwrap();
    let made = key.create(&pending.webauthn_challenge);
    let form = PasskeySetupForm {
        pending: f.id.clone(),
        client_data: b64::encode(made.client_data),
        attestation_object: b64::encode(made.attestation_object),
        name: "Phone".into(),
        transports: "internal".into(),
    };
    let done = h.p.register_passkey(form, Some(&f.cookie), from(device));
    done.await.unwrap()
}

async fn go_on(h: &H, f: &Flow) -> LoginOutcome {
    let form = ContinueForm {
        pending: f.id.clone(),
    };
    let done = h.p.continue_after_setup(form, Some(&f.cookie), None);
    done.await.unwrap()
}

fn added(page: LoginOutcome) -> (Vec<String>, Option<u64>) {
    match page {
        LoginOutcome::PasskeyAdded {
            codes, counts_from, ..
        } => (codes, counts_from),
        other => panic!("{other:?}"),
    }
}

/// What the page about something new says: what it is, and the secret to stop it.
fn noticed(page: LoginOutcome) -> (Vec<String>, u64, String) {
    match page {
        LoginOutcome::Notice {
            added,
            counts_from,
            token,
            username,
            ..
        } => {
            assert_eq!(username, "alice");
            let names = added.into_iter().map(|m| m.name).collect();
            (names, counts_from, token)
        }
        other => panic!("{other:?}"),
    }
}

async fn it_was_me(h: &H, f: &Flow) -> LoginOutcome {
    let form = ContinueForm {
        pending: f.id.clone(),
    };
    let done = h.p.continue_after_notice(form, Some(&f.cookie), None);
    done.await.unwrap()
}

/// Take the account back with the secret of a link.
async fn stop_it(h: &H, token: &str) -> Vec<String> {
    let signed_out = h.p.sign_out_from_alert(token, from("laptop")).await;
    assert!(signed_out.unwrap().is_some());
    let typed = Typed::Readable(Passwords {
        password: PASSWORD.into(),
        new_password: Some("a brand new passphrase".into()),
    });
    let done = h.p.secure_account(token, typed, true, from("laptop"));
    let Secured::Done { removed, .. } = done.await.unwrap() else {
        panic!("the link should have worked");
    };
    removed.into_iter().map(|m| m.name).collect()
}

/// The error on whatever page this is.
fn error(page: &LoginOutcome) -> &'static str {
    match page {
        LoginOutcome::PasswordForm { error, .. }
        | LoginOutcome::SecondFactorForm { error, .. }
        | LoginOutcome::UndisclosedForm { error, .. } => error.unwrap(),
        other => panic!("{other:?}"),
    }
}

async fn ask_for_a_passkey(h: &H) {
    let mut user = alice(h).await;
    user.mfa.passkey_requested = true;
    h.p.store.update_user(user).await.unwrap();
}

/// Sign in with password in `device`, and add `key` on the page after that.
async fn sign_in_and_add(h: &H, device: &str, key: &Authenticator) -> (Vec<String>, Option<u64>) {
    ask_for_a_passkey(h).await;
    let f = begin(h).await;
    let page = password_in(h, &f, device).await;
    assert!(is_offer(&page), "{page:?}");
    let said = added(add_passkey(h, &f, key, device).await);
    // The sign-in itself is not held up.
    code_from(go_on(h, &f).await);
    said
}

#[tokio::test]
async fn a_thief_who_adds_a_passkey_gets_nothing_from_it_before_the_owner_has_had_a_day() {
    let (h, inbox) = setup().await;
    let thief = Authenticator::new(ISSUER);
    let (codes, from_when) = sign_in_and_add(&h, "thief", &thief).await;
    let tomorrow = h.p.now() + DAY;
    assert_eq!(from_when, Some(tomorrow));
    assert_eq!(codes.len(), 10);
    let mail = inbox.last();
    let AlertKind::PasskeyAdded { counts_from, .. } = mail.kind else {
        panic!("{:?}", mail.kind)
    };
    assert_eq!(counts_from, Some(tomorrow));

    // By itself.
    h.clock.advance(DAY - 1);
    let f = begin(&h).await;
    let r = use_passkey(&h, &f, &thief, "thief").await;
    assert_eq!(error(&r), MSG_TOO_NEW);
    let refused = h.audit.records();
    let refused = refused.iter().rfind(|r| r.action == "auth.passkey");
    assert_eq!(refused.unwrap().details["reason"], "too_new");

    // She reads her mail and throws it out.
    let link = mail.link.split_once("?t=").unwrap().1;
    assert_eq!(stop_it(&h, link).await, ["Passkey \u{201c}Phone\u{201d}"]);
    h.clock.advance(2);
    let user = alice(&h).await;
    assert!(user.mfa.is_empty() && user.mfa.recovery_hashes.is_empty());
    let f = begin(&h).await;
    let r = use_passkey(&h, &f, &thief, "thief").await;
    assert_eq!(error(&r), MSG_BAD_PASSKEY);
}

/// Somebody who sits in the server sees people sign in, in browsers that their accounts
/// know. After an alarm, not even those can add something that works at once.
#[tokio::test]
async fn an_alarm_makes_new_passkeys_wait_in_every_browser() {
    for (after, waits) in [(0, true), (4 * 3600 - 1, true), (4 * 3600, false)] {
        let (mut h, inbox) = setup().await;
        h.p.config.alarm_hold = 4 * 3600;
        h.apply_settings();
        h.authority.alarm("read the keys");
        h.clock.advance(after);
        let key = Authenticator::new(ISSUER);
        let (_, from_when) = sign_in_and_add(&h, "laptop", &key).await;
        assert_eq!(from_when, waits.then(|| h.p.now() + DAY), "{after}");
        // The owner can throw it out all the time.
        let mail = inbox.last();
        let link = mail.link.split_once("?t=").unwrap().1;
        assert_eq!(stop_it(&h, link).await, ["Passkey \u{201c}Phone\u{201d}"]);
    }
}

/// Thieves delete the mail about what they have added.
#[tokio::test]
async fn the_owner_is_asked_when_signing_in_and_the_thief_is_not() {
    let (h, _) = setup().await;
    let thief = Authenticator::new(ISSUER);
    let (_, from_when) = sign_in_and_add(&h, "thief", &thief).await;
    // Nothing on the thief's side says how to stop it.
    let f = begin(&h).await;
    code_from(password_in(&h, &f, "thief").await);

    // For the owner, nothing has changed but this page: nobody asks for a
    // passkey or code that somebody else has.
    let f = begin(&h).await;
    let (names, when, token) = noticed(password_in(&h, &f, "laptop").await);
    assert_eq!(
        names,
        ["Passkey \u{201c}Phone\u{201d}", "New recovery codes"]
    );
    assert_eq!(Some(when), from_when);
    // Nobody else can answer it.
    let stolen = Flow {
        id: f.id.clone(),
        cookie: "another browser".into(),
    };
    let r = it_was_me(&h, &stolen).await;
    assert!(matches!(r, LoginOutcome::Failed(_)), "{r:?}");
    // If it was her, she goes on, once, and is asked again the next time.
    code_from(it_was_me(&h, &f).await);
    let r = it_was_me(&h, &f).await;
    assert!(matches!(r, LoginOutcome::Failed(_)), "{r:?}");
    assert_eq!(alice(&h).await.mfa.passkeys.len(), 1);

    // If it wasn't, it is one step to throw it out, however long ago that was.
    h.clock.advance(DAY - 1);
    let f = begin(&h).await;
    noticed(password_in(&h, &f, "laptop").await);
    assert_eq!(stop_it(&h, &token).await, ["Passkey \u{201c}Phone\u{201d}"]);
    let r = it_was_me(&h, &f).await;
    assert!(
        matches!(r, LoginOutcome::Failed(_)),
        "that sign-in is over: {r:?}"
    );
    let user = alice(&h).await;
    assert!(user.mfa.is_empty() && user.mfa.recovery_hashes.is_empty());
}

/// With a longer wait, somebody may come back a week later.
#[tokio::test]
async fn what_waits_can_be_stopped_for_as_long_as_it_does() {
    let (mut h, _) = setup().await;
    h.p.config.new_method_wait = 20 * DAY;
    h.apply_settings();
    sign_in_and_add(&h, "thief", &Authenticator::new(ISSUER)).await;
    h.clock.advance(19 * DAY);
    let f = begin(&h).await;
    let (_, _, token) = noticed(password_in(&h, &f, "laptop").await);
    assert_eq!(stop_it(&h, &token).await.len(), 1);
    assert!(alice(&h).await.mfa.is_empty());
}

/// The alert is about something else, and new recovery codes wait meanwhile.
#[tokio::test]
async fn codes_that_wait_go_with_whatever_else_is_stopped() {
    for (later, are_left) in [(HOUR, false), (2 * DAY, true)] {
        let (h, _) = setup().await;
        let user = alice(&h).await;
        let codes = recovery::generate(3);
        let with_codes = change(&h, &user, ticket(&h, &user, Shown::Nothing), |u| {
            u.mfa.recovery_hashes.clone_from(&codes.hashes);
        });
        h.p.store.update_user(with_codes.unwrap()).await.unwrap();
        h.clock.advance(later);
        let link = asks(&h).alert_link(user.id, "password_changed".into());
        assert_eq!(stop_it(&h, &link.unwrap()).await, [""; 0]);
        // Those that count already are the owner's.
        let left = alice(&h).await.mfa.recovery_hashes;
        assert_eq!(!left.is_empty(), are_left, "{later}");
    }
}

#[tokio::test]
async fn after_the_wait_it_counts_without_anybody_doing_anything() {
    let (h, _) = setup().await;
    let phone = Authenticator::new(ISSUER);
    let (codes, from_when) = sign_in_and_add(&h, "phone", &phone).await;
    // There is one now, so nobody is asked for another one meanwhile.
    let f = begin(&h).await;
    code_from(password_in(&h, &f, "phone").await);
    h.clock.set(from_when.unwrap() - 1);
    assert!(!alice(&h).await.mfa.enabled(h.p.now()));
    h.clock.advance(1);
    assert!(alice(&h).await.mfa.enabled(h.p.now()));
    let f = begin(&h).await;
    code_from(use_passkey(&h, &f, &phone, "phone").await);
    // From now on, the password alone isn't enough, not even at home.
    for device in ["laptop", "phone"] {
        let f = begin(&h).await;
        let r = password_in(&h, &f, device).await;
        let LoginOutcome::SecondFactorForm { passkey, .. } = r else {
            panic!("{r:?}")
        };
        assert_eq!(passkey.unwrap().allow_credentials.len(), 1);
        code_from(use_passkey(&h, &f, &phone, device).await);
    }
    // The codes count from the same time on.
    let f = begin(&h).await;
    password_in(&h, &f, "phone").await;
    let r = code_in(&h, &f, &codes[0], "phone").await;
    assert!(is_offer(&r), "{r:?}");
}

#[tokio::test]
async fn whoever_is_known_well_or_has_a_passkey_does_not_wait() {
    // In a browser that the account has known for a day.
    let (h, inbox) = setup().await;
    let first = Authenticator::new(ISSUER);
    let (codes, from_when) = sign_in_and_add(&h, "laptop", &first).await;
    assert_eq!((codes.len(), from_when), (10, None));
    let AlertKind::PasskeyAdded { counts_from, .. } = inbox.last().kind else {
        panic!("no mail about it")
    };
    assert_eq!(counts_from, None);
    // With that passkey in any browser, new ones included: a fake page can't
    // get at it.
    ask_for_a_passkey(&h).await;
    let f = begin(&h).await;
    assert!(is_offer(&use_passkey(&h, &f, &first, "library").await));
    let second = Authenticator::new(ISSUER);
    code_from(add_passkey(&h, &f, &second, "library").await);
    let f = begin(&h).await;
    code_from(use_passkey(&h, &f, &second, "library").await);
    // But not with a recovery code, which can be talked out of people.
    ask_for_a_passkey(&h).await;
    let f = begin(&h).await;
    password_in(&h, &f, "thief").await;
    assert!(is_offer(&code_in(&h, &f, &codes[0], "thief").await));
    let third = Authenticator::new(ISSUER);
    let (codes, from_when) = added(add_passkey(&h, &f, &third, "thief").await);
    // Those that the owner has are left as they are.
    assert_eq!((codes.len(), from_when), (0, Some(h.p.now() + DAY)));
    let user = alice(&h).await;
    assert_eq!(user.mfa.recovery_hashes.len(), 9);
    assert_eq!(user.mfa.codes_count_from, 0);
    // With a passkey, the owner is asked about it anywhere.
    let f = begin(&h).await;
    let (names, _, _) = noticed(use_passkey(&h, &f, &second, "library").await);
    assert_eq!(names.len(), 1);
    // Nor is it on the list of those to sign in with.
    let f = begin(&h).await;
    let r = password_in(&h, &f, "laptop").await;
    let LoginOutcome::SecondFactorForm { passkey, .. } = r else {
        panic!("{r:?}")
    };
    assert_eq!(passkey.unwrap().allow_credentials.len(), 2);
}

#[tokio::test]
async fn a_browser_has_to_be_known_for_as_long_as_the_wait() {
    let (h, _) = setup().await;
    let f = begin(&h).await;
    code_from(password_in(&h, &f, "new").await);
    // Coming back often doesn't make it older.
    for hours in [1, 11, 11] {
        h.clock.advance(hours * HOUR);
        let f = begin(&h).await;
        code_from(password_in(&h, &f, "new").await);
    }
    let first = Authenticator::new(ISSUER);
    let (_, from_when) = sign_in_and_add(&h, "new", &first).await;
    assert_eq!(from_when, Some(h.p.now() + DAY));
    h.clock.advance(HOUR);
    let second = Authenticator::new(ISSUER);
    ask_for_a_passkey(&h).await;
    let f = begin(&h).await;
    noticed(password_in(&h, &f, "new").await);
    // The page that was asked for comes after that.
    assert!(is_offer(&it_was_me(&h, &f).await));
    code_from(add_passkey(&h, &f, &second, "new").await);
    let user = alice(&h).await;
    let when: Vec<_> = user.mfa.passkeys.iter().map(|p| p.counts_from).collect();
    // The second one doesn't help the first.
    assert_eq!(when, [from_when.unwrap(), 0]);
}

/// Whoever is at the machine has let Alice in, and there she is with the password that she
/// has just chosen.
#[tokio::test]
async fn whoever_was_let_in_does_not_wait() {
    // For as long as whoever is at the machine has said, and not after an alarm: then
    // somebody may be sitting in between.
    for (after, alarm, waits) in [
        (HOUR - 1, false, false),
        (HOUR, false, true),
        (0, true, true),
    ] {
        let (mut h, _) = setup().await;
        h.p.config.alarm_hold = 4 * HOUR;
        h.apply_settings();
        let mut user = alice(&h).await;
        user.let_in_until = h.p.now() + HOUR;
        h.put_user(user).await;
        if alarm {
            h.authority.alarm("read the keys");
        }
        h.clock.advance(after);
        let key = Authenticator::new(ISSUER);
        let (_, from_when) = sign_in_and_add(&h, "new", &key).await;
        assert_eq!(from_when, waits.then(|| h.p.now() + DAY), "{after} {alarm}");
        let f = begin(&h).await;
        let page = use_passkey(&h, &f, &key, "newer").await;
        match waits {
            true => assert_eq!(error(&page), MSG_TOO_NEW),
            false => drop(code_from(page)),
        }
    }
}

#[tokio::test]
async fn new_accounts_and_those_who_want_no_wait_have_none() {
    let mut h = harness().await;
    h.p.config.passkeys = PasskeyPolicy::Offer;
    h.apply_settings();
    let (_, from_when) = sign_in_and_add(&h, "first", &Authenticator::new(ISSUER)).await;
    assert_eq!(from_when, None);

    let mut h = harness().await;
    h.p.config.passkeys = PasskeyPolicy::Offer;
    h.p.config.new_method_wait = 0;
    h.apply_settings();
    h.clock.advance(30 * DAY);
    let (_, from_when) = sign_in_and_add(&h, "first", &Authenticator::new(ISSUER)).await;
    assert_eq!(from_when, None);
    assert_eq!(alice(&h).await.mfa.passkeys[0].counts_from, 0);
}

/// Where everybody has to have a passkey, one that waits is enough to go on, but
/// not to do without.
#[tokio::test]
async fn a_required_passkey_that_waits_lets_people_go_on() {
    let (mut h, _) = setup().await;
    h.p.config.passkeys = PasskeyPolicy::Require;
    h.apply_settings();
    let f = begin(&h).await;
    let r = password_in(&h, &f, "new").await;
    assert!(matches!(
        r,
        LoginOutcome::PasskeySetup { required: true, .. }
    ));
    let key = Authenticator::new(ISSUER);
    let (_, from_when) = added(add_passkey(&h, &f, &key, "new").await);
    assert!(from_when.is_some());
    code_from(go_on(&h, &f).await);
    let f = begin(&h).await;
    code_from(password_in(&h, &f, "new").await);
}

// ---- an intruder in the server ------------------------------------------

const FLOW: &str = "a browser";

fn asks(h: &H) -> &dyn Authority {
    h.p.authority.as_ref()
}

fn ticket(h: &H, user: &User, shown: Shown) -> Proof {
    let checked = asks(h).check_password(
        Some(Box::new(user.clone())),
        Which::Current,
        PASSWORD.into(),
        FLOW.into(),
        None,
        shown,
    );
    Proof::Ticket {
        ticket: checked.unwrap().ticket,
        flow: FLOW.into(),
    }
}

fn passkey(key: &Authenticator, counts_from: u64) -> Passkey {
    Passkey {
        credential_id: b64::encode(&key.credential_id),
        public_key: b64::encode(key.cose_key()),
        name: "mine".into(),
        sign_count: 0,
        synced: false,
        transports: Vec::new(),
        created_at: START,
        last_used_at: None,
        counts_from,
    }
}

fn change(
    h: &H,
    before: &User,
    proof: Proof,
    change: impl FnOnce(&mut User),
) -> Result<User, Refusal> {
    let mut after = before.clone();
    change(&mut after);
    let before = Some(Box::new(before.clone()));
    let after = asks(h).change_user(before, Box::new(after), proof);
    after.map(|u| *u)
}

fn made_up() -> Refusal {
    Refusal::Forbidden("use an account it made up".into())
}

/// Somebody has written to the store, and then signs in.
fn use_of_a_changed_one(h: &H, user: &User, change: fn(&mut User)) -> Refusal {
    let mut changed = user.clone();
    change(&mut changed);
    let refused = asks(h).check_password(
        Some(Box::new(changed)),
        Which::Current,
        PASSWORD.into(),
        FLOW.into(),
        None,
        Shown::Nothing,
    );
    refused.unwrap_err()
}

#[tokio::test]
async fn the_server_has_no_say_in_when_something_counts() {
    let (h, _) = setup().await;
    let user = alice(&h).await;
    let (key, tomorrow) = (Authenticator::new(ISSUER), h.p.now() + DAY);
    let codes = recovery::generate(3);
    let mine = |u: &mut User| {
        u.mfa.passkeys.push(passkey(&key, 0));
        u.mfa.recovery_hashes.clone_from(&codes.hashes);
    };
    let new = change(&h, &user, ticket(&h, &user, Shown::Nothing), mine).unwrap();
    assert_eq!(new.mfa.passkeys[0].counts_from, tomorrow);
    assert_eq!(new.mfa.codes_count_from, tomorrow);

    // Sooner, in the hope that nobody looks: each by itself.
    let key_sooner = |u: &mut User| u.mfa.passkeys[0].counts_from = 0;
    let codes_sooner = |u: &mut User| u.mfa.codes_count_from = 0;
    for sooner in [key_sooner as fn(&mut User), codes_sooner] {
        let same = change(&h, &new, ticket(&h, &new, Shown::Nothing), sooner).unwrap();
        assert_eq!(same, new);
        assert_eq!(use_of_a_changed_one(&h, &new, sooner), made_up());
    }

    // Only whoever is at the machine says who doesn't have to wait.
    let let_in = |u: &mut User| u.let_in_until = u64::MAX;
    for proof in [Proof::Nothing, ticket(&h, &new, Shown::Nothing)] {
        let refused = change(&h, &new, proof, let_in);
        assert!(matches!(refused, Err(Refusal::Forbidden(_))), "{refused:?}");
    }
    assert_eq!(use_of_a_changed_one(&h, &new, let_in), made_up());

    // Once more, or under another name, it is no older either.
    h.clock.advance(HOUR);
    let again = change(&h, &new, ticket(&h, &new, Shown::Nothing), |u| {
        u.mfa.passkeys[0].name = "another".into();
    });
    // Taking the first one away takes more than that.
    assert!(matches!(again, Err(Refusal::Forbidden(_))), "{again:?}");

    // Asking the authority directly.
    let challenge = asks(&h).challenge().unwrap();
    let got = key.get(&challenge);
    let proof = PasskeyProof {
        credential_id: b64::encode(&key.credential_id),
        client_data: b64::encode(&got.client_data),
        authenticator_data: b64::encode(&got.authenticator_data),
        signature: b64::encode(&got.signature),
    };
    let account = Box::new(new.clone());
    let r = asks(&h).check_passkey(account, challenge, proof, None, FLOW.into());
    assert_eq!(r.unwrap_err(), Refusal::Wrong("too_new".into()));
    let with_a_code = || {
        let Proof::Ticket { ticket, flow } = ticket(&h, &new, Shown::Nothing) else {
            unreachable!()
        };
        let code = codes.plaintext[0].clone();
        asks(&h).use_recovery_code(Box::new(new.clone()), code, ticket, flow, Shown::Nothing)
    };
    assert_eq!(with_a_code().unwrap_err(), Refusal::Wrong("too_new".into()));
    h.clock.set(tomorrow);
    assert!(with_a_code().is_ok());
}

/// A browser is as old as the authority says, not as the store does.
#[tokio::test]
async fn nobody_can_make_a_browser_look_older() {
    let (h, _) = setup().await;
    let f = begin(&h).await;
    code_from(password_in(&h, &f, "thief").await);
    let user = alice(&h).await;
    let key = Authenticator::new(ISSUER);
    let add = |u: &mut User| u.mfa.passkeys.push(passkey(&key, 0));
    let counts_from = |user: &User, shown: &str| {
        let shown = Shown::Browser(shown.into());
        let done = change(&h, user, ticket(&h, user, shown), add).unwrap();
        done.mfa.passkeys[0].counts_from
    };
    assert_eq!(counts_from(&user, "laptop"), 0);
    let tomorrow = h.p.now() + DAY;
    assert_eq!(counts_from(&user, "thief"), tomorrow);
    let mut older = user.clone();
    for browser in &mut older.known_devices {
        browser.since = START;
    }
    assert_eq!(counts_from(&older, "thief"), tomorrow);
    // Nor with what the laptop has.
    let mut mixed = user.clone();
    let laptop = mixed.known_devices.iter().find(|b| b.since < h.p.now());
    let laptop = laptop.unwrap().clone();
    for browser in &mut mixed.known_devices {
        browser.signature.clone_from(&laptop.signature);
        browser.since = laptop.since;
    }
    assert_eq!(counts_from(&mixed, "thief"), tomorrow);
    // The one that the owner takes the account back with is new as well.
    let link = asks(&h).alert_link(user.id, "password_changed".into());
    let link = link.unwrap();
    let checked = asks(&h).check_password(
        Some(Box::new(user.clone())),
        Which::Current,
        PASSWORD.into(),
        hash::fingerprint(&link),
        None,
        Shown::Link(link.clone()),
    );
    let by = Proof::Link {
        token: link,
        ticket: Some(checked.unwrap().ticket),
    };
    let kept = change(&h, &user, by, |u| {
        let mut new = u.known_devices[0].clone();
        u.forget_places_but(None);
        new.fingerprint = "of a new browser".into();
        new.since = START;
        u.known_devices.push(new);
    });
    let [new] = &kept.unwrap().known_devices[..] else {
        panic!("another number of browsers");
    };
    assert_eq!(
        (&*new.fingerprint, new.since),
        ("of a new browser", h.p.now())
    );
    // A new account would have none of this.
    let r = change(&h, &user, ticket(&h, &user, Shown::Nothing), |u| {
        u.created_at = h.p.now();
        add(u);
    });
    assert!(matches!(r, Err(Refusal::Forbidden(_))), "{r:?}");
}

/// The account API gets the same answer, by way of the token.
#[tokio::test]
async fn an_authenticator_app_waits_as_well() {
    let (h, _) = setup().await;
    let mut account = h.p.store.client("spa").await.unwrap().unwrap();
    account.allowed_scopes.insert("iams:account".into());
    let setup = ask(&h.setup).change_client(None, account, Proof::Setup);
    let app = setup.unwrap();
    let user = alice(&h).await;
    let caller = |user: &User, shown: Shown, scopes: &[&str]| {
        let (verifier, challenge) = pkce();
        let request = asks(&h).request(
            app.clone(),
            SPA_REDIRECT.into(),
            scopes.iter().map(ToString::to_string).collect(),
            None,
            challenge,
            FLOW.into(),
            Wish::default(),
        );
        let Proof::Ticket { ticket, flow } = ticket(&h, user, shown) else {
            unreachable!()
        };
        let code = random::token();
        let done = asks(&h).finish(
            request.unwrap().request,
            ticket,
            flow,
            Box::new(user.clone()),
            hash::fingerprint(&code),
            None,
            false,
            None,
        );
        let tokens = asks(&h).redeem_code(
            done.unwrap().grant,
            code,
            verifier,
            SPA_REDIRECT.into(),
            Box::new(user.clone()),
            app.clone(),
            Sender::default(),
        );
        Caller {
            token: tokens.unwrap().access_token,
            user: user.clone(),
            roles: Vec::new(),
            ticket: None,
            possession: None,
        }
    };
    let says_settled = |caller: &Caller| {
        let claims = caller.token.split('.').nth(1).unwrap();
        let claims: serde_json::Value =
            serde_json::from_slice(&b64::decode(claims).unwrap()).unwrap();
        claims.get("settled") == Some(&true.into())
    };
    let laptop = || Shown::Browser("laptop".into());
    let own = ["openid", "iams:account"];
    // It is nobody else's business how well an account knows a browser.
    assert!(!says_settled(&caller(&user, laptop(), &["openid"])));

    let seed = totp::generate_secret().to_vec();
    let sealed = h.sealed_seed(user.id, &seed);
    let add = |u: &mut User| {
        u.mfa.totp = Some(TotpEnrollment {
            sealed_secret: sealed.clone(),
            last_used_step: None,
            enrolled_at: h.p.now(),
            counts_from: 0,
        });
        u.mfa.recovery_hashes = recovery::generate(3).hashes;
    };
    let known = caller(&user, laptop(), &own);
    assert!(says_settled(&known));
    let by = Proof::Token(Box::new(known.clone()));
    let at_once = change(&h, &user, by, add).unwrap();
    assert!(at_once.mfa.totp_enabled(h.p.now()));
    let new = caller(&user, Shown::Nothing, &own);
    assert!(!says_settled(&new));
    let later = change(&h, &user, Proof::Token(Box::new(new)), add).unwrap();
    let tomorrow = h.p.now() + DAY;
    let counts_from = later.mfa.totp.as_ref().map(|t| t.counts_from);
    assert_eq!(counts_from, Some(tomorrow));
    assert_eq!(later.mfa.codes_count_from, tomorrow);

    let sooner = |u: &mut User| u.mfa.totp.as_mut().unwrap().counts_from = 0;
    assert_eq!(use_of_a_changed_one(&h, &later, sooner), made_up());

    // Its codes prove nothing before that.
    let code = totp::code_at(&seed, h.p.now(), &h.p.config.totp);
    let account = Box::new(later.clone());
    let r = asks(&h).check_totp(account, code, None, FLOW.into(), Shown::Nothing);
    assert_eq!(r.unwrap_err(), Refusal::Wrong("too_new".into()));
    // The owner has none, and can remove it all the same. One that counts takes
    // a code.
    let remove = |u: &mut User| {
        u.mfa.totp = None;
        u.mfa.recovery_hashes.clear();
    };
    let by = Caller {
        user: at_once.clone(),
        ..known
    };
    let by = Proof::Token(Box::new(by));
    let r = change(&h, &at_once, by, remove);
    assert!(matches!(r, Err(Refusal::Forbidden(_))), "{r:?}");
    let owner = Proof::Token(Box::new(caller(&later, laptop(), &own)));
    let removed = change(&h, &later, owner, remove).unwrap();
    assert!(removed.mfa.is_empty());
}

/// The page with the passkey button is there before anybody signs in.
#[tokio::test]
async fn the_first_page_says_nothing_about_who_waits() {
    let (h, _) = setup().await;
    sign_in_and_add(&h, "thief", &Authenticator::new(ISSUER)).await;
    let (_, challenge) = pkce();
    let request = params("web", WEB_REDIRECT, "openid", &challenge);
    let AuthorizeOutcome::Login { passkey, .. } = h.p.authorize(request).await.unwrap() else {
        panic!("no sign-in page")
    };
    assert!(passkey.unwrap().allow_credentials.is_empty());
}

/// While somebody tries passwords on many accounts, no page says whether one was
/// right. A thief's own passkey must not tell them either.
#[tokio::test]
async fn during_an_attack_it_does_not_say_which_password_was_right() {
    let (mut h, _) = setup().await;
    h.p.config.new_browser_code = NewBrowserCode::DuringAttacks;
    h.apply_settings();
    let thief = Authenticator::new(ISSUER);
    sign_in_and_add(&h, "thief", &thief).await;
    for n in 0..30 {
        let f = begin(&h).await;
        let form = PasswordForm {
            pending: f.id.clone(),
            username: format!("somebody{n}"),
            password: "Summer2026!".into(),
            sealed: String::new(),
        };
        let who = Visitor {
            ip: Some(format!("198.51.{n}.7")),
            ..from("")
        };
        let done = h.p.submit_password(form, Some(&f.cookie), who).await;
        done.unwrap();
    }
    for password in [PASSWORD, "wrong"] {
        let (_, challenge) = pkce();
        let request = params("web", WEB_REDIRECT, "openid", &challenge);
        let page = h.p.authorize(request).await.unwrap();
        let AuthorizeOutcome::Login {
            pending,
            flow_secret: cookie,
            typing,
            ..
        } = page
        else {
            panic!("no sign-in page")
        };
        let f = Flow {
            id: pending.id,
            cookie,
        };
        let form = PasswordForm {
            pending: f.id.clone(),
            username: "alice".into(),
            password: "".into(),
            sealed: encrypt(&typing, password),
        };
        let done = h.p.submit_password(form, Some(&f.cookie), from("another"));
        let page = done.await.unwrap();
        assert!(
            matches!(page, LoginOutcome::UndisclosedForm { error: None, .. }),
            "{page:?}"
        );
        let page = use_passkey(&h, &f, &thief, "another").await;
        assert!(
            matches!(page, LoginOutcome::UndisclosedForm { .. }),
            "{page:?}"
        );
        assert_eq!(error(&page), MSG_BAD_PASSKEY, "{password}");
    }
}

/// A fake sign-in page that adds a key of its own wherever it gets in does all of
/// that from one address.
#[tokio::test]
async fn one_address_that_adds_keys_to_several_accounts_stands_out() {
    let (h, _) = setup().await;
    let person = |name: &str| {
        let user = User::new(h.user.tenant_id, name.into(), START);
        h.signed(user)
    };
    let (bob, carol, dave) = (person("bob"), person("carol"), person("dave"));
    let added = |counts_from| AlertKind::PasskeyAdded {
        name: "Phone".into(),
        counts_from,
    };
    let at = |ip: &str| Visitor {
        ip: Some(ip.into()),
        ..from("new")
    };
    let page = "198.51.100.7";
    let later = Some(h.p.now() + DAY);
    let told = |h: &H| {
        let records = h.audit.records();
        let all = records
            .iter()
            .filter(|r| r.action == "attack.methods_added");
        let what = all.map(|r| (r.source_ip.clone().unwrap(), r.target.clone().unwrap()));
        what.collect::<Vec<_>>()
    };

    // Two on the same trip, one of them twice. In browsers that their accounts
    // know, or an hour later somewhere else, it may be anybody.
    for user in [&bob, &bob, &carol] {
        h.p.alert(user, added(later), &at(page)).await;
        h.p.alert(user, added(None), &at("192.0.2.1")).await;
    }
    for (user, ip) in [(&dave, "198.51.100.8"), (&bob, "203.0.113.9")] {
        h.p.alert(user, added(later), &at(ip)).await;
    }
    h.p.alert(&dave, added(None), &at(page)).await;
    assert_eq!(told(&h), []);
    // The same with an app, or with codes.
    let app = AlertKind::TotpEnabled { counts_from: later };
    h.p.alert(&dave, app, &at(page)).await;
    let first = (page.to_string(), dave.id.to_string());
    assert!(told(&h).iter().eq([&first]));
    h.p.alert(&dave, added(later), &at(page)).await;
    assert_eq!(told(&h).len(), 1, "it is the same account");
    let codes = AlertKind::RecoveryCodesReplaced { counts_from: later };
    h.p.alert(&alice(&h).await, codes, &at(page)).await;
    assert_eq!(told(&h), [first, (page.into(), h.user.id.to_string())]);

    // An office, where people have been before.
    let office = "192.0.2.80";
    let mut used_there = Vec::new();
    for user in [&bob, &carol, &dave] {
        let mark =
            h.p.authority
                .network_mark(Box::new(user.clone()), office.into());
        let mut user = user.clone();
        user.remember_network(&mark.unwrap().unwrap(), h.p.now());
        used_there.push(h.signed(user));
    }
    let tell_all = async |h: &H| {
        for user in &used_there {
            h.p.alert(user, added(later), &at(office)).await;
        }
    };
    h.clock.advance(DAY);
    tell_all(&h).await;
    assert_eq!(told(&h).len(), 2);
    // Everybody who comes back after that begins anew.
    for user in [&bob, &carol] {
        h.p.alert(user, added(later), &at(page)).await;
    }
    assert_eq!(told(&h).len(), 2);
    h.p.alert(&dave, added(later), &at(page)).await;
    assert_eq!(told(&h).len(), 3);
}

/// The same through the pages: it doesn't matter that signing in has made the
/// network a known one a moment ago.
#[tokio::test]
async fn a_network_from_a_minute_ago_is_not_a_known_one() {
    let (h, _) = setup().await;
    let others =
        ["bob", "carol"].map(|name| h.signed(User::new(h.user.tenant_id, name.into(), START)));
    for user in &others {
        let kind = AlertKind::TotpEnabled {
            counts_from: Some(h.p.now() + DAY),
        };
        let elsewhere = Visitor {
            ip: Some("198.51.100.7".into()),
            ..from("new")
        };
        h.p.alert(user, kind, &elsewhere).await;
    }
    ask_for_a_passkey(&h).await;
    let (_, challenge) = pkce();
    let (id, cookie) = start(&h, "web", WEB_REDIRECT, "openid", &challenge).await;
    let elsewhere = || Visitor {
        ip: Some("198.51.100.7".into()),
        ..from("thief")
    };
    let form = PasswordForm {
        pending: id.clone(),
        username: "alice".into(),
        password: PASSWORD.into(),
        sealed: String::new(),
    };
    let page = h.p.submit_password(form, Some(&cookie), elsewhere()).await;
    assert!(is_offer(&page.unwrap()));
    let key = Authenticator::new(ISSUER);
    let made = key.create(
        &h.raw
            .pending(&id)
            .await
            .unwrap()
            .unwrap()
            .webauthn_challenge,
    );
    let form = PasskeySetupForm {
        pending: id,
        client_data: b64::encode(made.client_data),
        attestation_object: b64::encode(made.attestation_object),
        name: "Phone".into(),
        transports: "internal".into(),
    };
    let done = h.p.register_passkey(form, Some(&cookie), elsewhere()).await;
    assert!(matches!(done.unwrap(), LoginOutcome::PasskeyAdded { .. }));
    let records = h.audit.records();
    let noticed = records.iter().find(|r| r.action == "attack.methods_added");
    assert_eq!(noticed.unwrap().target, Some(h.user.id.to_string()));
}
