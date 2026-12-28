//! Security alerts and the "this wasn't me" link, as attacks: what an
//! intruder can still do afterwards, and what someone who only reads the
//! victim's mail can do.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::{Arc, Mutex};

use common::*;
use iams_core::Clock;
use iams_core::breached::{Near, PasswordScreen};
use iams_core::model::{Browser, Passkey, TotpEnrollment, User};
use iams_core::policy::PasswordProblem;
use iams_crypto::hash;
use iams_mfa::{recovery, totp};
use iams_oidc::alert::{
    Alert, AlertKind, AlertSink, LINK_TTL_SECS, Secured, SignInMethod, Visitor,
};
use iams_oidc::authority::{Passwords, Shown, Typed, Which};
use iams_oidc::login::{LoginOutcome, PasswordForm, SecondFactorForm};
use iams_oidc::token::TokenRequest;
use iams_oidc::{LocalhostCodes, Provider, SignInAlerts};

const DAY: u64 = 24 * 3600;
const NEW: &str = "a brand new passphrase";
const INTRUDER: &str = "the intruder's own phrase";

#[derive(Debug, Default)]
struct Inbox(Mutex<Vec<Alert>>);

impl AlertSink for Inbox {
    fn deliver(&self, alert: Alert) {
        self.0.lock().unwrap().push(alert);
    }
}

impl Inbox {
    fn kinds(&self) -> Vec<AlertKind> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .map(|a| a.kind.clone())
            .collect()
    }
    /// Secret part of the link in the latest alert.
    fn token(&self) -> String {
        let link = self.0.lock().unwrap().last().unwrap().link.clone();
        let (page, token) = link.split_once("?t=").unwrap();
        assert_eq!(page, format!("{ISSUER}/security/alert"));
        token.to_string()
    }
}

async fn setup() -> (H, Arc<Inbox>) {
    let mut h = harness().await;
    let inbox = Arc::new(Inbox::default());
    h.p.alerts = Some(inbox.clone());
    (h, inbox)
}

fn browser(cookie: &str) -> Visitor {
    Visitor {
        ip: Some("203.0.113.9".into()),
        user_agent: Some("Firefox/1".into()),
        device: Some(cookie.into()),
        ..Visitor::default()
    }
}

async fn load(p: &Provider, h: &H) -> User {
    p.store.user(h.user.id).await.unwrap().unwrap()
}

async fn save(h: &H, change: impl FnOnce(&mut User)) {
    let mut u = load(&h.p, h).await;
    change(&mut u);
    h.put_user(u).await;
}

struct Flow {
    id: String,
    cookie: String,
    verifier: String,
}

async fn begin(h: &H) -> Flow {
    let (verifier, challenge) = pkce();
    let (id, cookie) = start(h, "web", WEB_REDIRECT, "openid offline_access", &challenge).await;
    Flow {
        id,
        cookie,
        verifier,
    }
}

async fn enter_password(h: &H, f: &Flow, pw: &str, who: Visitor) -> LoginOutcome {
    let form = PasswordForm {
        pending: f.id.clone(),
        username: "alice".into(),
        password: pw.into(),
        sealed: String::new(),
    };
    h.p.submit_password(form, Some(&f.cookie), who)
        .await
        .unwrap()
}

async fn enter_code(h: &H, f: &Flow, code: &str, who: Visitor) -> LoginOutcome {
    let form = SecondFactorForm {
        pending: f.id.clone(),
        code: code.into(),
    };
    h.p.submit_second_factor(form, Some(&f.cookie), who)
        .await
        .unwrap()
}

async fn redeem(
    h: &H,
    f: &Flow,
    code: &str,
) -> Result<iams_oidc::token::TokenResponse, &'static str> {
    let r =
        h.p.token(
            code_request(code, &f.verifier, WEB_REDIRECT),
            web_creds(h),
            None,
        )
        .await;
    match r {
        Ok(tokens) => Ok(tokens),
        Err(_) => Err(oauth_error(r)),
    }
}

async fn sign_in(h: &H, pw: &str, who: Visitor) -> iams_oidc::token::TokenResponse {
    let f = begin(h).await;
    let code = code_from(enter_password(h, &f, pw, who).await);
    redeem(h, &f, &code).await.unwrap()
}

async fn secure(h: &H, token: &str, proof: &str, remove: bool) -> Secured {
    let typed = Typed::Readable(Passwords {
        password: proof.into(),
        new_password: Some(NEW.into()),
    });
    h.p.secure_account(token, typed, remove, None)
        .await
        .unwrap()
}

async fn password_is(h: &H, pw: &str) -> bool {
    let u = load(&h.p, h).await;
    let (user, which, by) = (Some(Box::new(u)), Which::Current, Shown::Nothing);
    let authority = &h.p.authority;
    let checked = authority.check_password(user, which, pw.into(), "test".into(), None, by);
    checked.is_ok()
}

fn passkey(id: &str, created_at: u64) -> Passkey {
    Passkey {
        credential_id: id.into(),
        public_key: "a2V5".into(),
        name: id.into(),
        sign_count: 0,
        synced: true,
        transports: vec![],
        created_at,
        last_used_at: None,
        counts_from: 0,
    }
}

#[tokio::test]
async fn new_browsers_raise_an_alert_and_known_ones_do_not() {
    let (h, inbox) = setup().await;
    sign_in(&h, PASSWORD, browser("home")).await;
    assert_eq!(inbox.kinds(), [AlertKind::NewSignIn]);
    let a = inbox.0.lock().unwrap()[0].clone();
    assert_eq!(
        (a.to.as_str(), a.username.as_str()),
        ("alice@acme.example", "alice")
    );
    assert_eq!((a.organisation.as_str(), a.at), ("Acme", START));
    assert_eq!(a.ip.as_deref(), Some("203.0.113.9"));
    assert!(
        !format!("{a:?}").contains("?t="),
        "links must not reach logs"
    );

    sign_in(&h, PASSWORD, browser("home")).await;
    assert_eq!(inbox.kinds().len(), 1, "same browser");
    sign_in(&h, PASSWORD, browser("elsewhere")).await;
    assert_eq!(inbox.kinds().len(), 2, "another browser");
    for _ in 0..2 {
        sign_in(&h, PASSWORD, Visitor::default()).await;
    }
    assert_eq!(inbox.kinds().len(), 4, "no cookie is never known");
    // The store can't tell which browsers accounts have in common.
    let devices = load(&h.p, &h).await.known_devices;
    assert_eq!(devices.len(), 2);
    assert!(
        devices
            .iter()
            .all(|d| d.fingerprint != hash::fingerprint("home"))
    );

    // Wrong passwords are nobody's sign-in.
    let f = begin(&h).await;
    enter_password(&h, &f, "wrong", browser("new")).await;
    assert_eq!(inbox.kinds().len(), 4);
}

#[tokio::test]
async fn sign_in_alert_settings() {
    let (mut h, inbox) = setup().await;
    h.p.config.sign_in_alerts = SignInAlerts::Off;
    sign_in(&h, PASSWORD, browser("a")).await;
    assert!(inbox.kinds().is_empty());
    h.p.config.sign_in_alerts = SignInAlerts::Every;
    sign_in(&h, PASSWORD, browser("a")).await;
    sign_in(&h, PASSWORD, browser("a")).await;
    assert_eq!(inbox.kinds().len(), 2);
    // Without an address there is nobody to tell; signing in still works.
    save(&h, |u| u.email = None).await;
    sign_in(&h, PASSWORD, browser("b")).await;
    assert_eq!(inbox.kinds().len(), 2);
}

/// Give Alice an authenticator app (enrolled at `at`) and recovery codes.
async fn enrol_totp(h: &H, at: u64) -> (Vec<u8>, Vec<String>) {
    let secret = totp::generate_secret();
    let codes = recovery::generate(10);
    let sealed = h.sealed_seed(h.user.id, &secret);
    save(h, |u| {
        u.mfa.totp = Some(TotpEnrollment {
            sealed_secret: sealed,
            last_used_step: None,
            enrolled_at: at,
            counts_from: 0,
        });
        u.mfa.recovery_hashes = codes.hashes;
    })
    .await;
    (secret.to_vec(), codes.plaintext)
}

#[tokio::test]
async fn a_stolen_recovery_code_is_reported_and_undone() {
    let (mut h, inbox) = setup().await;
    // Not even switching sign-in alerts off silences this one.
    h.p.config.sign_in_alerts = SignInAlerts::Off;
    let (_, codes) = enrol_totp(&h, START - 2 * DAY).await;
    let f = begin(&h).await;
    enter_password(&h, &f, PASSWORD, browser("thief")).await;
    let code = code_from(enter_code(&h, &f, &codes[0], browser("thief")).await);
    let stolen = redeem(&h, &f, &code).await.unwrap();
    assert_eq!(
        inbox.kinds(),
        [AlertKind::RecoveryCodeUsed { remaining: 9 }]
    );
    let link = inbox.token();

    // One click ends the thief's session...
    h.clock.advance(60);
    let bearer = format!("Bearer {}", stolen.access_token);
    assert!(h.p.userinfo(Some(bearer.as_str())).await.unwrap().is_ok());
    let opened = h.p.sign_out_from_alert(&link, None).await.unwrap().unwrap();
    assert_eq!(opened.user.username, "alice");
    assert!(h.p.userinfo(Some(bearer.as_str())).await.unwrap().is_err());
    let refresh = TokenRequest {
        grant_type: Some("refresh_token".into()),
        refresh_token: stolen.refresh_token.map(Into::into),
        ..TokenRequest::default()
    };
    let r = h.p.token(refresh, web_creds(&h), None).await;
    assert_eq!(oauth_error(r), "invalid_grant");
    // ...and their browser is no longer a known one.
    assert!(load(&h.p, &h).await.known_devices.is_empty());

    // Changing the password also burns the codes the thief still has.
    let done = secure(&h, &link, PASSWORD, true).await;
    assert_eq!(
        done,
        Secured::Done {
            removed: vec![],
            kept: vec![SignInMethod {
                name: "Authenticator app".into(),
                added_at: START - 2 * DAY,
            }],
            recovery_codes_voided: true,
        }
    );
    let u = load(&h.p, &h).await;
    assert!(
        u.mfa.totp_enabled(h.clock.now()),
        "the owner's own app stays"
    );
    assert!(u.mfa.recovery_hashes.is_empty());
    assert!(u.mfa.passkey_requested, "new codes come with a passkey");
    assert!(password_is(&h, NEW).await);
    assert_eq!(inbox.kinds().last(), Some(&AlertKind::PasswordChanged));
    let f = begin(&h).await;
    enter_password(&h, &f, NEW, browser("thief")).await;
    let r = enter_code(&h, &f, &codes[1], browser("thief")).await;
    assert!(!matches!(r, LoginOutcome::Redirect(_, _)), "{r:?}");
}

#[tokio::test]
async fn signing_out_catches_sign_ins_that_are_still_under_way() {
    let (h, inbox) = setup().await;
    // A code that was issued but not redeemed yet.
    let f = begin(&h).await;
    let code = code_from(enter_password(&h, &f, PASSWORD, browser("thief")).await);
    h.p.sign_out_from_alert(&inbox.token(), None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(redeem(&h, &f, &code).await.unwrap_err(), "invalid_grant");

    // A password accepted before, a second factor entered after.
    h.clock.advance(60);
    let (secret, codes) = enrol_totp(&h, START).await;
    let link = {
        sign_in_with_totp(&h, &secret, browser("x")).await;
        inbox.token()
    };
    let f = begin(&h).await;
    enter_password(&h, &f, PASSWORD, browser("thief")).await;
    h.p.sign_out_from_alert(&link, None).await.unwrap().unwrap();
    let r = enter_code(&h, &f, &codes[0], browser("thief")).await;
    assert!(matches!(r, LoginOutcome::Failed(_)), "{r:?}");
    // Starting over is still possible.
    h.clock.advance(60);
    sign_in_with_totp(&h, &secret, browser("x")).await;
}

/// Times are whole seconds. A sign-in in the very second of the sign-out
/// could be the thief's, so it is refused; the next second is fine.
#[tokio::test]
async fn a_sign_in_in_the_same_second_as_the_sign_out_is_refused() {
    let (h, inbox) = setup().await;
    sign_in(&h, PASSWORD, browser("home")).await;
    h.p.sign_out_from_alert(&inbox.token(), None)
        .await
        .unwrap()
        .unwrap();
    let f = begin(&h).await;
    let refused = enter_password(&h, &f, PASSWORD, browser("thief")).await;
    assert!(matches!(refused, LoginOutcome::Failed(_)), "{refused:?}");
    h.clock.advance(1);
    sign_in(&h, PASSWORD, browser("home")).await;
}

async fn sign_in_with_totp(h: &H, secret: &[u8], who: Visitor) {
    let f = begin(h).await;
    enter_password(h, &f, PASSWORD, who.clone()).await;
    let code = totp::code_at(secret, h.p.now(), &h.p.config.totp);
    let r = enter_code(h, &f, &code, who).await;
    redeem(h, &f, &code_from(r)).await.unwrap();
}

#[tokio::test]
async fn a_refresh_racing_with_the_sign_out_gains_nothing() {
    let (h, inbox) = setup().await;
    let t = sign_in(&h, PASSWORD, browser("thief")).await;
    h.clock.advance(5);
    h.p.sign_out_from_alert(&inbox.token(), None)
        .await
        .unwrap()
        .unwrap();
    // A refresh that had already passed its checks stores its new token
    // just after the sign-out revoked all the existing ones.
    let old = hash::fingerprint(t.refresh_token.as_ref().unwrap());
    let mut late = h.p.store.refresh(&old).await.unwrap().unwrap();
    late.token_hash = hash::fingerprint("late");
    (late.consumed, late.revoked) = (false, false);
    h.p.store.put_refresh(late).await.unwrap();
    let req = TokenRequest {
        grant_type: Some("refresh_token".into()),
        refresh_token: Some("late".into()),
        ..TokenRequest::default()
    };
    assert_eq!(
        oauth_error(h.p.token(req, web_creds(&h), None).await),
        "invalid_grant"
    );
}

/// Only guesses use up the tries on that page.
#[tokio::test]
async fn choosing_a_bad_password_does_not_use_up_the_tries() {
    let (h, inbox) = setup().await;
    sign_in(&h, PASSWORD, browser("home")).await;
    let link = inbox.token();
    let choose = async |new: &str| {
        let typed = Typed::Readable(Passwords {
            password: PASSWORD.into(),
            new_password: Some(new.into()),
        });
        h.p.secure_account(&link, typed, true, None).await.unwrap()
    };
    for _ in 0..4 {
        let refused = choose("short").await;
        assert_eq!(refused, Secured::Refused(PasswordProblem::TooShort(12)));
        let refused = choose(PASSWORD).await;
        assert_eq!(refused, Secured::Refused(PasswordProblem::Same));
        let old = Typed::Encrypted {
            challenge: "AAAA".into(),
            message: "AAAA".into(),
        };
        let unreadable = h.p.secure_account(&link, old, true, None).await.unwrap();
        assert_eq!(unreadable, Secured::Unreadable);
    }
    assert!(matches!(choose(NEW).await, Secured::Done { .. }));
    assert!(password_is(&h, NEW).await);
}

#[tokio::test]
async fn reading_the_mail_is_not_enough_to_take_the_account_over() {
    let (h, inbox) = setup().await;
    sign_in(&h, PASSWORD, browser("home")).await;
    let link = inbox.token();
    for guess in ["", "password", "letmein letmein", "x", "y"] {
        assert_eq!(secure(&h, &link, guess, true).await, Secured::WrongPassword);
    }
    // Out of guesses, even with the right one.
    assert_eq!(secure(&h, &link, PASSWORD, true).await, Secured::Locked);
    assert!(password_is(&h, PASSWORD).await);
    // This never locks the owner out of the sign-in page...
    sign_in(&h, PASSWORD, browser("home")).await;
    // ...and the owner gets another go later.
    h.clock.advance(3600);
    assert!(matches!(
        secure(&h, &link, PASSWORD, true).await,
        Secured::Done { .. }
    ));
}

#[tokio::test]
async fn parallel_guesses_do_not_stretch_the_budget() {
    let (h, inbox) = setup().await;
    sign_in(&h, PASSWORD, browser("home")).await;
    let link = inbox.token();
    let h = Arc::new(h);
    let tries: Vec<_> = (0..30)
        .map(|i| {
            let (h, link) = (h.clone(), link.clone());
            tokio::spawn(async move { secure(&h, &link, &format!("guess {i}"), false).await })
        })
        .collect();
    let mut checked = 0;
    for t in tries {
        checked += usize::from(t.await.unwrap() == Secured::WrongPassword);
    }
    assert!(checked <= 5, "{checked} guesses were checked");
}

#[tokio::test]
async fn an_intruder_who_changed_the_password_can_be_thrown_out() {
    let (h, inbox) = setup().await;
    sign_in(&h, PASSWORD, browser("thief")).await;
    let first = inbox.token();
    // The intruder changes the password (twice, to push the owner's out)
    // and adds a passkey and an authenticator app.
    save(&h, |u| {
        u.mfa.passkeys.push(passkey("owner's", START - 2 * DAY));
    })
    .await;
    h.clock.advance(60);
    let hash = h.p.hash_secret(INTRUDER).await.unwrap();
    let other = h.p.hash_secret("something else entirely").await.unwrap();
    save(&h, |u| {
        u.change_password(other, START + 60, true);
        u.change_password(hash, START + 61, true);
        u.mfa.passkeys.push(passkey("thief's", START + 62));
    })
    .await;
    enrol_totp(&h, START + 63).await;
    h.clock.advance(60);

    // The owner doesn't know the current password, only the old one.
    let opened = h.p.open_alert_link(&first).await.unwrap().unwrap();
    let thiefs = ["Passkey \u{201c}thief's\u{201d}", "Authenticator app"];
    assert_eq!(names(&opened.added_methods()), thiefs);
    match secure(&h, &first, PASSWORD, true).await {
        Secured::Done {
            removed,
            kept,
            recovery_codes_voided,
        } => {
            assert_eq!(names(&removed), thiefs);
            assert_eq!(names(&kept), ["Passkey \u{201c}owner's\u{201d}"]);
            assert!(recovery_codes_voided, "the thief saw them");
        }
        other => panic!("{other:?}"),
    }
    let u = load(&h.p, &h).await;
    assert_eq!(u.mfa.passkeys.len(), 1);
    assert_eq!(u.mfa.passkeys[0].name, "owner's");
    assert!(u.mfa.totp.is_none());
    assert!(u.previous_password.is_none(), "leaked: never proof again");
    assert!(password_is(&h, NEW).await);
}

fn names(methods: &[SignInMethod]) -> Vec<&str> {
    methods.iter().map(|m| m.name.as_str()).collect()
}

/// People open the latest of several alerts. What the intruder added before
/// that one must go as well.
#[tokio::test]
async fn any_of_the_alerts_uncovers_everything_the_intruder_added() {
    let (h, inbox) = setup().await;
    save(&h, |u| {
        u.mfa.passkeys.push(passkey("owner's", START - 2 * DAY))
    })
    .await;
    enrol_totp(&h, START).await;
    h.clock.advance(3600);
    save(&h, |u| {
        u.mfa.passkeys.push(passkey("thief's", START + 3599))
    })
    .await;
    let user = load(&h.p, &h).await;
    let kind = AlertKind::PasskeyAdded {
        name: "thief's".into(),
        counts_from: None,
    };
    h.p.alert(&user, kind, &browser("thief")).await;
    let link = inbox.token();
    let opened = h.p.open_alert_link(&link).await.unwrap().unwrap();
    assert_eq!(opened.added_methods().len(), 2);
    assert!(matches!(
        secure(&h, &link, PASSWORD, true).await,
        Secured::Done { .. }
    ));
    let u = load(&h.p, &h).await;
    assert!(u.mfa.totp.is_none());
    assert_eq!(u.mfa.passkeys.len(), 1);
    assert_eq!(u.mfa.passkeys[0].name, "owner's");
}

#[tokio::test]
async fn the_owner_can_keep_what_they_added() {
    let (h, inbox) = setup().await;
    sign_in(&h, PASSWORD, browser("home")).await;
    save(&h, |u| {
        u.mfa.passkeys.push(passkey("mine", START));
        u.mfa.recovery_hashes = vec!["x".into()];
    })
    .await;
    match secure(&h, &inbox.token(), PASSWORD, false).await {
        Secured::Done {
            removed,
            recovery_codes_voided,
            ..
        } => {
            assert!(removed.is_empty());
            assert!(!recovery_codes_voided);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(load(&h.p, &h).await.mfa.passkeys.len(), 1);
}

#[tokio::test]
async fn the_old_password_is_proof_for_a_week_and_never_signs_in() {
    let (h, inbox) = setup().await;
    let hash = h.p.hash_secret(INTRUDER).await.unwrap();
    save(&h, |u| u.change_password(hash, START, true)).await;
    let f = begin(&h).await;
    let r = enter_password(&h, &f, PASSWORD, browser("x")).await;
    assert!(matches!(r, LoginOutcome::PasswordForm { .. }), "{r:?}");
    // Nothing happens on the account that could clear it away meanwhile.
    h.clock.advance(DAY);
    sign_in(&h, INTRUDER, browser("x")).await;
    h.clock.advance(6 * DAY);
    assert_eq!(
        secure(&h, &inbox.token(), PASSWORD, false).await,
        Secured::WrongPassword
    );
    assert!(load(&h.p, &h).await.previous_password.is_some());
    sign_in(&h, INTRUDER, browser("x")).await;
    assert!(load(&h.p, &h).await.previous_password.is_none(), "deleted");
}

/// The thief still has the password between the two steps, and may race the
/// owner to the sign-in page.
#[tokio::test]
async fn changing_the_password_ends_sign_ins_made_since_the_sign_out() {
    let (h, inbox) = setup().await;
    sign_in(&h, PASSWORD, browser("thief")).await;
    let link = inbox.token();
    h.p.sign_out_from_alert(&link, None).await.unwrap().unwrap();
    h.clock.advance(5);
    let back = sign_in(&h, PASSWORD, browser("thief")).await;
    let bearer = format!("Bearer {}", back.access_token);
    assert!(h.p.userinfo(Some(bearer.as_str())).await.unwrap().is_ok());
    secure(&h, &link, PASSWORD, true).await;
    assert!(h.p.userinfo(Some(bearer.as_str())).await.unwrap().is_err());
}

#[tokio::test]
async fn links_expire_and_cannot_be_forged_or_reused() {
    let (h, inbox) = setup().await;
    sign_in(&h, PASSWORD, browser("home")).await;
    let link = inbox.token();
    let opens = async |t: &str| h.p.open_alert_link(t).await.unwrap().is_some();
    assert!(opens(&link).await);

    let mut forged = link.clone();
    let last = forged.pop().unwrap();
    forged.push(if last == 'A' { 'Q' } else { 'A' });
    let id = h.user.id;
    let claims = format!(r#"{{"u":"{id}","k":"new_sign_in","t":{START}}}"#);
    // Sealed by the right key, but as something else.
    let other_purpose = h.sealed_seed(id, claims.as_bytes());
    for bad in ["", "x", &claims, &forged, &other_purpose] {
        assert!(!opens(bad).await, "{bad}");
        assert!(h.p.sign_out_from_alert(bad, None).await.unwrap().is_none());
        assert_eq!(secure(&h, bad, PASSWORD, false).await, Secured::Expired);
    }

    h.clock.advance(LINK_TTL_SECS - 1);
    assert!(opens(&link).await);
    h.clock.advance(1);
    assert!(!opens(&link).await, "expired");
    assert_eq!(secure(&h, &link, PASSWORD, false).await, Secured::Expired);

    // Securing the account kills every earlier link, but not the one in the
    // message saying that the password was changed.
    sign_in(&h, PASSWORD, browser("b")).await;
    let link = inbox.token();
    h.clock.advance(10);
    assert!(matches!(
        secure(&h, &link, PASSWORD, false).await,
        Secured::Done { .. }
    ));
    assert!(!opens(&link).await);
    assert!(opens(&inbox.token()).await);

    save(&h, |u| u.status = iams_core::model::UserStatus::Disabled).await;
    assert!(
        !opens(&inbox.token()).await,
        "disabled accounts stay as they are"
    );
}

#[tokio::test]
async fn locking_the_account_does_not_keep_the_owner_from_securing_it() {
    let (h, inbox) = setup().await;
    sign_in(&h, PASSWORD, browser("thief")).await;
    let link = inbox.token();
    for _ in 0..5 {
        let f = begin(&h).await;
        enter_password(&h, &f, "wrong", browser("thief")).await;
        let f = begin(&h).await;
        enter_password(&h, &f, "wrong", browser("stranger")).await;
    }
    for browser in [Browser::Known, Browser::New] {
        assert!(load(&h.p, &h).await.is_locked(browser, START));
    }
    // Nor does it if strangers have had all tries that the key keeper gives them.
    for _ in 0..10 {
        let (user, by) = (Some(Box::new(load(&h.p, &h).await)), Shown::Nothing);
        let (which, flow) = (Which::Current, "f".to_string());
        let checked =
            h.p.authority
                .check_password(user, which, "wrong".into(), flow, None, by);
        checked.unwrap_err();
    }
    assert!(!password_is(&h, PASSWORD).await, "nobody hears that it is");
    let typed = Typed::Readable(Passwords {
        password: PASSWORD.into(),
        new_password: Some(NEW.into()),
    });
    let done = h.p.secure_account(&link, typed, false, browser("home"));
    assert!(matches!(done.await.unwrap(), Secured::Done { .. }));
    h.clock.advance(5);
    sign_in(&h, NEW, browser("home")).await;
}

#[tokio::test]
async fn accounts_without_a_password_can_still_be_signed_out() {
    let (h, inbox) = setup().await;
    let t = sign_in(&h, PASSWORD, browser("home")).await;
    save(&h, |u| u.password_hash = None).await;
    h.clock.advance(5);
    let link =
        h.p.sign_out_from_alert(&inbox.token(), None)
            .await
            .unwrap()
            .unwrap();
    assert!(!link.has_password());
    let bearer = format!("Bearer {}", t.access_token);
    assert!(h.p.userinfo(Some(bearer.as_str())).await.unwrap().is_err());
    assert_eq!(
        secure(&h, &inbox.token(), "", false).await,
        Secured::Expired
    );
}

#[tokio::test]
async fn someone_stuck_at_the_second_step_is_reported() {
    let (h, inbox) = setup().await;
    enrol_totp(&h, START).await;
    let mut outcomes = Vec::new();
    for _ in 0..5 {
        let f = begin(&h).await;
        enter_password(&h, &f, PASSWORD, browser("thief")).await;
        outcomes.push(enter_code(&h, &f, "000000", browser("thief")).await);
    }
    assert!(matches!(outcomes.last(), Some(LoginOutcome::Failed(_))));
    assert_eq!(inbox.kinds(), [AlertKind::SecondFactorLockout], "once");
}

#[derive(Debug)]
struct ItLeaked;

impl PasswordScreen for ItLeaked {
    fn near(&self, prefix: u32) -> std::io::Result<Option<Near>> {
        Ok(Some(Near::of(&[PASSWORD], prefix)))
    }
}

#[tokio::test]
async fn a_leaked_password_is_reported_once_a_month() {
    let (mut h, inbox) = setup().await;
    h.p.config.sign_in_alerts = SignInAlerts::Off;
    h.p.breached = Some(Arc::new(ItLeaked));
    h.apply_settings();
    for _ in 0..3 {
        sign_in(&h, PASSWORD, browser("home")).await;
    }
    assert_eq!(inbox.kinds(), [AlertKind::BreachedPassword]);
    // Whoever steals the user records must not learn whose password is on a
    // list and so worth cracking.
    let mut known = h.user.clone();
    let now = load(&h.p, &h).await;
    known.version = now.version;
    known.updated_at = now.updated_at;
    known.known_devices = now.known_devices.clone();
    known.known_networks = now.known_networks.clone();
    known.last_use = now.last_use.clone();
    assert_eq!(format!("{now:?}"), format!("{known:?}"));
    h.clock.advance(30 * 24 * 3600);
    sign_in(&h, PASSWORD, browser("home")).await;
    assert_eq!(inbox.kinds().len(), 2);
}

#[tokio::test]
async fn only_the_browser_and_its_network_are_remembered_when_alerts_are_off() {
    let h = harness().await;
    sign_in(&h, PASSWORD, browser("home")).await;
    let u = load(&h.p, &h).await;
    assert_eq!((u.known_devices.len(), u.known_networks.len()), (1, 1));
    assert!(u.previous_password.is_none());
}

/// Whoever gets the alert presses the button, which forgets their browsers. If
/// that were all of them, strangers could keep them out from now on.
#[tokio::test]
async fn the_owner_can_come_back_after_signing_everybody_out() {
    for with_new_password in [false, true] {
        for was_known in [true, false] {
            // Whoever changes the password shows that they are the owner. The
            // button alone could be pressed by anybody who reads the mail.
            if !with_new_password && !was_known {
                continue;
            }
            let (h, inbox) = setup().await;
            sign_in(&h, PASSWORD, browser("laptop")).await;
            h.clock.advance(DAY);
            sign_in(&h, PASSWORD, browser("thief")).await;
            let token = inbox.token();
            h.clock.advance(300);
            let here = if was_known { "laptop" } else { "a friend's" };
            let link = h.p.sign_out_from_alert(&token, browser(here));
            link.await.unwrap().unwrap();
            let mut password = PASSWORD;
            if with_new_password {
                password = NEW;
                let typed = Typed::Readable(Passwords {
                    password: PASSWORD.into(),
                    new_password: Some(NEW.into()),
                });
                let done = h.p.secure_account(&token, typed, true, browser(here));
                assert!(matches!(done.await.unwrap(), Secured::Done { .. }));
            }
            h.clock.advance(60);
            // The thief is out, and can only type wrong passwords.
            let known = load(&h.p, &h).await;
            assert_eq!(known.known_devices.len(), 1);
            for _ in 0..5 {
                let f = begin(&h).await;
                let r = enter_password(&h, &f, "wrong", browser("thief")).await;
                assert!(!matches!(r, LoginOutcome::Redirect(_, _)));
            }
            let now = h.p.now();
            assert!(load(&h.p, &h).await.is_locked(Browser::New, now));
            sign_in(&h, password, browser(here)).await;
        }
    }
}

/// The button is for everybody who gets the mail, so it makes no browser known.
#[tokio::test]
async fn signing_everybody_out_is_no_way_to_be_known() {
    let (h, inbox) = setup().await;
    sign_in(&h, PASSWORD, browser("laptop")).await;
    let token = inbox.token();
    let link = h.p.sign_out_from_alert(&token, browser("somebody's"));
    link.await.unwrap().unwrap();
    assert!(load(&h.p, &h).await.known_devices.is_empty());
}

const BROWSER: &str = "203.0.113.9";
const SAME_HOUSE: &str = "203.0.113.77";
const ELSEWHERE: &str = "198.51.100.1";

/// Somebody signs in for a program on their own computer, but the code arrives
/// from `from`: they were talked into copying it out of the address bar.
async fn copied_code(h: &H, client: &str, redirect: &str, from: Option<&str>) -> Copied {
    let (verifier, challenge) = pkce();
    let (pending, cookie) = start(h, client, redirect, "openid", &challenge).await;
    let code = code_from(password(h, &pending, &cookie, PASSWORD).await);
    let request = TokenRequest {
        client_id: (client == "spa").then(|| client.into()),
        ..code_request(&code, &verifier, redirect)
    };
    let basic = (client == "web").then(|| web_creds(h).unwrap());
    h.p.token(request, basic, from.map(String::from)).await
}
type Copied = Result<iams_oidc::token::TokenResponse, iams_oidc::token::TokenError>;

#[tokio::test]
async fn the_owner_hears_of_a_code_that_was_copied_to_another_network() {
    let (mut h, inbox) = setup().await;
    h.p.config.sign_in_alerts = SignInAlerts::Off;
    let count = |h: &H, action: &str| {
        let records = h.audit.records();
        records.iter().filter(|r| r.action == action).count()
    };
    // From the same computer, or as far as anybody can tell.
    for from in [Some(BROWSER), Some(SAME_HOUSE), None] {
        copied_code(&h, "spa", SPA_REDIRECT, from).await.unwrap();
    }
    // A server of the application's own is somewhere else, of course.
    copied_code(&h, "web", WEB_REDIRECT, Some(ELSEWHERE))
        .await
        .unwrap();
    assert_eq!(inbox.kinds(), []);
    assert_eq!(count(&h, "oauth.code_elsewhere"), 0);

    let told = |stopped| AlertKind::CodeElsewhere {
        name: "Acme SPA".into(),
        stopped,
    };
    let stolen = copied_code(&h, "spa", SPA_REDIRECT, Some(ELSEWHERE))
        .await
        .unwrap();
    assert_eq!(inbox.kinds(), [told(false)]);
    // Those who work like that all the time hear of it once a month, for each
    // network. The log has it every time.
    copied_code(&h, "spa", SPA_REDIRECT, Some(ELSEWHERE))
        .await
        .unwrap();
    assert_eq!(inbox.kinds().len(), 1);
    copied_code(&h, "spa", SPA_REDIRECT, Some("2001:db8::1"))
        .await
        .unwrap();
    assert_eq!(inbox.kinds().len(), 2);
    assert_eq!(count(&h, "oauth.code_elsewhere"), 3);
    h.clock.advance(31 * DAY);
    copied_code(&h, "spa", SPA_REDIRECT, Some(ELSEWHERE))
        .await
        .unwrap();
    assert_eq!(inbox.kinds().len(), 3);

    // The button in it ends what they got.
    let bearer = format!("Bearer {}", stolen.access_token);
    let stolen = copied_code(&h, "spa", SPA_REDIRECT, Some(ELSEWHERE))
        .await
        .unwrap();
    let new = format!("Bearer {}", stolen.access_token);
    assert!(
        h.p.userinfo(Some(bearer.as_str())).await.unwrap().is_err(),
        "too old"
    );
    assert!(h.p.userinfo(Some(new.as_str())).await.unwrap().is_ok());
    let done = h.p.sign_out_from_alert(&inbox.token(), None).await.unwrap();
    assert!(done.is_some());
    assert!(h.p.userinfo(Some(new.as_str())).await.unwrap().is_err());

    h.clock.advance(2);

    // Somebody who switches between two networks of their own hears nothing.
    let home = "192.0.2.4";
    let user = h.p.store.user(h.user.id).await.unwrap().unwrap();
    let mark =
        h.p.authority
            .network_mark(Box::new(user.clone()), home.into());
    let mut knows = user;
    knows.remember_network(&mark.unwrap().unwrap(), h.p.now());
    h.put_user(knows).await;
    let before = inbox.kinds().len();
    copied_code(&h, "spa", SPA_REDIRECT, Some(home))
        .await
        .unwrap();
    assert_eq!(inbox.kinds().len(), before);
}

#[tokio::test]
async fn a_copied_code_can_be_made_worthless() {
    let (mut h, inbox) = setup().await;
    h.p.config.sign_in_alerts = SignInAlerts::Off;
    h.p.config.localhost_codes = LocalhostCodes::SameNetwork;
    h.apply_settings();
    for from in [Some(SAME_HOUSE), None] {
        copied_code(&h, "spa", SPA_REDIRECT, from).await.unwrap();
    }
    copied_code(&h, "web", WEB_REDIRECT, Some(ELSEWHERE))
        .await
        .unwrap();
    assert_eq!(inbox.kinds(), []);
    for (n, from) in [ELSEWHERE, "2001:db8::1", ELSEWHERE]
        .into_iter()
        .enumerate()
    {
        let refused = copied_code(&h, "spa", SPA_REDIRECT, Some(from)).await;
        assert_eq!(oauth_error(refused), "invalid_grant");
        let stopped = matches!(
            inbox.kinds().last(),
            Some(AlertKind::CodeElsewhere { stopped: true, .. })
        );
        assert!(stopped && inbox.kinds().len() == n + 1, "{from}");
    }
    let records = h.audit.records();
    let denied = records.iter().filter(|r| r.action == "oauth.token");
    let why: Vec<_> = denied.filter_map(|r| r.details.get("reason")).collect();
    assert_eq!(why, ["code from another network"; 3]);

    h.p.config.localhost_codes = LocalhostCodes::Anywhere;
    h.apply_settings();
    copied_code(&h, "spa", SPA_REDIRECT, Some(ELSEWHERE))
        .await
        .unwrap();
    assert_eq!(inbox.kinds().len(), 3);
}
