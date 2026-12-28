//! Passkey sign-in and registration, and attacks on both.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use iams_audit::Outcome;
use iams_core::model::{Browser, LoginStage, Passkey, TotpEnrollment, User, UserStatus};
use iams_core::password::PasswordHasher;
use iams_crypto::b64;
use iams_mfa::{recovery, totp};
use iams_oidc::authority::{Refusal, Shown, Which};
use iams_oidc::authorize::AuthorizeOutcome;
use iams_oidc::login::{
    LoginOutcome, MSG_BAD_CREDENTIALS, MSG_EXPIRED, MSG_TOO_MANY, MSG_USE_PASSKEY, PasswordForm,
    SecondFactorForm,
};
use iams_oidc::passkey::{
    ContinueForm, MSG_AGAIN, MSG_BAD_PASSKEY, MSG_SETUP_FAILED, MSG_SETUP_REQUIRED, PasskeyForm,
    PasskeySetupForm,
};
use iams_oidc::token::TokenRequest;
use iams_oidc::{PasskeyPolicy, Provider};
use iams_webauthn::testing::{Authenticator, Got};

const IP: &str = "203.0.113.9";
const DAY: u64 = 24 * 60 * 60;

async fn harness_offering(policy: PasskeyPolicy) -> H {
    let mut h = harness().await;
    h.p.config.passkeys = policy;
    h.apply_settings();
    h
}

struct Flow {
    id: String,
    cookie: String,
    challenge: Option<String>,
    verifier: String,
}

impl Flow {
    fn challenge(&self) -> &str {
        self.challenge.as_deref().expect("passkeys on this page")
    }
}

async fn begin(h: &H) -> Flow {
    let (verifier, c) = pkce();
    match h
        .p
        .authorize(params("web", WEB_REDIRECT, "openid offline_access", &c))
        .await
        .unwrap()
    {
        AuthorizeOutcome::Login {
            pending,
            flow_secret,
            passkey,
            ..
        } => Flow {
            id: pending.id,
            cookie: flow_secret,
            challenge: passkey.map(|p| {
                assert_eq!(p.rp_id, "id.acme.example");
                assert!(p.allow_credentials.is_empty(), "must not reveal accounts");
                p.challenge
            }),
            verifier,
        },
        other => panic!("{other:?}"),
    }
}

fn passkey_form(flow: &str, user: &User, a: &Authenticator, got: &Got) -> PasskeyForm {
    PasskeyForm {
        pending: flow.into(),
        credential_id: b64::encode(&a.credential_id),
        client_data: b64::encode(&got.client_data),
        authenticator_data: b64::encode(&got.authenticator_data),
        signature: b64::encode(&got.signature),
        user_handle: b64::encode(user.id.as_bytes()),
    }
}

async fn use_passkey(h: &H, f: &Flow, a: &Authenticator, challenge: &str) -> LoginOutcome {
    submit(h, f, passkey_form(&f.id, &h.user, a, &a.get(challenge))).await
}

async fn submit(h: &H, f: &Flow, form: PasskeyForm) -> LoginOutcome {
    h.p.submit_passkey(form, Some(&f.cookie), Some(IP.into()))
        .await
        .unwrap()
}

async fn register(h: &H, f: &Flow, a: &Authenticator, challenge: &str) -> LoginOutcome {
    let c = a.create(challenge);
    h.p.register_passkey(
        PasskeySetupForm {
            pending: f.id.clone(),
            client_data: b64::encode(c.client_data),
            attestation_object: b64::encode(c.attestation_object),
            name: "Work laptop".into(),
            transports: "internal,hybrid,carrier-pigeon".into(),
        },
        Some(&f.cookie),
        Some(IP.into()),
    )
    .await
    .unwrap()
}

async fn proceed(h: &H, f: &Flow) -> LoginOutcome {
    h.p.continue_after_setup(
        ContinueForm {
            pending: f.id.clone(),
        },
        Some(&f.cookie),
        Some(IP.into()),
    )
    .await
    .unwrap()
}

async fn second_factor(h: &H, f: &Flow, code: &str) -> LoginOutcome {
    h.p.submit_second_factor(
        SecondFactorForm {
            pending: f.id.clone(),
            code: code.into(),
        },
        Some(&f.cookie),
        None,
    )
    .await
    .unwrap()
}

/// Challenge on the registration page (which must be showing).
fn setup_challenge(o: &LoginOutcome) -> String {
    match o {
        LoginOutcome::PasskeySetup { creation, .. } => creation.challenge.clone(),
        other => panic!("expected the registration page, got {other:?}"),
    }
}

/// Challenge on the second-factor page (which must be asking for a passkey).
fn factor_challenge(o: &LoginOutcome) -> String {
    match o {
        LoginOutcome::SecondFactorForm {
            passkey: Some(p),
            totp: false,
            ..
        } => p.challenge.clone(),
        other => panic!("expected a passkey prompt, got {other:?}"),
    }
}

async fn user(p: &Provider, id: iams_core::UserId) -> User {
    p.store.user(id).await.unwrap().unwrap()
}

/// Give a user a passkey directly in the store.
async fn give_passkey(h: &H, a: &Authenticator) {
    let mut u = user(&h.p, h.user.id).await;
    u.mfa.passkeys.push(Passkey {
        credential_id: b64::encode(&a.credential_id),
        public_key: b64::encode(a.cose_key()),
        name: "Key".into(),
        sign_count: a.count,
        synced: a.flags & 0x08 != 0,
        created_at: START,
        last_used_at: None,
        transports: vec![],
        counts_from: 0,
    });
    h.put_user(u).await;
}

async fn with_passkey(policy: PasskeyPolicy) -> (H, Authenticator) {
    let h = harness_offering(policy).await;
    let a = Authenticator::new(ISSUER);
    give_passkey(&h, &a).await;
    (h, a)
}

async fn amr(h: &H, f: &Flow, o: LoginOutcome) -> Vec<String> {
    let tokens =
        h.p.token(
            code_request(&code_from(o), &f.verifier, WEB_REDIRECT),
            web_creds(h),
            None,
        )
        .await
        .unwrap();
    let id = tokens.id_token.unwrap();
    let claims: serde_json::Value =
        serde_json::from_slice(&b64::decode(id.split('.').nth(1).unwrap()).unwrap()).unwrap();
    claims["amr"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect()
}

/// Sign in, and see whether that still counts `days` later.
async fn lasts(h: &H, f: &Flow, o: LoginOutcome, days: u64) -> bool {
    let request = code_request(&code_from(o), &f.verifier, WEB_REDIRECT);
    let tokens = h.p.token(request, web_creds(h), None).await.unwrap();
    h.clock.advance(days * DAY);
    let request = TokenRequest {
        grant_type: Some("refresh_token".into()),
        refresh_token: tokens.refresh_token.as_deref().map(Into::into),
        ..TokenRequest::default()
    };
    h.p.token(request, web_creds(h), None).await.is_ok()
}

/// Reasons recorded for failed events with this action.
fn failures(h: &H, action: &str) -> Vec<String> {
    h.audit
        .records()
        .iter()
        .filter(|r| r.action == action && r.outcome == Outcome::Failure)
        .map(|r| r.details["reason"].clone())
        .collect()
}

// ---- the intended paths ----------------------------------------------------

#[tokio::test]
async fn register_at_sign_in_then_sign_in_without_a_password() {
    let h = harness_offering(PasskeyPolicy::Offer).await;
    let a = Authenticator::new(ISSUER);

    let f = begin(&h).await;
    let page = password(&h, &f.id, &f.cookie, PASSWORD).await;
    match &page {
        LoginOutcome::PasskeySetup {
            required, creation, ..
        } => {
            assert!(!required);
            assert_eq!(creation.rp_id, "id.acme.example");
            assert_eq!(creation.rp_name, "Acme");
            assert_eq!(creation.user_name, "alice");
            assert_eq!(creation.user_id, b64::encode(h.user.id.as_bytes()));
            assert_eq!(creation.algorithms, [-8, -7, -257]);
        }
        other => panic!("{other:?}"),
    }
    let codes = match register(&h, &f, &a, &setup_challenge(&page)).await {
        LoginOutcome::PasskeyAdded { codes, .. } => codes,
        other => panic!("{other:?}"),
    };
    assert_eq!(codes.len(), 10);
    let done = proceed(&h, &f).await;
    assert_eq!(
        amr(&h, &f, done).await,
        ["pwd"],
        "how this sign-in was done"
    );

    let u = user(&h.p, h.user.id).await;
    assert_eq!(u.mfa.passkeys.len(), 1);
    assert_eq!(u.mfa.passkeys[0].name, "Work laptop");
    assert!(!u.mfa.passkeys[0].synced);
    assert_eq!(u.mfa.recovery_hashes.len(), 10);

    // Passwordless.
    h.clock.advance(100);
    let f = begin(&h).await;
    let done = use_passkey(&h, &f, &a, f.challenge()).await;
    assert_eq!(amr(&h, &f, done).await, ["hwk", "user", "mfa"]);
    let u = user(&h.p, h.user.id).await;
    assert_eq!(u.mfa.passkeys[0].last_used_at, Some(START + 100));

    // Password first: the passkey is the second factor.
    let f = begin(&h).await;
    let page = password(&h, &f.id, &f.cookie, PASSWORD).await;
    match &page {
        LoginOutcome::SecondFactorForm {
            passkey: Some(p), ..
        } => {
            let [c] = p.allow_credentials.as_slice() else {
                panic!("{p:?}")
            };
            assert_eq!(c.id, b64::encode(&a.credential_id));
            // Lets a computer offer "use your phone". Only known values.
            assert_eq!(c.transports, ["hybrid", "internal"]);
        }
        other => panic!("{other:?}"),
    }
    let done = use_passkey(&h, &f, &a, &factor_challenge(&page)).await;
    assert_eq!(amr(&h, &f, done).await, ["pwd", "hwk", "user", "mfa"]);
}

#[tokio::test]
async fn synced_passkeys_are_reported_as_software_keys() {
    let h = harness_offering(PasskeyPolicy::Offer).await;
    let a = Authenticator::new(ISSUER).synced();
    give_passkey(&h, &a).await;
    let f = begin(&h).await;
    let done = use_passkey(&h, &f, &a, f.challenge()).await;
    assert_eq!(amr(&h, &f, done).await, ["swk", "user", "mfa"]);
}

#[tokio::test]
async fn not_now_is_respected_for_a_month() {
    let h = harness_offering(PasskeyPolicy::Offer).await;
    let f = begin(&h).await;
    setup_challenge(&password(&h, &f.id, &f.cookie, PASSWORD).await);
    code_from(proceed(&h, &f).await);

    h.clock.advance(29 * DAY);
    let f = begin(&h).await;
    code_from(password(&h, &f.id, &f.cookie, PASSWORD).await);

    h.clock.advance(2 * DAY);
    let f = begin(&h).await;
    setup_challenge(&password(&h, &f.id, &f.cookie, PASSWORD).await);
}

#[tokio::test]
async fn required_means_no_code_without_a_passkey() {
    let h = harness_offering(PasskeyPolicy::Require).await;
    let a = Authenticator::new(ISSUER);
    let f = begin(&h).await;
    let page = password(&h, &f.id, &f.cookie, PASSWORD).await;
    assert!(matches!(
        page,
        LoginOutcome::PasskeySetup { required: true, .. }
    ));
    // Posting "Not now" by hand doesn't help, and doesn't end the flow.
    let page = proceed(&h, &f).await;
    assert!(matches!(
        page,
        LoginOutcome::PasskeySetup {
            required: true,
            error: Some(MSG_SETUP_REQUIRED),
            ..
        }
    ));
    // Nor does a snooze from before the policy changed.
    let mut u = user(&h.p, h.user.id).await;
    u.mfa.passkey_offer_after = START + DAY;
    h.put_user(u).await;
    let f2 = begin(&h).await;
    assert!(matches!(
        password(&h, &f2.id, &f2.cookie, PASSWORD).await,
        LoginOutcome::PasskeySetup { required: true, .. }
    ));

    let done = register(&h, &f, &a, &setup_challenge(&page)).await;
    assert!(matches!(done, LoginOutcome::PasskeyAdded { .. }));
    code_from(proceed(&h, &f).await);
}

#[tokio::test]
async fn adding_another_passkey_on_request() {
    let (h, a) = with_passkey(PasskeyPolicy::Offer).await;
    // Not offered unasked.
    let f = begin(&h).await;
    code_from(use_passkey(&h, &f, &a, f.challenge()).await);

    let mut u = user(&h.p, h.user.id).await;
    u.mfa.passkey_requested = true;
    u.mfa.recovery_hashes = recovery::generate(5).hashes;
    h.put_user(u).await;

    let f = begin(&h).await;
    let page = use_passkey(&h, &f, &a, f.challenge()).await;
    // The same credential again is refused.
    let page = register(&h, &f, &a, &setup_challenge(&page)).await;
    assert!(matches!(
        page,
        LoginOutcome::PasskeySetup {
            error: Some(MSG_SETUP_FAILED),
            ..
        }
    ));
    // Enough recovery codes left: they are kept, and sign-in just finishes.
    let b = Authenticator::new(ISSUER);
    code_from(register(&h, &f, &b, &setup_challenge(&page)).await);
    let u = user(&h.p, h.user.id).await;
    assert_eq!(u.mfa.passkeys.len(), 2);
    assert_eq!(u.mfa.recovery_hashes.len(), 5);
    assert!(!u.mfa.passkey_requested);
    for key in [&a, &b] {
        let f = begin(&h).await;
        code_from(use_passkey(&h, &f, key, f.challenge()).await);
    }
}

#[tokio::test]
async fn a_recovery_code_gets_in_and_offers_a_replacement() {
    let (h, _lost) = with_passkey(PasskeyPolicy::Offer).await;
    let codes = recovery::generate(2);
    let mut u = user(&h.p, h.user.id).await;
    u.mfa.recovery_hashes = codes.hashes;
    h.put_user(u).await;

    let f = begin(&h).await;
    factor_challenge(&password(&h, &f.id, &f.cookie, PASSWORD).await);
    let page = second_factor(&h, &f, &codes.plaintext[0]).await;
    let new = Authenticator::new(ISSUER);
    // Only one old code left: replaced by a fresh set.
    let fresh = match register(&h, &f, &new, &setup_challenge(&page)).await {
        LoginOutcome::PasskeyAdded { codes, .. } => codes,
        other => panic!("{other:?}"),
    };
    let done = proceed(&h, &f).await;
    assert_eq!(amr(&h, &f, done).await, ["pwd", "mfa"]);

    let f = begin(&h).await;
    password(&h, &f.id, &f.cookie, PASSWORD).await;
    let old = second_factor(&h, &f, &codes.plaintext[1]).await;
    assert!(matches!(
        old,
        LoginOutcome::SecondFactorForm { error: Some(_), .. }
    ));
    setup_challenge(&second_factor(&h, &f, &fresh[0]).await);
}

// ---- attacks ---------------------------------------------------------------

#[tokio::test]
async fn totp_cannot_be_used_to_get_around_a_passkey() {
    let (h, _) = with_passkey(PasskeyPolicy::Offer).await;
    let secret = totp::generate_secret();
    let mut u = user(&h.p, h.user.id).await;
    u.mfa.totp = Some(TotpEnrollment {
        sealed_secret: h.sealed_seed(u.id, &secret),
        last_used_step: None,
        enrolled_at: START,
        counts_from: 0,
    });
    h.put_user(u).await;

    // The victim was phished for their password and a *valid* TOTP code.
    let f = begin(&h).await;
    factor_challenge(&password(&h, &f.id, &f.cookie, PASSWORD).await);
    let code = totp::code_at(&secret, START, &h.p.config.totp);
    let out = second_factor(&h, &f, &code).await;
    assert!(
        matches!(
            out,
            LoginOutcome::SecondFactorForm {
                error: Some(MSG_USE_PASSKEY),
                totp: false,
                ..
            }
        ),
        "{out:?}"
    );
    assert_eq!(failures(&h, "auth.mfa"), ["passkey_required"]);
}

#[tokio::test]
async fn a_phishing_site_cannot_relay_a_passkey() {
    // The proxy fetched a real challenge from us and showed it to the victim
    // on its own domain. The browser names that domain in what gets signed.
    let (h, mut a) = with_passkey(PasskeyPolicy::Offer).await;
    a.origin = "https://id.acme.example.evil.net".into();
    let f = begin(&h).await;
    let out = use_passkey(&h, &f, &a, f.challenge()).await;
    assert!(matches!(
        out,
        LoginOutcome::PasswordForm {
            error: Some(MSG_BAD_PASSKEY),
            ..
        }
    ));
    assert_eq!(failures(&h, "auth.passkey"), ["origin_mismatch"]);
}

#[tokio::test]
async fn a_captured_response_cannot_be_replayed() {
    let (h, a) = with_passkey(PasskeyPolicy::Offer).await;
    let f = begin(&h).await;
    let form = passkey_form(&f.id, &h.user, &a, &a.get(f.challenge()));

    // In the attacker's own flow.
    let theirs = begin(&h).await;
    let replay = PasskeyForm {
        pending: theirs.id.clone(),
        ..form.clone()
    };
    assert!(matches!(
        submit(&h, &theirs, replay).await,
        LoginOutcome::PasswordForm { error: Some(_), .. }
    ));
    // From another browser in the victim's flow.
    let out =
        h.p.submit_passkey(form.clone(), Some(&theirs.cookie), None)
            .await
            .unwrap();
    assert_eq!(out, LoginOutcome::Failed(MSG_EXPIRED));
    // The victim is unaffected, once.
    code_from(submit(&h, &f, form.clone()).await);
    assert_eq!(
        submit(&h, &f, form).await,
        LoginOutcome::Failed(MSG_EXPIRED)
    );
}

#[tokio::test]
async fn a_challenge_is_good_for_one_attempt() {
    let (h, a) = with_passkey(PasskeyPolicy::Offer).await;
    let f = begin(&h).await;
    // Any submission, even a failed password, spends the page's challenge.
    let next = match password(&h, &f.id, &f.cookie, "wrong wrong wrong").await {
        LoginOutcome::PasswordForm {
            error: Some(MSG_BAD_CREDENTIALS),
            passkey: Some(p),
            ..
        } => p.challenge,
        other => panic!("{other:?}"),
    };
    assert_ne!(next, f.challenge());
    let out = use_passkey(&h, &f, &a, f.challenge()).await;
    let next = match out {
        LoginOutcome::PasswordForm {
            passkey: Some(p), ..
        } => p.challenge,
        other => panic!("{other:?}"),
    };
    assert_eq!(failures(&h, "auth.passkey"), ["challenge_mismatch"]);
    code_from(use_passkey(&h, &f, &a, &next).await);
}

/// The authority doesn't know any more whether that page was used.
#[tokio::test]
async fn after_a_restart_an_open_page_is_shown_again() {
    let (mut h, a) = with_passkey(PasskeyPolicy::Offer).await;
    let f = begin(&h).await;
    h.p.authority = std::sync::Arc::new(h.restarted());
    let r = use_passkey(&h, &f, &a, f.challenge()).await;
    let LoginOutcome::PasswordForm { error, passkey, .. } = r else {
        panic!("{r:?}");
    };
    assert_eq!(error, Some(MSG_AGAIN));
    let done = use_passkey(&h, &f, &a, &passkey.unwrap().challenge).await;
    code_from(done);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_submissions_yield_one_code() {
    let (h, a) = with_passkey(PasskeyPolicy::Offer).await;
    let h = std::sync::Arc::new(h);
    let f = std::sync::Arc::new(begin(&h).await);
    let form = passkey_form(&f.id, &h.user, &a, &a.get(f.challenge()));
    let tasks: Vec<_> = (0..16)
        .map(|_| {
            let (h, f, form) = (h.clone(), f.clone(), form.clone());
            tokio::spawn(async move { submit(&h, &f, form).await })
        })
        .collect();
    let mut codes = 0;
    for t in tasks {
        codes += usize::from(matches!(t.await.unwrap(), LoginOutcome::Redirect(_, _)));
    }
    assert!(codes <= 1, "{codes} codes from one passkey response");
}

#[tokio::test]
async fn stages_cannot_be_skipped() {
    let (h, a) = with_passkey(PasskeyPolicy::Offer).await;
    // Nothing entered yet: neither "continue" nor registration may work.
    let f = begin(&h).await;
    assert_eq!(proceed(&h, &f).await, LoginOutcome::Failed(MSG_EXPIRED));
    let evil = Authenticator::new(ISSUER);
    assert_eq!(
        register(&h, &f, &evil, f.challenge()).await,
        LoginOutcome::Failed(MSG_EXPIRED)
    );
    // Password accepted, second factor outstanding: the same.
    let f = begin(&h).await;
    let page = password(&h, &f.id, &f.cookie, PASSWORD).await;
    let challenge = factor_challenge(&page);
    assert_eq!(proceed(&h, &f).await, LoginOutcome::Failed(MSG_EXPIRED));
    assert_eq!(
        register(&h, &f, &evil, &challenge).await,
        LoginOutcome::Failed(MSG_EXPIRED)
    );
    assert_eq!(user(&h.p, h.user.id).await.mfa.passkeys.len(), 1);
    // None of that disturbed the real sign-in.
    code_from(use_passkey(&h, &f, &a, &challenge).await);
}

#[tokio::test]
async fn the_registration_page_belongs_to_one_browser() {
    let h = harness_offering(PasskeyPolicy::Offer).await;
    let f = begin(&h).await;
    let page = password(&h, &f.id, &f.cookie, PASSWORD).await;
    let thief = Flow {
        id: f.id.clone(),
        cookie: "stolen-handle-without-cookie".into(),
        challenge: None,
        verifier: String::new(),
    };
    let evil = Authenticator::new(ISSUER);
    assert_eq!(
        register(&h, &thief, &evil, &setup_challenge(&page)).await,
        LoginOutcome::Failed(MSG_EXPIRED)
    );
    assert_eq!(proceed(&h, &thief).await, LoginOutcome::Failed(MSG_EXPIRED));
    assert!(user(&h.p, h.user.id).await.mfa.passkeys.is_empty());
}

#[tokio::test]
async fn password_guessing_cannot_lock_out_a_passkey_holder() {
    let (mut h, a) = with_passkey(PasskeyPolicy::Offer).await;
    let guess = async |n: u32| {
        for _ in 0..n {
            let f = begin(&h).await;
            password(&h, &f.id, &f.cookie, "wrong wrong wrong").await;
        }
    };
    guess(4).await;
    let f = begin(&h).await;
    code_from(use_passkey(&h, &f, &a, f.challenge()).await);
    // That sign-in must not have given the attacker five new guesses.
    assert_eq!(user(&h.p, h.user.id).await.attempts.failed_logins, 4);
    guess(1).await;
    assert!(user(&h.p, h.user.id).await.is_locked(Browser::New, START));

    // Locked for passwords, even the right one...
    let f = begin(&h).await;
    assert!(matches!(
        password(&h, &f.id, &f.cookie, PASSWORD).await,
        LoginOutcome::PasswordForm {
            error: Some(MSG_BAD_CREDENTIALS),
            ..
        }
    ));
    // ...but the owner gets in, and the lock stays on.
    let f = begin(&h).await;
    code_from(use_passkey(&h, &f, &a, f.challenge()).await);
    assert!(user(&h.p, h.user.id).await.is_locked(Browser::New, START));

    // Not even an intruder who uses up all tries that the authority gives, which
    // it still knows after a restart.
    let check = |h: &H| {
        let (user, which) = (Box::new(h.user.clone()), Which::Current);
        let check = &h.p.authority;
        let (flow, by) = (String::new(), Shown::Nothing);
        let checked = check.check_password(Some(user), which, "wrong".into(), flow, None, by);
        checked.unwrap_err()
    };
    while matches!(check(&h), Refusal::Wrong(_)) {}
    h.p.authority = std::sync::Arc::new(h.restarted());
    assert!(matches!(check(&h), Refusal::Forbidden(_)));
    let f = begin(&h).await;
    code_from(use_passkey(&h, &f, &a, f.challenge()).await);
}

#[tokio::test]
async fn someone_elses_passkey_is_no_use() {
    let (h, alices) = with_passkey(PasskeyPolicy::Offer).await;
    // Mallory, same tenant, with a passkey and a known password.
    let mallorys = Authenticator::new(ISSUER);
    let mut mallory = User::new(h.user.tenant_id, "mallory".into(), START);
    mallory.mfa.passkeys.push(Passkey {
        credential_id: b64::encode(&mallorys.credential_id),
        public_key: b64::encode(mallorys.cose_key()),
        name: "Key".into(),
        sign_count: 0,
        synced: false,
        created_at: START,
        last_used_at: None,
        transports: vec![],
        counts_from: 0,
    });
    let mallory = h.signed(mallory);
    h.p.store.create_user(mallory.clone()).await.unwrap();

    // Claiming to be Alice with Mallory's key, by every combination.
    let f = begin(&h).await;
    let out = use_passkey(&h, &f, &mallorys, f.challenge()).await;
    let LoginOutcome::PasswordForm {
        passkey: Some(p), ..
    } = out
    else {
        panic!("{out:?}")
    };
    let mut form = passkey_form(&f.id, &h.user, &alices, &mallorys.get(&p.challenge));
    form.credential_id = b64::encode(&alices.credential_id);
    assert!(matches!(
        submit(&h, &f, form).await,
        LoginOutcome::PasswordForm { error: Some(_), .. }
    ));
    // After Alice's (phished) password, Mallory's own valid passkey.
    let f = begin(&h).await;
    let page = password(&h, &f.id, &f.cookie, PASSWORD).await;
    let got = mallorys.get(&factor_challenge(&page));
    let page = submit(&h, &f, passkey_form(&f.id, &mallory, &mallorys, &got)).await;
    factor_challenge(&page);
    assert_eq!(
        failures(&h, "auth.passkey"),
        ["unknown_passkey", "bad_signature", "other_account"]
    );
}

#[tokio::test]
async fn passkeys_do_not_cross_tenants() {
    let h = harness_offering(PasskeyPolicy::Offer).await;
    let other = iams_core::model::Tenant {
        id: iams_core::TenantId::generate(),
        slug: "other".into(),
        name: "Other".into(),
        created_at: START,
    };
    h.p.store.create_tenant(other.clone()).await.unwrap();
    let a = Authenticator::new(ISSUER);
    let mut eve = User::new(other.id, "eve".into(), START);
    eve.mfa.passkeys.push(Passkey {
        credential_id: b64::encode(&a.credential_id),
        public_key: b64::encode(a.cose_key()),
        name: "Key".into(),
        sign_count: 0,
        synced: false,
        created_at: START,
        last_used_at: None,
        transports: vec![],
        counts_from: 0,
    });
    let eve = h.signed(eve);
    h.p.store.create_user(eve.clone()).await.unwrap();
    // A perfectly valid passkey, for a client of another tenant.
    let f = begin(&h).await;
    let form = passkey_form(&f.id, &eve, &a, &a.get(f.challenge()));
    assert!(matches!(
        submit(&h, &f, form).await,
        LoginOutcome::PasswordForm { error: Some(_), .. }
    ));
    assert_eq!(failures(&h, "auth.passkey"), ["unknown_user"]);
}

#[tokio::test]
async fn a_cloned_authenticator_is_noticed() {
    let h = harness_offering(PasskeyPolicy::Offer).await;
    let mut a = Authenticator::new(ISSUER);
    a.count = 10;
    give_passkey(&h, &a).await;
    a.count = 11;
    let f = begin(&h).await;
    code_from(use_passkey(&h, &f, &a, f.challenge()).await);
    assert_eq!(
        user(&h.p, h.user.id).await.mfa.passkeys[0].sign_count,
        11,
        "the counter must be stored"
    );
    // The clone still has the old counter.
    let f = begin(&h).await;
    use_passkey(&h, &f, &a, f.challenge()).await;
    assert_eq!(failures(&h, "auth.passkey"), ["counter_went_backwards"]);
}

#[tokio::test]
async fn disabled_accounts_stay_out() {
    let (h, a) = with_passkey(PasskeyPolicy::Offer).await;
    let mut u = user(&h.p, h.user.id).await;
    u.status = UserStatus::Disabled;
    h.put_user(u).await;
    let f = begin(&h).await;
    assert!(matches!(
        use_passkey(&h, &f, &a, f.challenge()).await,
        LoginOutcome::PasswordForm {
            error: Some(MSG_BAD_PASSKEY),
            ..
        }
    ));
}

#[tokio::test]
async fn revoking_sessions_reaches_a_waiting_registration_page() {
    // The page can sit open for minutes after the sign-in it belongs to. If
    // the account is disabled or its sessions are revoked meanwhile, it must
    // yield neither a code nor a passkey.
    type Change = fn(&mut User);
    let changes: [Change; 2] = [
        |u| u.status = UserStatus::Disabled,
        |u| u.revoke_access_tokens(START + 1),
    ];
    for change in changes {
        for registering in [true, false] {
            let h = harness_offering(PasskeyPolicy::Offer).await;
            let f = begin(&h).await;
            let page = password(&h, &f.id, &f.cookie, PASSWORD).await;
            let mut u = user(&h.p, h.user.id).await;
            change(&mut u);
            h.put_user(u).await;
            let out = if registering {
                let evil = Authenticator::new(ISSUER);
                register(&h, &f, &evil, &setup_challenge(&page)).await
            } else {
                proceed(&h, &f).await
            };
            assert_eq!(out, LoginOutcome::Failed(MSG_EXPIRED));
            assert!(user(&h.p, h.user.id).await.mfa.passkeys.is_empty());
        }
    }
}

#[tokio::test]
async fn a_flow_allows_only_a_few_bad_passkeys() {
    let (h, _) = with_passkey(PasskeyPolicy::Offer).await;
    let stranger = Authenticator::new(ISSUER);
    let f = begin(&h).await;
    let mut challenge = f.challenge().to_string();
    for _ in 0..4 {
        match use_passkey(&h, &f, &stranger, &challenge).await {
            LoginOutcome::PasswordForm {
                passkey: Some(p), ..
            } => challenge = p.challenge,
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(
        use_passkey(&h, &f, &stranger, &challenge).await,
        LoginOutcome::Failed(MSG_TOO_MANY)
    );
}

#[tokio::test]
async fn switching_passkeys_off_does_not_weaken_accounts_that_have_one() {
    let (h, a) = with_passkey(PasskeyPolicy::Off).await;
    let f = begin(&h).await;
    assert_eq!(f.challenge, None, "no passwordless button");
    // Password alone still isn't enough.
    let page = password(&h, &f.id, &f.cookie, PASSWORD).await;
    code_from(use_passkey(&h, &f, &a, &factor_challenge(&page)).await);

    // Posting the passwordless form by hand is refused.
    let f = begin(&h).await;
    let stored = h.p.store.pending(&f.id).await.unwrap().unwrap();
    assert_eq!(stored.stage, LoginStage::Password);
    use_passkey(&h, &f, &a, &stored.webauthn_challenge).await;
    assert_eq!(failures(&h, "auth.passkey"), ["passwordless_disabled"]);
}

#[tokio::test]
async fn an_issuer_that_cannot_have_passkeys_never_offers_them() {
    let mut h = harness_offering(PasskeyPolicy::Offer).await;
    h.p.config.issuer = "https://192.0.2.1".into();
    h.apply_settings();
    let f = begin(&h).await;
    assert_eq!(f.challenge, None);
    assert!(matches!(
        password(&h, &f.id, &f.cookie, PASSWORD).await,
        LoginOutcome::Redirect(_, _)
    ));
}

#[tokio::test]
async fn flows_started_before_an_upgrade_have_no_usable_challenge() {
    // Such a record has an empty challenge; an equally empty one from the
    // client must not match it.
    let (h, a) = with_passkey(PasskeyPolicy::Offer).await;
    let f = begin(&h).await;
    let mut p = h.p.store.pending(&f.id).await.unwrap().unwrap();
    p.webauthn_challenge = String::new();
    h.p.store.update_pending(p).await.unwrap();
    use_passkey(&h, &f, &a, "").await;
    assert_eq!(failures(&h, "auth.passkey"), ["challenge_mismatch"]);
}

#[tokio::test]
async fn garbage_forms_are_refused() {
    let (h, a) = with_passkey(PasskeyPolicy::Offer).await;
    let good = passkey_form("", &h.user, &a, &a.get("x"));
    type Breakage = fn(&mut PasskeyForm);
    let cases: [(&str, Breakage); 4] = [
        ("malformed", |f| f.client_data = "***".into()),
        ("malformed", |f| f.signature = "a".into()),
        ("no_user_handle", |f| f.user_handle = String::new()),
        ("no_user_handle", |f| f.user_handle = "AAAA".into()),
    ];
    for (want, breakage) in cases {
        let f = begin(&h).await;
        let mut form = good.clone();
        form.pending = f.id.clone();
        breakage(&mut form);
        submit(&h, &f, form).await;
        assert_eq!(failures(&h, "auth.passkey").last().unwrap(), want);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_registrations_and_continues_yield_one_code() {
    let mut h = harness_with(PasswordHasher::insecure_fast_for_tests()).await;
    h.p.config.passkeys = PasskeyPolicy::Offer;
    h.apply_settings();
    let h = std::sync::Arc::new(h);
    let f = std::sync::Arc::new(begin(&h).await);
    setup_challenge(&password(&h, &f.id, &f.cookie, PASSWORD).await);
    let tasks: Vec<_> = (0..16)
        .map(|_| {
            let (h, f) = (h.clone(), f.clone());
            tokio::spawn(async move { proceed(&h, &f).await })
        })
        .collect();
    let mut codes = 0;
    for t in tasks {
        codes += usize::from(matches!(t.await.unwrap(), LoginOutcome::Redirect(_, _)));
    }
    assert_eq!(codes, 1);
}

#[tokio::test]
async fn unknown_accounts_and_known_ones_look_the_same() {
    let (h, a) = with_passkey(PasskeyPolicy::Offer).await;
    let ghost = User::new(h.user.tenant_id, "ghost".into(), START);
    let stranger = Authenticator::new(ISSUER);
    let mut pages = Vec::new();
    for (who, key) in [(&ghost, &a), (&h.user, &stranger)] {
        let f = begin(&h).await;
        let form = passkey_form(&f.id, who, key, &key.get(f.challenge()));
        match submit(&h, &f, form).await {
            LoginOutcome::PasswordForm {
                client_name, error, ..
            } => pages.push((client_name, error)),
            other => panic!("{other:?}"),
        }
    }
    // Same for a username that doesn't exist and a wrong password.
    assert_eq!(pages[0], pages[1]);
    let f = begin(&h).await;
    let out =
        h.p.submit_password(
            PasswordForm {
                pending: f.id.clone(),
                username: "ghost".into(),
                password: PASSWORD.into(),
                sealed: String::new(),
            },
            Some(&f.cookie),
            None,
        )
        .await
        .unwrap();
    assert!(matches!(
        out,
        LoginOutcome::PasswordForm {
            error: Some(MSG_BAD_CREDENTIALS),
            ..
        }
    ));
}

/// Passwords have to be typed again now and then to be compared with new
/// leaks. Someone who didn't use one has nothing to compare.
#[tokio::test]
async fn only_passwords_are_due_for_a_check() {
    #[derive(Debug)]
    struct Nothing;
    impl iams_core::breached::PasswordScreen for Nothing {
        fn near(&self, _: u32) -> std::io::Result<Option<iams_core::breached::Near>> {
            let (bits, values) = (64, vec![]);
            Ok(Some(iams_core::breached::Near { bits, values }))
        }
    }
    let (mut h, a) = with_passkey(PasskeyPolicy::Offer).await;
    h.p.breached = Some(std::sync::Arc::new(Nothing));
    h.apply_settings();
    let f = begin(&h).await;
    let done = use_passkey(&h, &f, &a, f.challenge()).await;
    assert!(lasts(&h, &f, done, 20).await);

    let f = begin(&h).await;
    let page = password(&h, &f.id, &f.cookie, PASSWORD).await;
    let done = use_passkey(&h, &f, &a, &factor_challenge(&page)).await;
    assert!(
        !lasts(&h, &f, done, 20).await,
        "a password was used as well"
    );
}
