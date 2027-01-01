//! What somebody gets who can change the store, and nothing else.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use common::*;
use iams_core::model::{
    AuthCode, Browser, ChangeRequest, KnownDevice, LoginStage, OAuthClient, PendingAuthorization,
    RefreshToken, Role, Tenant, TotpEnrollment, User, UserStatus, Wrong,
};
use iams_core::password::PasswordHasher;
use iams_core::policy::LockoutPolicy;
use iams_core::{
    Clock, FoundUsers, IdleUsers, InstanceMessage, Listed, LoginGate, RecordKind, Redemption,
    RoleId, Store, StoreError, TenantId, UserId,
};
use iams_crypto::{b64, hash, random};
use iams_mfa::totp;
use iams_oidc::PasskeyPolicy;
use iams_oidc::alert::{Alert, AlertKind, AlertSink, Visitor};
use iams_oidc::authority::{GuardedStore, Proof};
use iams_oidc::authorize::AuthorizeOutcome;
use iams_oidc::defence::NewBrowserCode;
use iams_oidc::introspect::IntrospectRequest;
use iams_oidc::login::{EmailCodeForm, LoginOutcome, PasswordForm, SecondFactorForm};
use iams_oidc::logout::{Ended, SignOuts};
use iams_oidc::passkey::{ContinueForm, PasskeySetupForm};
use iams_oidc::sessions::{LogoutOutcome, LogoutParams};
use iams_webauthn::testing::Authenticator;
use parking_lot::Mutex;

/// Somebody's browser at the sign-in page.
struct Page {
    id: String,
    cookie: String,
    challenge: String,
}

async fn page(h: &H) -> Page {
    let (_, challenge) = pkce();
    let request = params("web", WEB_REDIRECT, "openid offline_access", &challenge);
    match h.p.authorize(request).await.unwrap() {
        AuthorizeOutcome::Login {
            page,
            flow_secret,
            passkey,
            ..
        } => Page {
            id: page,
            cookie: flow_secret,
            challenge: passkey.map(|p| p.challenge).unwrap_or_default(),
        },
        other => panic!("{other:?}"),
    }
}

fn count(h: &H, action: &str) -> usize {
    let records = h.audit.records();
    records.iter().filter(|r| r.action == action).count()
}

/// The ticket of somebody who is signing in is in the store, but it is for
/// their browser. Otherwise the passkey would open the account for good.
#[tokio::test]
async fn nobody_registers_a_passkey_with_a_ticket_from_the_store() {
    let mut h = harness().await;
    h.p.config.passkeys = PasskeyPolicy::Offer;
    h.apply_settings();
    // Alice has an authenticator app, too.
    let seed = totp::generate_secret().to_vec();
    let mut alice = h.user.clone();
    alice.mfa.totp = Some(TotpEnrollment {
        sealed_secret: h.sealed_seed(alice.id, &seed),
        last_used_step: None,
        enrolled_at: START,
        counts_from: 0,
    });
    h.put_user(alice).await;
    let theirs = page(&h).await;
    password(&h, &theirs.id, &theirs.cookie, PASSWORD).await;
    let code = totp::code_at(&seed, h.p.clock.now(), &totp::TotpConfig::default());
    let form = SecondFactorForm {
        pending: theirs.id.clone(),
        code: code.as_str().into(),
    };
    let done = h.p.submit_second_factor(form, Some(&theirs.cookie), None);
    let done = done.await.unwrap();
    assert!(
        matches!(done, LoginOutcome::PasskeySetup { .. }),
        "{done:?}"
    );

    // From here on, only the store and a browser.
    let seen = h.stored(&theirs.id).await.unwrap();
    let mut mine = page(&h).await;
    let mut row = h.flow(&mine.id).await;
    row.stage = seen.stage;
    mine.id = row.id.clone();
    h.raw.create_pending(row).await.unwrap();
    let made = Authenticator::new(ISSUER).create(&mine.challenge);
    let form = PasskeySetupForm {
        pending: mine.id.clone(),
        client_data: b64::encode(made.client_data),
        attestation_object: b64::encode(made.attestation_object),
        name: "Not Alice's".into(),
        transports: String::new(),
    };
    let done = h.p.register_passkey(form, Some(&mine.cookie), None).await;
    assert!(
        !matches!(done, Ok(LoginOutcome::Redirect(_, _))),
        "{done:?}"
    );
    let alice = h.p.store.user(h.user.id).await.unwrap().unwrap();
    assert!(alice.mfa.passkeys.is_empty());
    assert_eq!(count(&h, "system.keeper_alarm"), 1);

    // Alice goes on, in her own browser.
    let form = iams_oidc::passkey::ContinueForm {
        pending: theirs.id.clone(),
    };
    let done = h.p.continue_after_setup(form, Some(&theirs.cookie), None);
    code_from(done.await.unwrap());
}

/// The codes that were sent.
#[derive(Debug, Default)]
struct Mail(Mutex<Vec<String>>);

impl AlertSink for Mail {
    fn deliver(&self, alert: Alert) {
        if let AlertKind::SignInCode { code } = alert.kind {
            self.0.lock().push(code.to_string());
        }
    }
}

/// Somebody has Alice's password, and gets asked for the code that went to her.
async fn asked_for_a_code() -> (H, Arc<Mail>, Page) {
    let mut h = harness().await;
    let mail = Arc::new(Mail::default());
    h.p.alerts = Some(mail.clone());
    h.p.config.new_browser_code = NewBrowserCode::Always;
    h.apply_settings();
    let mine = page(&h).await;
    let asked = password(&h, &mine.id, &mine.cookie, PASSWORD).await;
    assert!(matches!(asked, LoginOutcome::EmailCodeForm { .. }));
    (h, mail, mine)
}

/// Every text in there, however deep.
fn texts(value: &serde_json::Value) -> Vec<String> {
    match value {
        serde_json::Value::String(text) => vec![text.clone()],
        serde_json::Value::Array(all) => all.iter().flat_map(texts).collect(),
        serde_json::Value::Object(all) => all.values().flat_map(texts).collect(),
        _ => Vec::new(),
    }
}

/// It is only eight digits long, so whoever reads the store could try all of
/// them. The browser is the intruder's own, so they know its cookie as well.
#[tokio::test]
async fn the_store_does_not_give_the_code_from_the_mail_away() {
    let (h, mail, mine) = asked_for_a_code().await;
    let code = mail.0.lock().pop().unwrap();
    let row = h.stored(&mine.id).await.unwrap();
    let ticket = match &row.stage {
        LoginStage::EmailCode { ticket, .. } => ticket.clone(),
        other => panic!("{other:?}"),
    };
    let row = serde_json::to_value(&row).unwrap();
    let mut known = texts(&row);
    known.push(mine.cookie.clone());
    let mut tries = vec![code.clone(), format!("iams-email-code:{code}")];
    for part in &known {
        tries.extend(["", "iams-email-code:"].iter().flat_map(|before| {
            [
                format!("{before}{part}:{code}"),
                format!("{before}{code}:{part}"),
                format!("{part}{code}"),
            ]
        }));
    }
    for guess in &tries {
        let fingerprint = hash::fingerprint(guess);
        assert!(!known.contains(guess) && !known.contains(&fingerprint));
    }
    // Nor does the proof that it waits for one.
    assert!(!ticket.contains(&code) && ticket.starts_with("v1."));
}

/// Somebody can write to the store as well.
#[tokio::test]
async fn the_code_from_the_mail_cannot_be_skipped() {
    let (h, _, mine) = asked_for_a_code().await;
    let row = h.stored(&mine.id).await.unwrap();
    let LoginStage::EmailCode {
        user_id,
        password_at,
        ticket,
        ..
    } = row.stage.clone()
    else {
        panic!("{:?}", row.stage)
    };
    let mut moved = row.clone();
    moved.stage = LoginStage::PasskeySetup {
        user_id,
        auth_time: password_at,
        required: false,
        ticket: ticket.clone(),
    };
    h.raw.update_pending(moved).await.unwrap();
    let form = ContinueForm {
        pending: mine.id.clone(),
    };
    let done = h.p.continue_after_setup(form, Some(&mine.cookie), None);
    let done = done.await;
    assert!(
        !matches!(done, Ok(LoginOutcome::Redirect(_, _))),
        "{done:?}"
    );
    assert_eq!(count(&h, "auth.login"), 0);
}

fn in_browser(device: &str) -> Visitor {
    Visitor {
        device: Some(device.into()),
        ..Visitor::default()
    }
}

/// Browsers that an account knows need no code. Somebody with the password and
/// the store adds theirs to them.
#[tokio::test]
async fn only_browsers_that_have_signed_in_are_known() {
    let (h, mail, mine) = asked_for_a_code().await;
    let sign_in = async |device: &str| {
        let page = page(&h).await;
        let form = PasswordForm {
            pending: page.id.clone(),
            username: "alice".into(),
            password: PASSWORD.into(),
            sealed: String::new(),
        };
        let done =
            h.p.submit_password(form, Some(&page.cookie), in_browser(device));
        done.await.unwrap()
    };
    // Alice signs in with hers.
    let form = EmailCodeForm {
        pending: mine.id.clone(),
        code: mail.0.lock().pop().unwrap().as_str().into(),
    };
    let done =
        h.p.submit_email_code(form, Some(&mine.cookie), in_browser("laptop"));
    code_from(done.await.unwrap());
    code_from(sign_in("laptop").await);

    let id = h.user.id;
    let fingerprint = hash::fingerprint(&format!("iams-device:{id}:thief"));
    let mut row = h.raw.user(id).await.unwrap().unwrap();
    let hers = row.known_devices[0].clone();
    for copied in [
        serde_json::json!({ "fingerprint": fingerprint, "last_seen": START }),
        serde_json::to_value(KnownDevice {
            fingerprint: fingerprint.clone(),
            ..hers.clone()
        })
        .unwrap(),
    ] {
        row = h.raw.user(id).await.unwrap().unwrap();
        row.known_devices = vec![hers.clone(), serde_json::from_value(copied).unwrap()];
        h.raw.update_user(row).await.unwrap();
        let done = sign_in("thief").await;
        assert!(
            matches!(done, LoginOutcome::EmailCodeForm { .. }),
            "{done:?}"
        );
    }
    code_from(sign_in("laptop").await);

    // Nor do made-up ones take the place of hers when there is a new one.
    row = h.raw.user(id).await.unwrap().unwrap();
    let made_up = (0..50).map(|n| KnownDevice {
        fingerprint: format!("made up {n}"),
        last_seen: START + 1_000_000,
        ..hers.clone()
    });
    row.known_devices = std::iter::once(hers.clone()).chain(made_up).collect();
    h.raw.update_user(row).await.unwrap();
    let page = page(&h).await;
    let done = h.p.submit_password(
        PasswordForm {
            pending: page.id.clone(),
            username: "alice".into(),
            password: PASSWORD.into(),
            sealed: String::new(),
        },
        Some(&page.cookie),
        in_browser("phone"),
    );
    done.await.unwrap();
    let form = EmailCodeForm {
        pending: page.id.clone(),
        code: mail.0.lock().pop().unwrap().as_str().into(),
    };
    let done =
        h.p.submit_email_code(form, Some(&page.cookie), in_browser("phone"));
    code_from(done.await.unwrap());
    let known = h.raw.user(id).await.unwrap().unwrap().known_devices;
    assert!(known.len() == 2 && known[0] == hers, "{known:?}");
}

/// Somebody with the password has got at the code as well, once. The owner has
/// them thrown out, and they put back what the store had before that.
#[tokio::test]
async fn a_browser_that_was_forgotten_cannot_be_put_back() {
    let (mut h, mail, _) = asked_for_a_code().await;
    let id = h.user.id;
    let sign_in = async |h: &H, device: &str, code: bool| {
        let page = page(h).await;
        let form = PasswordForm {
            pending: page.id.clone(),
            username: "alice".into(),
            password: PASSWORD.into(),
            sealed: String::new(),
        };
        let done =
            h.p.submit_password(form, Some(&page.cookie), in_browser(device));
        let done = done.await.unwrap();
        if !code {
            return done;
        }
        assert!(matches!(done, LoginOutcome::EmailCodeForm { .. }));
        let form = EmailCodeForm {
            pending: page.id.clone(),
            code: mail.0.lock().pop().unwrap().as_str().into(),
        };
        let done =
            h.p.submit_email_code(form, Some(&page.cookie), in_browser(device));
        done.await.unwrap()
    };
    let has_to_show_a_code =
        |done: LoginOutcome| matches!(done, LoginOutcome::EmailCodeForm { .. });
    for device in ["laptop", "thief"] {
        code_from(sign_in(&h, device, true).await);
        code_from(sign_in(&h, device, false).await);
    }
    let row = async |h: &H| h.raw.user(id).await.unwrap().unwrap();
    let before = row(&h).await;
    h.clock.advance(60);
    let link = h.p.authority.alert_link(id, "new_sign_in".into()).unwrap();
    let out = h.p.sign_out_from_alert(&link, in_browser("laptop")).await;
    out.unwrap().unwrap();
    h.clock.advance(60);

    let theirs = before.known_devices[1].clone();
    for restart in [false, true] {
        if restart {
            h.p.authority = Arc::new(h.restarted());
        }
        // Their browser.
        let mut now = row(&h).await;
        assert_eq!(now.known_devices.len(), 1, "only the owner's");
        now.known_devices.push(theirs.clone());
        h.raw.update_user(now.clone()).await.unwrap();
        assert!(has_to_show_a_code(sign_in(&h, "thief", false).await));
        code_from(sign_in(&h, "laptop", false).await);
        // Or the whole account.
        let now = row(&h).await;
        let mut old = before.clone();
        old.version = now.version;
        h.raw.update_user(old).await.unwrap();
        let done = sign_in(&h, "thief", false).await;
        assert!(!matches!(done, LoginOutcome::Redirect(_, _)), "{done:?}");
        let mut now = now;
        now.version = row(&h).await.version;
        now.known_devices.truncate(1);
        h.raw.update_user(now).await.unwrap();
        // They have the password, but not the mail.
        code_from(sign_in(&h, "laptop", false).await);
    }
}

async fn swapped() -> (H, Arc<Swapped>) {
    let raw = Arc::new(Swapped {
        inner: default_store().await,
        rows: Mutex::default(),
        names: Mutex::default(),
        more: Mutex::default(),
        meanwhile: Mutex::default(),
        counted: AtomicUsize::default(),
    });
    let h = harness_with_arc(PasswordHasher::insecure_fast_for_tests(), raw.clone()).await;
    (h, raw)
}

/// The right code is right, whatever strangers try at that very moment. But if it
/// was used in the meantime, it isn't.
#[tokio::test]
async fn guessing_at_the_same_moment_turns_nobody_away() {
    let (h, raw) = swapped().await;
    let seed = totp::generate_secret().to_vec();
    let mut alice = h.user.clone();
    alice.mfa.totp = Some(TotpEnrollment {
        sealed_secret: h.sealed_seed(alice.id, &seed),
        last_used_step: None,
        enrolled_at: START,
        counts_from: 0,
    });
    h.put_user(alice).await;
    let sign_in = async |meanwhile: &[Meanwhile]| {
        h.clock.advance(30);
        let page = page(&h).await;
        password(&h, &page.id, &page.cookie, PASSWORD).await;
        let code = totp::code_at(&seed, h.p.clock.now(), &totp::TotpConfig::default());
        let form = SecondFactorForm {
            pending: page.id.clone(),
            code: code.as_str().into(),
        };
        *raw.meanwhile.lock() = meanwhile.to_vec();
        let done = h.p.submit_second_factor(form, Some(&page.cookie), None);
        let done = done.await.unwrap();
        assert!(raw.meanwhile.lock().is_empty());
        done
    };
    code_from(sign_in(&[]).await);
    code_from(sign_in(&[Meanwhile::Guess]).await);
    code_from(sign_in(&[const { Meanwhile::Guess }; 3]).await);
    let alice = h.raw.user(h.user.id).await.unwrap().unwrap();
    assert_eq!(alice.attempts.pending_attempts, 0);
    // The last one comes first.
    for before in [&[][..], &[Meanwhile::Guess]] {
        let step = (h.p.clock.now() + 30) / 30;
        let done = sign_in(&[&[Meanwhile::Code(step)], before].concat()).await;
        assert!(matches!(done, LoginOutcome::Failed(_)), "{done:?}");
    }
    let refused = h.audit.records().into_iter();
    let refused = refused.filter(|r| {
        r.details
            .get("reason")
            .is_some_and(|w| w == "concurrent_use")
    });
    assert_eq!(refused.count(), 2);
}

async fn boss(h: &H) -> User {
    let mut boss = User::new(h.user.tenant_id, "boss".into(), START);
    boss.email = Some("boss@acme.example".into());
    boss.password_hash = Some(h.p.hasher.hash(&random::token()).unwrap());
    let boss = h.signed(boss);
    h.p.store.create_user(boss.clone()).await.unwrap();
    boss
}

/// The record of her boss is genuine, and not Alice's.
#[tokio::test]
async fn an_account_is_only_itself() {
    let (h, raw) = swapped().await;
    let boss = boss(&h).await;
    let tokens = sign_in_web(&h, "openid profile email offline_access").await;
    let header = format!("Bearer {}", &*tokens.access_token);
    let ask = async |token: &str| {
        let request = IntrospectRequest {
            token: Some(token.into()),
            ..IntrospectRequest::default()
        };
        let said = h.p.introspect(request, web_creds(&h), None).await.unwrap();
        said["active"].as_bool().unwrap()
    };
    let refresh = tokens.refresh_token.as_deref().unwrap();
    assert!(ask(&tokens.access_token).await && ask(refresh).await);
    raw.rows.lock().insert(h.user.id, boss.id);
    let said = h.p.userinfo(Some(header.as_str())).await.unwrap();
    assert!(said.is_err(), "{said:?}");
    assert!(!ask(&tokens.access_token).await && !ask(refresh).await);
    assert!(h.p.store.user(h.user.id).await.unwrap().is_none());
    let refused = h.audit.records();
    let refused = refused.iter().find(|r| r.action == "system.record_refused");
    let refused = refused.unwrap();
    assert_eq!(refused.details["reason"], "in the place of another one");
    assert_eq!(count(&h, "system.record_refused"), 1);
}

/// Whoever looks at a token compares the account with it as well.
#[tokio::test]
async fn a_token_is_for_the_account_that_it_names() {
    let (mut h, raw) = swapped().await;
    let boss = boss(&h).await;
    let tokens = sign_in_web(&h, "openid offline_access").await;
    let header = format!("Bearer {}", &*tokens.access_token);
    // Nothing else checks what comes from this one.
    h.p.store = raw.clone();
    assert!(h.p.userinfo(Some(header.as_str())).await.unwrap().is_ok());
    raw.rows.lock().insert(h.user.id, boss.id);
    let said = h.p.userinfo(Some(header.as_str())).await.unwrap();
    assert!(said.is_err(), "{said:?}");
    for token in [
        &*tokens.access_token,
        tokens.refresh_token.as_deref().unwrap(),
    ] {
        let request = IntrospectRequest {
            token: Some(token.into()),
            ..IntrospectRequest::default()
        };
        let said = h.p.introspect(request, web_creds(&h), None).await.unwrap();
        assert_eq!(said["active"], false);
    }
}

/// Neither is a role or an application, or whoever has the name of somebody
/// else.
#[tokio::test]
async fn a_name_stands_for_one_record() {
    let (h, raw) = swapped().await;
    let tenant = h.user.tenant_id;
    boss(&h).await;
    for name in ["admin", "employee"] {
        let role = Role {
            id: RoleId::generate(),
            tenant_id: tenant,
            name: name.into(),
            description: None,
            permissions: Default::default(),
            created_at: START,
            card: Default::default(),
        };
        let role = ask(&h.setup).sign_role(role, Proof::Setup).unwrap();
        h.p.store.create_role(role).await.unwrap();
    }
    let store = &h.p.store;
    let found = async || {
        (
            store.user_by_username(tenant, "boss").await.unwrap(),
            store.role_by_name(tenant, "employee").await.unwrap(),
            store.client("web").await.unwrap(),
        )
    };
    assert!(matches!(found().await, (Some(_), Some(_), Some(_))));
    for (row, content) in [("boss", "alice"), ("employee", "admin"), ("web", "spa")] {
        raw.names.lock().insert(row.into(), content.into());
    }
    assert!(matches!(found().await, (None, None, None)));
    assert_eq!(count(&h, "system.record_refused"), 3);
}

/// An administrator sees each account once, and as it is now.
#[tokio::test]
async fn copies_are_not_in_lists() {
    let (h, raw) = swapped().await;
    let before = h.user.clone();
    let mut disabled = before.clone();
    disabled.status = UserStatus::Disabled;
    h.clock.advance(1);
    h.put_user(disabled).await;
    let elsewhere = h.signed(User::new(TenantId::generate(), "eve".into(), START));
    *raw.more.lock() = vec![elsewhere, before.clone(), before];
    let list = h.p.store.list_users(h.user.tenant_id).await.unwrap();
    let list: Vec<_> = list.iter().map(|u| (&*u.username, u.status)).collect();
    assert_eq!(list, [("alice", UserStatus::Disabled)]);
    assert_eq!(count(&h, "system.record_refused"), 2, "once each");
}

/// The search goes by ID, a number of accounts at a time.
#[tokio::test]
async fn planted_accounts_do_not_stop_the_search_for_unused_ones() {
    const DAY: u64 = 24 * 60 * 60;
    let (h, raw) = swapped().await;
    for n in 0..130 {
        let mut planted = User::new(h.user.tenant_id, format!("a{n}"), START);
        let id = format!("\"00000000-0000-4000-8000-{n:012}\"");
        planted.id = serde_json::from_str(&id).unwrap();
        // Some are copies of a genuine one.
        if n % 2 == 0 {
            raw.rows.lock().insert(planted.id, h.user.id);
        }
        h.raw.create_user(planted).await.unwrap();
    }
    // IAMS is running all the time.
    for _ in 0..46 {
        h.clock.advance(DAY);
        h.p.authority.notices().unwrap();
    }
    let done = h.p.switch_off_unused().await.unwrap();
    let off: Vec<_> = done.switched_off.iter().map(|u| &u.username).collect();
    assert_eq!(off, ["alice"]);
}

/// They sign out at another instance, too, with another browser. Whoever reads "You
/// are signed out" has to be, in both.
#[tokio::test]
async fn signing_out_at_two_instances_at_the_same_moment_ends_both_sessions() {
    let (mut h, raw) = swapped().await;
    h.p.config.session_max = 8 * 3600;
    h.apply_settings();
    let session = async || {
        let page = page(&h).await;
        let done = password(&h, &page.id, &page.cookie, PASSWORD).await;
        let LoginOutcome::Redirect(_, Some(session)) = done else {
            panic!("no session: {done:?}");
        };
        Visitor {
            session: Some(session.cookie),
            ..Visitor::default()
        }
    };
    let (here, there) = (session().await, session().await);
    let before = h.p.store.user(h.user.id).await.unwrap().unwrap();
    let (other, _) = h.elsewhere();
    let ends = |visitor: &Visitor| {
        let session = visitor.session.clone().unwrap();
        ask(&other).session_of(session).unwrap().unwrap()
    };
    let mut after = before.clone();
    after.end_session(&ends(&there).id, ends(&there).ends, h.p.now());
    let proof = Proof::Session {
        session: there.session.clone().unwrap(),
    };
    let signed = ask(&other).change_user(Some(before.into()), after.into(), proof);
    *raw.meanwhile.lock() = vec![Meanwhile::Save(signed.unwrap())];
    let done = h.p.logout(&LogoutParams::default(), &here, true).await;
    assert!(matches!(done, Ok(LogoutOutcome::Done(None))));
    assert!(raw.meanwhile.lock().is_empty());
    let now = h.p.store.user(h.user.id).await.unwrap().unwrap();
    assert!(now.has_ended(&ends(&here).id) && now.has_ended(&ends(&there).id));
}

/// A database that is far away takes longer for this than the shortest answer does.
#[tokio::test]
async fn a_name_that_nobody_has_takes_as_much_writing_as_any_other() {
    let (mut h, raw) = swapped().await;
    h.p.config.lockout.max_failures = 2;
    h.apply_settings();
    let writes = async |username: &str, password: &str, sealed: &str| {
        let page = page(&h).await;
        let before = raw.counted.load(Ordering::SeqCst);
        let form = PasswordForm {
            pending: page.id,
            username: username.into(),
            password: password.into(),
            sealed: sealed.into(),
        };
        let done = h.p.submit_password(form, Some(&page.cookie), None);
        let done = done.await.unwrap();
        assert!(
            matches!(done, LoginOutcome::PasswordForm { .. }),
            "{done:?}"
        );
        raw.counted.load(Ordering::SeqCst) - before
    };
    // One that the key keeper can't read, as from an old page.
    let unreadable = "bm9ib2R5";
    for name in ["alice", "nobody-here"] {
        assert_eq!(writes(name, "", unreadable).await, 2, "{name}");
    }
    assert_eq!(writes("nobody-here", "wrong password", "").await, 2);
    for _ in 0..2 {
        assert_eq!(writes("alice", "wrong password", "").await, 2);
    }
    // Strangers have locked it now, and nobody finds out.
    let user = h.p.store.user(h.user.id).await.unwrap().unwrap();
    assert!(user.is_locked(Browser::New, START));
    for password in ["wrong password", PASSWORD] {
        assert_eq!(writes("alice", password, "").await, 2);
    }
}

/// A store in which somebody has copied the contents of rows into others.
#[derive(Debug)]
struct Swapped {
    inner: Arc<dyn Store>,
    /// Row, and whose contents it has.
    rows: Mutex<HashMap<UserId, UserId>>,
    /// The same by name, for accounts, roles and applications.
    names: Mutex<HashMap<String, String>>,
    /// What else is in the table of accounts.
    more: Mutex<Vec<User>>,
    /// What somebody else does just before an account is saved.
    meanwhile: Mutex<Vec<Meanwhile>>,
    /// How often a count of attempts was written.
    counted: AtomicUsize,
}

#[derive(Debug, Clone)]
enum Meanwhile {
    /// Try a password in a new browser.
    Guess,
    /// Use the same code.
    Code(u64),
    /// Change the account at another instance.
    Save(Box<User>),
}

impl Swapped {
    fn name(&self, asked: &str) -> String {
        let names = self.names.lock();
        names.get(asked).map_or(asked, |n| n).to_string()
    }

    fn count(&self) {
        self.counted.fetch_add(1, Ordering::SeqCst);
    }
}

#[async_trait]
impl Store for Swapped {
    async fn create_tenant(&self, tenant: Tenant) -> Result<(), StoreError> {
        self.inner.create_tenant(tenant).await
    }
    async fn tenant(&self, id: TenantId) -> Result<Option<Tenant>, StoreError> {
        self.inner.tenant(id).await
    }
    async fn tenant_by_slug(&self, slug: &str) -> Result<Option<Tenant>, StoreError> {
        self.inner.tenant_by_slug(slug).await
    }
    async fn list_tenants(&self) -> Result<Vec<Tenant>, StoreError> {
        self.inner.list_tenants().await
    }

    async fn create_user(&self, user: User) -> Result<(), StoreError> {
        self.inner.create_user(user).await
    }
    async fn user(&self, id: UserId) -> Result<Option<User>, StoreError> {
        let id = self.rows.lock().get(&id).copied().unwrap_or(id);
        self.inner.user(id).await
    }
    async fn user_by_username(
        &self,
        tenant: TenantId,
        username: &str,
    ) -> Result<Option<User>, StoreError> {
        let username = self.name(username);
        self.inner.user_by_username(tenant, &username).await
    }
    async fn update_user(&self, user: User) -> Result<(), StoreError> {
        let meanwhile = self.meanwhile.lock().pop();
        match meanwhile {
            Some(Meanwhile::Guess) => {
                let (new, policy) = (Browser::New, LockoutPolicy::default());
                let wrong = Wrong::Password;
                let guess = self
                    .inner
                    .fail_login_attempt(user.id, new, wrong, START, &policy);
                guess.await?;
            }
            Some(Meanwhile::Code(step)) => {
                let mut row = self.inner.user(user.id).await?.unwrap();
                row.mfa.totp.as_mut().unwrap().last_used_step = Some(step);
                self.inner.update_user(row).await?;
            }
            Some(Meanwhile::Save(user)) => self.inner.update_user(*user).await?,
            None => {}
        }
        self.inner.update_user(user).await
    }
    async fn reserve_login_attempt(
        &self,
        user: UserId,
        from: Browser,
        now: u64,
        policy: &LockoutPolicy,
    ) -> Result<LoginGate, StoreError> {
        let inner = &self.inner;
        let gate = inner.reserve_login_attempt(user, from, now, policy).await?;
        if gate == LoginGate::Reserved {
            self.count();
        }
        Ok(gate)
    }
    async fn fail_login_attempt(
        &self,
        user: UserId,
        from: Browser,
        wrong: Wrong,
        now: u64,
        policy: &LockoutPolicy,
    ) -> Result<Option<User>, StoreError> {
        self.count();
        let inner = &self.inner;
        let changed = inner.fail_login_attempt(user, from, wrong, now, policy);
        changed.await
    }
    async fn release_login_attempt(&self, user: UserId, from: Browser) -> Result<(), StoreError> {
        self.count();
        self.inner.release_login_attempt(user, from).await
    }
    async fn count_for_nobody(&self, now: u64) -> Result<(), StoreError> {
        self.count();
        self.inner.count_for_nobody(now).await
    }
    async fn hold_back(&self, user: UserId, now: u64) -> Result<bool, StoreError> {
        self.inner.hold_back(user, now).await
    }
    async fn record_login_success(
        &self,
        user: UserId,
        from: Browser,
        now: u64,
    ) -> Result<(), StoreError> {
        self.inner.record_login_success(user, from, now).await
    }
    async fn list_users(&self, tenant: TenantId) -> Result<Vec<User>, StoreError> {
        let mut all = self.more.lock().clone();
        all.extend(self.inner.list_users(tenant).await?);
        Ok(all)
    }
    async fn find_users(
        &self,
        tenant: TenantId,
        text: &str,
        after: Option<&str>,
        most: usize,
    ) -> Result<FoundUsers, StoreError> {
        let mut found = self.inner.find_users(tenant, text, after, most).await?;
        found.users.extend(self.more.lock().clone());
        Ok(found)
    }
    async fn idle_users(
        &self,
        then: u64,
        after: Option<UserId>,
        most: usize,
    ) -> Result<IdleUsers, StoreError> {
        let mut found = self.inner.idle_users(then, after, most).await?;
        for (id, user) in &mut found.users {
            if let Some(copied) = self.user(*id).await? {
                *user = copied;
            }
        }
        Ok(found)
    }

    async fn create_role(&self, role: Role) -> Result<(), StoreError> {
        self.inner.create_role(role).await
    }
    async fn role_by_name(&self, tenant: TenantId, name: &str) -> Result<Option<Role>, StoreError> {
        self.inner.role_by_name(tenant, &self.name(name)).await
    }
    async fn update_role(&self, role: Role) -> Result<(), StoreError> {
        self.inner.update_role(role).await
    }
    async fn list_roles(&self, tenant: TenantId) -> Result<Vec<Role>, StoreError> {
        self.inner.list_roles(tenant).await
    }

    async fn create_client(&self, client: OAuthClient) -> Result<(), StoreError> {
        self.inner.create_client(client).await
    }
    async fn client(&self, client_id: &str) -> Result<Option<OAuthClient>, StoreError> {
        self.inner.client(&self.name(client_id)).await
    }
    async fn update_client(&self, client: OAuthClient) -> Result<(), StoreError> {
        self.inner.update_client(client).await
    }
    async fn list_clients(&self, tenant: TenantId) -> Result<Vec<OAuthClient>, StoreError> {
        self.inner.list_clients(tenant).await
    }

    async fn create_pending(&self, pending: PendingAuthorization) -> Result<(), StoreError> {
        self.inner.create_pending(pending).await
    }
    async fn pending(&self, id: &str) -> Result<Option<PendingAuthorization>, StoreError> {
        self.inner.pending(id).await
    }
    async fn update_pending(&self, pending: PendingAuthorization) -> Result<(), StoreError> {
        self.inner.update_pending(pending).await
    }
    async fn take_pending(&self, id: &str) -> Result<Option<PendingAuthorization>, StoreError> {
        self.inner.take_pending(id).await
    }

    async fn create_change_request(&self, request: ChangeRequest) -> Result<(), StoreError> {
        self.inner.create_change_request(request).await
    }
    async fn change_request(&self, id: &str) -> Result<Option<ChangeRequest>, StoreError> {
        self.inner.change_request(id).await
    }
    async fn list_change_requests(
        &self,
        tenant: TenantId,
    ) -> Result<Vec<ChangeRequest>, StoreError> {
        self.inner.list_change_requests(tenant).await
    }
    async fn delete_change_request(&self, id: &str) -> Result<bool, StoreError> {
        self.inner.delete_change_request(id).await
    }

    async fn put_code(&self, code: AuthCode) -> Result<(), StoreError> {
        self.inner.put_code(code).await
    }
    async fn redeem_code(&self, code_hash: &str) -> Result<Redemption<AuthCode>, StoreError> {
        self.inner.redeem_code(code_hash).await
    }

    async fn put_refresh(&self, token: RefreshToken) -> Result<(), StoreError> {
        self.inner.put_refresh(token).await
    }
    async fn refresh(&self, token_hash: &str) -> Result<Option<RefreshToken>, StoreError> {
        self.inner.refresh(token_hash).await
    }
    async fn consume_refresh(
        &self,
        token_hash: &str,
    ) -> Result<Redemption<RefreshToken>, StoreError> {
        self.inner.consume_refresh(token_hash).await
    }
    async fn family_marked(&self, mark: &str) -> Result<Option<RefreshToken>, StoreError> {
        self.inner.family_marked(mark).await
    }
    async fn revoke_family(&self, family_id: &str, now: u64) -> Result<usize, StoreError> {
        self.inner.revoke_family(family_id, now).await
    }
    async fn revoke_user_tokens(&self, user: UserId) -> Result<usize, StoreError> {
        self.inner.revoke_user_tokens(user).await
    }

    async fn first_time(
        &self,
        what: &str,
        purpose: &str,
        until: u64,
        now: u64,
    ) -> Result<bool, StoreError> {
        self.inner.first_time(what, purpose, until, now).await
    }
    async fn spend(
        &self,
        budget: &str,
        most: u32,
        secs: u64,
        now: u64,
    ) -> Result<Option<u64>, StoreError> {
        self.inner.spend(budget, most, secs, now).await
    }
    async fn tell_instances(&self, body: &str, now: u64) -> Result<(), StoreError> {
        self.inner.tell_instances(body, now).await
    }
    async fn keep_audit_end(&self, log: &str, body: &str, now: u64) -> Result<(), StoreError> {
        self.inner.keep_audit_end(log, body, now).await
    }
    async fn audit_ends(&self) -> Result<Vec<String>, StoreError> {
        self.inner.audit_ends().await
    }
    async fn list_records(
        &self,
        kind: RecordKind,
        after: Option<&str>,
        most: usize,
    ) -> Result<Vec<Listed>, StoreError> {
        self.inner.list_records(kind, after, most).await
    }
    async fn tell_keepers(&self, body: &str, now: u64) -> Result<(), StoreError> {
        self.inner.tell_keepers(body, now).await
    }
    async fn told_keepers(
        &self,
        after: i64,
        most: u32,
    ) -> Result<Vec<InstanceMessage>, StoreError> {
        self.inner.told_keepers(after, most).await
    }
    async fn give_order(&self, body: &str, now: u64) -> Result<(), StoreError> {
        self.inner.give_order(body, now).await
    }
    async fn orders(&self, most: u32) -> Result<Vec<String>, StoreError> {
        self.inner.orders(most).await
    }
    async fn show_keeper(&self, name: &str, body: &str, now: u64) -> Result<(), StoreError> {
        self.inner.show_keeper(name, body, now).await
    }
    async fn keepers(&self) -> Result<Vec<String>, StoreError> {
        self.inner.keepers().await
    }
    async fn told_instances(
        &self,
        after: i64,
        since: u64,
        most: u32,
    ) -> Result<Vec<InstanceMessage>, StoreError> {
        self.inner.told_instances(after, since, most).await
    }

    async fn purge_expired(&self, now: u64) -> Result<usize, StoreError> {
        self.inner.purge_expired(now).await
    }
    async fn ping(&self) -> Result<(), StoreError> {
        self.inner.ping().await
    }
}

#[derive(Debug, Default)]
struct Told(Mutex<Vec<(User, Ended)>>);

impl SignOuts for Told {
    fn signed_out(&self, user: &User, what: Ended) {
        self.0.lock().push((user.clone(), what));
    }
}

/// Somebody who can write to the database would rather have applications go on.
#[tokio::test]
async fn a_planted_record_does_not_keep_a_sign_out_from_applications() {
    let h = harness().await;
    let told = Arc::new(Told::default());
    let key = h.authority.records_key().clone();
    let store = GuardedStore::new(h.raw.clone(), key, h.p.audit.clone(), h.clock.clone());
    let store = store.telling(Some(told.clone()));
    let save = async |change: fn(&mut User, u64)| {
        let mut user = h.raw.user(h.user.id).await.unwrap().unwrap();
        change(&mut user, h.clock.now());
        let version = user.version;
        let mut user = h.signed(user);
        user.version = version;
        store.update_user(user).await.unwrap();
        std::mem::take(&mut *told.0.lock()).len()
    };
    assert_eq!(save(|u, _| u.display_name = Some("Alice".into())).await, 0);
    assert_eq!(save(|u, now| u.tokens_valid_after = now).await, 1);
    assert_eq!(save(|u, _| u.display_name = Some("Al".into())).await, 0);

    h.clock.advance(60);
    let mut planted = h.raw.user(h.user.id).await.unwrap().unwrap();
    planted.tokens_valid_after = u64::MAX;
    h.raw.update_user(planted).await.unwrap();
    assert_eq!(save(|u, now| u.tokens_valid_after = now).await, 1);

    // Nor does anybody hear of what wasn't saved.
    let mut old = h.raw.user(h.user.id).await.unwrap().unwrap();
    h.clock.advance(60);
    old.tokens_valid_after = h.clock.now();
    let mut old = h.signed(old);
    old.version = 0;
    store.update_user(old).await.unwrap_err();
    assert!(told.0.lock().is_empty());
}
