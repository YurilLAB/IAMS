//! A change to an account counts once it is signed. Saving it comes after that,
//! and can fail, or come too late. Neither may lock anybody out.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;

use common::*;
use iams_core::model::{
    ClientKind, KnownDevice, LastUse, OAuthClient, TotpEnrollment, User, UserStatus,
};
use iams_core::store::{Listed, RecordKind};
use iams_core::{Clock, Contents, StoreError, UserId};
use iams_crypto::client_key::ClientKey;
use iams_crypto::{Algorithm, SealKey, SigningKey, b64};
use iams_mfa::recovery;
use iams_oidc::ProviderError;
use iams_oidc::authority::records::{Record, is_genuine};
use iams_oidc::authority::{
    Authority, LocalAuthority, Noted, Passwords, Proof, Refusal, Shown, StoreList, Typed, Which,
};
use iams_oidc::login::LoginOutcome;

const NEW: &str = "something new entirely";

async fn alice(h: &H) -> User {
    h.p.store.user(h.user.id).await.unwrap().unwrap()
}

async fn signs_in(h: &H, with: &str) -> bool {
    let (_, challenge) = pkce();
    let (pending, cookie) = start(h, "web", WEB_REDIRECT, "openid", &challenge).await;
    let done = password(h, &pending, &cookie, with).await;
    matches!(done, LoginOutcome::Redirect(_, _))
}

/// "This wasn't me", with the link from an alert.
fn wasnt_me(h: &H) -> Proof {
    let kind = "new_sign_in".to_string();
    Proof::Link {
        token: h.p.authority.alert_link(h.user.id, kind).unwrap(),
        ticket: None,
    }
}

fn signed_out(h: &H, user: &User) -> User {
    let mut out = user.clone();
    out.revoke_access_tokens(h.clock.now());
    out
}

fn is_conflict<T>(result: &Result<T, ProviderError>) -> bool {
    matches!(result, Err(ProviderError::Store(StoreError::Conflict(_))))
}

/// Alice's new password, signed and not saved yet.
fn new_password(h: &H, alice: &User) -> (User, Proof) {
    new_password_at(h, &*h.p.authority, alice)
}

fn new_password_at(h: &H, authority: &dyn Authority, alice: &User) -> (User, Proof) {
    replace_password(h, authority, alice, PASSWORD, NEW)
}

fn replace_password(
    h: &H,
    authority: &dyn Authority,
    alice: &User,
    old: &str,
    new: &str,
) -> (User, Proof) {
    let typed = Typed::Readable(Passwords {
        password: old.into(),
        new_password: Some(new.into()),
    });
    let user = Box::new(alice.clone());
    let flow = "with this token".to_string();
    let answer = authority.check_new_password(user, false, typed, flow.clone(), Shown::Nothing);
    let answer = answer.unwrap();
    let mut after = alice.clone();
    after.change_password(answer.new.unwrap().hash, h.clock.now(), true);
    let ticket = answer.ticket;
    (after, Proof::Ticket { ticket, flow })
}

/// Trying passwords changes the account all the time. Strangers can do that.
#[tokio::test]
async fn nobody_can_keep_a_change_from_being_saved() {
    let h = harness().await;
    let before = alice(&h).await;
    assert!(signs_in(&h, PASSWORD).await);
    assert!(!signs_in(&h, "a guess").await);
    let out = signed_out(&h, &before);
    let saved = h.p.save_user(&before, out, wasnt_me(&h)).await.unwrap();
    let now = alice(&h).await;
    assert!(now.tokens_valid_after > 0);
    assert_eq!(now.card, saved.card);
    // Nor does the change undo what they have done.
    assert_eq!(now.attempts.failed_logins, 1);
    assert_ne!((&now.last_use, &before.last_use), (&None, &None));
    assert!(h.p.authority.unsaved().unwrap().is_empty());
}

/// Two people change the same account. Nothing of the first change gets lost.
#[tokio::test]
async fn the_second_change_waits_for_the_first() {
    let h = harness().await;
    let before = alice(&h).await;
    let (after, proof) = new_password(&h, &before);
    h.p.save_user(&before, after, proof).await.unwrap();
    let out = signed_out(&h, &before);
    let second = h.p.save_user(&before, out, wasnt_me(&h)).await;
    assert!(is_conflict(&second), "{second:?}");
    let now = alice(&h).await;
    let out = signed_out(&h, &now);
    h.p.save_user(&now, out, wasnt_me(&h)).await.unwrap();
    assert!(signs_in(&h, NEW).await);
}

/// Somebody presses the button for a new password twice. Both times, the old one was
/// right, and the first change is signed and not saved yet when the second one comes.
/// That is too late, and no reason for an alarm.
#[tokio::test]
async fn a_button_pressed_twice_is_no_alarm() {
    let h = harness().await;
    let before = alice(&h).await;
    let [first, second, third] = [(); 3].map(|()| new_password(&h, &before));
    let sign = |after: User, proof: Proof| {
        let before = Some(Box::new(before.clone()));
        h.p.authority.change_user(before, Box::new(after), proof)
    };
    let alarms = || {
        let records = h.audit.records();
        let alarms = records.iter().filter(|r| r.action == "system.keeper_alarm");
        alarms.count()
    };
    let signed = sign(first.0, first.1).unwrap();
    assert_eq!(sign(second.0, second.1).unwrap_err(), Refusal::Outdated);
    assert_eq!(alarms(), 0);
    // It is one if this was never something to do with an old password.
    let mut after = third.0;
    after.email = Some("mallory@example.net".into());
    let refused = sign(after, third.1).unwrap_err();
    assert!(matches!(refused, Refusal::Forbidden(_)), "{refused:?}");
    assert_eq!(alarms(), 1);
    // And the first one counts.
    h.p.catch_up().await.unwrap();
    assert_eq!(alice(&h).await.password_hash, signed.password_hash);
    assert!(signs_in(&h, NEW).await);
}

/// The database was out of reach at the wrong moment.
#[tokio::test]
async fn what_could_not_be_saved_counts_and_is_saved_later() {
    let h = harness().await;
    let before = alice(&h).await;
    let (after, proof) = new_password(&h, &before);
    let sign = |before: &User, after: User, proof: Proof| {
        let before = Some(Box::new(before.clone()));
        h.p.authority.change_user(before, Box::new(after), proof)
    };
    sign(&before, after.clone(), proof.clone()).unwrap();
    assert_eq!(alice(&h).await.password_hash, before.password_hash);
    assert!(!signs_in(&h, PASSWORD).await);
    assert!(signs_in(&h, NEW).await);
    // The same again, and something else, are changes to the newest version.
    let again = sign(&before, after, proof).unwrap();
    assert_ne!(again.password_hash, before.password_hash);
    let out = signed_out(&h, &alice(&h).await);
    let out = sign(&before, out, wasnt_me(&h)).unwrap();
    assert_eq!(out.password_hash, again.password_hash);

    h.p.catch_up().await.unwrap();
    let now = alice(&h).await;
    assert_eq!(now.password_hash, again.password_hash);
    assert!(now.tokens_valid_after > 0);
    assert!(signs_in(&h, NEW).await);
    let version = alice(&h).await.version;
    h.p.catch_up().await.unwrap();
    assert_eq!(alice(&h).await.version, version, "nothing left to do");
}

/// Nobody has saved any of them, and the server shows what it likes.
#[tokio::test]
async fn the_last_of_several_passwords_counts() {
    let h = harness().await;
    let before = alice(&h).await;
    let sign = |before: &User, (after, proof): (User, Proof)| {
        let before = Some(Box::new(before.clone()));
        let signed = h.p.authority.change_user(before, Box::new(after), proof);
        *signed.unwrap()
    };
    let replace = |old: &str, new: &str| {
        let change = replace_password(&h, &*h.p.authority, &before, old, new);
        sign(&before, change)
    };
    let first = replace(PASSWORD, NEW);
    let second = replace(NEW, "the second one of them");
    let last = replace("the second one of them", "the third and last one");
    assert_ne!(second.password_hash, last.password_hash);
    for older in [&before, &first, &second, &last] {
        let now = sign(older, (older.clone(), Proof::Nothing));
        assert_eq!(now.password_hash, last.password_hash);
    }
}

/// Somebody signs in at the last moment, while their account is being switched
/// off because nobody uses it.
#[tokio::test]
async fn an_account_that_is_used_stays_on() {
    const DAY: u64 = 24 * 60 * 60;
    let mut h = harness().await;
    let pass = |days| {
        for _ in 0..days {
            h.clock.advance(DAY);
            h.p.authority.notices().unwrap();
        }
    };
    pass(44);
    let before = alice(&h).await;
    assert!(signs_in(&h, PASSWORD).await);
    pass(2);
    let mut off = signed_out(&h, &before);
    off.status = UserStatus::Unused;
    let done = h.p.save_user(&before, off, Proof::Nothing).await;
    assert!(is_conflict(&done), "{done:?}");
    assert!(signs_in(&h, PASSWORD).await);
    h.p.authority = Arc::new(h.restarted());
    h.p.catch_up().await.unwrap();
    assert!(signs_in(&h, PASSWORD).await);
}

/// The database comes back as it was yesterday. Passwords from then are the
/// only ones that anybody has the hashes of.
#[tokio::test]
async fn a_restored_backup_locks_nobody_out() {
    let mut h = harness().await;
    let tokens = sign_in_web(&h, "openid offline_access").await;
    let backup = alice(&h).await;
    h.clock.advance(3600);
    let (after, proof) = new_password(&h, &backup);
    let new = h.p.save_user(&backup, after, proof).await.unwrap();
    let out = signed_out(&h, &new);
    h.p.save_user(&new, out, wasnt_me(&h)).await.unwrap();
    h.clock.advance(3600);

    h.p.authority = Arc::new(h.restarted());
    let version = alice(&h).await.version;
    let restored = User { version, ..backup };
    h.raw.update_user(restored).await.unwrap();
    assert!(signs_in(&h, PASSWORD).await);
    // Whoever was signed out before that isn't back.
    h.p.catch_up().await.unwrap();
    let header = format!("Bearer {}", &*tokens.access_token);
    assert!(h.p.userinfo(Some(header.as_str())).await.unwrap().is_err());
    assert!(signs_in(&h, PASSWORD).await);
    // And everything can be changed.
    let now = alice(&h).await;
    let (after, proof) = new_password(&h, &now);
    h.p.save_user(&now, after, proof).await.unwrap();
    assert!(signs_in(&h, NEW).await && !signs_in(&h, PASSWORD).await);
}

/// IAMS goes on from a backup, and has a later audit log.
#[tokio::test]
async fn an_account_from_a_backup_is_without_what_was_taken_since() {
    let h = harness().await;
    let codes = recovery::generate(3);
    let mut user = alice(&h).await;
    user.mfa.recovery_hashes = codes.hashes.clone();
    h.put_user(user).await;
    let backup = alice(&h).await;
    let use_code = |authority: &LocalAuthority, code: &str| {
        let user = || Box::new(backup.clone());
        let (which, flow) = (Which::Current, "flow".to_string());
        let ticket = ask(authority).check_password(
            Some(user()),
            which,
            PASSWORD.into(),
            flow.clone(),
            None,
            Shown::Nothing,
        );
        let ticket = ticket.unwrap().ticket;
        ask(authority).use_recovery_code(user(), code.into(), ticket, flow, Shown::Nothing)
    };
    h.clock.advance(3600);
    use_code(&h.authority, &codes.plaintext[0]).unwrap();
    let (other, their_log) = h.elsewhere();
    use_code(&other, &codes.plaintext[1]).unwrap();
    let mut cut = backup.clone();
    cut.forget_places_but(None);
    ask(&other)
        .change_user(Some(backup.clone().into()), cut.into(), wasnt_me(&h))
        .unwrap();
    h.clock.advance(3600);

    let restored = |authority: &LocalAuthority, switch_off| {
        let user = authority.restored(backup.clone(), switch_off).unwrap();
        assert!(is_genuine(authority.records_key(), &user));
        assert!(user.card.serial > backup.card.serial);
        assert_eq!(user.password_hash, backup.password_hash);
        // Every sign-in is over, whoever has a copy of what belongs to it.
        assert!(user.tokens_valid_after >= h.clock.now());
        user
    };
    let authority = h.starting();
    let user = restored(&authority, false);
    assert_eq!(user.mfa.recovery_hashes, codes.hashes[1..]);
    assert_eq!((user.browsers_since, user.status), (0, backup.status));
    // The log of the other instance has more.
    authority.learn_from(&their_log.records()).unwrap();
    let user = restored(&authority, false);
    assert_eq!(user.mfa.recovery_hashes, codes.hashes[2..]);
    assert!(user.browsers_since >= START + 3600);
    let records = h.audit.records();
    let heard = records
        .iter()
        .filter(|r| r.action == "record.signed_elsewhere");
    assert_eq!(heard.count(), 1);
    let last = records.last().unwrap();
    assert_eq!(last.action, "record.signed");
    assert_eq!(
        last.details["changes"],
        "signed out, known browsers forgotten, recovery code used"
    );
    // The next start has that on record.
    let user = restored(&h.starting(), true);
    assert!(user.browsers_since >= START + 3600);
    assert_eq!(user.status, UserStatus::Disabled);

    // The server can't have any of that, or give out what it has made up.
    let mut forged = backup.clone();
    forged.email = Some("mallory@evil.example".into());
    authority.restored(forged, false).unwrap_err();
    for authority in [&h.restarted(), &*h.authority] {
        authority.restored(backup.clone(), false).unwrap_err();
        authority.learn_from(&their_log.records()).unwrap_err();
    }
}

/// Somebody else may know every key. Whatever is genuine goes on with others, and nothing
/// that is not.
#[tokio::test]
async fn only_what_is_genuine_gets_another_key() {
    let h = harness().await;
    let first = alice(&h).await;
    let (after, proof) = new_password(&h, &first);
    h.p.save_user(&first, after, proof).await.unwrap();
    let mut user = alice(&h).await;
    assert!(user.previous_password.is_some());
    user.mfa.pending_totp = Some("sealed".into());
    let user = h.signed(user);
    let client = h.p.store.client("web").await.unwrap().unwrap();
    let to = h.with_other_keys();
    let unknown = || panic!("it is the newest version");

    let old = h.starting();
    let mut changed = user.clone();
    changed.display_name = Some("Mallory".into());
    let mut theirs = client.clone();
    theirs.redirect_uris = ["https://evil.example/cb".to_string()]
        .into_iter()
        .collect();
    let refused = old.hand_over(changed, &to, false);
    assert!(matches!(refused, Err(Refusal::Forbidden(_))), "{refused:?}");
    let refused = old.hand_over_client(theirs, &to, unknown);
    assert!(matches!(refused, Err(Refusal::Forbidden(_))), "{refused:?}");

    let now = old.hand_over(user.clone(), &to, false).unwrap();
    let app = old.hand_over_client(client.clone(), &to, unknown).unwrap();
    for (key, is_theirs) in [(to.records_key(), true), (old.records_key(), false)] {
        assert_eq!(is_genuine(key, &now), is_theirs);
        assert_eq!(is_genuine(key, &app), is_theirs);
    }
    assert_eq!((now.id, &now.username), (user.id, &user.username));
    // The password is the same, but sealed with something else.
    assert!(now.password_hash.is_some() && now.password_hash != user.password_hash);
    assert!(now.previous_password.is_none() && now.mfa.pending_totp.is_none());

    // The server can ask for neither, whoever is in there.
    let running = &h.authority;
    let refused = running.hand_over(user, &to, false);
    assert!(matches!(refused, Err(Refusal::Forbidden(_))), "{refused:?}");
    let refused = running.hand_over_client(client, &to, unknown);
    assert!(matches!(refused, Err(Refusal::Forbidden(_))), "{refused:?}");
}

/// The log of the new keys can't say that a secret isn't good any more.
#[tokio::test]
async fn no_older_secret_becomes_good_with_another_key() {
    let h = harness().await;
    let hash = |secret: &str| h.p.hasher.hash(secret).unwrap();
    let with_secret = |secret: &str| ClientKind::Confidential {
        secret_hash: hash(secret),
    };
    let with_key = |byte| {
        let key = SigningKey::from_secret_bytes(Algorithm::EdDSA, &[byte; 32]).unwrap();
        let keys = ClientKey::all(&[key.verifying_key().jwk().clone()]).unwrap();
        ClientKind::Keys {
            keys: keys.iter().map(|k| k.jwk().to_string()).collect(),
        }
    };
    let same = with_secret("first");
    let change = |before: Option<OAuthClient>, after: OAuthClient| {
        let signed = ask(&h.setup).change_client(before, after, Proof::Setup);
        signed.unwrap()
    };
    let web = h.p.store.client("web").await.unwrap().unwrap();
    for (id, before, after) in [
        ("secret", with_secret("first"), with_secret("second")),
        ("keys", with_key(1), with_key(2)),
        ("both", with_secret("first"), with_key(1)),
        ("networks", same.clone(), same),
        ("public", ClientKind::Public, with_secret("second")),
    ] {
        let mut first = web.clone();
        (first.client_id, first.kind) = (id.into(), before);
        let first = change(None, first);
        let mut second = first.clone();
        second.kind = after;
        if second.kind == first.kind {
            second.networks = vec!["192.0.2.0/24".into()];
        }
        h.clock.advance(10);
        let second = change(Some(first.clone()), second);

        let (old, to) = (h.starting(), h.with_other_keys());
        let now = old.hand_over_client(second.clone(), &to, || panic!("{id}"));
        let now = now.unwrap();
        assert!(is_genuine(to.records_key(), &now));
        match (&now.kind, &second.kind) {
            (ClientKind::Confidential { .. }, ClientKind::Confidential { .. }) => {}
            (now, then) => assert_eq!(now, then),
        }
        let now = old.hand_over_client(first.clone(), &to, || hash("unknown"));
        let now = now.unwrap();
        assert!(is_genuine(to.records_key(), &now));
        if first.kind == ClientKind::Public {
            assert_eq!(now.kind, ClientKind::Public);
            continue;
        }
        ask(&to).open_for_business().unwrap();
        for (secret, is_good) in [("first", false), ("second", false), ("unknown", true)] {
            let ClientKind::Confidential { secret_hash } = &now.kind else {
                panic!("{now:?}");
            };
            let derived = h.p.hasher.derive(secret, secret_hash).unwrap();
            let checked = ask(&to).check_client_secret(now.clone(), b64::encode(&*derived));
            assert_eq!(checked.unwrap(), is_good, "{id}: {secret}");
        }
    }
}

/// Nor can it say that an application has learnt too much about people before.
#[tokio::test]
async fn no_older_settings_for_saml_come_back_with_another_key() {
    let h = harness().await;
    let saml = |attributes: serde_json::Value| {
        let saml = serde_json::json!({
            "entity_id": "old", "name": "email", "attributes": attributes,
            "certificate": 3, "starts_here": true
        });
        ClientKind::Saml(serde_json::from_value(saml).unwrap())
    };
    let change = |before: Option<OAuthClient>, after: OAuthClient| {
        let signed = ask(&h.setup).change_client(before, after, Proof::Setup);
        signed.unwrap()
    };
    let web = h.p.store.client("web").await.unwrap().unwrap();
    let first = change(
        None,
        OAuthClient {
            client_id: "old".into(),
            kind: saml(serde_json::json!({ "groups": { "text": "admins" } })),
            allowed_scopes: ["openid".into()].into(),
            ..web
        },
    );
    h.clock.advance(10);
    let less = OAuthClient {
        kind: saml(serde_json::json!({ "groups": "roles" })),
        ..first.clone()
    };
    let second = change(Some(first.clone()), less);
    let (old, to) = (h.starting(), h.with_other_keys());
    let now = old.hand_over_client(second.clone(), &to, || panic!("it has no secret"));
    assert_eq!(now.unwrap().kind, second.kind);
    let now = old.hand_over_client(first.clone(), &to, || panic!("it has no secret"));
    let now = now.unwrap();
    assert!(is_genuine(to.records_key(), &now));
    let nothing = serde_json::json!({ "entity_id": "old", "certificate": 3 });
    let nothing = ClientKind::Saml(serde_json::from_value(nothing).unwrap());
    assert_eq!(now.kind, nothing);
    assert_eq!(now.redirect_uris, first.redirect_uris);
}

/// What somebody else could have made or used who knew the old keys is gone, and what only
/// its owner has stays.
#[tokio::test]
async fn an_account_with_other_keys_is_without_what_others_may_have() {
    let h = harness().await;
    h.clock.advance(1000);
    let (seal, other) = (SealKey::new(&[9; 32]), SealKey::new(&[19; 32]));
    let context = |id: UserId| format!("iams/totp/{id}").into_bytes();
    let with_everything = |mut user: User| {
        user.mfa.totp = Some(TotpEnrollment {
            sealed_secret: seal.seal(&context(user.id), b"the seed"),
            last_used_step: Some(5),
            enrolled_at: START,
            counts_from: 0,
        });
        user.mfa.recovery_hashes = recovery::generate(3).hashes;
        user.end_session("one", h.clock.now() + 500, h.clock.now());
        user.known_devices = vec![KnownDevice {
            fingerprint: "a browser".into(),
            last_seen: START,
            since: START,
            signature: String::new(),
        }];
        let mut user = h.signed(user);
        user.last_use = Some(LastUse {
            at: START,
            signature: "by the old key".into(),
        });
        user.warned_of = START;
        user
    };
    let to = h.with_other_keys();
    let old = h.starting();
    let user = with_everything(alice(&h).await);
    let after = |user: &User, is_known| old.hand_over(user.clone(), &to, is_known).unwrap();

    let now = after(&user, false);
    assert_eq!(now.id, user.id);
    assert_eq!(now.mfa.recovery_hashes, user.mfa.recovery_hashes);
    let app = now.mfa.totp.unwrap();
    let seed = other.open(&context(now.id), &app.sealed_secret).unwrap();
    assert_eq!((&seed[..], app.last_used_step), (&b"the seed"[..], Some(5)));
    assert!(now.known_devices.is_empty() && now.ended_sessions.is_empty());
    let at = h.clock.now();
    assert_eq!((now.alert_links_after, now.enabled_at), (at, at));
    assert!(now.tokens_valid_after >= at);
    assert!(now.last_use.is_none() && now.warned_of == 0);

    // Somebody knows the password, or had it during an attack.
    let mut held_back = user.clone();
    held_back.held_back = Some(START);
    let held_back = h.signed(held_back);
    // Or there is something that nobody can open, and both go: with the password alone,
    // somebody would get in who couldn't before.
    let mut no_app = user.clone();
    no_app.mfa.totp.as_mut().unwrap().sealed_secret = other.seal(&context(user.id), b"the seed");
    let mut no_password = user.clone();
    no_password.password_hash = Some(h.p.hasher.hash("not sealed").unwrap());
    let key = SigningKey::from_secret_bytes(Algorithm::EdDSA, &[8; 32]).unwrap();
    let broken = [no_app, no_password].map(|mut user| {
        let serial = user.card.serial + 1;
        user.card.serial = serial;
        user.card.signature = b64::encode(key.sign(&user.message(serial)));
        old.restored(user, false).unwrap()
    });
    let broken = broken.iter().map(|user| after(user, false));
    for now in broken.chain([after(&user, true), after(&held_back, false)]) {
        assert!(now.password_hash.is_none() && now.held_back.is_none());
        assert!(now.mfa.totp.is_none() && now.mfa.recovery_hashes.is_empty());
    }

    // A decoy has to look like all the others, and only the keys tell that it is one.
    let mut decoy = User::new(user.tenant_id, "backup-admin".into(), START);
    decoy.id = ask(&h.authority).decoy_account().unwrap();
    decoy.password_hash = Some(h.p.hasher.hash("nobody knows it").unwrap());
    decoy.status = UserStatus::Active;
    let decoy = with_everything(decoy);
    let now = after(&decoy, true);
    assert_ne!(now.id, decoy.id);
    assert!(now.password_hash.is_some() && now.mfa.totp.is_some());
}

/// Two instances change the same account at the same moment, going by the same
/// version. The store takes the change of one of them. The other one must neither get
/// lost nor undo it.
#[tokio::test]
async fn what_two_instances_change_at_the_same_moment_counts() {
    // The other instance signs in the same second, in the one before, or in the next.
    // One of the two has the new password, the other one the sign-out.
    let moments = [(true, 0), (true, 1), (false, 1)];
    let cases = moments.map(|(is_first, secs)| [true, false].map(|p| (is_first, secs, p)));
    for (is_first, secs, has_password) in cases.into_iter().flatten() {
        let h = harness().await;
        h.clock.advance(100);
        let before = alice(&h).await;
        let (other, _) = h.elsewhere();
        let change = |authority: &LocalAuthority, before: &User, has_password: bool| {
            let (after, proof) = match has_password {
                true => new_password_at(&h, ask(authority), before),
                false => (signed_out(&h, before), wasnt_me(&h)),
            };
            let shown = Some(Box::new(before.clone()));
            *ask(authority)
                .change_user(shown, Box::new(after), proof)
                .unwrap()
        };
        let theirs = || change(&other, &before, !has_password);
        let mine = || change(&h.authority, &before, has_password);
        let (theirs, mine) = if is_first {
            let theirs = theirs();
            h.clock.advance(secs);
            (theirs, mine())
        } else {
            let mine = mine();
            h.clock.advance(secs);
            (theirs(), mine)
        };
        h.p.store.update_user(theirs.clone()).await.unwrap();
        let late = h.p.store.update_user(mine.clone()).await;
        assert!(matches!(late, Err(StoreError::Conflict(_))));

        // Before both are together in the store, there is another change elsewhere.
        let stored = Box::new(alice(&h).await);
        let shown = Some(stored.clone());
        let both = ask(&h.authority).change_user(shown, stored.clone(), Proof::Nothing);
        both.unwrap();
        h.clock.advance(10);
        let third = change(&other, &stored, false);
        h.p.store.update_user(third.clone()).await.unwrap();

        let case = format!("first {is_first}, {secs} s, password here {has_password}");
        let new = if has_password { &mine } else { &theirs };
        for _ in 0..2 {
            h.p.catch_up().await.unwrap();
            let now = alice(&h).await;
            assert_eq!(now.password_hash, new.password_hash, "{case}");
            assert_eq!(now.tokens_valid_after, third.tokens_valid_after, "{case}");
        }
        assert!(signs_in(&h, NEW).await, "{case}");
        assert!(!signs_in(&h, PASSWORD).await, "{case}");
        let version = alice(&h).await.version;
        h.p.catch_up().await.unwrap();
        assert_eq!(alice(&h).await.version, version, "nothing left to do");
    }
}

/// Somebody has got into one instance. The others hold up as well what an intruder
/// would like to leave behind, and don't pass it on.
#[tokio::test]
async fn an_alarm_counts_at_every_instance() {
    let mut h = harness().await;
    h.p.config.alarm_hold = 4 * 3600;
    h.apply_settings();
    let (other, log) = h.elsewhere();
    let on_record = || {
        let all = log.records().into_iter();
        let all = all.filter(|r| r.action == "system.keeper_alarm_elsewhere");
        all.collect::<Vec<_>>()
    };
    let message = |authority: &LocalAuthority, got| {
        let told = ask(authority).tell_keepers(got, vec![]).unwrap();
        told.message
    };
    let hear = |authority: &LocalAuthority, message: &str| {
        let heard = ask(authority).hear_keepers(vec![message.into()], None);
        assert_eq!(heard.unwrap().strange, 0);
    };
    h.authority.alarm("guess a password or code");
    assert_eq!(message(&h.authority, None), None, "that can be an accident");
    h.authority.alarm("read the keys");
    let (number, told) = message(&h.authority, None).unwrap();
    // The store may never have got it, so it comes again.
    assert_eq!(message(&h.authority, None), Some((number, told.clone())));
    assert_eq!(message(&h.authority, Some(number)), None);
    assert!(!told.contains("keys"), "nobody reads it in the store");

    for _ in 0..2 {
        hear(&other, &told);
        let records = on_record();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].details["tried_to"], "read the keys");
    }
    assert_eq!(message(&other, None), None);
    // One that starts only now hears of it, and so does everybody after a restart of
    // the one that it was about, if that has not told them.
    let (third, log) = h.elsewhere();
    hear(&third, &told);
    assert_eq!(
        log.records().last().unwrap().action,
        "system.keeper_alarm_elsewhere"
    );
    let (_, again) = message(&h.restarted(), None).unwrap();
    hear(&other, &again);
    assert_eq!(on_record().len(), 1, "it is the same one");
}

/// The store keeps what the key keepers tell each other for a while, and each
/// start is a new one that hears all of it.
#[tokio::test]
async fn a_restart_does_not_look_like_another_instance() {
    let h = harness().await;
    let alice = Box::new(alice(&h).await);
    let sign_out = |authority: &LocalAuthority| {
        let out = Box::new(signed_out(&h, &alice));
        let signed = ask(authority).change_user(Some(alice.clone()), out, wasnt_me(&h));
        signed.unwrap();
        let told = ask(authority).tell_keepers(None, vec![]).unwrap();
        told.message.unwrap().1
    };
    let on_record = || {
        let records = h.audit.records();
        let all = records.iter();
        let all = all.filter(|r| r.action == "record.signed_elsewhere");
        all.count()
    };
    let hear = |authority: &LocalAuthority, message: &String| {
        let heard = ask(authority).hear_keepers(vec![message.clone()], None);
        assert_eq!(heard.unwrap().strange, 0);
    };
    let own = sign_out(&h.authority);
    hear(&h.restarted(), &own);
    assert_eq!(on_record(), 0, "it has signed that itself");

    // What another one has signed is on record once, however often it is heard.
    h.clock.advance(60);
    let (other, log) = h.elsewhere();
    let news = sign_out(&other);
    for _ in 0..3 {
        hear(&h.restarted(), &news);
        assert_eq!(on_record(), 1);
    }
    hear(&other, &own);
    let records = log.records();
    assert_eq!(records.last().unwrap().action, "record.signed_elsewhere");
}

/// Not only what was there at the last start: also what this instance or another one has
/// signed since.
#[tokio::test]
async fn an_account_that_was_changed_a_moment_ago_is_missed_too() {
    let h = harness().await;
    let alice = Box::new(alice(&h).await);
    let (other, log) = h.elsewhere();
    let out = Box::new(signed_out(&h, &alice));
    let signed = ask(&h.authority).change_user(Some(alice.clone()), out, wasnt_me(&h));
    signed.unwrap();
    let told = ask(&h.authority).tell_keepers(None, vec![]).unwrap();
    let news = vec![told.message.unwrap().1];
    ask(&other).hear_keepers(news, None).unwrap();
    h.clock.advance(1);
    let nothing = StoreList {
        begins: true,
        records: Vec::new(),
        ends: true,
    };
    for (authority, log) in [(&*h.authority, &h.audit), (&other, &log)] {
        ask(authority).list_store(nothing.clone()).unwrap();
        let records = log.records();
        let gone = records.last().unwrap();
        assert_eq!(gone.action, "system.records_gone");
        assert_eq!(gone.details["ids"], alice.id.to_string());
    }
}

/// Another instance has signed it, and that shows. If it doesn't, somebody may have copied the
/// master key.
#[tokio::test]
async fn a_version_from_somebody_else_is_on_record_if_it_is_genuine() {
    for has_mark in [true, false] {
        is_on_record(has_mark).await;
    }
}

async fn is_on_record(has_mark: bool) {
    let h = harness().await;
    let alice = Box::new(alice(&h).await);
    let list = |user: &User| {
        let listed = Listed {
            id: user.id.to_string(),
            serial: user.card.serial,
            signature: user.card.signature.clone(),
        };
        let part = StoreList {
            begins: true,
            records: vec![(RecordKind::Account, listed)],
            ends: true,
        };
        ask(&h.authority).list_store(part).unwrap()
    };
    let found = || {
        let records = h.audit.records();
        let found = records
            .iter()
            .filter(|r| r.action == "system.records_found");
        let found: Vec<_> = found.map(|r| r.details["what"].clone()).collect();
        found.join(" ")
    };
    assert_eq!(list(&alice), []);
    assert_eq!(found(), "first everything");
    let (other, _) = h.elsewhere();
    let (after, proof) = new_password_at(&h, ask(&other), &alice);
    let signed = ask(&other).change_user(Some(alice.clone()), after.into(), proof);
    let mut signed = signed.unwrap();
    let strange = [(RecordKind::Account, alice.id.to_string())];
    assert_eq!(list(&signed), strange);

    let show = |user: &User| {
        let users = vec![user.clone()];
        let shown = Contents {
            users,
            ..Contents::default()
        };
        ask(&h.authority).look_at(shown).unwrap();
        found()
    };
    let nobody_speaks = || {
        let heard = ask(&h.authority).hear_keepers(vec![], Some(vec![]));
        heard.unwrap();
    };
    let mut altered = signed.clone();
    altered.email = Some("mallory@evil.example".into());
    assert_eq!(show(&altered), "first everything", "it counts nowhere");
    assert_eq!(list(&signed), strange);
    if has_mark {
        // There is nothing to wait for.
        assert_eq!(show(&signed), "first everything later");
    } else {
        signed.card.mark = None;
        // It is asked for until somebody has said whose it is, or can't do so any more.
        // This one has crashed, as nobody hears of it any more.
        for secs in [0, 60, 119] {
            h.clock.advance(secs);
            nobody_speaks();
            assert_eq!(show(&signed), "first everything");
            assert_eq!(list(&signed), strange);
        }
        h.clock.advance(1);
        nobody_speaks();
    }
    let expected = if has_mark {
        "first everything later"
    } else {
        "first everything"
    };
    for _ in 0..2 {
        assert_eq!(show(&signed), expected);
        assert_eq!(list(&signed), []);
    }
    let records = h.audit.records();
    let mut unclear = records
        .iter()
        .filter(|r| r.action == "system.records_unclear");
    assert_eq!(unclear.next().is_none(), has_mark);
}

/// Whoever looks after IAMS hears that nobody has written to the log for long, and that
/// nobody has made a backup.
#[tokio::test]
async fn a_long_time_without_anything_is_on_record() {
    const DAY: u64 = 24 * 60 * 60;
    let h = harness().await;
    let alice = Box::new(alice(&h).await);
    let out = Box::new(signed_out(&h, &alice));
    let signed = ask(&h.authority).change_user(Some(alice.clone()), out, wasnt_me(&h));
    signed.unwrap();
    let last = || h.audit.records().last().unwrap().action.clone();
    let start = || {
        let noted = Noted::default().expected_within(DAY);
        let authority = h.starting().with_noted(noted);
        ask(&authority).check_audit_ends(vec![]).unwrap();
        ask(&authority).audit_end().unwrap();
        authority
    };
    start();
    assert_eq!(last(), "record.signed");
    h.clock.advance(DAY);
    let authority = start();
    assert_eq!(last(), "system.long_silence");
    h.clock.advance(2 * 60 * 60);
    ask(&authority).audit_end().unwrap();
    assert_eq!(last(), "system.backup_overdue");
}
