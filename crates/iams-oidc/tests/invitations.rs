//! How somebody gets the first password for a new account, and what others can
//! do who find the link.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::{Arc, Mutex};

use common::*;
use iams_core::breached::{Near, PasswordScreen};
use iams_core::model::{LastUse, User, UserStatus};
use iams_core::policy::PasswordProblem;
use iams_core::{Clock, RoleId, UserId};
use iams_crypto::{SealKey, b64, hash, hpke};
use iams_oidc::alert::{Alert, AlertKind, AlertSink, Visitor};
use iams_oidc::authority::{Passwords, Proof, Refusal, TYPED_PASSWORD, Typed, invitation_context};
use iams_oidc::invite::{Accepted, INVITATION_TTL_SECS};
use iams_oidc::login::LoginOutcome;
use serde_json::json;

const HOUR: u64 = 60 * 60;
const CHOSEN: &str = "a phrase about four grey owls";

#[derive(Debug, Default)]
struct Inbox(Mutex<Vec<Alert>>);

impl AlertSink for Inbox {
    fn deliver(&self, alert: Alert) {
        self.0.lock().unwrap().push(alert);
    }
}

impl Inbox {
    /// What the last invitation has in its link, and where it went.
    fn invitation(&self) -> (String, String) {
        let all = self.0.lock().unwrap();
        let mut all = all.iter().rev();
        all.find_map(|a| match &a.kind {
            AlertKind::Invitation { token } => Some((token.to_string(), a.to.clone())),
            _ => None,
        })
        .unwrap()
    }

    fn codes(&self) -> Vec<&'static str> {
        let all = self.0.lock().unwrap();
        all.iter().map(|a| a.kind.code()).collect()
    }
}

type Change<'a> = &'a dyn Fn(&mut User);

/// An account that is waiting for Dana.
async fn setup() -> (H, Arc<Inbox>, User) {
    let mut h = harness().await;
    let inbox = Arc::new(Inbox::default());
    h.p.alerts = Some(inbox.clone());
    let mut dana = User::new(h.user.tenant_id, "dana".into(), h.clock.now());
    dana.email = Some("dana@acme.example".into());
    let dana = h.signed(dana);
    h.p.store.create_user(dana.clone()).await.unwrap();
    (h, inbox, dana)
}

fn plain(new_password: &str) -> Typed {
    Typed::Readable(Passwords {
        password: "".into(),
        new_password: Some(new_password.into()),
    })
}

async fn load(h: &H, id: UserId) -> User {
    h.p.store.user(id).await.unwrap().unwrap()
}

async fn invite(h: &H, inbox: &Inbox, user: &User) -> String {
    let nobody = Visitor::default();
    assert!(h.p.invite(user, None, &nobody).await.unwrap());
    let (token, to) = inbox.invitation();
    assert_eq!(Some(to), user.email);
    token
}

async fn accept(h: &H, token: &str, password: &str) -> Accepted {
    let nobody = Visitor::default();
    let accepted = h.p.accept_invitation(token, plain(password), &nobody);
    accepted.await.unwrap()
}

async fn sign_in(h: &H, name: &str, pw: &str) -> bool {
    let (_, challenge) = pkce();
    let (id, cookie) = start(h, "web", WEB_REDIRECT, "openid", &challenge).await;
    let form = iams_oidc::login::PasswordForm {
        pending: id,
        username: name.into(),
        password: pw.into(),
        sealed: String::new(),
    };
    let visitor = Visitor::default();
    let done = h.p.submit_password(form, Some(&cookie), visitor).await;
    matches!(done.unwrap(), LoginOutcome::Redirect { .. })
}

#[tokio::test]
async fn the_owner_chooses_the_first_password() {
    let (h, inbox, dana) = setup().await;
    assert!(!sign_in(&h, "dana", "").await);
    let token = invite(&h, &inbox, &dana).await;
    // Looking changes nothing.
    for _ in 0..3 {
        let open = h.p.open_invitation(&token).await.unwrap().unwrap();
        assert_eq!((open.user.id, open.is_over), (dana.id, false));
    }
    assert!(load(&h, dana.id).await.password_hash.is_none());
    for (bad, why) in [
        ("short", PasswordProblem::TooShort(12)),
        ("", PasswordProblem::TooShort(12)),
    ] {
        assert_eq!(accept(&h, &token, bad).await, Accepted::Refused(why));
    }
    assert_eq!(accept(&h, &token, CHOSEN).await, Accepted::Done);
    assert!(sign_in(&h, "dana", CHOSEN).await);
    // If that was somebody else, Dana hears of it.
    assert!(inbox.codes().starts_with(&["invitation", "joined"]));

    // The link has done what it was for.
    assert!(h.p.open_invitation(&token).await.unwrap().is_none());
    assert_eq!(
        accept(&h, &token, "of somebody else").await,
        Accepted::Expired
    );
    let dana = load(&h, dana.id).await;
    let nobody = Visitor::default();
    assert!(!h.p.invite(&dana, None, &nobody).await.unwrap());
    assert!(!h.p.invite_again(&token, &nobody).await.unwrap());
    assert!(sign_in(&h, "dana", CHOSEN).await);
    let records = h.audit.records();
    let count = |action: &str| records.iter().filter(|r| r.action == action).count();
    assert_eq!(
        (count("account.invited"), count("account.accepted")),
        (1, 1)
    );
    let log = serde_json::to_string(&records).unwrap();
    assert!(!log.contains(&token) && !log.contains(CHOSEN));
}

#[tokio::test]
async fn an_old_link_is_only_good_for_another_one_to_the_same_address() {
    let (h, inbox, dana) = setup().await;
    let old = invite(&h, &inbox, &dana).await;
    h.clock.advance(INVITATION_TTL_SECS - 1);
    assert!(!h.p.open_invitation(&old).await.unwrap().unwrap().is_over);
    h.clock.advance(1);
    assert!(h.p.open_invitation(&old).await.unwrap().unwrap().is_over);
    assert_eq!(accept(&h, &old, CHOSEN).await, Accepted::Expired);
    // The key keeper doesn't take the server's word for it.
    let ask = |token: &str| {
        let (dana, token) = (Box::new(dana.clone()), token.to_string());
        h.p.authority
            .choose_first_password(dana, token, plain(CHOSEN))
    };
    assert!(matches!(ask(&old), Err(Refusal::Expired)));
    assert!(h.p.invite_again(&old, &Visitor::default()).await.unwrap());
    let (new, to) = inbox.invitation();
    assert_eq!(to, "dana@acme.example");
    assert_ne!(new, old);
    assert_eq!(accept(&h, &new, CHOSEN).await, Accepted::Done);
}

/// The administrator mistyped the address, and somebody else has the mail.
#[tokio::test]
async fn a_link_to_another_address_is_no_good() {
    let (h, inbox, mut dana) = setup().await;
    let astray = invite(&h, &inbox, &dana).await;
    dana.email = Some("dana.smith@acme.example".into());
    h.put_user(dana.clone()).await;
    let dana = load(&h, dana.id).await;
    assert_eq!(accept(&h, &astray, CHOSEN).await, Accepted::Expired);
    let right = invite(&h, &inbox, &dana).await;
    assert_eq!(accept(&h, &astray, CHOSEN).await, Accepted::Expired);
    assert_eq!(accept(&h, &right, CHOSEN).await, Accepted::Done);
}

#[tokio::test]
async fn only_an_account_that_nobody_has_used_waits_for_its_owner() {
    let (h, inbox, dana) = setup().await;
    let token = invite(&h, &inbox, &dana).await;
    let now = h.clock.now();
    let bob = User::new(h.user.tenant_id, "bob".into(), now);
    let nobody = Visitor::default();
    assert!(
        !h.p.invite(&bob, None, &nobody).await.unwrap(),
        "no address"
    );
    let changes: [(&str, Change); 4] = [
        ("disabled", &|u| u.status = UserStatus::Disabled),
        ("unused", &|u| u.status = UserStatus::Unused),
        ("has recovery codes", &|u| {
            u.mfa.recovery_hashes = vec![hash::fingerprint("x")];
        }),
        ("was used", &|u| {
            u.last_use = Some(LastUse {
                at: now,
                signature: "x".into(),
            });
        }),
    ];
    for (what, change) in changes {
        let mut other = load(&h, dana.id).await;
        change(&mut other);
        h.put_user(other).await;
        let other = load(&h, dana.id).await;
        assert!(!h.p.invite(&other, None, &nobody).await.unwrap(), "{what}");
        assert_eq!(accept(&h, &token, CHOSEN).await, Accepted::Expired);
        // An alarm: an honest server knows.
        let asked = h.p.authority.invitation(Box::new(other));
        assert!(matches!(asked, Err(Refusal::Forbidden(_))), "{what}");
        let mut back = load(&h, dana.id).await;
        back.status = UserStatus::Active;
        back.mfa.recovery_hashes.clear();
        back.last_use = None;
        h.put_user(back).await;
    }
    assert_eq!(accept(&h, &token, CHOSEN).await, Accepted::Done);
}

/// Everybody has to sign in again, and whatever was sent before counts for
/// nothing.
#[tokio::test]
async fn signing_everybody_out_ends_invitations() {
    let (mut h, inbox, dana) = setup().await;
    let token = invite(&h, &inbox, &dana).await;
    h.clock.advance(60);
    h.p.config.sign_ins_since = h.clock.now();
    h.apply_settings();
    assert!(h.p.open_invitation(&token).await.unwrap().unwrap().is_over);
    assert_eq!(accept(&h, &token, CHOSEN).await, Accepted::Expired);
    let token = invite(&h, &inbox, &dana).await;
    assert_eq!(accept(&h, &token, CHOSEN).await, Accepted::Done);
}

/// Two have the link, or one presses the button twice.
#[tokio::test]
async fn whoever_comes_first_has_the_account() {
    let (h, inbox, dana) = setup().await;
    let token = invite(&h, &inbox, &dana).await;
    let phrases = [0, 1, 2, 3].map(|n| format!("the passphrase of guest {n}"));
    let results = tokio::join!(
        accept(&h, &token, &phrases[0]),
        accept(&h, &token, &phrases[1]),
        accept(&h, &token, &phrases[2]),
        accept(&h, &token, &phrases[3]),
    );
    let results: [Accepted; 4] = results.into();
    let first: Vec<_> = (0..4).filter(|n| results[*n] == Accepted::Done).collect();
    assert_eq!(first.len(), 1, "{results:?}");
    for (n, phrase) in phrases.iter().enumerate() {
        assert_eq!(sign_in(&h, "dana", phrase).await, n == first[0]);
    }
}

#[derive(Debug)]
struct Leaked;

impl PasswordScreen for Leaked {
    fn near(&self, prefix: u32) -> std::io::Result<Option<Near>> {
        Ok(Some(Near::of(&[CHOSEN], prefix)))
    }
}

#[tokio::test]
async fn a_leaked_password_will_not_do() {
    let (mut h, inbox, dana) = setup().await;
    h.p.breached = Some(Arc::new(Leaked));
    h.apply_settings();
    let token = invite(&h, &inbox, &dana).await;
    let breached = Accepted::Refused(PasswordProblem::Breached);
    assert_eq!(accept(&h, &token, CHOSEN).await, breached);
    assert!(load(&h, dana.id).await.password_hash.is_none());
    let done = accept(&h, &token, "one that nobody has leaked").await;
    assert_eq!(done, Accepted::Done);
}

/// What the page encrypts is for the key keeper, and for this page alone.
#[tokio::test]
async fn the_first_password_can_be_encrypted() {
    let (h, inbox, dana) = setup().await;
    let token = invite(&h, &inbox, &dana).await;
    let typing = h.p.new_typing().unwrap();
    let key = b64::decode(&typing.key).unwrap();
    let text = json!({ "new_password": CHOSEN }).to_string();
    let challenge = typing.challenge.as_bytes();
    let sealed = hpke::testing::seal(&key, TYPED_PASSWORD, challenge, text.as_bytes());
    let sealed = b64::encode(sealed);
    let typed = |challenge: &str| Typed::Encrypted {
        challenge: challenge.into(),
        message: sealed.clone(),
    };
    let nobody = Visitor::default();
    let elsewhere = h.p.new_typing().unwrap().challenge;
    let wrong = h.p.accept_invitation(&token, typed(&elsewhere), &nobody);
    assert_eq!(wrong.await.unwrap(), Accepted::Unreadable);
    let right =
        h.p.accept_invitation(&token, typed(&typing.challenge), &nobody);
    assert_eq!(right.await.unwrap(), Accepted::Done);
    assert!(sign_in(&h, "dana", CHOSEN).await);
}

/// The server is in other hands. It makes the pages, but it doesn't get to read
/// what the mail says, and a link is good for nothing else.
#[tokio::test]
async fn an_intruder_gets_no_link_and_nothing_more_by_one() {
    let (h, inbox, dana) = setup().await;
    let key = SealKey::new(&[5; 32]);
    h.authority.hide_codes(SealKey::new(&[5; 32]));
    let sealed = invite(&h, &inbox, &dana).await;
    assert!(h.p.open_invitation(&sealed).await.unwrap().is_none());
    assert_eq!(accept(&h, &sealed, CHOSEN).await, Accepted::Expired);
    assert!(key.open(&invitation_context(h.user.id), &sealed).is_err());
    let token = key.open(&invitation_context(dana.id), &sealed).unwrap();
    let token = String::from_utf8(token.to_vec()).unwrap();

    let authority = &h.p.authority;
    let forbidden = |answer: Result<Box<User>, Refusal>| {
        assert!(matches!(answer, Err(Refusal::Forbidden(_))), "{answer:?}");
    };
    let proof = || Proof::Invitation {
        token: token.clone(),
    };
    // Somebody else's account.
    let alice = Box::new(load(&h, h.user.id).await);
    let first = authority.choose_first_password(alice.clone(), token.clone(), plain(CHOSEN));
    assert!(matches!(first, Err(Refusal::Forbidden(_))));
    let mine = authority.choose_first_password(dana.clone().into(), token.clone(), plain(CHOSEN));
    let hash = Some(mine.unwrap().unwrap().hash);
    let mut taken = alice.clone();
    taken.password_hash.clone_from(&hash);
    assert!(
        authority
            .change_user(Some(alice.clone()), taken, proof())
            .is_err()
    );
    let mut taken = alice.clone();
    taken.email = Some("eve@evil.example".into());
    forbidden(authority.change_user(Some(alice), taken, proof()));
    // Anything but a password, or one that the authority hasn't seen.
    let own = Some(h.p.hasher.hash("the intruder's own phrase").unwrap());
    let role = RoleId::generate();
    let changes: [Change; 4] = [
        &|u| u.email = Some("eve@evil.example".into()),
        &|u| {
            u.roles.insert(role);
        },
        &|u| u.status = UserStatus::Disabled,
        &|u| u.password_hash.clone_from(&own),
    ];
    for change in changes {
        let mut after = Box::new(dana.clone());
        after.password_hash.clone_from(&hash);
        change(&mut after);
        forbidden(authority.change_user(Some(dana.clone().into()), after, proof()));
    }
    // A link from an alert isn't an invitation, nor the other way round.
    let link = authority.alert_link(dana.id, "new_sign_in".into()).unwrap();
    assert!(authority.open_invitation(link).is_err());
    assert!(authority.open_alert_link(token.clone()).is_err());
    let mut after = dana.clone();
    after.password_hash.clone_from(&hash);
    // Without the link, or with another one that is good for something.
    let other = authority.alert_link(dana.id, "new_sign_in".into()).unwrap();
    for no_link in [String::new(), "v1.made-up".into(), other] {
        let proof = Proof::Invitation { token: no_link };
        let done = authority.change_user(Some(dana.clone().into()), after.clone().into(), proof);
        assert!(matches!(done, Err(Refusal::Wrong(_))), "{done:?}");
    }
    // Kept for later.
    let other = plain("a phrase about five grey owls");
    let other = authority.choose_first_password(dana.clone().into(), token.clone(), other);
    let other = other.unwrap().unwrap().hash;
    let done = authority.change_user(Some(dana.into()), after.into(), proof());
    let done = *done.unwrap();
    // From then on the link is worth nothing, even to a server that doesn't mind.
    let again = authority.choose_first_password(done.clone().into(), token.clone(), plain(CHOSEN));
    assert!(matches!(again, Err(Refusal::Expired)), "{again:?}");
    let mut after = done.clone();
    after.password_hash = Some(other);
    let again = authority.change_user(Some(done.into()), after.into(), proof());
    assert!(matches!(again, Err(Refusal::Expired)), "{again:?}");
}

/// Somebody had got into the mail of Dana, and the link for the first password is still
/// there. Then whoever is at the machine takes the account back, for whoever has theirs.
#[tokio::test]
async fn an_older_link_does_not_open_an_account_that_was_taken_back() {
    let (h, inbox, mut dana) = setup().await;
    let old = invite(&h, &inbox, &dana).await;
    h.clock.advance(HOUR);
    dana = load(&h, dana.id).await;
    dana.alert_links_after = h.clock.now();
    h.put_user(dana.clone()).await;
    let dana = load(&h, dana.id).await;
    assert!(dana.is_waiting_for_owner());
    assert!(h.p.open_invitation(&old).await.unwrap().unwrap().is_over);
    assert_eq!(accept(&h, &old, CHOSEN).await, Accepted::Expired);
    // Nor for a server that doesn't look.
    let authority = &h.p.authority;
    let ask = |token: &str| {
        let token = token.to_string();
        authority.choose_first_password(dana.clone().into(), token, plain(CHOSEN))
    };
    assert!(matches!(ask(&old), Err(Refusal::Expired)));

    // This one goes from hand to hand. The server can't make any: it isn't there yet.
    let refused = h.authority.local_invitation(&dana, HOUR);
    assert!(matches!(refused, Err(Refusal::Forbidden(_))));
    let own = by_hand(&h, &dana);
    let open = async |token: &str| {
        let open = h.p.open_invitation(token).await.unwrap().unwrap();
        (open.user.id, open.is_over)
    };
    let hash = ask(&own).unwrap().unwrap().hash;
    h.clock.advance(HOUR - 1);
    assert_eq!(open(&own).await, (dana.id, false));
    h.clock.advance(1);
    assert_eq!(open(&own).await, (dana.id, true));
    assert_eq!(accept(&h, &own, CHOSEN).await, Accepted::Expired);
    let mut after = dana.clone();
    after.password_hash = Some(hash);
    let proof = Proof::Invitation { token: own };
    let late = authority.change_user(Some(dana.clone().into()), after.into(), proof);
    assert!(matches!(late, Err(Refusal::Expired)), "{late:?}");

    let own = by_hand(&h, &dana);
    assert_eq!(accept(&h, &own, CHOSEN).await, Accepted::Done);
    assert!(sign_in(&h, "dana", CHOSEN).await);
    let dana = load(&h, dana.id).await;
    let refused = h.starting().local_invitation(&dana, HOUR);
    assert!(
        matches!(refused, Err(Refusal::Forbidden(_))),
        "somebody is there"
    );
}

/// A command makes a link, and IAMS starts after that.
fn by_hand(h: &H, user: &User) -> String {
    let command = h.starting();
    let link = command.local_invitation(user, HOUR).unwrap();
    h.introduce(&command);
    link
}

/// Without an address, the link is good all the same: nobody has got it by mail.
#[tokio::test]
async fn whoever_has_no_address_can_be_let_in_as_well() {
    let (h, _, mut dana) = setup().await;
    dana.email = None;
    h.put_user(dana.clone()).await;
    let dana = load(&h, dana.id).await;
    let own = by_hand(&h, &dana);
    // Once it is over there is nowhere to send another one to.
    let nobody = Visitor::default();
    h.clock.advance(HOUR);
    assert!(!h.p.invite_again(&own, &nobody).await.unwrap());
    let own = by_hand(&h, &dana);
    // It isn't for whatever address the account gets.
    let mut other = dana.clone();
    other.email = Some("eve@evil.example".into());
    let other = h.signed(other);
    let theirs =
        h.p.authority
            .choose_first_password(other.into(), own.clone(), plain(CHOSEN));
    assert!(theirs.is_err());
    assert_eq!(accept(&h, &own, CHOSEN).await, Accepted::Done);
}
