//! Somebody has a copy of the keys, from a backup or the disk of a machine: every one that
//! IAMS signs and seals with. They can make whatever it does, and it must neither count nor
//! go unnoticed.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use common::*;
use iams_audit::{AuditLog, Event, MemorySink, Outcome, Record};
use iams_core::model::{Card, OAuthClient, Role, User, UserStatus};
use iams_core::permission::{Permission, builtin};
use iams_core::store::RecordKind;
use iams_core::{Clock, Contents, RoleId};
use iams_crypto::keeper::{KeeperKey, KeeperSecret};
use iams_crypto::{SealKey, jwt};
use iams_oidc::authority::orders::{Obeyed, Orders, sealed, who_is_there};
use iams_oidc::authority::{
    COPIED_KEYS, Caller, LocalAuthority, Proof, Refusal, Rules, StoreList, TokenOrigin,
};
use iams_oidc::bearer::BearerError;
use iams_oidc::claims::AccessClaims;
use iams_oidc::introspect::IntrospectRequest;
use iams_oidc::login::{LoginOutcome, PasswordForm};
use serde_json::json;
use std::collections::BTreeSet;

const TTL: u64 = 10 * 60;

/// IAMS asks again for some seconds whether a key keeper is known by now. That would take
/// long here. The database needs a clock that goes on by itself.
fn no_waiting() {
    if std::env::var("IAMS_TEST_STORE").as_deref() != Ok("postgres") {
        tokio::time::pause();
    }
}

impl H {
    fn count(&self, action: &str) -> usize {
        let records = self.audit.records();
        records.iter().filter(|r| r.action == action).count()
    }

    /// What was tried, for each alarm.
    fn alarms(&self) -> Vec<String> {
        let records = self.audit.records();
        let alarms = records
            .iter()
            .filter(|r| r.action == "system.keeper_alarm")
            .map(|r| r.details["tried_to"].clone());
        alarms.collect()
    }

    /// Signed with the key for tokens, as the thief likes it.
    fn forged(&self, claims: &impl serde::Serialize) -> String {
        jwt::issue(self.p.keys.active(), jwt::TYP_ACCESS_TOKEN, claims).unwrap()
    }

    /// Whether the API, UserInfo and introspection take it. They have to agree.
    async fn takes(&self, token: &str) -> bool {
        let bearer = format!("Bearer {token}");
        let api = self.p.authenticate_bearer(Some(&*bearer), "openid").await;
        let api = match api.unwrap() {
            Ok(_) => true,
            Err(BearerError::InvalidToken(_)) => false,
            Err(e) => panic!("{e:?}"),
        };
        let info = self.p.userinfo(Some(&*bearer)).await.unwrap();
        let request = IntrospectRequest {
            token: Some(token.into()),
            ..Default::default()
        };
        let about = self.p.introspect(request, web_creds(self), None).await;
        assert_eq!(info.is_ok(), api);
        assert_eq!(about.unwrap()["active"], api);
        api
    }

    /// The next start, with no more in the log than that.
    fn starting_after(&self, log: &[Record]) -> LocalAuthority {
        let rules = Rules::new(&self.p.config, false, None);
        let (keys, hasher) = (self.p.keys.clone(), self.p.hasher.clone());
        let (clock, audit) = (self.clock.clone(), self.p.audit.clone());
        LocalAuthority::new(test_keys(keys), hasher, rules, clock, audit).with_history(log)
    }

    /// Another process with all the keys, somewhere else, which nobody knows of. It has an
    /// audit log of its own.
    fn thief(&self) -> Arc<LocalAuthority> {
        let rules = Rules::new(&self.p.config, false, None);
        let log = Arc::new(AuditLog::new(
            [7; 32],
            Box::new(MemorySink::default()),
            None,
        ));
        let (keys, hasher) = (self.p.keys.clone(), self.p.hasher.clone());
        let clock = self.clock.clone();
        Arc::new(LocalAuthority::new(
            test_keys(keys),
            hasher,
            rules,
            clock,
            log,
        ))
    }
}

/// An honest token, and what it says. The first minute is over: whoever has marked nothing
/// yet has been heard by then.
async fn genuine(h: &H) -> (String, AccessClaims) {
    let token = sign_in_web(h, "openid").await.access_token;
    let claims = h.p.verify_access_token(&token).unwrap();
    h.clock.advance(60);
    (token, claims)
}

/// The mark in something that a key keeper has made, as it is in there.
fn mark_in(json: &[u8]) -> String {
    let json = std::str::from_utf8(json).unwrap();
    let at = json.rfind(",\"run\":").unwrap();
    json[at..].into()
}

/// Signed by the thief, with a mark that they have found somewhere.
fn forged_with(h: &H, claims: &AccessClaims, mark: &str) -> String {
    let json = json!(claims).to_string();
    let json = format!("{}{mark}", json.strip_suffix('}').unwrap());
    jwt::issue_json(h.p.keys.active(), jwt::TYP_ACCESS_TOKEN, json.as_bytes()).unwrap()
}

#[tokio::test]
async fn a_token_that_no_key_keeper_has_made_is_good_for_nothing() {
    no_waiting();
    for has_mark in [false, true] {
        let h = harness().await;
        let (token, claims) = genuine(&h).await;
        assert!(h.takes(&token).await);
        // The same person, a minute more.
        let longer = AccessClaims {
            exp: claims.exp + 60,
            ..claims
        };
        let mark = mark_in(&jwt::payload(&token).unwrap());
        let forged = match has_mark {
            true => forged_with(&h, &longer, &mark),
            false => h.forged(&longer),
        };
        // It passes for one everywhere where only the signature counts.
        assert!(h.p.verify_access_token(&forged).is_ok());
        assert!(!h.takes(&forged).await);
        assert_eq!(h.alarms(), [COPIED_KEYS]);
        assert!(h.takes(&token).await);
    }

    // Nobody who doesn't have the keys can set that off.
    let h = harness().await;
    let (token, claims) = genuine(&h).await;
    let longer = AccessClaims {
        exp: claims.exp + 60,
        ..claims
    };
    let mut parts: Vec<_> = token.split('.').collect();
    let other = iams_crypto::b64::encode(json!(longer).to_string());
    parts[1] = &other;
    let changed = format!("Bearer {}", parts.join("."));
    let api = h.p.authenticate_bearer(Some(&*changed), "openid").await;
    assert!(api.unwrap().is_err());
    assert!(h.alarms().is_empty());
}

/// It says that it is from before there were marks, and doesn't end for a day.
#[tokio::test]
async fn no_token_is_good_for_a_day() {
    no_waiting();
    let h = harness().await;
    let (_, claims) = genuine(&h).await;
    let iat = claims.iat - 1;
    for (exp, alarms) in [(iat + 3600, 0), (iat + 3601, 1)] {
        let old = AccessClaims {
            iat,
            exp,
            ..claims.clone()
        };
        // The first one may be from before the settings changed.
        h.takes(&h.forged(&old)).await;
        assert_eq!(h.alarms().len(), alarms);
    }
}

/// The server may be somebody else's by now, or have forgotten to look.
#[tokio::test]
async fn the_key_keeper_looks_for_itself() {
    no_waiting();
    let h = harness().await;
    let (_, claims) = genuine(&h).await;
    let alice = h.p.store.user(h.user.id).await.unwrap().unwrap();
    let mut after = alice.clone();
    after.display_name = Some("Mallory".into());
    let caller = |token: String| Caller {
        user: alice.clone(),
        roles: vec![],
        token,
        ticket: None,
        possession: None,
    };
    let forged = AccessClaims {
        scope: "openid iams:account".into(),
        ..claims
    };
    let proof = Proof::Token(Box::new(caller(h.forged(&forged))));
    let changed =
        h.p.authority
            .change_user(Some(alice.into()), after.into(), proof);
    assert!(matches!(changed, Err(Refusal::Expired)), "{changed:?}");
    assert_eq!(h.alarms(), [COPIED_KEYS]);
}

/// The thief runs IAMS with the copy. As long as it is none of the instances here, nobody
/// believes in it, and a minute later everybody knows.
#[tokio::test]
async fn a_key_keeper_that_nobody_knows_is_none() {
    no_waiting();
    let h = harness().await;
    let (_, claims) = genuine(&h).await;
    let thief = h.thief();
    let link = ask(&thief).alert_link(h.user.id, "x".into()).unwrap();
    let json = SealKey::new(&[9; 32]).open(b"iams/alert-link/v1", &link);
    // That mark is for something else, but nobody can say so who doesn't know the key.
    let forged = forged_with(&h, &claims, &mark_in(&json.unwrap()));
    assert!(!h.takes(&forged).await);
    let origin = || h.p.authority.origin_of_token(forged.clone()).unwrap();
    assert_eq!(origin(), TokenOrigin::Unknown);
    assert!(matches!(
        h.p.authority.open_alert_link(link),
        Err(Refusal::Expired)
    ));
    h.clock.advance(59);
    h.p.authority.notices().unwrap();
    assert!(h.alarms().is_empty(), "it may have started a moment ago");
    h.clock.advance(1);
    h.p.authority.notices().unwrap();
    assert_eq!(h.alarms(), [COPIED_KEYS]);

    // To be believed, it has to write to the store. Then everybody hears of it.
    let before = h.audit.records().len();
    h.introduce(&thief);
    let records = h.audit.records();
    let new: Vec<_> = records[before..].iter().map(|r| &*r.action).collect();
    assert_eq!(new, ["system.run_elsewhere", "system.instance_joined"]);
    assert_eq!(origin(), TokenOrigin::Copy);
}

/// Two instances behind a load balancer. One of them has just started.
#[tokio::test]
async fn a_new_instance_is_known_within_seconds() {
    no_waiting();
    let h = harness().await;
    genuine(&h).await;
    let other = h.thief();
    // The same accounts, with that key keeper.
    let mut there = harness().await;
    (there.web_secret, there.user) = (h.web_secret.clone(), h.user.clone());
    there.p = h.p.clone();
    there.p.authority = other.clone();
    let token = sign_in_web(&there, "openid").await.access_token;
    let later = async {
        tokio::time::sleep(std::time::Duration::from_secs(4)).await;
        h.introduce(&other);
    };
    let (takes, ()) = tokio::join!(h.takes(&token), later);
    assert!(takes);
    h.clock.advance(100);
    h.p.authority.notices().unwrap();
    assert!(h.alarms().is_empty());
    assert_eq!(h.count("system.run_elsewhere"), 1);
}

/// An instance that has come later than another one, and doesn't know yet which version that
/// has. Its log is its own.
fn later(h: &mut H) {
    let other = h.thief();
    other.has_begun().unwrap();
    let end = ask(&other).audit_end().unwrap().unwrap().sealed;
    let sink = Arc::new(MemorySink::default());
    h.audit = sink.clone();
    h.p.audit = Arc::new(AuditLog::new([8; 32], Box::new(sink), None));
    let authority = h.starting();
    authority.has_begun().unwrap();
    ask(&authority).check_audit_ends(vec![end]).unwrap();
    ask(&authority).open_for_business().unwrap();
    let authority = Arc::new(authority);
    (h.p.authority, h.authority) = (authority.clone(), authority);
}

/// What an instance of an earlier version says every few seconds.
fn sign_of_an_earlier_version(h: &H) -> String {
    let sign = ask(&h.thief()).tell_keepers(None, vec![]).unwrap().sign;
    let seal = SealKey::new(&[9; 32]);
    let context = b"iams: a key keeper is there";
    let mut says: serde_json::Value =
        serde_json::from_slice(&seal.open(context, &sign).unwrap()).unwrap();
    says.as_object_mut().unwrap().remove("began").unwrap();
    seal.seal(context, says.to_string().as_bytes())
}

/// Whoever has the keys and can write to the store says that there is an instance of an
/// earlier version. It is on record, and what has no mark isn't any better for it.
#[tokio::test]
async fn nobody_can_say_later_that_there_is_an_earlier_version() {
    no_waiting();
    // A new instance may have come to others that have one. The first of all can't have.
    for (was_first, after, alarms) in [
        (false, 24 * 3600 - 61, 0),
        (false, 24 * 3600 - 60, 1),
        (true, 0, 1),
    ] {
        let mut h = harness().await;
        if !was_first {
            later(&mut h);
        }
        genuine(&h).await;
        h.clock.advance(after);
        let sign = sign_of_an_earlier_version(&h);
        let heard = h.p.authority.hear_keepers(vec![], Some(vec![sign]));
        assert_eq!(heard.unwrap().strange, 0);
        assert_eq!(h.count("system.run_elsewhere"), 1 - alarms);
        assert_eq!(h.count("system.instance_joined"), alarms);

        let now = h.clock.now();
        let claims = AccessClaims {
            iat: now,
            exp: now + TTL,
            ..genuine(&h).await.1
        };
        assert_eq!(h.takes(&h.forged(&claims)).await, alarms == 0);
        assert_eq!(h.alarms().len(), alarms);
    }
}

/// People who use IAMS while it gets this version don't notice.
#[tokio::test]
async fn tokens_from_before_are_good_until_they_end() {
    no_waiting();
    let h = harness().await;
    let now = h.clock.now();
    let claims = |iat: u64| AccessClaims {
        iss: h.p.config.issuer.clone(),
        sub: h.user.id,
        aud: h.p.config.issuer.clone(),
        exp: iat + 2 * TTL,
        iat,
        jti: "1".into(),
        client_id: "web".into(),
        scope: "openid".into(),
        tid: h.user.tenant_id,
        auth_time: iat,
        amr: vec!["pwd".into()],
        cnf: None,
        net: None,
        settled: false,
    };
    // Nothing has a mark yet.
    let before = h.forged(&claims(now));
    assert!(h.takes(&before).await);
    h.clock.advance(5);
    genuine(&h).await;
    assert!(h.takes(&before).await);
    assert!(h.alarms().is_empty());
    // For the thief as well, but no longer than that.
    h.clock.advance(TTL - 65);
    assert!(h.takes(&before).await);
    h.clock.advance(1);
    let origin = h.p.authority.origin_of_token(before).unwrap();
    assert_eq!(origin, TokenOrigin::Unknown);
    let late = h.forged(&claims(now + 6));
    assert!(!h.takes(&late).await);
    assert_eq!(h.alarms(), [COPIED_KEYS]);
}

#[tokio::test]
async fn links_that_nobody_has_sent_open_nothing() {
    no_waiting();
    let h = harness().await;
    let mut dana = User::new(h.user.tenant_id, "dana".into(), h.clock.now());
    dana.email = Some("dana@acme.example".into());
    dana.status = UserStatus::Active;
    let dana = h.signed(dana);
    let seal = SealKey::new(&[9; 32]);
    let now = h.clock.now();
    genuine(&h).await;

    let link = h.p.authority.alert_link(h.user.id, "x".into()).unwrap();
    assert!(h.p.authority.open_alert_link(link).is_ok());
    let made_up = json!({ "u": h.user.id, "k": "x", "t": now + 60 });
    let link = seal.seal(b"iams/alert-link/v1", made_up.to_string().as_bytes());
    let opened = h.p.authority.open_alert_link(link);
    assert!(matches!(opened, Err(Refusal::Wrong(_))), "{opened:?}");
    assert_eq!(h.alarms(), [COPIED_KEYS]);

    let h2 = harness().await;
    genuine(&h2).await;
    let invited = h2.p.authority.invitation(dana.clone().into()).unwrap();
    assert!(h2.p.authority.open_invitation(invited).is_ok());
    let email = iams_crypto::hash::fingerprint("dana@acme.example");
    let made_up = json!({ "u": dana.id, "e": email, "t": now + 60 });
    let link = seal.seal(b"iams/invitation/v1", made_up.to_string().as_bytes());
    let opened = h2.p.authority.open_invitation(link.clone());
    assert!(matches!(opened, Err(Refusal::Wrong(_))), "{opened:?}");
    let typed = PASSWORD.into();
    let chosen =
        h2.p.authority
            .choose_first_password(dana.into(), link, typed);
    assert!(chosen.is_err());
    assert_eq!(h2.alarms(), [COPIED_KEYS]);
}

const MINUTE: u64 = 60;
const HOUR: u64 = 60 * MINUTE;

/// The process that has the store lists everything in it now and then, and shows what the
/// key keeper wants to have a look at.
async fn list_store(h: &H, authority: &LocalAuthority) {
    let mut part = StoreList {
        begins: true,
        ..StoreList::default()
    };
    for kind in RecordKind::ALL {
        let all = h.p.store.list_records(kind, None, 1000).await.unwrap();
        part.records.extend(all.into_iter().map(|l| (kind, l)));
    }
    let mut shown = Contents::default();
    for (kind, id) in ask(authority).list_store(part).unwrap() {
        match kind {
            RecordKind::Account => {
                let user = h.p.store.user(id.parse().unwrap()).await.unwrap();
                shown.users.extend(user);
            }
            RecordKind::Application => {
                shown.clients.extend(h.p.store.client(&id).await.unwrap());
            }
            RecordKind::Role => {
                let roles = h.p.store.list_roles(h.user.tenant_id).await.unwrap();
                let role = roles.into_iter().find(|r| r.id.to_string() == id);
                shown.roles.extend(role);
            }
        }
    }
    ask(authority).look_at(shown).unwrap();
    let end = StoreList {
        ends: true,
        ..StoreList::default()
    };
    ask(authority).list_store(end).unwrap();
}

/// What the store has from others, for a key keeper that is there and hears it.
fn exchange(one: &LocalAuthority, two: &LocalAuthority) {
    let mut got = None;
    let mut messages = Vec::new();
    let sign = loop {
        let told = ask(one).tell_keepers(got, vec![]).unwrap();
        let Some((number, message)) = told.message else {
            break told.sign;
        };
        messages.push(message);
        got = Some(number);
    };
    ask(two).hear_keepers(messages, None).unwrap();
    ask(two).hear_keepers(vec![], Some(vec![sign])).unwrap();
}

/// Nobody else has anything to say.
fn hears_nothing(authority: &LocalAuthority) {
    ask(authority).hear_keepers(vec![], Some(vec![])).unwrap();
}

/// IAMS after a start, with everything in the store on record, and whether it knows that
/// nobody else uses the store.
async fn started(h: &mut H, is_alone: bool) -> Arc<LocalAuthority> {
    let authority = h.starting().alone(is_alone);
    authority.has_begun().unwrap();
    ask(&authority).open_for_business().unwrap();
    let authority = Arc::new(authority);
    list_store(h, &authority).await;
    (h.p.authority, h.authority) = (authority.clone(), authority.clone());
    authority
}

fn details<'a>(records: &'a [Record], action: &str, name: &str) -> Vec<&'a str> {
    let all = records.iter().filter(|r| r.action == action);
    all.map(|r| &*r.details[name]).collect()
}

/// Whoever has the copy and can write to the store gives an account another password. They
/// don't start IAMS, or it would be on record that there is another instance.
async fn forge(h: &H, change: impl FnOnce(&mut User)) -> User {
    let alice = h.p.store.user(h.user.id).await.unwrap().unwrap();
    let mut after = alice.clone();
    change(&mut after);
    let forged = ask(&h.thief())
        .change_user(Some(alice.into()), after.into(), Proof::Setup)
        .unwrap();
    h.p.store.update_user(*forged.clone()).await.unwrap();
    *forged
}

async fn signs_in(h: &H, with: &str) -> bool {
    let (_, challenge) = pkce();
    let (pending, cookie) = start(h, "web", WEB_REDIRECT, "openid", &challenge).await;
    let form = PasswordForm {
        pending,
        username: "alice".into(),
        password: with.into(),
        sealed: String::new(),
    };
    let from = Some("203.0.113.9".into());
    let done = h.p.submit_password(form, Some(&cookie), from).await;
    matches!(done, Ok(LoginOutcome::Redirect(..)))
}

const THEIRS: &str = "what the thief has chosen";

#[tokio::test]
async fn an_account_that_somebody_else_has_signed_opens_nothing() {
    no_waiting();
    for is_alone in [true, false] {
        let mut h = harness().await;
        let authority = started(&mut h, is_alone).await;
        assert!(signs_in(&h, PASSWORD).await);
        let hash = h.p.hasher.hash(THEIRS).unwrap();
        let forged = forge(&h, |alice| alice.password_hash = Some(hash)).await;
        // Another instance may have signed it that has just started. Then this one hears of
        // that within a minute. Until then, it is good for nothing either, and nobody can
        // make a genuine version from it.
        for with in [THEIRS, PASSWORD] {
            assert!(!signs_in(&h, with).await);
        }
        let mut after = forged.clone();
        after.display_name = Some("Alice".into());
        let signed = ask(&h.authority).change_user(
            Some(forged.clone().into()),
            after.into(),
            Proof::Nothing,
        );
        assert!(matches!(signed, Err(Refusal::Outdated)), "{signed:?}");
        if !is_alone {
            hears_nothing(&authority);
            h.clock.advance(MINUTE - 1);
            hears_nothing(&authority);
            assert!(h.alarms().is_empty());
            h.clock.advance(1);
            hears_nothing(&authority);
        }
        assert_eq!(h.alarms(), [COPIED_KEYS]);
        let records = h.audit.records();
        assert_eq!(details(&records, FORGED, "names"), ["alice"]);
        let id = format!("{}={}=", h.user.id, forged.card.serial);
        assert!(details(&records, FORGED, "ids")[0].starts_with(&id));
        for with in [THEIRS, PASSWORD] {
            assert!(!signs_in(&h, with).await);
        }
        // Once is enough, and the next start knows it.
        for _ in 0..2 {
            h.clock.advance(HOUR);
            list_store(&h, &h.authority).await;
            hears_nothing(&h.authority);
            assert_eq!(h.count(FORGED), 1);
            let refused = ask(&h.authority).as_it_is(forged.clone().into());
            assert!(matches!(refused, Err(Refusal::Outdated)), "{refused:?}");
            started(&mut h, is_alone).await;
        }
        // Somebody at the machine can put it right.
        let setup = h.starting();
        let forged = h.p.store.user(h.user.id).await.unwrap().unwrap();
        let mut better = forged.clone();
        better.password_hash = Some(h.p.hasher.hash(PASSWORD).unwrap());
        // Nothing becomes genuine because somebody has changed something else about it.
        assert!(!setup.has_made(&forged));
        let changed =
            ask(&setup).change_user(Some(forged.into()), better.clone().into(), Proof::Setup);
        assert!(matches!(changed, Err(Refusal::Outdated)), "{changed:?}");
        let better = ask(&setup).change_user(None, better.into(), Proof::Setup);
        h.p.store.update_user(*better.unwrap()).await.unwrap();
        started(&mut h, is_alone).await;
        assert!(signs_in(&h, PASSWORD).await);
        assert_eq!(h.count(FORGED), 1);
        assert_eq!(h.count(UNCLEAR), 0);
    }
}

const FORGED: &str = "system.records_forged";
const UNCLEAR: &str = "system.records_unclear";

/// It allows nothing.
fn role(h: &H, name: &str) -> Role {
    Role {
        id: RoleId::generate(),
        tenant_id: h.user.tenant_id,
        name: name.into(),
        description: None,
        permissions: [].into(),
        created_at: 1,
        card: Card::default(),
    }
}

/// An application gets another name, and a role that people have makes them administrators.
#[tokio::test]
async fn roles_and_applications_count_as_little() {
    no_waiting();
    let mut h = harness().await;
    let reader = ask(&h.setup).sign_role(role(&h, "reader"), Proof::Setup);
    let reader = reader.unwrap();
    h.p.store.create_role(reader.clone()).await.unwrap();
    let mut alice = h.p.store.user(h.user.id).await.unwrap().unwrap();
    alice.give_role(reader.id, None);
    h.put_user(alice).await;
    started(&mut h, true).await;
    let token = sign_in_web(&h, "openid").await.access_token;
    let alice = h.p.store.user(h.user.id).await.unwrap().unwrap();
    let as_alice = |h: &H, role: &Role| {
        let mut after = alice.clone();
        after.display_name = Some("A.".into());
        let caller = Caller {
            user: alice.clone(),
            roles: vec![role.clone()],
            token: token.clone(),
            ticket: None,
            possession: None,
        };
        let proof = Proof::Token(Box::new(caller));
        let (before, after) = (Some(alice.clone().into()), after.into());
        ask(&h.authority).change_user(before, after, proof)
    };
    let changed = as_alice(&h, &reader);
    assert!(!matches!(changed, Err(Refusal::Outdated)), "{changed:?}");

    let web = h.p.store.client("web").await.unwrap().unwrap();
    let mut forged = web.clone();
    forged.name = "Acme Payroll".into();
    let forged = ask(&h.thief()).change_client(Some(web), forged, Proof::Setup);
    h.p.store.update_client(forged.unwrap()).await.unwrap();
    let all = [Permission::parse(builtin::USERS_WRITE).unwrap()];
    let forged = Role {
        permissions: all.into(),
        ..reader
    };
    let forged = ask(&h.thief()).sign_role(forged, Proof::Setup).unwrap();
    let names = |h: &H| {
        let records = h.audit.records();
        let names = details(&records, FORGED, "names").into_iter();
        names.map(String::from).collect::<Vec<_>>()
    };
    let changed = as_alice(&h, &forged);
    assert!(matches!(changed, Err(Refusal::Outdated)), "{changed:?}");
    assert_eq!(names(&h), ["reader"]);

    // Neither a start nor a command goes on from them.
    let setup = h.starting();
    let app = h.p.store.client("web").await.unwrap().unwrap();
    assert!(!setup.has_made(&app) && !setup.has_made(&forged) && setup.has_made(&alice));
    let changed = OAuthClient {
        redirect_uris: vec!["https://elsewhere.example/cb".into()],
        ..app.clone()
    };
    let changed = ask(&setup).change_client(Some(app), changed, Proof::Setup);
    assert!(matches!(changed, Err(Refusal::Outdated)), "{changed:?}");

    // Nobody gets as far as typing a password.
    let (_, challenge) = pkce();
    let request = params("web", WEB_REDIRECT, "openid", &challenge);
    assert!(h.p.authorize(request).await.is_err());
    list_store(&h, &h.authority).await;
    assert_eq!(names(&h), ["reader", "Acme Payroll"]);
    // The first one is about what a reader wanted to do.
    assert_eq!(h.alarms()[1..], [COPIED_KEYS]);
}

/// What honest instances sign counts at once at the others, and is no alarm for anybody.
#[tokio::test]
async fn what_another_instance_signs_is_its_own() {
    no_waiting();
    let mut h = harness().await;
    let one = started(&mut h, false).await;
    let two = h.thief();
    ask(&two).open_for_business().unwrap();
    h.clock.advance(MINUTE);
    exchange(&two, &one);
    assert_eq!(h.count("system.instance_joined"), 1);

    let change = |by: Arc<LocalAuthority>, to: &str| {
        let (store, id) = (h.p.store.clone(), h.user.id);
        let hash = h.p.hasher.hash(to).unwrap();
        async move {
            let alice = store.user(id).await.unwrap().unwrap();
            let mut after = alice.clone();
            after.password_hash = Some(hash);
            let changed = ask(&by).change_user(Some(alice.into()), after.into(), Proof::Setup);
            *changed.unwrap()
        }
    };
    // One that this one knows, as when somebody has just changed their password there.
    let starting = h.thief();
    exchange(&starting, &one);
    let changed = change(starting.clone(), THEIRS).await;
    h.p.store.update_user(changed).await.unwrap();
    assert!(signs_in(&h, THEIRS).await);
    // One that has begun a moment ago.
    let newer = h.thief();
    let changed = change(newer.clone(), PASSWORD).await;
    h.p.store.update_user(changed).await.unwrap();
    assert!(!signs_in(&h, PASSWORD).await);
    exchange(&newer, &one);
    assert!(signs_in(&h, PASSWORD).await);
    // The server there has left the mark out. The key keepers tell each other all the same.
    for mark in [None, Some("abc".to_string()), Some("a.b".to_string())] {
        let mut changed = change(starting.clone(), THEIRS).await;
        let real = std::mem::replace(&mut changed.card.mark, mark);
        assert!(real.is_some());
        h.p.store.update_user(changed).await.unwrap();
        assert!(!signs_in(&h, THEIRS).await);
        exchange(&starting, &one);
        assert!(signs_in(&h, THEIRS).await);
    }
    for secs in [30, 30, HOUR] {
        h.clock.advance(secs);
        hears_nothing(&one);
        list_store(&h, &one).await;
        assert!(signs_in(&h, THEIRS).await);
    }
    assert!(h.alarms().is_empty());
    assert_eq!(h.count(FORGED) + h.count(UNCLEAR), 0);
    // They have another log each, so there are four of them.
    assert_eq!(h.count("system.instance_joined"), 3);

    // It says that it is one, but whoever knows that there is none doesn't believe it.
    let alone = started(&mut h, true).await;
    let forged = forge(&h, |alice| alice.display_name = Some("Mallory".into())).await;
    exchange(&starting, &alone);
    let refused = ask(&alone).as_it_is(forged.into());
    assert!(matches!(refused, Err(Refusal::Outdated)), "{refused:?}");
    assert_eq!(h.alarms(), [COPIED_KEYS]);
}

/// During an update, some instances sign without a mark, and people who have just changed their
/// password there don't have to wait. That ends with the last one of them.
#[tokio::test]
async fn what_an_earlier_version_signs_counts_during_the_update() {
    no_waiting();
    let mut h = harness().await;
    later(&mut h);
    list_store(&h, &h.authority).await;
    let change = async |to: &str| {
        let hash = h.p.hasher.hash(to).unwrap();
        let changed = forge(&h, |alice| alice.password_hash = Some(hash)).await;
        let mut changed = h.p.store.user(changed.id).await.unwrap().unwrap();
        changed.card.mark = None;
        h.p.store.update_user(changed).await.unwrap();
        signs_in(&h, to).await
    };
    // Nobody has said yet that they are there.
    assert!(!change(THEIRS).await);
    let hear = |h: &H| {
        let sign = sign_of_an_earlier_version(h);
        ask(&h.authority).hear_keepers(vec![], Some(vec![sign]))
    };
    hear(&h).unwrap();
    assert!(change(THEIRS).await);
    h.clock.advance(HOUR);
    assert!(change(THEIRS).await);
    // The same for what it takes away.
    let seal = SealKey::new(&[9; 32]);
    let now = h.clock.now();
    let message = json!({
        "from": "old", "number": 1, "at": now, "news": [{"Signed": {
            "kind": "account", "target": "somebody", "changes": "disabled",
            "serial": now, "at": now, "fingerprint": "x",
        }}],
    });
    let context = b"iams: from one key keeper to the others";
    let message = seal.seal(context, message.to_string().as_bytes());
    ask(&h.authority).hear_keepers(vec![message], None).unwrap();
    let records = h.audit.records();
    let mut elsewhere = records
        .iter()
        .filter(|r| r.action == "record.signed_elsewhere");
    let heard = elsewhere.next_back().unwrap();
    assert!(!heard.details.contains_key("unmarked"), "{heard:?}");
    list_store(&h, &h.authority).await;
    h.clock.advance(MINUTE);
    hear(&h).unwrap();
    assert!(change(PASSWORD).await);
    assert!(h.alarms().is_empty());
    assert_eq!(h.count(FORGED) + h.count(UNCLEAR), 0);
    // By then, it has been updated or switched off.
    h.clock.advance(7 * 24 * HOUR);
    hear(&h).unwrap();
    assert!(!change(THEIRS).await);
}

/// The thief says that it was an instance that everybody knows. They have its name, but not
/// its mark.
#[tokio::test]
async fn nobody_can_speak_for_another_instance() {
    no_waiting();
    let mut h = harness().await;
    let one = started(&mut h, false).await;
    let two = h.thief();
    ask(&two)
        .sign_role(role(&h, "helper"), Proof::Setup)
        .unwrap();
    ask(&two).open_for_business().unwrap();
    h.clock.advance(MINUTE);
    let told = ask(&two).tell_keepers(None, vec![]).unwrap();
    exchange(&two, &one);

    let forged = forge(&h, |alice| {
        alice.email = Some("mallory@evil.example".into())
    })
    .await;
    let fingerprint = iams_crypto::hash::fingerprint(&forged.card.signature);
    let version = iams_crypto::b64::encode(&iams_crypto::b64::decode(&fingerprint).unwrap()[..16]);
    let seal = SealKey::new(&[9; 32]);
    let context = b"iams: from one key keeper to the others";
    let now = h.clock.now();
    let message = json!({
        "from": "two", "number": 1, "at": now, "news": [{"Signed": {
            "kind": "account", "target": h.user.id, "changes": "disabled, enabled",
            "serial": forged.card.serial, "at": now, "fingerprint": fingerprint,
        }}], "versions": [version],
    });
    // The thief can read everything in the database.
    let mark = mark_in(&seal.open(context, &told.message.unwrap().1).unwrap());
    let message = message.to_string();
    let with_mark = format!("{}{mark}", message.strip_suffix('}').unwrap());
    let messages = [message, with_mark].map(|m| seal.seal(context, m.as_bytes()));
    let heard = ask(&one).hear_keepers(messages.to_vec(), None).unwrap();
    assert_eq!(heard.strange, 0);
    assert!(!signs_in(&h, PASSWORD).await);
    h.clock.advance(MINUTE);
    hears_nothing(&one);
    // The real one may have signed it, as long as it hasn't said anything since then.
    assert_eq!(h.count(FORGED), 0);
    exchange(&two, &one);
    assert_eq!(h.count(FORGED), 1);
    assert_eq!(h.alarms(), [COPIED_KEYS]);
    // What was said to be taken away is gone, whoever has said so. It explains nothing, also
    // after a start.
    let records = h.audit.records();
    assert_eq!(
        details(&records, "record.signed_elsewhere", "unmarked"),
        ["yes"]
    );
    started(&mut h, false).await;
    assert!(!signs_in(&h, PASSWORD).await);
}

/// An instance has ended a moment after it had begun, and before anybody knew of it. It may
/// have signed something. Whoever has the keys could say so as well.
#[tokio::test]
async fn nobody_gets_in_because_an_instance_has_crashed() {
    no_waiting();
    // A quarter of an hour later there is a list without it, so it can't have.
    for (is_listed, action) in [(false, UNCLEAR), (true, FORGED)] {
        let mut h = harness().await;
        let one = started(&mut h, false).await;
        let two = h.thief();
        ask(&two).open_for_business().unwrap();
        h.clock.advance(MINUTE);
        exchange(&two, &one);
        h.clock.advance(20 * MINUTE);
        if is_listed {
            list_store(&h, &one).await;
        }
        forge(&h, |alice| alice.display_name = Some("Alice A.".into())).await;
        assert!(!signs_in(&h, PASSWORD).await);
        h.clock.advance(MINUTE);
        hears_nothing(&one);
        assert!(!signs_in(&h, PASSWORD).await);
        assert_eq!(details(&h.audit.records(), action, "names"), ["alice"]);
        assert_eq!(h.count(FORGED) + h.count(UNCLEAR), 1);
        assert_eq!(h.alarms().len(), usize::from(is_listed));
    }
}

/// Somebody has cut off the end of the log, or the machine has lost it. Then nobody knows whose
/// that is. If nothing is missing, it is clear enough.
#[tokio::test]
async fn a_log_that_was_cut_leaves_it_open() {
    no_waiting();
    for (was_cut, action) in [(true, UNCLEAR), (false, FORGED)] {
        let mut h = harness().await;
        let one = started(&mut h, true).await;
        let stop = |h: &H| {
            let event = Event::new("system", "system.stop", Outcome::Success);
            h.p.audit.record(h.clock.now(), event).unwrap();
            ask(&one).audit_end().unwrap().unwrap().sealed
        };
        let before = stop(&h);
        let log = h.audit.records();
        h.clock.advance(HOUR);
        let after = stop(&h);
        forge(&h, |alice| alice.display_name = Some("Mallory".into())).await;
        let next = h.starting_after(&log).alone(true);
        ask(&next)
            .check_audit_ends(vec![if was_cut { after } else { before }])
            .unwrap();
        assert_eq!(h.count("system.audit_log_cut"), usize::from(was_cut));
        ask(&next).open_for_business().unwrap();
        let next = Arc::new(next);
        list_store(&h, &next).await;
        (h.p.authority, h.authority) = (next.clone(), next);
        assert!(!signs_in(&h, PASSWORD).await);
        assert_eq!(details(&h.audit.records(), action, "names"), ["alice"]);
        assert_eq!(h.count(FORGED) + h.count(UNCLEAR), 1);
    }
}

/// The same when nobody has heard of it since this one has started: the store says that it was
/// there.
#[tokio::test]
async fn whoever_was_there_before_the_start_may_have_crashed() {
    no_waiting();
    for (was_there, action) in [(true, UNCLEAR), (false, FORGED)] {
        let mut h = harness().await;
        started(&mut h, false).await;
        let two = h.thief();
        two.has_begun().unwrap();
        let end = ask(&two).audit_end().unwrap().unwrap().sealed;
        // This one hasn't crashed.
        let event = Event::new("system", "system.stop", Outcome::Success);
        h.p.audit.record(h.clock.now(), event).unwrap();
        let next = h.starting();
        let kept = Vec::from_iter(was_there.then_some(end));
        ask(&next).check_audit_ends(kept).unwrap();
        ask(&next).open_for_business().unwrap();
        let next = Arc::new(next);
        (h.p.authority, h.authority) = (next.clone(), next.clone());
        // Nobody has seen the store without it since then.
        forge(&h, |alice| alice.display_name = Some("Alice A.".into())).await;
        list_store(&h, &next).await;
        h.clock.advance(MINUTE);
        hears_nothing(&next);
        assert_eq!(details(&h.audit.records(), action, "names"), ["alice"]);
        assert_eq!(h.count(FORGED) + h.count(UNCLEAR), 1);
    }
}

/// The machine has lost power, and its disk the last lines of the log. What IAMS signed then
/// is its own all the same.
#[tokio::test]
async fn whatever_has_a_mark_needs_no_line_in_the_log() {
    no_waiting();
    for has_mark in [true, false] {
        let mut h = harness().await;
        started(&mut h, true).await;
        h.clock.advance(HOUR);
        let setup = h.starting();
        let alice = h.p.store.user(h.user.id).await.unwrap().unwrap();
        let mut after = alice.clone();
        after.password_hash = Some(h.p.hasher.hash(THEIRS).unwrap());
        let changed = ask(&setup).change_user(Some(alice.into()), after.into(), Proof::Setup);
        let mut changed = *changed.unwrap();
        changed.card.mark = changed.card.mark.filter(|_| has_mark);
        h.p.store.update_user(changed.clone()).await.unwrap();

        let mut log = h.audit.records();
        let last = log.iter().rposition(|r| r.action == "record.signed");
        log.truncate(last.unwrap());
        assert_eq!(log.last().unwrap().action, "system.run_began");
        let next = h.starting_after(&log).alone(true);
        // Nor does a command.
        assert_eq!(next.has_made(&changed), has_mark);
        ask(&next).open_for_business().unwrap();
        let next = Arc::new(next);
        list_store(&h, &next).await;
        (h.p.authority, h.authority) = (next.clone(), next);
        assert_eq!(signs_in(&h, THEIRS).await, has_mark);
        assert_eq!(h.count(UNCLEAR), usize::from(!has_mark));
        assert_eq!(h.count(FORGED), 0);
    }
}

/// Somebody has set up an instance of their own. Where there is only one, theirs counts for
/// nothing: neither its tokens nor what it has signed, with a mark that is its own.
#[tokio::test]
async fn an_only_instance_believes_nobody() {
    no_waiting();
    for is_alone in [false, true] {
        let mut h = harness().await;
        let one = started(&mut h, is_alone).await;
        let (token, claims) = genuine(&h).await;
        assert!(h.takes(&token).await);
        let theirs = h.thief();
        exchange(&theirs, &one);
        // That somebody is there is on record either way.
        assert_eq!(h.count("system.instance_joined"), 1);
        let token = theirs.token_for_tests(&claims).unwrap();
        assert_eq!(h.takes(&token).await, !is_alone);

        let alice = h.p.store.user(h.user.id).await.unwrap().unwrap();
        let mut after = alice.clone();
        after.password_hash = Some(h.p.hasher.hash(THEIRS).unwrap());
        let changed = ask(&theirs).change_user(Some(alice.into()), after.into(), Proof::Setup);
        h.p.store.update_user(*changed.unwrap()).await.unwrap();
        exchange(&theirs, &one);
        assert_eq!(signs_in(&h, THEIRS).await, !is_alone);
        let alarms = h.alarms();
        assert_eq!(alarms.contains(&COPIED_KEYS.to_string()), is_alone);
    }
}

/// Even instances sharing a database and deployment keys need separate approval.
#[tokio::test]
async fn only_enrolled_keepers_introduce_runs_and_removal_survives_restart() {
    no_waiting();
    let mut h = harness().await;
    let local = KeeperSecret::generate();
    let peer = KeeperSecret::generate();
    let other = KeeperSecret::generate();
    let approved = BTreeSet::from([local.public(), peer.public()]);
    let alone = BTreeSet::from([local.public()]);
    let launch = |h: &H, trusted: &BTreeSet<KeeperKey>| {
        let rules = Rules::new(&h.p.config, false, None);
        let a = LocalAuthority::new(
            test_keys(h.p.keys.clone()),
            h.p.hasher.clone(),
            rules,
            h.clock.clone(),
            h.p.audit.clone(),
        )
        .with_membership(KeeperSecret::from_text(&local.to_text()).unwrap(), trusted)
        .unwrap()
        .with_history(&h.audit.records());
        a.has_begun().unwrap();
        ask(&a).open_for_business().unwrap();
        Arc::new(a)
    };
    let one = launch(&h, &approved);
    list_store(&h, &one).await;
    h.p.authority = one.clone();
    let (local_token, claims) = genuine(&h).await;
    let registered = Arc::try_unwrap(h.thief())
        .unwrap()
        .with_membership(peer, &approved)
        .unwrap();
    let other_public = other.public();
    let outside = Arc::try_unwrap(h.thief())
        .unwrap()
        .with_membership(other, &BTreeSet::from([other_public]))
        .unwrap();
    let legacy = h.thief();
    for sender in [&outside, &*legacy] {
        exchange(sender, &one);
        let token = sender.token_for_tests(&claims).unwrap();
        assert_eq!(
            ask(&one).origin_of_token(token).unwrap(),
            TokenOrigin::Unknown
        );
        let message = ask(sender)
            .exchange(Some("notice".into()), vec![])
            .unwrap()
            .to_tell
            .unwrap();
        let result = ask(&one).exchange(None, vec![message]).unwrap();
        assert_eq!(result.strange, 1);
        assert!(result.heard.is_empty());
    }
    assert_eq!(h.count("system.run_elsewhere"), 0);
    exchange(&registered, &one);
    let token = registered.token_for_tests(&claims).unwrap();
    assert!(h.takes(&token).await);
    let accepted = launch(&h, &approved);
    h.p.authority = accepted;
    assert!(h.takes(&token).await);
    let removed = launch(&h, &alone);
    h.p.authority = removed.clone();
    exchange(&registered, &removed);
    assert!(!h.takes(&token).await);
    assert!(h.takes(&local_token).await);
}

/// IAMS after a start with a list of approved keepers, this one among them.
async fn enrolled(h: &mut H, me: &KeeperSecret, trusted: &[KeeperKey]) -> Arc<LocalAuthority> {
    let authority = h.enrolling(me, trusted);
    begun(h, authority).await
}

async fn begun(h: &mut H, authority: LocalAuthority) -> Arc<LocalAuthority> {
    authority.has_begun().unwrap();
    ask(&authority).open_for_business().unwrap();
    let authority = Arc::new(authority);
    list_store(h, &authority).await;
    (h.p.authority, h.authority) = (authority.clone(), authority.clone());
    authority
}

impl H {
    fn enrolling(&self, me: &KeeperSecret, trusted: &[KeeperKey]) -> LocalAuthority {
        let rules = Rules::new(&self.p.config, false, None);
        let (keys, hasher) = (self.p.keys.clone(), self.p.hasher.clone());
        let (clock, audit) = (self.clock.clone(), self.p.audit.clone());
        LocalAuthority::new(test_keys(keys), hasher, rules, clock, audit)
            .with_membership(same(me), &trusted.iter().cloned().collect())
            .unwrap()
            .with_history(&self.audit.records())
    }
}

fn same(key: &KeeperSecret) -> KeeperSecret {
    KeeperSecret::from_text(&key.to_text()).unwrap()
}

/// The operators have approved these keepers, while IAMS was stopped.
fn approved(h: &H, keepers: &[KeeperKey]) {
    h.clock.advance(1);
    let keepers: Vec<_> = keepers.iter().map(ToString::to_string).collect();
    let list = Event::new("system", "system.operators_set", Outcome::Success);
    let list = list.detail("keepers", keepers.join(" "));
    h.p.audit.record(h.clock.now(), list).unwrap();
    h.clock.advance(1);
}

/// Some minutes later, with everything that is looked at now and then.
async fn some_minutes(h: &H, authority: &LocalAuthority) {
    for _ in 0..5 {
        h.clock.advance(MINUTE);
        hears_nothing(authority);
        list_store(h, authority).await;
        ask(authority).notices().unwrap();
    }
}

/// People still have what IAMS gave them before the operators approved the keepers. It is
/// good for nothing any more, but nobody has a copy of the keys because of that.
#[tokio::test]
async fn what_is_from_before_the_list_of_keepers_is_no_sign_of_a_copy() {
    no_waiting();
    let mut h = harness().await;
    started(&mut h, false).await;
    let (before, claims) = genuine(&h).await;
    // An earlier version has marked nothing.
    let unmarked = h.forged(&claims);
    let me = KeeperSecret::generate();
    let authority = enrolled(&mut h, &me, &[me.public()]).await;
    for old in [&before, &unmarked] {
        assert!(!h.takes(old).await);
    }
    some_minutes(&h, &authority).await;
    assert_eq!(h.alarms(), [""; 0]);
    // Whoever makes something without a mark now has a copy.
    let (_, claims) = genuine(&h).await;
    let forged = h.forged(&claims);
    assert!(!h.takes(&forged).await);
    assert_eq!(h.alarms(), [COPIED_KEYS]);
}

/// The same with a keeper that is no longer on the list: what it made before counts for
/// nothing, and what it makes from then on is an alarm.
#[tokio::test]
async fn what_is_from_a_removed_keeper_is_no_sign_of_a_copy() {
    no_waiting();
    let mut h = harness().await;
    let (me, other) = (KeeperSecret::generate(), KeeperSecret::generate());
    approved(&h, &[me.public(), other.public()]);
    let one = enrolled(&mut h, &me, &[me.public(), other.public()]).await;
    let (_, claims) = genuine(&h).await;
    let both = BTreeSet::from([me.public(), other.public()]);
    let two = Arc::try_unwrap(h.thief()).unwrap();
    let two = two.with_membership(other, &both).unwrap();
    exchange(&two, &one);
    let theirs = two.token_for_tests(&claims).unwrap();
    assert!(h.takes(&theirs).await);
    approved(&h, &[me.public()]);
    let alone = enrolled(&mut h, &me, &[me.public()]).await;
    assert!(!h.takes(&theirs).await);
    some_minutes(&h, &alone).await;
    assert_eq!(h.alarms(), [""; 0]);
    // The machine that was removed goes on.
    let (_, claims) = genuine(&h).await;
    let theirs = two.token_for_tests(&claims).unwrap();
    assert!(!h.takes(&theirs).await);
    some_minutes(&h, &alone).await;
    assert_eq!(h.alarms(), [COPIED_KEYS]);
}

/// Neither a restart nor other operators change who was there.
#[tokio::test]
async fn a_restart_with_the_same_list_does_not_hide_a_copy() {
    no_waiting();
    let mut h = harness().await;
    let me = KeeperSecret::generate();
    approved(&h, &[me.public()]);
    enrolled(&mut h, &me, &[me.public()]).await;
    h.clock.advance(1);
    let (_, claims) = genuine(&h).await;
    let forged = h.forged(&claims);
    approved(&h, &[me.public()]);
    enrolled(&mut h, &me, &[me.public()]).await;
    assert_eq!(h.alarms(), [""; 0]);
    assert!(!h.takes(&forged).await);
    assert_eq!(h.alarms(), [COPIED_KEYS]);
}

/// Accounts that another instance has signed before the operators approved the keepers
/// belong to people who have done nothing wrong.
#[tokio::test]
async fn accounts_from_before_the_list_of_keepers_stay_good() {
    no_waiting();
    let mut h = harness().await;
    let one = started(&mut h, false).await;
    let two = h.thief();
    ask(&two).open_for_business().unwrap();
    h.clock.advance(MINUTE);
    exchange(&two, &one);
    let two = h.thief();
    exchange(&two, &one);
    let alice = h.p.store.user(h.user.id).await.unwrap().unwrap();
    let mut after = alice.clone();
    after.password_hash = Some(h.p.hasher.hash(THEIRS).unwrap());
    let changed = ask(&two).change_user(Some(alice.into()), after.into(), Proof::Setup);
    h.p.store.update_user(*changed.unwrap()).await.unwrap();
    exchange(&two, &one);
    some_minutes(&h, &one).await;
    assert!(signs_in(&h, THEIRS).await);

    let me = KeeperSecret::generate();
    let authority = enrolled(&mut h, &me, &[me.public()]).await;
    some_minutes(&h, &authority).await;
    h.clock.advance(HOUR);
    some_minutes(&h, &authority).await;
    assert_eq!(h.alarms(), [""; 0]);
    assert!(signs_in(&h, THEIRS).await);
}

/// The operators, as a key keeper sees them: the last thing that they say counts.
#[derive(Debug)]
struct Operators {
    me: KeeperKey,
    number: AtomicU64,
}

impl Orders for Operators {
    fn obey(
        &self,
        orders: &[String],
        _now: u64,
        record: &mut dyn FnMut(Event) -> Result<(), Refusal>,
    ) -> Result<Obeyed, Refusal> {
        let known = self.number() as usize;
        let Some(last) = orders.last().filter(|_| orders.len() > known) else {
            return Ok(Obeyed::default());
        };
        let list: BTreeSet<_> = last.split(' ').map(|key| key.parse().unwrap()).collect();
        let event = Event::new("system", "system.operators_set", Outcome::Success);
        record(event.detail("keepers", last))?;
        self.number.store(orders.len() as u64, Ordering::Relaxed);
        Ok(Obeyed {
            ends: (!list.contains(&self.me)).then(|| "not on the list".into()),
            keepers: Some(list),
        })
    }

    fn number(&self) -> u64 {
        self.number.load(Ordering::Relaxed)
    }
}

fn operators(me: &KeeperSecret) -> Arc<dyn Orders> {
    Arc::new(Operators {
        me: me.public(),
        number: AtomicU64::new(0),
    })
}

/// What they want, for the store.
fn order(keepers: &[&KeeperSecret]) -> String {
    let keepers: Vec<_> = keepers.iter().map(|k| k.public().to_string()).collect();
    sealed(&SealKey::new(&[9; 32]), &keepers.join(" "))
}

/// An instance with a list, which hears what the operators want later on.
async fn led(h: &mut H, me: &KeeperSecret, trusted: &[KeeperKey]) -> Arc<LocalAuthority> {
    approved(h, trusted);
    let authority = h.enrolling(me, trusted).with_orders(operators(me));
    begun(h, authority).await
}

/// Another one with the same keys.
fn elsewhere(h: &H, me: &KeeperSecret, trusted: &[KeeperKey]) -> LocalAuthority {
    let other = Arc::try_unwrap(h.thief()).unwrap();
    let other = other.with_membership(same(me), &trusted.iter().cloned().collect());
    other.unwrap().with_orders(operators(me))
}

/// Somebody has a copy of the disk and the password of the database, or an old machine is sold.
#[tokio::test]
async fn an_instance_that_is_removed_counts_for_nothing_at_once() {
    no_waiting();
    let mut h = harness().await;
    let (me, other) = (KeeperSecret::generate(), KeeperSecret::generate());
    let both = [me.public(), other.public()];
    let one = led(&mut h, &me, &both).await;
    let two = elsewhere(&h, &other, &both);
    let (own, claims) = genuine(&h).await;
    exchange(&two, &one);
    let theirs = two.token_for_tests(&claims).unwrap();
    assert!(h.takes(&theirs).await);

    let orders = vec![order(&[&me])];
    let heard = ask(&one).hear_orders(orders.clone()).unwrap();
    assert!(heard.is_new && heard.ends.is_none());
    assert!(!h.takes(&theirs).await);
    assert!(h.takes(&own).await);
    let again = ask(&one).hear_orders(orders.clone()).unwrap();
    assert!(!again.is_new);
    some_minutes(&h, &one).await;
    // People have things of it, and nobody has done anything wrong.
    assert_eq!(h.alarms(), [""; 0]);
    assert_eq!(h.count("system.instance_refused"), 0);

    // That one hears it, too. If it doesn't want to, nobody listens, and people hear of it.
    let heard = ask(&two).hear_orders(orders).unwrap();
    assert_eq!(heard.ends.as_deref(), Some("not on the list"));
    assert_eq!(two.ends(), Some("not on the list"));
    h.clock.advance(10 * MINUTE);
    for _ in 0..2 {
        exchange(&two, &one);
    }
    let records = h.audit.records();
    let key = other.public().to_string();
    assert_eq!(
        details(&records, "system.instance_refused", "keeper"),
        [key]
    );
    let (_, claims) = genuine(&h).await;
    assert!(!h.takes(&two.token_for_tests(&claims).unwrap()).await);

    // The list stays after a start.
    let one = led(&mut h, &me, &[me.public()]).await;
    exchange(&two, &one);
    assert!(!h.takes(&theirs).await);
}

#[tokio::test]
async fn an_instance_that_is_added_counts_at_once() {
    no_waiting();
    let mut h = harness().await;
    let (me, other) = (KeeperSecret::generate(), KeeperSecret::generate());
    let one = led(&mut h, &me, &[me.public()]).await;
    let (_, claims) = genuine(&h).await;
    let two = elsewhere(&h, &other, &[me.public(), other.public()]);
    exchange(&two, &one);
    let theirs = two.token_for_tests(&claims).unwrap();
    let origin = |token: &str| ask(&one).origin_of_token(token.into()).unwrap();
    assert_eq!(origin(&theirs), TokenOrigin::Unknown);
    let heard = ask(&one).hear_orders(vec![order(&[&me, &other])]).unwrap();
    assert!(heard.is_new && heard.ends.is_none());
    exchange(&two, &one);
    assert!(h.takes(&theirs).await);
    assert_eq!(h.alarms(), [""; 0]);

    // Whoever asks hears which instance goes by what.
    let signs = [&one, &two].map(|k| ask(k).tell_keepers(None, vec![]).unwrap().sign);
    let all = BTreeSet::from([me.public(), other.public()]);
    let seal = SealKey::new(&[9; 32]);
    let there = |now| who_is_there(&seal, &all, &signs, now);
    let order_of = |key: &KeeperSecret| {
        let there = there(h.clock.now());
        let there = there.iter().find(|one| one.keeper == key.public());
        there.map(|one| one.order)
    };
    assert_eq!((order_of(&me), order_of(&other)), (Some(1), Some(0)));
    assert!(there(h.clock.now() + HOUR).is_empty());
    let only = BTreeSet::from([me.public()]);
    assert_eq!(who_is_there(&seal, &only, &signs, h.clock.now()).len(), 1);
}

/// Without an identity of its own, it isn't on any list. During an update, it may be one that
/// has not started again yet.
#[tokio::test]
async fn people_hear_of_somebody_with_the_keys_who_is_on_no_list() {
    no_waiting();
    let mut h = harness().await;
    let me = KeeperSecret::generate();
    let one = led(&mut h, &me, &[me.public()]).await;
    let thief = h.thief();
    exchange(&thief, &one);
    h.clock.advance(9 * MINUTE);
    exchange(&thief, &one);
    assert_eq!(h.count("system.instance_refused"), 0);
    // Whoever can only write to the store doesn't have the keys, and is no instance.
    let strange = vec!["made up".to_string()];
    h.clock.advance(2 * MINUTE);
    ask(&one)
        .hear_keepers(strange.clone(), Some(strange))
        .unwrap();
    assert_eq!(h.count("system.instance_refused"), 0);
    for _ in 0..3 {
        exchange(&thief, &one);
    }
    assert_eq!(h.count("system.instance_refused"), 1);
}

/// Somebody has taken an order out of the store before every instance had it.
#[tokio::test]
async fn people_hear_of_an_order_that_an_instance_has_not_got() {
    no_waiting();
    let mut h = harness().await;
    let (me, other) = (KeeperSecret::generate(), KeeperSecret::generate());
    let both = [me.public(), other.public()];
    let one = led(&mut h, &me, &both).await;
    let two = elsewhere(&h, &other, &both);
    let orders = vec![order(&[&me, &other])];
    ask(&two).hear_orders(orders.clone()).unwrap();
    exchange(&two, &one);
    h.clock.advance(50);
    exchange(&two, &one);
    assert_eq!(h.count("system.orders_missing"), 0);
    h.clock.advance(20);
    for _ in 0..3 {
        exchange(&two, &one);
    }
    assert_eq!(h.count("system.orders_missing"), 1);
    let records = h.audit.records();
    assert_eq!(
        details(&records, "system.orders_missing", "elsewhere"),
        ["1"]
    );
    assert_eq!(details(&records, "system.orders_missing", "here"), ["0"]);
    // It turns up later, and the next one is missing again.
    ask(&one).hear_orders(orders.clone()).unwrap();
    let next = [&orders[..], &[order(&[&other, &me])]].concat();
    ask(&two).hear_orders(next).unwrap();
    h.clock.advance(1);
    exchange(&two, &one);
    assert_eq!(h.count("system.orders_missing"), 1);
    h.clock.advance(MINUTE + 1);
    exchange(&two, &one);
    assert_eq!(h.count("system.orders_missing"), 2);
}
