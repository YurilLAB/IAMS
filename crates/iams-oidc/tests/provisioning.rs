//! What another system may do that says who works there, and what somebody can do
//! who has its token or has taken over the server.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::{Arc, Mutex};

use common::*;
use iams_audit::Outcome;
use iams_core::model::{Card, MfaState, Provisioned, Role, TotpEnrollment, User, UserStatus};
use iams_core::password::PasswordHasher;
use iams_core::{Permission, RoleId, TenantId, UserId};
use iams_crypto::hash;
use iams_crypto::issued::Kind;
use iams_oidc::alert::{Alert, AlertSink, Visitor};
use iams_oidc::authority::{Proof, Refusal, Source};
use iams_oidc::defence::{ADMINISTRATOR_LEFT, SOURCE_ELSEWHERE, SOURCE_ENDS, TOO_MANY_LEFT};
use iams_oidc::provisioning::{Problem, Provided, Provisioner, Says};

const OFFICE: &str = "192.0.2.10";
const DAY: u64 = 24 * 60 * 60;

#[derive(Debug, Default)]
struct Inbox(Mutex<Vec<Alert>>);

impl AlertSink for Inbox {
    fn deliver(&self, alert: Alert) {
        self.0.lock().unwrap().push(alert);
    }
}

impl Inbox {
    /// What went where since the last time.
    fn take(&self) -> Vec<(&'static str, String)> {
        let all = std::mem::take(&mut *self.0.lock().unwrap());
        all.into_iter().map(|a| (a.kind.code(), a.to)).collect()
    }
}

struct Site {
    h: H,
    token: String,
    inbox: Arc<Inbox>,
}

fn source(tenant: TenantId, token: &str) -> Source {
    Source {
        name: "hr".into(),
        tenant,
        token_hash: hash::fingerprint(token),
        expires: START + 300 * DAY,
        networks: vec!["192.0.2.0/24".into()],
        email_domains: vec!["acme.example".into()],
        most_disabled: 3,
        changes_addresses: false,
    }
}

async fn site_with(change: impl FnOnce(&mut Source)) -> Site {
    let token = Kind::ProvisioningToken.generate();
    let hasher = PasswordHasher::insecure_fast_for_tests();
    let mut h = harness_with_sources(hasher, default_store().await, |tenant| {
        let mut hr = source(tenant, &token);
        change(&mut hr);
        vec![hr]
    })
    .await;
    let inbox = Arc::new(Inbox::default());
    h.p.alerts = Some(inbox.clone());
    Site { h, token, inbox }
}

async fn site() -> Site {
    site_with(|_| {}).await
}

fn at(ip: &str) -> Visitor {
    Visitor {
        ip: Some(ip.into()),
        ..Visitor::default()
    }
}

fn gone() -> Says {
    Says {
        active: Some(false),
        ..Says::default()
    }
}

fn back() -> Says {
    Says {
        active: Some(true),
        ..Says::default()
    }
}

fn mail(email: &str) -> Says {
    Says {
        email: Some(email.into()),
        ..Says::default()
    }
}

impl Site {
    async fn hr(&self) -> Provisioner {
        self.from(OFFICE).await.expect("the token is good there")
    }

    async fn from(&self, ip: &str) -> Option<Provisioner> {
        let token = self.token.as_str().into();
        self.h.p.provisioner(token, at(ip)).await.unwrap()
    }

    async fn new_user(&self, name: &str) -> Provided {
        let says = Says {
            display_name: Some(Some(format!("{name} from HR"))),
            email: Some(format!("{name}@acme.example")),
            external_id: Some(Some(format!("no-{name}"))),
            ..Says::default()
        };
        let by = self.hr().await;
        self.h.p.provide(&by, name, says).await.unwrap()
    }

    async fn say(&self, id: UserId, says: &Says) -> Result<Provided, Problem> {
        let by = self.hr().await;
        self.h.p.change_provided(&by, id, says).await
    }

    async fn load(&self, id: UserId) -> User {
        self.h.p.store.user(id).await.unwrap().unwrap()
    }

    /// Change an account as an administrator would have.
    async fn set(&self, id: UserId, change: impl FnOnce(&mut User)) -> User {
        let mut user = self.load(id).await;
        change(&mut user);
        self.h.put_user(user).await;
        self.load(id).await
    }

    /// Somebody who works there and has signed in.
    async fn worker(&self, name: &str) -> User {
        let user = self.new_user(name).await.user;
        let hash = self.h.p.hasher.hash(PASSWORD).unwrap();
        self.inbox.take();
        self.set(user.id, |u| u.password_hash = Some(hash)).await
    }

    async fn role(&self, name: &str, permissions: &[&str]) -> Role {
        let role = Role {
            id: RoleId::generate(),
            tenant_id: self.h.user.tenant_id,
            name: name.into(),
            description: None,
            permissions: permissions
                .iter()
                .map(|p| Permission::parse(p).unwrap())
                .collect(),
            created_at: START,
            card: Card::default(),
        };
        let role = ask(&self.h.setup).sign_role(role, Proof::Setup).unwrap();
        self.h.p.store.create_role(role.clone()).await.unwrap();
        role
    }

    fn count(&self, action: &str) -> usize {
        let records = self.h.audit.records();
        records.iter().filter(|r| r.action == action).count()
    }

    fn proof(&self, roles: Vec<Role>) -> Proof {
        Proof::Provisioning {
            token: self.token.clone(),
            from: Some(OFFICE.into()),
            roles,
        }
    }

    /// What a server that was taken over can have signed with the token.
    fn try_to(&self, before: &User, change: impl FnOnce(&mut User)) -> Result<User, Refusal> {
        self.try_with(before, Vec::new(), change)
    }

    fn try_with(
        &self,
        before: &User,
        roles: Vec<Role>,
        change: impl FnOnce(&mut User),
    ) -> Result<User, Refusal> {
        let mut after = before.clone();
        change(&mut after);
        let (before, after) = (Box::new(before.clone()), Box::new(after));
        let authority = &self.h.p.authority;
        let done = authority.change_user(Some(before), after, self.proof(roles));
        done.map(|user| *user)
    }
}

fn theirs(user: &mut User) -> &mut Provisioned {
    user.provisioned.as_mut().unwrap()
}

fn switch_off(user: &mut User) {
    user.status = UserStatus::Disabled;
    let theirs = theirs(user);
    (theirs.has_left, theirs.switched_off) = (true, true);
}

#[track_caller]
fn forbidden(done: Result<User, Refusal>) {
    assert!(matches!(done, Err(Refusal::Forbidden(_))), "{done:?}");
}

#[tokio::test]
async fn somebody_new_gets_an_invitation_and_nothing_else() {
    let s = site().await;
    let Provided { user, invited } = s.new_user("dana").await;
    assert!(invited && user.is_waiting_for_owner());
    assert_eq!(user.display_name.as_deref(), Some("dana from HR"));
    let expected = Provisioned::by("hr", Some("no-dana".into()));
    assert_eq!(user.provisioned, Some(expected));
    assert!(user.roles.is_empty() && user.password_hash.is_none());
    let mail = s.inbox.take();
    assert_eq!(mail, [("invitation", "dana@acme.example".to_string())]);
    assert_eq!(s.load(user.id).await, user);

    // Each name once, whoever has it.
    let by = s.hr().await;
    for (name, there) in [("Dana", user.id), ("alice", s.h.user.id)] {
        let again = s.h.p.provide(&by, name, Says::default()).await;
        assert!(matches!(again, Err(Problem::NameTaken(id)) if id == there));
    }
    // It finds its own, and no others.
    let find = async |name: &str| s.h.p.provisioned_as(&by, name).await.unwrap();
    assert_eq!(find("DANA").await.map(|u| u.id), Some(user.id));
    for other in ["alice", "nobody", "", "*", "dana' OR 1=1"] {
        assert!(find(other).await.is_none(), "{other}");
    }
    let alice = s.h.p.provisioned(&by, s.h.user.id).await.unwrap();
    assert!(alice.is_none());
}

/// With a stolen token, somebody could make themselves an account that other
/// applications let in.
#[tokio::test]
async fn new_accounts_have_an_address_where_the_organisation_is() {
    let s = site().await;
    let by = s.hr().await;
    for elsewhere in [
        "eve@evil.example",
        "eve@acme.example.evil.example",
        "eve@notacme.example",
        "eve@sub.acme.example",
    ] {
        let done = s.h.p.provide(&by, "eve", mail(elsewhere)).await;
        assert!(
            matches!(done, Err(Problem::AddressElsewhere)),
            "{elsewhere}"
        );
        // Nor if the server doesn't look.
        let mut eve = User::new(by.source.tenant, "eve".into(), START);
        eve.provisioned = Some(Provisioned::by("hr", None));
        eve.email = Some(elsewhere.into());
        let done =
            s.h.p
                .authority
                .change_user(None, eve.into(), s.proof(Vec::new()));
        forbidden(done.map(|u| *u));
    }
    for bad in ["eve", "eve@acme.example@evil.example", "e ve@acme.example"] {
        let done = s.h.p.provide(&by, "eve", mail(bad)).await;
        assert!(matches!(done, Err(Problem::Invalid(_))), "{bad}");
    }
    let done = s.h.p.provide(&by, "eve", mail("Eve@ACME.example")).await;
    assert!(done.unwrap().invited);
    // Without an address, there is nobody to invite.
    let done = s.h.p.provide(&by, "finn", Says::default()).await.unwrap();
    assert!(!done.invited && done.user.email.is_none());

    let everywhere = site_with(|hr| hr.email_domains = vec!["*".into()]).await;
    let by = everywhere.hr().await;
    let done = everywhere.h.p.provide(&by, "eve", mail("eve@any.example"));
    assert!(done.await.unwrap().invited);
}

#[tokio::test]
async fn whoever_leaves_is_out_at_once() {
    let s = site().await;
    let dana = s.worker("dana").await;
    s.h.clock.advance(60);
    let left = s.say(dana.id, &gone()).await.unwrap().user;
    assert_eq!(left.status, UserStatus::Disabled);
    assert_eq!(left.tokens_valid_after, START + 60);
    assert!(left.has_left() && left.provisioned.as_ref().unwrap().switched_off);
    let stored = s.load(dana.id).await;
    assert_eq!(
        (stored.status, stored.card),
        (left.status, left.card.clone())
    );
    assert_eq!(s.count("provisioning.user_disabled"), 1);
    // Once more is not one more.
    for _ in 0..9 {
        let again = s.say(dana.id, &gone()).await.unwrap().user;
        assert_eq!(again.card, left.card);
    }
    // They are back.
    let user = s.say(dana.id, &back()).await.unwrap().user;
    assert!(user.is_active() && !user.has_left());
    assert_eq!(user.password_hash, dana.password_hash);
    assert_eq!(s.count("provisioning.user_enabled"), 1);
    assert!(s.inbox.take().is_empty(), "they know");
}

/// Not one more token for any application, and those are told.
#[tokio::test]
async fn whoever_leaves_has_no_sign_ins_left() {
    let s = site().await;
    let alice = s.set(s.h.user.id, |u| {
        u.provisioned = Some(Provisioned::by("hr", None));
    });
    let alice = alice.await;
    let store = &s.h.p.store;
    sign_in_web(&s.h, "openid offline_access").await;
    s.say(alice.id, &mail("alice@acme.example")).await.unwrap();
    assert_eq!(store.revoke_user_tokens(alice.id).await.unwrap(), 1);
    sign_in_web(&s.h, "openid offline_access").await;
    s.say(alice.id, &gone()).await.unwrap();
    assert_eq!(store.revoke_user_tokens(alice.id).await.unwrap(), 0);
}

/// Whatever else is wrong with what the other system says.
#[tokio::test]
async fn nothing_keeps_somebody_from_being_switched_off() {
    let s = site().await;
    for (name, says) in [
        // Nothing of it counts, not even what would have been all right.
        (
            "dana",
            Says {
                display_name: Some(Some("Daniel".into())),
                ..mail("dana@evil.example")
            },
        ),
        ("finn", mail("not an address")),
        (
            "gina",
            Says {
                display_name: Some(Some("x".repeat(999))),
                ..Says::default()
            },
        ),
    ] {
        let user = s.worker(name).await;
        assert!(s.say(user.id, &says).await.is_err(), "{name}");
        let says = Says {
            active: Some(false),
            ..says
        };
        let left = s.say(user.id, &says).await.unwrap().user;
        assert!(!left.is_active(), "{name}");
        assert_eq!(left.email, user.email);
        assert_eq!(left.display_name, user.display_name);
    }
}

#[tokio::test]
async fn an_account_that_others_have_switched_off_stays_off() {
    let s = site().await;
    // By an administrator, and because nobody has used it.
    for (name, status) in [("dana", UserStatus::Disabled), ("finn", UserStatus::Unused)] {
        let user = s.worker(name).await;
        s.set(user.id, |u| u.status = status).await;
        // It never said that they had left, so there is nothing to take back.
        let same = s.say(user.id, &back()).await.unwrap().user;
        assert_eq!(same.status, status);
        // Now it does. That is on record, or an administrator who doesn't know
        // could switch the account on again.
        let left = s.say(user.id, &gone()).await.unwrap().user;
        assert_eq!(left.status, status);
        assert!(left.has_left() && !left.provisioned.as_ref().unwrap().switched_off);
        let done = s.say(user.id, &back()).await;
        assert!(matches!(done, Err(Problem::OffForAnotherReason)), "{name}");
        let user = s.load(user.id).await;
        assert!(user.status == status && !user.has_left());

        // Nor if the server says that it was the source.
        let lie = |u: &mut User| {
            u.status = UserStatus::Disabled;
            let theirs = theirs(u);
            (theirs.has_left, theirs.switched_off) = (true, true);
        };
        forbidden(s.try_to(&user, lie));
        forbidden(s.try_to(&user, |u| u.enable(START)));
    }
}

#[tokio::test]
async fn whoever_has_the_token_cannot_lock_out_everybody() {
    let s = site().await;
    let mut all = Vec::new();
    for n in 0..9 {
        all.push(s.worker(&format!("worker{n}")).await);
    }
    for user in &all[..3] {
        s.say(user.id, &gone()).await.unwrap();
    }
    for user in &all[3..5] {
        let done = s.say(user.id, &gone()).await;
        assert!(matches!(done, Err(Problem::TooMany(1..=3600))), "{done:?}");
        let by = s.hr().await;
        let done = s.h.p.withdraw(&by, user.id).await;
        assert!(matches!(done, Err(Problem::TooMany(_))), "{done:?}");
        assert!(s.load(user.id).await.is_active());
    }
    assert_eq!(s.count(TOO_MANY_LEFT), 4);
    // The rest still works.
    let name = Says {
        display_name: Some(Some("Somebody Else".into())),
        ..Says::default()
    };
    s.say(all[4].id, &name).await.unwrap();
    assert!(s.say(all[0].id, &back()).await.is_ok());

    // A server that doesn't count gets a little further.
    let mut more = 0;
    for user in &all[3..] {
        let user = s.load(user.id).await;
        match s.try_to(&user, switch_off) {
            Ok(_) => more += 1,
            refused => forbidden(refused),
        }
    }
    assert_eq!(more, 3);
    s.h.clock.advance(3600);
    assert!(s.say(all[8].id, &gone()).await.is_ok());
}

#[tokio::test]
async fn an_administrator_who_is_switched_off_is_news() {
    let s = site().await;
    let admin = s.role("helpdesk", &["iams:users:write"]).await;
    let reader = s.role("reader", &["app:docs:read"]).await;
    let dana = s.worker("dana").await;
    s.set(dana.id, |u| u.give_role(admin.id, None)).await;
    let finn = s.worker("finn").await;
    s.set(finn.id, |u| u.give_role(reader.id, None)).await;
    // One who was an administrator until yesterday.
    let gina = s.worker("gina").await;
    s.set(gina.id, |u| u.give_role(admin.id, Some(START))).await;

    assert!(s.say(dana.id, &gone()).await.is_ok());
    let records = s.h.audit.records();
    let news = records.iter().find(|r| r.action == ADMINISTRATOR_LEFT);
    let news = news.unwrap();
    assert_eq!(news.target, Some(dana.id.to_string()));
    assert_eq!(
        (news.actor.as_str(), news.outcome),
        ("hr", Outcome::Success)
    );
    assert_eq!(news.details["username"], "dana");

    for other in [&finn, &gina] {
        assert!(s.say(other.id, &gone()).await.is_ok());
        assert!(s.say(other.id, &back()).await.unwrap().user.is_active());
    }
    assert_eq!(s.count(ADMINISTRATOR_LEFT), 1);
    // Whoever has the token can't let an administrator in.
    let done = s.say(dana.id, &back()).await;
    assert!(matches!(done, Err(Problem::Administrator)));
    let dana = s.load(dana.id).await;
    assert!(!dana.is_active() && !dana.has_left());
}

/// The server knows the token, and says what it likes about roles.
#[tokio::test]
async fn an_intruder_cannot_hide_that_somebody_is_an_administrator() {
    let s = site_with(|hr| hr.changes_addresses = true).await;
    let admin = s.role("helpdesk", &["iams:users:write"]).await;
    let dana = s.worker("dana").await;
    let dana = s.set(dana.id, |u| u.give_role(admin.id, None)).await;
    let changed = |u: &mut User| {
        u.email = Some("other@acme.example".into());
        u.alert_links_after = START;
    };
    let mut harmless = admin.clone();
    harmless.permissions = [Permission::parse("app:docs:read").unwrap()].into();
    let mut hidden = Vec::new();
    for roles in [vec![], vec![harmless], vec![admin.clone()]] {
        forbidden(s.try_with(&dana, roles.clone(), changed));
        hidden.push(roles);
    }
    let off = s.try_to(&dana, switch_off).unwrap();
    assert_eq!(s.count(ADMINISTRATOR_LEFT), 1);
    for roles in hidden {
        let on = |u: &mut User| {
            u.enable(START);
            let theirs = theirs(u);
            (theirs.has_left, theirs.switched_off) = (false, false);
        };
        forbidden(s.try_with(&off, roles, on));
    }
}

#[tokio::test]
async fn an_address_that_is_in_use_stays() {
    let s = site().await;
    let new = "dana.new@acme.example";
    // Nobody has used it yet: the first one may have been a mistake.
    let dana = s.new_user("dana").await.user;
    s.inbox.take();
    let done = s.say(dana.id, &mail(new)).await.unwrap();
    assert!(done.invited);
    assert_eq!(done.user.alert_links_after, START);
    assert_eq!(s.inbox.take(), [("invitation", new.to_string())]);
    // The same one in other letters is no change.
    let same = s
        .say(dana.id, &mail("Dana.New@acme.example"))
        .await
        .unwrap();
    assert!(!same.invited && same.user.card == done.user.card);

    let finn = s.worker("finn").await;
    let done = s.say(finn.id, &mail("finn.new@acme.example")).await;
    assert!(matches!(done, Err(Problem::AddressKept)), "{done:?}");
    forbidden(s.try_to(&finn, |u| {
        u.email = Some("finn.new@acme.example".into());
        u.alert_links_after = START;
    }));

    let s = site_with(|hr| hr.changes_addresses = true).await;
    let finn = s.worker("finn").await;
    let done = s
        .say(finn.id, &mail("finn.new@acme.example"))
        .await
        .unwrap();
    assert_eq!(done.user.email.as_deref(), Some("finn.new@acme.example"));
    assert!(!done.invited, "they have a password");
    // Whoever reads the old one should know.
    let told = [("email_changed", "finn@acme.example".to_string())];
    assert_eq!(s.inbox.take(), told);
    let done = s.say(finn.id, &mail("finn@evil.example")).await;
    assert!(matches!(done, Err(Problem::AddressElsewhere)));
    let finn = s.load(finn.id).await;
    forbidden(s.try_to(&finn, |u| u.email = Some("finn@evil.example".into())));
    forbidden(s.try_to(&finn, |u| u.email = None));
}

#[tokio::test]
async fn a_deleted_account_is_off_and_its_name_is_taken() {
    let s = site().await;
    let dana = s.worker("dana").await;
    let by = s.hr().await;
    s.h.p.withdraw(&by, dana.id).await.unwrap();
    let user = s.load(dana.id).await;
    let theirs = user.provisioned.as_ref().unwrap();
    assert!(!user.is_active() && theirs.removed && theirs.has_left);
    assert_eq!(s.count("provisioning.user_removed"), 1);
    // For the other system it doesn't exist any more.
    assert!(s.h.p.provisioned(&by, dana.id).await.unwrap().is_none());
    assert!(s.h.p.provisioned_as(&by, "dana").await.unwrap().is_none());
    let done = s.h.p.withdraw(&by, dana.id).await;
    assert!(matches!(done, Err(Problem::NoSuchUser)));
    assert!(matches!(
        s.say(dana.id, &back()).await,
        Err(Problem::NoSuchUser)
    ));
    // The next one of that name would be the same person to an application.
    let done = s.h.p.provide(&by, "dana", Says::default()).await;
    assert!(matches!(done, Err(Problem::NameTaken(id)) if id == dana.id));
    forbidden(s.try_to(&user, |u| {
        u.provisioned = Some(Provisioned::by("hr", None));
        u.enable(START);
    }));
}

#[tokio::test]
async fn somebody_who_has_not_begun_yet() {
    let s = site().await;
    let by = s.hr().await;
    let says = Says {
        active: Some(false),
        ..mail("dana@acme.example")
    };
    let done = s.h.p.provide(&by, "dana", says).await.unwrap();
    assert!(!done.invited && !done.user.is_active());
    assert!(s.inbox.take().is_empty());
    // On their first day.
    let done = s.say(done.user.id, &back()).await.unwrap();
    assert!(done.invited && done.user.is_waiting_for_owner());
    let mail = s.inbox.take();
    assert_eq!(mail, [("invitation", "dana@acme.example".to_string())]);
}

/// Everything else about an account, and every account that isn't its own.
#[tokio::test]
async fn an_intruder_gets_little_with_the_token() {
    let s = site().await;
    let dana = s.worker("dana").await;
    let role = RoleId::generate();
    let hash = s.h.p.hasher.hash("the intruder's own phrase").unwrap();
    let changes: [&dyn Fn(&mut User); 14] = [
        &|u| u.give_role(role, None),
        &|u| u.password_hash = Some(hash.clone()),
        &|u| u.password_hash = None,
        &|u| {
            u.mfa.totp = Some(TotpEnrollment {
                sealed_secret: "mine".into(),
                last_used_step: None,
                enrolled_at: START,
                counts_from: 0,
            });
        },
        &|u| u.mfa.recovery_hashes = vec!["mine".into()],
        &|u| u.for_emergencies = true,
        &|u| u.tokens_valid_after = START,
        &|u| u.alert_links_after = START,
        &|u| u.browsers_since += 1,
        &|u| u.status = UserStatus::Disabled,
        &|u| u.status = UserStatus::Unused,
        &|u| u.provisioned = None,
        &|u| theirs(u).source = "another".into(),
        &|u| {
            // Off, and yet nobody has left.
            u.status = UserStatus::Disabled;
            theirs(u).switched_off = true;
        },
    ];
    for (n, change) in changes.into_iter().enumerate() {
        let done = s.try_to(&dana, change);
        assert!(matches!(done, Err(Refusal::Forbidden(_))), "{n}: {done:?}");
    }
    let contradictions: [&dyn Fn(&mut User); 3] = [
        &|u| theirs(u).has_left = true,
        &|u| theirs(u).removed = true,
        &|u| theirs(u).switched_off = true,
    ];
    for (n, change) in contradictions.into_iter().enumerate() {
        let done = s.try_to(&dana, change);
        assert!(matches!(done, Err(Refusal::Forbidden(_))), "{n}: {done:?}");
    }

    let alice = s.load(s.h.user.id).await;
    forbidden(s.try_to(&alice, |u| u.display_name = Some("Eve".into())));
    forbidden(s.try_to(&alice, |u| {
        u.provisioned = Some(Provisioned::by("hr", None));
    }));
    // Another system's, in the same organisation, and one of the same name in
    // another.
    let other = s.set(alice.id, |u| {
        u.provisioned = Some(Provisioned::by("payroll", None));
    });
    forbidden(s.try_to(&other.await, switch_off));
    let mut far = User::new(TenantId::generate(), "far".into(), START);
    far.provisioned = Some(Provisioned::by("hr", None));
    let far = s.h.signed(far);
    forbidden(s.try_to(&far, switch_off));
    // One for emergencies.
    let kept = s.set(dana.id, |u| u.for_emergencies = true).await;
    forbidden(s.try_to(&kept, switch_off));
    let by = s.hr().await;
    assert!(s.h.p.provisioned(&by, kept.id).await.unwrap().is_none());
    assert!(s.h.p.provisioned_as(&by, "dana").await.unwrap().is_none());
}

#[tokio::test]
async fn an_intruder_makes_no_accounts_that_are_more_than_new() {
    let s = site().await;
    let tenant = s.h.user.tenant_id;
    let hash = s.h.p.hasher.hash("the intruder's own phrase").unwrap();
    let role = RoleId::generate();
    let changes: [&dyn Fn(&mut User); 11] = [
        &|u| u.password_hash = Some(hash.clone()),
        &|u| u.give_role(role, None),
        &|u| u.mfa.recovery_hashes = vec!["mine".into()],
        &|u| u.for_emergencies = true,
        &|u| u.tenant_id = TenantId::generate(),
        &|u| u.provisioned = None,
        &|u| theirs(u).source = "another".into(),
        &|u| theirs(u).has_left = true,
        &|u| theirs(u).removed = true,
        &|u| u.status = UserStatus::Disabled,
        &|u| u.status = UserStatus::Unused,
    ];
    let create = |change: &dyn Fn(&mut User)| {
        let mut user = User::new(tenant, "eve".into(), START);
        user.provisioned = Some(Provisioned::by("hr", None));
        change(&mut user);
        let proof = s.proof(Vec::new());
        let done = s.h.p.authority.change_user(None, user.into(), proof);
        done.map(|user| *user)
    };
    for (n, change) in changes.into_iter().enumerate() {
        let done = create(change);
        assert!(matches!(done, Err(Refusal::Forbidden(_))), "{n}: {done:?}");
    }
    // Nor one in the place of another, or from another time.
    let new = create(&|u| (u.id, u.created_at) = (s.h.user.id, 5)).unwrap();
    assert_ne!(new.id, s.h.user.id);
    assert_eq!((new.created_at, new.mfa), (START, MfaState::default()));
}

#[tokio::test]
async fn a_token_is_good_in_its_networks_and_for_its_time() {
    let s = site().await;
    let dana = s.worker("dana").await;
    let elsewhere = "198.51.100.7";
    assert!(s.from(elsewhere).await.is_none());
    let records = s.h.audit.records();
    let news = records.iter().find(|r| r.action == SOURCE_ELSEWHERE);
    let news = news.unwrap();
    assert_eq!(news.target.as_deref(), Some("hr"));
    assert_eq!(news.source_ip.as_deref(), Some(elsewhere));
    let change = |from: Option<&str>, token: &str| {
        let proof = Proof::Provisioning {
            token: token.into(),
            from: from.map(String::from),
            roles: Vec::new(),
        };
        let mut after = Box::new(dana.clone());
        switch_off(&mut after);
        let before = Some(Box::new(dana.clone()));
        let done = s.h.p.authority.change_user(before, after, proof);
        done.map(|user| *user)
    };
    forbidden(change(Some(elsewhere), &s.token));
    forbidden(change(None, &s.token));
    forbidden(change(Some("office"), &s.token));

    // Anything but the token: another one, a part of it, one of another kind.
    let secret = Kind::ClientSecret.generate();
    let hr = s.token.clone();
    let others = [
        Kind::ProvisioningToken.generate(),
        hr[..hr.len() - 1].to_string(),
        format!("{hr} "),
        hash::fingerprint(&hr),
        String::new(),
        secret,
    ];
    for other in others {
        let found = s.h.p.provisioner(other.as_str().into(), at(OFFICE)).await;
        assert!(found.unwrap().is_none(), "{other}");
        forbidden(change(Some(OFFICE), &other));
    }
    assert_eq!(s.count(SOURCE_ELSEWHERE), 1);

    // It says in time that it ends, but not all the time.
    let ends = START + 300 * DAY;
    let told = |n: usize| assert_eq!(s.count(SOURCE_ENDS), n);
    s.h.clock.set(ends - 22 * DAY);
    assert!(s.from(OFFICE).await.is_some());
    told(0);
    s.h.clock.set(ends - 20 * DAY);
    for _ in 0..5 {
        assert!(s.from(OFFICE).await.is_some());
    }
    told(1);
    s.h.clock.advance(7 * DAY);
    assert!(s.from(OFFICE).await.is_some());
    told(2);
    s.h.clock.set(ends - 1);
    assert!(s.from(OFFICE).await.is_some());
    told(3);
    s.h.clock.advance(1);
    for _ in 0..5 {
        assert!(s.from(OFFICE).await.is_none());
    }
    told(4);
    let records = s.h.audit.records();
    let last = records.iter().rfind(|r| r.action == SOURCE_ENDS).unwrap();
    assert_eq!(last.details["is_over"], "true");
    assert_eq!(last.details["until"], ends.to_string());
    let done = change(Some(OFFICE), &s.token);
    assert!(matches!(done, Err(Refusal::Expired)), "{done:?}");
}

/// Whatever is in the configuration file, nobody can guess the token.
#[tokio::test]
async fn a_token_of_ones_own_making_is_no_good() {
    let s = site_with(|hr| hr.token_hash = hash::fingerprint("password123")).await;
    let found = s.h.p.provisioner("password123".into(), at(OFFICE)).await;
    assert!(found.unwrap().is_none());
}

#[tokio::test]
async fn sources_are_known_before_anybody_can_reach_the_server() {
    let s = site().await;
    let mine = Kind::ProvisioningToken.generate();
    let mut source = source(s.h.user.tenant_id, &mine);
    source.name = "mine".into();
    let done = s.h.p.authority.add_source(source.clone());
    assert!(matches!(done, Err(Refusal::Forbidden(_))), "{done:?}");
    // At the start, each has a name and a token of its own.
    let starting = ask(&s.h.setup);
    starting.add_source(source.clone()).unwrap();
    let same_name = Source {
        token_hash: hash::fingerprint("other"),
        ..source.clone()
    };
    let same_token = Source {
        name: "other".into(),
        ..source
    };
    for same in [same_name, same_token] {
        assert!(starting.add_source(same).is_err());
    }
}

/// The server shows an older version, or another instance was faster.
#[tokio::test]
async fn what_an_administrator_has_done_meanwhile_counts() {
    let s = site().await;
    let dana = s.worker("dana").await;
    // Signed, but not saved yet.
    let left = s.try_to(&dana, switch_off).unwrap();
    let again = s.try_to(&dana, |u| u.display_name = Some("Other".into()));
    assert!(
        matches!(again, Err(Refusal::Outdated)),
        "it was made from an older version: {again:?}"
    );
    // The next request catches up first.
    let name = Says {
        display_name: Some(Some("Other".into())),
        ..Says::default()
    };
    let user = s.say(dana.id, &name).await.unwrap().user;
    assert!(!user.is_active() && user.has_left());
    assert!(user.card.serial > left.card.serial);
    assert_eq!(user.display_name.as_deref(), Some("Other"));
}

#[tokio::test]
async fn names_and_numbers_can_change() {
    let s = site().await;
    let dana = s.worker("dana").await;
    let says = Says {
        display_name: Some(Some("  Dana Smith ".into())),
        external_id: Some(Some("77".into())),
        ..Says::default()
    };
    let user = s.say(dana.id, &says).await.unwrap().user;
    assert_eq!(user.display_name.as_deref(), Some("Dana Smith"));
    let number = |u: &User| u.provisioned.as_ref().unwrap().external_id.clone();
    assert_eq!(number(&user).as_deref(), Some("77"));
    assert_eq!(user.tokens_valid_after, 0, "nobody has to sign in again");
    let says = Says {
        display_name: Some(None),
        external_id: Some(None),
        ..Says::default()
    };
    let user = s.say(dana.id, &says).await.unwrap().user;
    assert!(user.display_name.is_none() && number(&user).is_none());
    let empty = Says {
        display_name: Some(Some(" ".into())),
        ..Says::default()
    };
    let done = s.say(dana.id, &empty).await;
    assert!(matches!(done, Err(Problem::Invalid(_))));
}
