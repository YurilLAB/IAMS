//! What an intruder who has taken over the server gets from the authority.
//!
//! These tests play that intruder: they have the store without its guard, every
//! record in it, everything the server is told, and they can ask the authority
//! whatever they like. What they don't have is the key keeper.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;
use common::*;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use iams_audit::{AuditLog, MemorySink, Record, Sink};
use iams_core::model::{
    Card, ChangeRequest, ClientKind, KnownDevice, OAuthClient, Opening, Passkey, PreviousPassword,
    Provisioned, Role, Tenant, TotpEnrollment, User, UserStatus,
};
use iams_core::password::PasswordHasher;
use iams_core::{Clock, Permission, RoleId, StoreError, TenantId, UserId};
use iams_crypto::client_key::ClientKey;
use iams_crypto::dpop::testing::App;
use iams_crypto::issued::Kind;
use iams_crypto::operator::OperatorSecret;
use iams_crypto::{Algorithm, SealKey, Secret, SigningKey, b64, hash, random};
use iams_mfa::{TotpConfig, recovery, totp};
use iams_oidc::ProviderError;
use iams_oidc::alert::Visitor;
use iams_oidc::authority::appointed::{Appointers, Appointing, Appointment, Matter, to_keep};
use iams_oidc::authority::decoy::Decoys;
use iams_oidc::authority::records::is_genuine;
use iams_oidc::authority::{
    Authority, Caller, FreshRefreshToken, LocalAuthority, PasskeyProof, Passwords, Possession,
    Proof, Refusal, Rules, Sender, Shown, Source, TOO_MANY, Tokens, Typed, Which, Wish,
    device_fingerprint, off,
};
use iams_oidc::defence::NOTABLE;
use iams_oidc::logout;
use iams_oidc::provisioning::Says;
use iams_oidc::token::TokenResponse;
use serde_json::{Value, json};

const CONSOLE_REDIRECT: &str = "https://console.acme.example/cb";
const FLOW: &str = "a browser";
const ALL_SCOPES: [&str; 7] = [
    "openid",
    "offline_access",
    "iams:account",
    "iams:admin:users",
    "iams:admin:roles",
    "iams:admin:clients",
    "iams:admin:recovery",
];

fn forbidden<T: std::fmt::Debug>(answer: Result<T, Refusal>) -> String {
    match answer {
        Err(Refusal::Forbidden(why)) => why,
        other => panic!("should have been an alarm: {other:?}"),
    }
}

/// One organisation with an administrator, and an application that may call the
/// APIs of IAMS. `h.user` is Alice, who has nothing to do with any of it.
struct Site {
    h: H,
    /// Works there as well, and is the only one whose password is known.
    mallory: User,
    admin: User,
    admin_role: Role,
    helpdesk: User,
    helpdesk_role: Role,
    console: OAuthClient,
}

impl std::ops::Deref for Site {
    type Target = H;
    fn deref(&self) -> &H {
        &self.h
    }
}

fn permissions(names: &[&str]) -> BTreeSet<Permission> {
    names
        .iter()
        .map(|p| Permission::parse(p).unwrap())
        .collect()
}

async fn site() -> Site {
    site_with(|_| Vec::new()).await
}

/// With systems that say who works there.
async fn site_with(sources: impl FnOnce(TenantId) -> Vec<Source>) -> Site {
    let hasher = PasswordHasher::insecure_fast_for_tests();
    let mut h = harness_with_sources(hasher, default_store().await, sources).await;
    h.p.config.admin_requires_mfa = false;
    h.apply_settings();
    let tenant = h.user.tenant_id;
    let role = |name: &str, allowed: &[&str]| {
        let role = Role {
            id: RoleId::generate(),
            tenant_id: tenant,
            name: name.into(),
            description: None,
            permissions: permissions(allowed),
            created_at: START,
            card: Default::default(),
        };
        ask(&h.setup).sign_role(role, Proof::Setup).unwrap()
    };
    let admin_role = role("admin", &["iams:*"]);
    let helpdesk_role = role("helpdesk", &["iams:users:*", "iams:roles:*"]);
    let person = |name: &str, role: Option<&Role>| {
        let mut user = User::new(tenant, name.into(), START);
        user.email = Some(format!("{name}@acme.example"));
        user.password_hash = Some(h.p.hasher.hash(PASSWORD).unwrap());
        user.roles.extend(role.map(|r| r.id));
        h.signed(user)
    };
    let (mallory, admin) = (person("mallory", None), person("root", Some(&admin_role)));
    let helpdesk = person("helen", Some(&helpdesk_role));
    let console = OAuthClient {
        client_id: "console".into(),
        tenant_id: tenant,
        name: "Console".into(),
        kind: ClientKind::Public,
        redirect_uris: vec![CONSOLE_REDIRECT.into()],
        allowed_scopes: ALL_SCOPES.into_iter().map(String::from).collect(),
        backchannel_logout_uri: None,
        networks: Vec::new(),
        post_logout_redirect_uris: Vec::new(),
        own_sign_in: false,
        created_at: START,
        card: Default::default(),
    };
    let console = ask(&h.setup).change_client(None, console, Proof::Setup);
    let console = console.unwrap();
    for role in [&admin_role, &helpdesk_role] {
        h.p.store.create_role(role.clone()).await.unwrap();
    }
    for user in [&mallory, &admin, &helpdesk] {
        h.p.store.create_user(user.clone()).await.unwrap();
    }
    h.p.store.create_client(console.clone()).await.unwrap();
    Site {
        h,
        mallory,
        admin,
        admin_role,
        helpdesk,
        helpdesk_role,
        console,
    }
}

impl Site {
    /// As if an administrator had registered it like that.
    fn signed_client(&self, client: OAuthClient) -> OAuthClient {
        let signed = ask(&self.h.setup).change_client(None, client, Proof::Setup);
        signed.unwrap()
    }

    /// What the intruder talks to.
    fn asks(&self) -> &dyn Authority {
        self.h.p.authority.as_ref()
    }

    fn alarms(&self) -> usize {
        self.count("system.keeper_alarm")
    }

    fn count(&self, action: &str) -> usize {
        let records = self.h.audit.records();
        records.iter().filter(|r| r.action == action).count()
    }

    fn check(&self, user: &User, which: Which, password: &str) -> Result<String, Refusal> {
        let user = Some(Box::new(user.clone()));
        let checked = self.asks().check_password(
            user,
            which,
            password.into(),
            FLOW.into(),
            None,
            Shown::Nothing,
        );
        checked.map(|c| c.ticket)
    }

    fn password(&self, user: &User, flow: &str) -> String {
        let user = Some(Box::new(user.clone()));
        let checked = self.asks().check_password(
            user,
            Which::Current,
            PASSWORD.into(),
            flow.into(),
            None,
            Shown::Nothing,
        );
        checked.unwrap().ticket
    }

    /// What an application asks for, and the verifier for its code.
    /// The hash of a new password that `user` has chosen.
    fn choose_password(&self, user: &User) -> String {
        let typed = Typed::Readable(Passwords {
            password: PASSWORD.into(),
            new_password: Some("something new entirely".into()),
        });
        let user = Box::new(user.clone());
        let chosen =
            self.asks()
                .check_new_password(user, false, typed, FLOW.into(), Shown::Nothing);
        chosen.unwrap().new.unwrap().hash
    }

    fn request(&self, scopes: &[&str]) -> (String, String) {
        let (verifier, challenge) = pkce();
        let requested = self.asks().request(
            self.console.clone(),
            CONSOLE_REDIRECT.into(),
            scopes.iter().map(ToString::to_string).collect(),
            None,
            challenge,
            FLOW.into(),
            Wish::default(),
        );
        (requested.unwrap().request, verifier)
    }

    /// Someone signs in the way they should, with a password.
    fn code(&self, user: &User, scopes: &[&str]) -> Code {
        let (request, verifier) = self.request(scopes);
        let code = random::token();
        let done = self.asks().finish(
            request,
            self.password(user, FLOW),
            FLOW.into(),
            Box::new(user.clone()),
            hash::fingerprint(&code),
            None,
            false,
            None,
        );
        Code {
            grant: done.unwrap().grant,
            code,
            verifier,
        }
    }

    fn redeem(&self, code: &Code, user: &User, client: &OAuthClient) -> Result<Tokens, Refusal> {
        self.asks().redeem_code(
            code.grant.clone(),
            code.code.clone(),
            code.verifier.clone(),
            CONSOLE_REDIRECT.into(),
            Box::new(user.clone()),
            client.clone(),
            Sender::default(),
        )
    }

    fn token(&self, user: &User, scope: &str) -> String {
        let code = self.code(user, &["openid", scope]);
        let tokens = self.redeem(&code, user, &self.console);
        tokens.unwrap().access_token
    }

    fn caller(&self, user: &User, scope: &str, roles: &[&Role]) -> Caller {
        Caller {
            token: self.token(user, scope),
            user: user.clone(),
            roles: roles.iter().map(|r| (*r).clone()).collect(),
            ticket: None,
            possession: None,
        }
    }

    fn change(
        &self,
        before: &User,
        proof: Proof,
        change: impl FnOnce(&mut User),
    ) -> Result<Box<User>, Refusal> {
        let mut after = before.clone();
        change(&mut after);
        let before = Some(Box::new(before.clone()));
        self.asks().change_user(before, Box::new(after), proof)
    }

    /// Alice with an authenticator app, and its seed.
    async fn with_totp(&self) -> (User, Vec<u8>) {
        let seed = totp::generate_secret().to_vec();
        let mut user = self.user.clone();
        user.mfa.totp = Some(TotpEnrollment {
            sealed_secret: self.sealed_seed(user.id, &seed),
            last_used_step: None,
            enrolled_at: START - 90 * 24 * 3600,
            counts_from: 0,
        });
        user.mfa.recovery_hashes = recovery::generate(3).hashes;
        self.put_user(user.clone()).await;
        let user = self.p.store.user(user.id).await.unwrap().unwrap();
        (user, seed)
    }

    /// `user` with a browser that has signed in completely. With a second factor
    /// that takes its `seed`.
    fn with_browser(&self, user: &User, seed: Option<&[u8]>, cookie: &str) -> User {
        let mut ticket = self.password(user, FLOW);
        if let Some(seed) = seed {
            let (account, code) = (Box::new(user.clone()), self.code_now(seed));
            let by = Shown::Nothing;
            let done = self
                .asks()
                .check_totp(account, code, Some(ticket), FLOW.into(), by);
            ticket = done.unwrap().ticket;
        }
        let fingerprint = device_fingerprint(user.id, cookie);
        let account = Box::new(user.clone());
        let known = self
            .asks()
            .know_browser(account, fingerprint, shown(ticket));
        let mut user = user.clone();
        user.known_devices.push(known.unwrap());
        user
    }

    /// `user` says "this wasn't me", and chooses another password.
    fn new_password(&self, user: &User, now: &str, next: &str) -> User {
        let link = self.asks().alert_link(user.id, "x".into()).unwrap();
        self.clock.advance(1);
        let typed = Typed::Readable(Passwords {
            password: now.into(),
            new_password: Some(next.into()),
        });
        let (with, by) = (hash::fingerprint(&link), Shown::Link(link.clone()));
        let account = Box::new(user.clone());
        let checked = self
            .asks()
            .check_new_password(account, true, typed, with, by);
        let checked = checked.unwrap();
        let proof = Proof::Link {
            token: link,
            ticket: Some(checked.ticket),
        };
        let done = self.change(user, proof, |u| {
            u.password_hash = Some(checked.new.unwrap().hash);
            u.alert_links_after = self.clock.now();
        });
        *done.unwrap()
    }

    fn code_now(&self, seed: &[u8]) -> String {
        totp::code_at(seed, self.clock.now(), &TotpConfig::default())
    }
}

struct Code {
    grant: String,
    code: String,
    verifier: String,
}

fn proof(caller: Caller) -> Proof {
    Proof::Token(Box::new(caller))
}

/// What somebody has shown in the browser [`FLOW`].
fn shown(ticket: String) -> Proof {
    Proof::Ticket {
        ticket,
        flow: FLOW.into(),
    }
}

fn passkey(id: &str) -> Passkey {
    Passkey {
        credential_id: id.into(),
        public_key: "key".into(),
        name: "Mine".into(),
        sign_count: 0,
        synced: false,
        transports: Vec::new(),
        created_at: START,
        last_used_at: None,
        counts_from: 0,
    }
}

#[tokio::test]
async fn nobody_can_be_signed_in_by_somebody_else() {
    let s = site().await;
    let (alice, mallory) = (&s.user, &s.mallory);
    let (request, _) = s.request(&["openid"]);
    let finish = |request: &str, ticket: String, user: &User| {
        let user = Box::new(user.clone());
        let code = hash::fingerprint("mine");
        let (request, flow) = (request.into(), FLOW.into());
        let done = s
            .asks()
            .finish(request, ticket, flow, user, code, None, false, None);
        forbidden(done)
    };
    // Mallory's own password proves nothing about Alice.
    let own = s.password(mallory, FLOW);
    assert_eq!(
        finish(&request, own.clone(), alice),
        "use the proof of somebody else"
    );
    // Proofs sealed with some other key.
    let other = SealKey::new(&[1; 32]);
    for made_up in ["", "v1.", "ticket", &other.seal(b"iams/ticket/v1", b"{}")] {
        assert_eq!(finish(&request, made_up.into(), alice), "make up a proof");
        assert_eq!(finish(made_up, own.clone(), mallory), "make up a request");
    }
    // Sealed by the right one, but as something else.
    let link = s.asks().alert_link(alice.id, "x".into()).unwrap();
    assert_eq!(finish(&request, link.clone(), alice), "make up a proof");
    assert_eq!(finish(&link, own.clone(), mallory), "make up a request");
    assert_eq!(finish(&own, own.clone(), mallory), "make up a request");
    // Alice is signing in somewhere else at this moment.
    let hers = s.password(alice, "her browser");
    assert_eq!(
        finish(&request, hers, alice),
        "go on with the sign-in of another browser"
    );
    // Not even with a record that says that Mallory is Alice.
    let mut mix = mallory.clone();
    mix.id = alice.id;
    assert_eq!(finish(&request, own, &mix), "use an account it made up");
    assert_eq!(s.count("auth.login"), 0);
    assert_eq!(s.count("oauth.token"), 0);
    // Reported, each of them, without filling the disk.
    assert_eq!(s.alarms(), 5);
}

#[tokio::test]
async fn proofs_do_not_keep() {
    let s = site().await;
    let (alice, mallory) = (&s.user, &s.mallory);
    let finish = |ticket: &str, user: &User| {
        let (request, _) = s.request(&["openid"]);
        let user = Box::new(user.clone());
        let code = hash::fingerprint("mine");
        s.asks().finish(
            request,
            ticket.into(),
            FLOW.into(),
            user,
            code,
            None,
            false,
            None,
        )
    };
    // Alice signed in a while ago, and the intruder kept the proof.
    let ticket = s.password(alice, FLOW);
    s.clock.advance(s.p.config.login_ttl - 1);
    finish(&ticket, alice).unwrap();
    s.clock.advance(1);
    assert_eq!(finish(&ticket, alice).unwrap_err(), Refusal::Expired);
    // A password from before a change is proof of ownership in one place only.
    let mut changed = mallory.clone();
    let hash = s.p.hasher.hash("something new entirely").unwrap();
    changed.change_password(hash, s.clock.now(), true);
    let changed = s.signed(changed);
    let previous = s.check(&changed, Which::Previous, PASSWORD);
    let finished = finish(&previous.unwrap(), &changed);
    assert_eq!(forbidden(finished), "skip the second factor");
}

#[tokio::test]
async fn a_code_or_refresh_token_is_good_for_its_owner_only() {
    let s = site().await;
    let (alice, mallory) = (&s.user, &s.mallory);
    let good = s.code(mallory, &["openid"]);
    let elsewhere = s.p.store.client("spa").await.unwrap().unwrap();
    let too_far = "issue tokens for somebody else";
    assert_eq!(forbidden(s.redeem(&good, alice, &s.console)), too_far);
    assert_eq!(forbidden(s.redeem(&good, mallory, &elsewhere)), too_far);
    // The store has the grant of every code, but not the codes.
    let not_mine = "use a code or refresh token it doesn't have";
    let guess = |code: Code| forbidden(s.redeem(&code, mallory, &s.console));
    let with = |change: fn(&mut Code)| {
        let mut code = Code {
            grant: good.grant.clone(),
            code: good.code.clone(),
            verifier: good.verifier.clone(),
        };
        change(&mut code);
        code
    };
    assert_eq!(guess(with(|c| c.code = "guess".into())), not_mine);
    assert_eq!(
        guess(with(|c| c.code = hash::fingerprint(&c.code))),
        not_mine
    );
    assert_eq!(
        guess(with(|c| c.verifier = "v".into())),
        "use a code it doesn't have"
    );
    assert_eq!(guess(with(|c| c.grant = "v1.x".into())), "make up a code");
    // The application gets its tokens, and nothing more for them.
    let tokens = s.redeem(&good, mallory, &s.console).unwrap();
    assert!(tokens.refresh.is_none(), "it didn't ask for one");

    let refresh = |grant: &str, token: &str, scopes: &[&str], user: &User| {
        let scopes = scopes.iter().map(ToString::to_string).collect();
        let (user, client) = (Box::new(user.clone()), elsewhere.clone());
        let (grant, token) = (grant.into(), token.into());
        s.asks()
            .refresh(grant, token, scopes, user, client, Sender::default())
    };
    let t = sign_in_spa(&s.h, "openid offline_access").await;
    let token = t.refresh_token.unwrap();
    let stored = s.p.store.refresh(&hash::fingerprint(&token)).await;
    let grant = stored.unwrap().unwrap().grant;
    assert_eq!(
        forbidden(refresh(&grant, &token, &["openid"], mallory)),
        too_far
    );
    assert_eq!(
        forbidden(refresh(&grant, "guess", &["openid"], alice)),
        not_mine
    );
    for scopes in [&["openid", "iams:admin:users"][..], &["email"], &[]] {
        assert_eq!(
            forbidden(refresh(&grant, &token, scopes, alice)),
            "give an application more than it may ask for"
        );
    }
    // A code is no refresh token, nor the other way round.
    let code = &good;
    let swapped = refresh(&code.grant, &code.code, &["openid"], mallory);
    assert_eq!(forbidden(swapped), "make up a refresh token");
    let swapped = Code {
        grant: grant.clone(),
        code: token.clone(),
        verifier: String::new(),
    };
    assert_eq!(
        forbidden(s.redeem(&swapped, alice, &elsewhere)),
        "make up a code"
    );
    refresh(&grant, &token, &["openid"], alice).unwrap();
}

/// Sign Alice in to the application that gets refresh tokens.
async fn sign_in_spa(h: &H, scope: &str) -> TokenResponse {
    let (verifier, challenge) = pkce();
    let (pending, cookie) = start(h, "spa", SPA_REDIRECT, scope, &challenge).await;
    let code = code_from(password(h, &pending, &cookie, PASSWORD).await);
    let mut request = code_request(&code, &verifier, SPA_REDIRECT);
    request.client_id = Some("spa".into());
    h.p.token(request, None, None).await.unwrap()
}

#[tokio::test]
async fn applications_get_no_more_than_was_registered() {
    let s = site().await;
    let request = |client: &OAuthClient, to: &str, scopes: &[&str]| {
        let scopes = scopes.iter().map(ToString::to_string).collect();
        let (client, to) = (client.clone(), to.to_string());
        let requested = s.asks().request(
            client,
            to,
            scopes,
            None,
            "c".into(),
            FLOW.into(),
            Wish::default(),
        );
        forbidden(requested)
    };
    assert_eq!(
        request(&s.console, "https://evil.example/cb", &["openid"]),
        "send a code somewhere else"
    );
    let too_much = "give an application more than it may ask for";
    let spa = s.p.store.client("spa").await.unwrap().unwrap();
    assert_eq!(request(&spa, SPA_REDIRECT, &["iams:admin:users"]), too_much);
    let both = &["iams:admin:users", "iams:admin:roles"];
    assert_eq!(request(&s.console, CONSOLE_REDIRECT, both), too_much);
    // Nor does it help to say that it was.
    let mut changed = s.console.clone();
    changed.redirect_uris.push("https://evil.example/cb".into());
    assert_eq!(
        request(&changed, "https://evil.example/cb", &["openid"]),
        "use an application it made up"
    );
    // Not even if nothing about it is to change, which takes nobody's permission.
    let same = |client: &OAuthClient| {
        let (before, after) = (Some(client.clone()), client.clone());
        s.asks().change_client(before, after, Proof::Nothing)
    };
    assert_eq!(forbidden(same(&changed)), "use an application it made up");
    assert_eq!(same(&s.console).unwrap(), s.console);
}

#[tokio::test]
async fn records_changed_in_the_store_count_for_nothing() {
    let s = site().await;
    let (alice, mallory) = (&s.user, &s.mallory);
    // Everything here is written behind the back of IAMS.
    type Tamper = fn(&Site, &mut User);
    let raise: [(&str, Tamper); 8] = [
        ("role", |s, u| {
            u.roles.insert(s.admin_role.id);
        }),
        ("password", |s, u| {
            // A hash that Mallory knows the password for.
            u.password_hash.clone_from(&s.mallory.password_hash);
        }),
        ("plain hash", |s, u| {
            u.password_hash = Some(s.p.hasher.hash("mine").unwrap());
        }),
        ("previous password", |s, u| {
            u.previous_password = Some(PreviousPassword {
                hash: s.mallory.password_hash.clone().unwrap(),
                until: START * 2,
            });
        }),
        ("passkey", |_, u| u.mfa.passkeys.push(passkey("mine"))),
        ("address", |_, u| u.email = Some("eve@evil.example".into())),
        ("tenant", |_, u| u.tenant_id = TenantId::generate()),
        ("sessions", |_, u| u.tokens_valid_after = 0),
    ];
    let genuine = |u: &User| is_genuine(s.authority.records_key(), u);
    let mut victim = alice.clone();
    victim.tokens_valid_after = START;
    let victim = s.signed(victim);
    for (what, tamper) in raise {
        let mut changed = victim.clone();
        tamper(&s, &mut changed);
        assert!(!genuine(&changed), "{what}");
        if what != "tenant" {
            let current = s.raw.user(alice.id).await.unwrap().unwrap();
            changed.version = current.version;
            s.raw.update_user(changed.clone()).await.unwrap();
            // Not there, however IAMS looks for it.
            let store = &s.p.store;
            assert_eq!(store.user(alice.id).await.unwrap(), None, "{what}");
            let by_name = store.user_by_username(alice.tenant_id, "alice").await;
            assert_eq!(by_name.unwrap(), None, "{what}");
            let all = store.list_users(alice.tenant_id).await.unwrap();
            assert_eq!(all.len(), 3, "{what}");
        }
        // Nor is it of any use to show it to the authority.
        let checked = s.check(&changed, Which::Current, PASSWORD);
        assert_eq!(forbidden(checked), "use an account it made up", "{what}");
        let signed = s.change(&changed, Proof::Nothing, |_| {});
        assert_eq!(forbidden(signed), "use an account it made up", "{what}");
    }
    assert_eq!(s.count("system.record_refused"), 1, "once per record");

    // A new account, a new role, and more rights for an old one.
    let mut planted = User::new(mallory.tenant_id, "backdoor".into(), START);
    planted.roles.insert(s.admin_role.id);
    planted.card = mallory.card.clone();
    s.raw.create_user(planted.clone()).await.unwrap();
    assert_eq!(s.p.store.user(planted.id).await.unwrap(), None);
    let mut role = s.helpdesk_role.clone();
    role.permissions = permissions(&["iams:*"]);
    s.raw.update_role(role).await.unwrap();
    let roles = s.p.store.list_roles(mallory.tenant_id).await.unwrap();
    assert_eq!(roles, std::slice::from_ref(&s.admin_role));
    // An application that sends its codes to Mallory.
    let mut client = s.console.clone();
    client.redirect_uris = vec!["https://evil.example/cb".into()];
    s.raw.update_client(client).await.unwrap();
    assert_eq!(s.p.store.client("console").await.unwrap(), None);
    assert_eq!(s.count("system.record_refused"), 4);
}

#[tokio::test]
async fn hashes_do_not_work_in_another_account() {
    let s = site().await;
    // The authority signs what an administrator may do, but a password hash is
    // sealed for one account: moving it is noticed.
    let mut changed = s.user.clone();
    changed.password_hash.clone_from(&s.mallory.password_hash);
    let signed = ask(&s.setup).change_user(None, Box::new(changed), Proof::Setup);
    assert!(matches!(signed, Err(Refusal::Failed(_))), "{signed:?}");
    let web = s.p.store.client("web").await.unwrap().unwrap();
    let mut other = web.clone();
    other.client_id = "other".into();
    let signed = ask(&s.setup).change_client(None, other, Proof::Setup);
    assert!(matches!(signed, Err(Refusal::Failed(_))), "{signed:?}");
}

/// What a thief of the whole store can do with the hashes in it.
#[tokio::test]
async fn stolen_hashes_cannot_be_tested_against_guesses() {
    let s = site().await;
    let stored = s.user.password_hash.clone().unwrap();
    // The right password, but the result is encrypted.
    assert!(!s.p.hasher.verify(PASSWORD, &stored));
    let derived = s.p.hasher.derive(PASSWORD, &stored).unwrap();
    for part in stored.split('$') {
        assert_ne!(part, b64::encode(&*derived));
        assert!(!part.contains(&b64::encode(&*derived)[..16]));
    }
    // Nor does it show that two people have the same one.
    let again = s.signed(User {
        password_hash: Some(s.p.hasher.hash(PASSWORD).unwrap()),
        ..s.user.clone()
    });
    let sealed = |hash: &str| hash.rsplit('$').next().unwrap().to_string();
    assert_ne!(sealed(&stored), sealed(&again.password_hash.unwrap()));
}

#[tokio::test]
async fn older_versions_of_an_account_do_not_come_back() {
    let s = site().await;
    let old = s.p.store.user(s.user.id).await.unwrap().unwrap();
    let ticket = s.password(&old, FLOW);
    s.clock.advance(5);
    let mut new = old.clone();
    new.change_password(s.choose_password(&old), s.clock.now(), true);
    new.revoke_access_tokens(s.clock.now());
    let proof_of_owner = shown(ticket.clone());
    let new = s.p.save_user(&old, new, proof_of_owner).await.unwrap();

    // Its signature is still fine. The store may well give it out again.
    assert!(is_genuine(s.authority.records_key(), &old));
    let checked = s.check(&old, Which::Current, PASSWORD);
    assert_eq!(checked, Err(Refusal::Outdated));
    let (request, _) = s.request(&["openid"]);
    let code = hash::fingerprint("mine");
    let finish = |user: &User| {
        let (request, ticket) = (request.clone(), ticket.clone());
        let user = Box::new(user.clone());
        s.asks().finish(
            request,
            ticket,
            FLOW.into(),
            user,
            code.clone(),
            None,
            false,
            None,
        )
    };
    assert_eq!(finish(&old).unwrap_err(), Refusal::Outdated);
    // And the proof from before the change is spent.
    assert_eq!(finish(&new).unwrap_err(), Refusal::Expired);
}

#[tokio::test]
async fn passwords_and_codes_cannot_be_tried_without_end() {
    let s = site().await;
    let (alice, seed) = s.with_totp().await;
    let alice = s.with_browser(&alice, Some(&seed), "laptop");
    s.clock.advance(30);
    let guess = |password: &str, by: &Shown| {
        let (user, flow) = (Some(Box::new(alice.clone())), FLOW.to_string());
        let (which, by) = (Which::Current, by.clone());
        let checked = s
            .asks()
            .check_password(user, which, password.into(), flow, None, by);
        checked.map(|c| c.ticket)
    };
    let code = |code: String, by: &Shown| {
        let (user, by) = (Box::new(alice.clone()), by.clone());
        let checked = s.asks().check_totp(user, code, None, FLOW.into(), by);
        checked.map(|a| a.step)
    };
    let (stranger, laptop) = (Shown::Nothing, Shown::Browser("laptop".into()));
    // An honest server locks the account after five.
    let limit = 10;
    let too_many = Refusal::Wrong(TOO_MANY.into());
    for browser in [&stranger, &laptop] {
        for n in 0..limit {
            let wrong = Refusal::Wrong("bad_password".into());
            assert_eq!(guess(&format!("guess {n}"), browser), Err(wrong));
        }
        // From here on, nothing is checked. That can still be an accident, of an
        // administrator who lifts one lockout after the other.
        assert_eq!(guess(PASSWORD, browser), Err(too_many.clone()));
        // One budget for everything about an account: codes count as well.
        let refused = code(s.code_now(&seed), browser);
        assert_eq!(refused, Err(too_many.clone()));
        for _ in 2..limit {
            assert_eq!(guess(PASSWORD, browser), Err(too_many.clone()));
        }
        assert_eq!(s.alarms(), usize::from(*browser == laptop));
        // Whoever goes on after that has not been counting.
        let refused = forbidden(guess(PASSWORD, browser));
        assert_eq!(refused, "guess a password or code");
        let refused = forbidden(code(s.code_now(&seed), browser));
        assert_eq!(refused, "guess a password or code");
    }
    // Others are not affected, and Alice only for a while.
    s.password(&s.mallory, FLOW);
    s.clock.advance(s.p.config.lockout.lock_secs);
    let ticket = guess(PASSWORD, &stranger).unwrap();
    // Being right does not use anything up.
    for _ in 0..2 * limit {
        guess(PASSWORD, &stranger).unwrap();
    }
    let recovery = |n: u32| {
        let user = Box::new(alice.clone());
        let codes = (format!("{n:06}"), ticket.clone(), FLOW.to_string());
        let used = s
            .asks()
            .use_recovery_code(user, codes.0, codes.1, codes.2, Shown::Nothing);
        used.unwrap_err()
    };
    for n in 0..limit {
        assert_eq!(recovery(n), Refusal::Wrong("bad_code".into()));
    }
    assert_eq!(recovery(0), too_many);
    // Whatever strangers do, the owner has their own tries.
    guess(PASSWORD, &laptop).unwrap();
    code(s.code_now(&seed), &laptop).unwrap();
}

/// Those who guess have one half of the tries, and the owner has the other. An
/// intruder in the server takes what is there for strangers. For the rest it
/// takes something that only the owner has.
#[tokio::test]
async fn the_server_cannot_pass_itself_off_as_the_owner() {
    let s = site().await;
    let mallory = s.with_browser(&s.mallory, None, "laptop");
    let link = |user: &User| {
        let link = s.asks().alert_link(user.id, "new_sign_in".into());
        Shown::Link(link.unwrap())
    };
    let old_link = link(&mallory);
    let old_token = Shown::Token(s.token(&mallory, "iams:account"));
    s.clock.advance(60);
    let mut mallory = mallory;
    mallory.tokens_valid_after = s.clock.now();
    mallory.alert_links_after = s.clock.now();
    let mallory = s.signed(mallory);
    s.clock.advance(60);
    let my_link = link(&mallory);
    let my_token = Shown::Token(s.token(&mallory, "iams:account"));
    let guess = |password: &str, by: &Shown| {
        let (user, flow) = (Some(Box::new(mallory.clone())), FLOW.to_string());
        let (which, by) = (Which::Current, by.clone());
        let checked = s
            .asks()
            .check_password(user, which, password.into(), flow, None, by);
        checked.map(drop)
    };
    let known = &mallory.known_devices[0];
    let useless = [
        Shown::Nothing,
        // The store has that one, but not what it is made of.
        Shown::Browser(known.fingerprint.clone()),
        Shown::Browser(known.signature.clone()),
        Shown::Browser("another".into()),
        Shown::Token("made up".into()),
        Shown::Token(s.token(&s.user, "iams:account")),
        // Any application gets one of these.
        Shown::Token(s.token(&mallory, "openid")),
        Shown::Link("made up".into()),
        link(&s.user),
        // The owner has ended these.
        old_token,
        old_link,
    ];
    let wrong = Err(Refusal::Wrong("bad_password".into()));
    let too_many = Err(Refusal::Wrong(TOO_MANY.into()));
    for n in 0..10 {
        let by = &useless[n % useless.len()];
        assert_eq!(guess(&format!("guess {n}"), by), wrong, "{by:?}");
    }
    for by in &useless[1..] {
        assert_eq!(guess(PASSWORD, by), too_many, "{by:?}");
    }
    for by in [Shown::Browser("laptop".into()), my_token, my_link] {
        guess(PASSWORD, &by).unwrap();
    }
    // There is no other question that gives more.
    s.clock.advance(s.p.config.lockout.lock_secs);
    let account = || Box::new(mallory.clone());
    let seed = s.sealed_seed(mallory.id, &totp::generate_secret());
    let mut with_app = account();
    with_app.mfa.totp = Some(TotpEnrollment {
        sealed_secret: seed.clone(),
        last_used_step: None,
        enrolled_at: START,
        counts_from: 0,
    });
    let with_app = Box::new(s.signed(*with_app));
    let ticket = s.password(&mallory, FLOW);
    let sent = s.asks().mail_code(account(), ticket.clone(), FLOW.into());
    let sent = sent.unwrap();
    for n in 0..10 {
        assert_eq!(guess(&format!("guess {n}"), &Shown::Nothing), wrong);
    }
    let (code, flow, by) = ("000000", FLOW, Shown::Nothing);
    let typed = Typed::Readable(Passwords {
        password: PASSWORD.into(),
        new_password: Some("something new entirely".into()),
    });
    let answers = [
        s.asks()
            .check_new_password(account(), true, typed, flow.into(), by.clone())
            .map(drop),
        s.asks()
            .check_totp(with_app, code.into(), None, flow.into(), by.clone())
            .map(drop),
        s.asks()
            .check_new_totp(account(), seed, code.into(), by.clone())
            .map(drop),
        s.asks()
            .use_recovery_code(account(), code.into(), ticket, flow.into(), by)
            .map(drop),
        s.asks()
            .check_mail_code(account(), sent.code.to_string(), sent.ticket, flow.into())
            .map(drop),
    ];
    for (n, answer) in answers.into_iter().enumerate() {
        assert_eq!(answer, too_many, "{n}");
    }
}

#[tokio::test]
async fn a_second_factor_cannot_be_skipped_or_used_twice() {
    let s = site().await;
    let (alice, seed) = s.with_totp().await;
    let (request, _) = s.request(&["openid"]);
    let finish = |ticket: String| {
        let user = Box::new(alice.clone());
        let code = hash::fingerprint("mine");
        s.asks().finish(
            request.clone(),
            ticket,
            FLOW.into(),
            user,
            code,
            None,
            false,
            None,
        )
    };
    let password = s.password(&alice, FLOW);
    assert_eq!(
        forbidden(finish(password.clone())),
        "skip the second factor"
    );
    // A code on its own is not enough either.
    let check = |ticket: Option<String>, flow: &str, user: &User| {
        let code = s.code_now(&seed);
        s.asks().check_totp(
            Box::new(user.clone()),
            code,
            ticket,
            flow.into(),
            Shown::Nothing,
        )
    };
    let alone = check(None, FLOW, &alice).unwrap();
    assert_eq!(forbidden(finish(alone.ticket)), "skip the second factor");
    // It is spent now, even if the server says it isn't.
    assert!(alice.mfa.totp.as_ref().unwrap().last_used_step.is_none());
    let again = check(Some(password.clone()), FLOW, &alice);
    assert_eq!(again.unwrap_err(), Refusal::Wrong("bad_code".into()));
    s.clock.advance(60);
    let not_this_one = check(Some(password.clone()), "another", &alice);
    assert_eq!(
        forbidden(not_this_one),
        "go on with the sign-in of another browser"
    );
    // A previous password doesn't sign in.
    let mut changed = alice.clone();
    let hash = s.p.hasher.hash("something new entirely").unwrap();
    changed.change_password(hash, s.clock.now(), true);
    let changed = s.signed(changed);
    let previous = s.check(&changed, Which::Previous, PASSWORD);
    let next = check(Some(previous.unwrap()), FLOW, &changed);
    assert_eq!(forbidden(next), "skip the password");
    // Whoever has a passkey can't be asked for a code instead: codes can be
    // phished.
    let mut with_passkey = alice.clone();
    with_passkey.mfa.passkeys.push(passkey("hers"));
    let with_passkey = s.signed(with_passkey);
    let ticket = s.password(&with_passkey, FLOW);
    let downgraded = check(Some(ticket), FLOW, &with_passkey);
    let wrong = Refusal::Wrong("passkey_required".into());
    assert_eq!(downgraded.unwrap_err(), wrong);
    // Codes of later are not to be had today.
    let later = totp::code_at(&seed, s.clock.now() + 3600, &TotpConfig::default());
    let early = s.asks().check_totp(
        Box::new(alice.clone()),
        later,
        None,
        FLOW.into(),
        Shown::Nothing,
    );
    assert_eq!(early.unwrap_err(), Refusal::Wrong("bad_code".into()));
}

#[tokio::test]
async fn a_recovery_code_seen_once_is_of_no_use_later() {
    let s = site().await;
    let codes = recovery::generate(2);
    let mut alice = s.user.clone();
    alice.mfa.recovery_hashes = codes.hashes;
    alice.mfa.passkeys.push(passkey("hers"));
    let alice = s.signed(alice);
    // The server keeps to itself that the code is spent, and comes back with
    // the account as it was.
    let use_it = |code: &str, ticket: &str| {
        let (user, ticket) = (Box::new(alice.clone()), ticket.to_string());
        let used =
            s.asks()
                .use_recovery_code(user, code.into(), ticket, FLOW.into(), Shown::Nothing);
        used.map(|used| used.user.mfa.recovery_hashes.len())
    };
    let (one, another) = (s.password(&alice, FLOW), s.password(&alice, FLOW));
    assert_eq!(use_it(&codes.plaintext[0], &one), Ok(1));
    let used = Err(Refusal::Wrong("used_code".into()));
    assert_eq!(use_it(&codes.plaintext[0], &another), used);
    // Whoever used it can go on if saving the account failed.
    assert_eq!(use_it(&codes.plaintext[0], &one), Ok(1));
    assert_eq!(use_it(&codes.plaintext[1], &another), Ok(1));
}

#[tokio::test]
async fn passkey_challenges_are_its_own_and_count_once() {
    let mut s = site().await;
    let mut user = s.user.clone();
    user.mfa.passkeys.push(passkey("hers"));
    let user = s.signed(user);
    let proof = PasskeyProof {
        credential_id: "hers".into(),
        client_data: "e30".into(),
        authenticator_data: "e30".into(),
        signature: "e30".into(),
    };
    fn check(s: &Site, user: &User, proof: &PasskeyProof, challenge: &str) -> Refusal {
        let (user, challenge) = (Box::new(user.clone()), challenge.to_string());
        let checked = s
            .asks()
            .check_passkey(user, challenge, proof.clone(), None, FLOW.into());
        checked.unwrap_err()
    }
    // Where they are switched off, they don't replace a password.
    let refused = check(&s, &user, &proof, &s.asks().challenge().unwrap());
    assert_eq!(refused, Refusal::Forbidden("skip the password".into()));
    s.h.p.config.passkeys = iams_oidc::PasskeyPolicy::Offer;
    s.apply_settings();
    let check = |challenge: &str| check(&s, &user, &proof, challenge);
    let not_from_here = Refusal::Wrong("challenge_mismatch".into());
    // Whoever could choose the challenge could use an answer from elsewhere.
    for made_up in ["", "e30", &random::token()] {
        assert_eq!(check(made_up), not_from_here);
    }
    let challenge = s.asks().challenge().unwrap();
    assert_ne!(check(&challenge), not_from_here);
    assert_eq!(check(&challenge), not_from_here, "used");
    let challenge = s.asks().challenge().unwrap();
    s.clock.advance(s.p.config.login_ttl);
    assert_eq!(check(&challenge), Refusal::Expired);
}

type Change = Box<dyn Fn(&mut User)>;

/// Everything that makes somebody else's account one's own.
fn takeovers(s: &Site) -> Vec<(&'static str, Change)> {
    let role = s.admin_role.id;
    let hash = s.p.hasher.hash("mine now").unwrap();
    vec![
        (
            "password",
            Box::new(move |u| u.password_hash = Some(hash.clone())),
        ),
        (
            "passkey",
            Box::new(|u| u.mfa.passkeys.push(passkey("mine"))),
        ),
        (
            "app",
            Box::new(|u| {
                u.mfa.totp = Some(TotpEnrollment {
                    sealed_secret: "v1.mine".into(),
                    last_used_step: None,
                    enrolled_at: START,
                    counts_from: 0,
                });
            }),
        ),
        (
            "recovery codes",
            Box::new(|u| u.mfa.recovery_hashes = vec!["mine".into()]),
        ),
        ("no second factor", Box::new(|u| u.mfa.totp = None)),
        (
            "role",
            Box::new(move |u| {
                u.roles.insert(role);
            }),
        ),
        (
            "address",
            Box::new(|u| u.email = Some("eve@evil.example".into())),
        ),
    ]
}

#[tokio::test]
async fn nobody_can_change_the_account_of_somebody_else() {
    let s = site().await;
    let (alice, _) = s.with_totp().await;
    let before = s.count("record.signed");
    // Everything Mallory can get by signing in, and a link for Alice.
    let link = s.asks().alert_link(alice.id, "x".into()).unwrap();
    let own_link = s.asks().alert_link(s.mallory.id, "x".into()).unwrap();
    let own_ticket = s.password(&s.mallory, FLOW);
    let own_token = s.caller(&s.mallory, "iams:account", &[]);
    let mut posing = own_token.clone();
    posing.user = alice.clone();
    let mut mixed = own_token.clone();
    mixed.ticket = Some(own_ticket.clone());
    let with_link = |token: &str, ticket: Option<&String>| Proof::Link {
        token: token.into(),
        ticket: ticket.cloned(),
    };
    let proofs = [
        ("setup", Proof::Setup),
        ("nothing", Proof::Nothing),
        ("no ticket", shown(String::new())),
        ("own ticket", shown(own_ticket.clone())),
        ("own token", proof(own_token.clone())),
        ("posing", proof(posing)),
        ("own token and ticket", proof(mixed)),
        ("link", with_link(&link, None)),
        ("link and own ticket", with_link(&link, Some(&own_ticket))),
        ("own link", with_link(&own_link, None)),
        (
            "own link and ticket",
            with_link(&own_link, Some(&own_ticket)),
        ),
    ];
    for (at, (with, proof)) in (START + 1..).zip(&proofs) {
        for (what, change) in takeovers(&s) {
            let changed = s.change(&alice, proof.clone(), change);
            let refused = matches!(changed, Err(Refusal::Forbidden(_)));
            assert!(refused, "{with}: {what}: {changed:?}");
        }
        // A link signs its owner out, and nobody else.
        let out = s.change(&alice, proof.clone(), |u| u.revoke_access_tokens(at));
        assert_eq!(out.is_ok(), *with == "link", "{with}: {out:?}");
    }
    // Under a token of Mallory's, nothing but Mallory's own account changes,
    // and even there only what the account API is for.
    for (what, change) in takeovers(&s) {
        let changed = s.change(&s.mallory, proof(own_token.clone()), change);
        let allowed = ["app"].contains(&what);
        match changed {
            Ok(_) => assert!(allowed || what == "no second factor", "{what}"),
            Err(e) => assert!(
                matches!(e, Refusal::Forbidden(_)) && !allowed,
                "{what}: {e}"
            ),
        }
    }
    let signed = s.count("record.signed") - before;
    assert_eq!(signed, 2, "signing out, Mallory's app");
}

/// The administrator's application has a key, and signs what it asks for. An
/// intruder in the server sees the requests go by, but can't use them for
/// anything else.
#[tokio::test]
async fn a_signed_request_is_good_for_what_it_says() {
    let s = site().await;
    let (alice, mallory) = (&s.user, &s.mallory);
    let app = App::new(Algorithm::ES256);
    let url = |path: &str| format!("{ISSUER}{path}");
    let sent = |app: &App, method: &str, path: &str, token: Option<&str>| {
        let now = s.clock.now();
        Some(Possession {
            proof: app.proof(method, &url(path), token, now),
            method: method.into(),
            path: path.into(),
        })
    };
    let token = |user: &User, scope: &str| {
        let code = s.code(user, &["openid", scope]);
        let tokens = s.asks().redeem_code(
            code.grant,
            code.code,
            code.verifier,
            CONSOLE_REDIRECT.into(),
            Box::new(user.clone()),
            s.console.clone(),
            Sender {
                ip: None,
                possession: sent(&app, "POST", "/token", None),
                by_other_site: false,
            },
        );
        let tokens = tokens.unwrap();
        assert!(tokens.has_key);
        tokens.access_token
    };
    let users = token(&s.admin, "iams:admin:users");
    let by_admin = |token: &str, possession: Option<Possession>| {
        proof(Caller {
            token: token.into(),
            user: s.admin.clone(),
            roles: vec![s.admin_role.clone(), s.helpdesk_role.clone()],
            ticket: None,
            possession,
        })
    };
    let disable = |u: &mut User| u.status = UserStatus::Disabled;

    let no_key = "use a token without its key";
    let path = format!("/admin/v1/users/{}/disable", alice.id);
    for possession in [
        None,
        sent(
            &App::new(Algorithm::ES256),
            "POST",
            &path,
            Some(users.as_str()),
        ),
        sent(&app, "POST", &path, None),
    ] {
        let changed = s.change(alice, by_admin(&users, possession), disable);
        assert_eq!(forbidden(changed), no_key);
    }
    // The administrator disables Alice. That says nothing about Mallory, about
    // new accounts, or about applications.
    let genuine = || sent(&app, "POST", &path, Some(users.as_str()));
    let seen = genuine();
    let something_else = "make something else of a request";
    let other = s.change(mallory, by_admin(&users, seen.clone()), disable);
    assert_eq!(forbidden(other), something_else);
    let mut new = User::new(alice.tenant_id, "new".into(), START);
    new.password_hash = Some(s.p.hasher.hash(PASSWORD).unwrap());
    let create = |possession| {
        s.asks()
            .change_user(None, Box::new(new.clone()), by_admin(&users, possession))
    };
    // Nor does it say anything about her e-mail address.
    let mail = |u: &mut User| u.email = Some("mallory@evil.example".into());
    let changed = s.change(alice, by_admin(&users, seen.clone()), mail);
    assert_eq!(forbidden(changed), something_else);
    assert_eq!(forbidden(create(seen.clone())), something_else);
    // Pretending that it was sent somewhere else breaks the signature.
    let mut moved = seen.clone().unwrap();
    moved.path = format!("/admin/v1/users/{}/disable", mallory.id);
    let moved = s.change(mallory, by_admin(&users, Some(moved)), disable);
    assert_eq!(forbidden(moved), no_key);
    // Only looking is not changing.
    let look = format!("/admin/v1/users/{}/", alice.id);
    let look = sent(&app, "GET", &look, Some(users.as_str()));
    let changed = s.change(alice, by_admin(&users, look), disable);
    assert_eq!(forbidden(changed), something_else);
    // It works for what it is for, and again if that has to be repeated.
    for _ in 0..2 {
        s.change(alice, by_admin(&users, seen.clone()), disable)
            .unwrap();
    }
    // Kept for later.
    let path = format!("/admin/v1/users/{}/disable", mallory.id);
    let kept = sent(&app, "POST", &path, Some(users.as_str()));
    s.clock.advance(61);
    let changed = s.change(mallory, by_admin(&users, kept), disable);
    assert_eq!(changed.unwrap_err(), Refusal::Expired);

    // One request makes one new account.
    let one = sent(&app, "POST", "/admin/v1/users", Some(users.as_str()));
    create(one.clone()).unwrap();
    assert_eq!(forbidden(create(one)), something_else);
    // One request, one new role, with the token for those.
    let roles = token(&s.admin, "iams:admin:roles");
    let role = |name: &str, possession| {
        let role = Role {
            id: RoleId::generate(),
            name: name.into(),
            card: Default::default(),
            ..s.helpdesk_role.clone()
        };
        s.asks().sign_role(role, by_admin(&roles, possession))
    };
    let give = format!("/admin/v1/users/{}/roles", alice.id);
    let give = sent(&app, "POST", &give, Some(roles.as_str()));
    assert_eq!(forbidden(role("x", give)), something_else);
    let one = sent(&app, "POST", "/admin/v1/roles", Some(roles.as_str()));
    role("x", one.clone()).unwrap();
    assert_eq!(forbidden(role("y", one)), something_else);

    // A new secret for an application is no other address for it, and the other
    // way round, nor is it a secret for another application.
    let clients = token(&s.admin, "iams:admin:clients");
    let confidential = |id: &str| {
        s.signed_client(OAuthClient {
            client_id: id.into(),
            kind: ClientKind::Confidential {
                secret_hash: s.p.hasher.hash("secret").unwrap(),
            },
            ..s.console.clone()
        })
    };
    let (shop, wiki) = (confidential("shop"), confidential("wiki"));
    let rotate = |client: &OAuthClient, possession| {
        let after = OAuthClient {
            kind: ClientKind::Confidential {
                secret_hash: s.p.hasher.hash("another").unwrap(),
            },
            ..client.clone()
        };
        let by = by_admin(&clients, possession);
        s.asks().change_client(Some(client.clone()), after, by)
    };
    let tell = |client: &OAuthClient, possession| {
        let after = OAuthClient {
            backchannel_logout_uri: Some("https://console.acme.example/out".into()),
            networks: Vec::new(),
            ..client.clone()
        };
        let by = by_admin(&clients, possession);
        s.asks().change_client(Some(client.clone()), after, by)
    };
    let request = |what: &str| {
        let path = format!("/admin/v1/clients/shop/{what}");
        sent(&app, "PUT", &path, Some(clients.as_str()))
    };
    let (secret, address) = (request("rotate-secret"), request("backchannel-logout-uri"));
    assert_eq!(forbidden(tell(&shop, secret.clone())), something_else);
    assert_eq!(forbidden(rotate(&shop, address.clone())), something_else);
    assert_eq!(forbidden(rotate(&wiki, secret.clone())), something_else);
    assert_eq!(forbidden(tell(&wiki, address.clone())), something_else);
    let keys = |client: &OAuthClient, possession| {
        let after = with_keys(client, &[&jwk_of(&SigningKey::generate(Algorithm::ES256))]);
        let by = by_admin(&clients, possession);
        s.asks().change_client(Some(client.clone()), after, by)
    };
    let new_keys = request("jwks");
    assert_eq!(forbidden(keys(&shop, secret.clone())), something_else);
    assert_eq!(forbidden(rotate(&shop, new_keys.clone())), something_else);
    keys(&shop, new_keys).unwrap();
    rotate(&shop, secret).unwrap();
    tell(&shop, address).unwrap();

    // The account API is for one's own account, whatever the path says.
    let own = token(mallory, "iams:account");
    let caller = |path: &str| {
        proof(Caller {
            token: own.clone(),
            user: mallory.clone(),
            roles: Vec::new(),
            ticket: None,
            possession: sent(&app, "POST", path, Some(own.as_str())),
        })
    };
    let out = |u: &mut User| u.revoke_access_tokens(START + 100);
    let changed = s.change(mallory, caller("/admin/v1/users"), out);
    assert_eq!(forbidden(changed), something_else);
    s.change(mallory, caller("/account/v1/sessions/revoke"), out)
        .unwrap();
}

/// What the administrators of this organisation have to use.
/// The server looks at the time itself. If it no longer does, the authority
/// still will.
#[tokio::test]
async fn an_administrators_refresh_token_does_not_keep() {
    let s = site().await;
    let get = |user: &User, scope: &str| {
        let code = s.code(user, &["openid", "offline_access", scope]);
        let tokens = s.redeem(&code, user, &s.console).unwrap();
        tokens.refresh.unwrap()
    };
    let refresh = |fresh: &FreshRefreshToken, user: &User| {
        let (grant, token) = (fresh.grant.clone(), fresh.token.clone());
        let (user, client) = (Box::new(user.clone()), s.console.clone());
        let scopes = vec!["openid".to_string()];
        let answer = s
            .asks()
            .refresh(grant, token, scopes, user, client, Sender::default());
        answer.map(|t| t.refresh.unwrap())
    };
    let (admin, bob) = (
        get(&s.admin, "iams:admin:users"),
        get(&s.user, "iams:account"),
    );
    s.clock.advance(15 * 60 - 1);
    let next = refresh(&admin, &s.admin).unwrap();
    s.clock.advance(15 * 60);
    assert_eq!(refresh(&next, &s.admin).unwrap_err(), Refusal::Expired);
    refresh(&bob, &s.user).unwrap();

    // Nor does using it all the time make it last longer than the session.
    let mut latest = get(&s.admin, "iams:admin:users");
    let end = s.clock.now() + s.p.config.admin_session_max_age;
    while s.clock.now() + 600 < end {
        s.clock.advance(600);
        latest = refresh(&latest, &s.admin).unwrap();
    }
    s.clock.advance(600);
    assert_eq!(refresh(&latest, &s.admin).unwrap_err(), Refusal::Expired);
}

#[tokio::test]
async fn the_authority_insists_on_passkeys_and_keys() {
    let mut s = site().await;
    let alice = s.user.clone();
    let disable = |u: &mut User| u.status = UserStatus::Disabled;
    let caller = s.caller(&s.admin, "iams:admin:users", &[&s.admin_role]);
    s.change(&s.mallory, proof(caller.clone()), disable)
        .unwrap();
    s.h.p.config.admin_requires_passkey = true;
    s.h.apply_settings();
    let changed = s.change(&alice, proof(caller.clone()), disable);
    assert_eq!(forbidden(changed), "administrate without a passkey");
    s.h.p.config.admin_requires_passkey = false;
    s.h.p.config.admin_requires_dpop = true;
    s.h.apply_settings();
    let changed = s.change(&alice, proof(caller), disable);
    assert_eq!(forbidden(changed), "use a token without its key");
    let code = s.code(&s.admin, &["openid", "iams:admin:users"]);
    let tokens = s.redeem(&code, &s.admin, &s.console);
    assert_eq!(tokens.unwrap_err(), Refusal::Wrong("no key".into()));
    // Everyone else can go on as before.
    s.token(&s.admin, "iams:account");
}

/// The intruder has the token of one administrator, and then that of a second
/// one who thought that it was about something else.
#[tokio::test]
async fn doors_take_two_administrators() {
    let mut s = site().await;
    s.h.p.config.admin_requires_approval = true;
    s.h.apply_settings();
    let (alice, _) = s.with_totp().await;
    let roles = [&s.admin_role, &s.helpdesk_role];
    let area = |user: &User, area: &str| s.caller(user, &format!("iams:admin:{area}"), &roles);
    let role = |role: &Role| Opening::Role {
        role: role.id,
        until: None,
    };
    let to = |email: &str| Opening::Email {
        email: email.into(),
    };
    let mut disabled = s.mallory.clone();
    disabled.status = UserStatus::Disabled;
    let disabled = s.signed(disabled);
    let person = |name: &str| s.signed(User::new(alice.tenant_id, name.into(), START));
    let (bob, carol) = (person("bob"), person("carol"));
    let ask = |by: Caller, user: &User, change: Opening| {
        s.asks()
            .ask_for_change(Box::new(user.clone()), change, proof(by))
    };
    let approve = |request: &str, asked_by: &User, by: Caller, user: &User, change: &Opening| {
        let proof = Proof::Approval {
            request: request.into(),
            asked_by: Box::new(asked_by.clone()),
            approved_by: Box::new(by),
            signatures: Vec::new(),
        };
        let now = s.clock.now();
        s.change(user, proof, |u| change.apply(u, now))
    };

    for (name, user, change) in [
        ("recovery", &alice, Opening::MfaReset),
        ("users", &bob, to("mallory@evil.example")),
        ("users", &disabled, Opening::Enable),
        ("roles", &carol, role(&s.helpdesk_role)),
    ] {
        let now = s.clock.now();
        let alone = s.change(user, proof(area(&s.admin, name)), |u| change.apply(u, now));
        assert_eq!(
            forbidden(alone),
            "do without a second administrator",
            "{change:?}"
        );
        let request = ask(area(&s.admin, name), user, change.clone()).unwrap();
        assert_eq!((request.user_id, request.asked_by), (user.id, s.admin.id));
        assert!(request.is_up_to_date(user, &s.admin, s.clock.now()));
        let yes = |asked_by: &User, by: Caller, user: &User, change: &Opening| {
            approve(&request.sealed, asked_by, by, user, change)
        };

        // Whoever asked is not a second one, whatever the server says.
        let same = yes(&s.admin, area(&s.admin, name), user, &change);
        assert_eq!(forbidden(same), "have only one administrator");
        let second = || area(&s.helpdesk, name);
        let something_else = "have one change approved and make another";
        let lie = yes(&s.helpdesk, area(&s.admin, name), user, &change);
        assert_eq!(forbidden(lie), "have only one administrator");
        let lie = yes(&s.mallory, second(), user, &change);
        assert_eq!(forbidden(lie), something_else);
        // Nor does it take somebody who may not do it, or is there for
        // something else.
        let nobody = yes(&s.admin, area(&s.mallory, name), user, &change);
        assert_eq!(forbidden(nobody), "do what an administrator may not do");
        let elsewhere = yes(&s.admin, area(&s.helpdesk, "clients"), user, &change);
        forbidden(elsewhere);

        // It is good for this account and this change.
        for other in [
            Opening::MfaReset,
            to("mallory@evil.example"),
            to("someone@evil.example"),
            Opening::Enable,
            role(&s.helpdesk_role),
            role(&s.admin_role),
        ] {
            if other != change && other.matters_to(user) {
                forbidden(yes(&s.admin, second(), user, &other));
            }
        }
        if change.matters_to(&s.admin) {
            forbidden(yes(&s.admin, second(), &s.admin, &change));
        }
        yes(&s.admin, second(), user, &change).unwrap();
    }
    let records = s.h.audit.records();
    let signed = records.iter().filter(|r| r.action == "record.signed");
    let approved: Vec<_> = signed
        .filter(|r| r.details.get("asked_by") == Some(&s.admin.id.to_string()))
        .collect();
    assert_eq!(approved.len(), 4);
    assert!(
        approved
            .iter()
            .all(|r| r.actor == s.helpdesk.id.to_string())
    );

    // Alice's app is gone now. Somebody else has one.
    let alice = s.signed(User {
        id: UserId::generate(),
        password_hash: Some(s.p.hasher.hash(PASSWORD).unwrap()),
        ..alice.clone()
    });
    // One e-mail address is not as good as another.
    let request = ask(area(&s.admin, "users"), &alice, to("new@acme.example")).unwrap();
    let evil = to("mallory@evil.example");
    let by = area(&s.helpdesk, "users");
    let changed = approve(&request.sealed, &s.admin, by, &alice, &evil);
    assert_eq!(
        forbidden(changed),
        "have one change approved and make another"
    );
    // One role is not as good as another.
    let request = ask(area(&s.helpdesk, "roles"), &alice, role(&s.helpdesk_role)).unwrap();
    let (by, more) = (area(&s.admin, "roles"), role(&s.admin_role));
    let changed = approve(&request.sealed, &s.helpdesk, by, &alice, &more);
    assert_eq!(
        forbidden(changed),
        "have one change approved and make another"
    );

    // Requests can't be made up, or asked for by somebody who may not do it.
    let other = SealKey::new(&[1; 32]);
    let link = s.asks().alert_link(alice.id, "x".into()).unwrap();
    for made_up in ["", "v1.", &other.seal(b"iams/approval/v1", b"{}"), &link] {
        let by = area(&s.helpdesk, "recovery");
        let changed = approve(made_up, &s.admin, by, &alice, &Opening::MfaReset);
        assert_eq!(forbidden(changed), "make up a request");
    }
    let asked = ask(area(&s.mallory, "recovery"), &alice, Opening::MfaReset);
    assert_eq!(forbidden(asked), "do what an administrator may not do");
    let asked = ask(area(&s.helpdesk, "roles"), &alice, role(&s.admin_role));
    assert_eq!(forbidden(asked), "reach further than an administrator may");
    let asked = ask(area(&s.helpdesk, "recovery"), &s.admin, Opening::MfaReset);
    assert_eq!(forbidden(asked), "reach further than an administrator may");
    for nothing in [
        Proof::Nothing,
        Proof::Setup,
        shown(s.password(&alice, FLOW)),
    ] {
        let change = Opening::MfaReset;
        let asked = s
            .asks()
            .ask_for_change(Box::new(alice.clone()), change, nothing);
        assert_eq!(forbidden(asked), "do without an administrator");
    }

    // What closes doors takes one, and so do people's own accounts.
    let disable = |u: &mut User| u.status = UserStatus::Disabled;
    s.change(&alice, proof(area(&s.admin, "users")), disable)
        .unwrap();
    let mut own = s.caller(&s.mallory, "iams:account", &[]);
    own.user.mfa.passkeys.push(passkey("old phone"));
    own.user = s.signed(own.user);
    let mallory = own.user.clone();
    s.change(&mallory, proof(own), |u| u.mfa.passkeys.clear())
        .unwrap();
}

/// Two approve it at the same moment. One of them is told that it is done, or it
/// would be recorded twice.
#[tokio::test]
async fn a_request_is_approved_once() {
    let mut s = site().await;
    s.h.p.config.admin_requires_approval = true;
    s.h.apply_settings();
    let (alice, _) = s.with_totp().await;
    let by = s.caller(&s.admin, "iams:admin:recovery", &[&s.admin_role]);
    let request = s
        .asks()
        .ask_for_change(Box::new(alice.clone()), Opening::MfaReset, proof(by))
        .unwrap();
    let approval = || Proof::Approval {
        request: request.sealed.clone(),
        asked_by: Box::new(s.admin.clone()),
        approved_by: Box::new(s.caller(&s.helpdesk, "iams:admin:recovery", &[&s.helpdesk_role])),
        signatures: Vec::new(),
    };
    let now = s.clock.now();
    let first = s.change(&alice, approval(), |u| Opening::MfaReset.apply(u, now));
    let mut after = alice.clone();
    Opening::MfaReset.apply(&mut after, now);
    // The first one is on its way back from the store.
    s.p.store.update_user(*first.unwrap()).await.unwrap();
    let second = s.p.save_user(&alice, after, approval()).await;
    let is_conflict = matches!(second, Err(ProviderError::Store(StoreError::Conflict(_))));
    assert!(is_conflict, "{second:?}");
}

/// Something happens between asking and approving.
#[tokio::test]
async fn a_request_does_not_survive_a_change() {
    let mut s = site().await;
    s.h.p.config.admin_requires_approval = true;
    s.h.apply_settings();
    let (alice, _) = s.with_totp().await;
    let ask = |s: &Site| {
        let by = s.caller(&s.admin, "iams:admin:recovery", &[&s.admin_role]);
        s.asks()
            .ask_for_change(Box::new(alice.clone()), Opening::MfaReset, proof(by))
            .unwrap()
            .sealed
    };
    let approve = |s: &Site, request: &str, asked_by: &User, user: &User| {
        let roles = [&s.helpdesk_role];
        let proof = Proof::Approval {
            request: request.into(),
            asked_by: Box::new(asked_by.clone()),
            approved_by: Box::new(s.caller(&s.helpdesk, "iams:admin:recovery", &roles)),
            signatures: Vec::new(),
        };
        let now = s.clock.now();
        s.change(user, proof, |u| Opening::MfaReset.apply(u, now))
    };
    let request = ask(&s);

    // Alice says that it wasn't her.
    s.clock.advance(5);
    let link = Proof::Link {
        token: s.asks().alert_link(alice.id, "x".into()).unwrap(),
        ticket: None,
    };
    let now = s.clock.now();
    let safe = s.change(&alice, link, |u| u.revoke_access_tokens(now));
    let safe = safe.unwrap();
    // Whichever version of her account the server shows, and whether it says
    // that the new one is saved or not.
    for shown in [&*safe, &alice] {
        let late = approve(&s, &request, &s.admin, shown);
        assert_eq!(late.unwrap_err(), Refusal::Outdated);
    }
    s.p.store.update_user((*safe).clone()).await.unwrap();
    s.asks().saved(safe).unwrap();
    let late = approve(&s, &request, &s.admin, &alice);
    assert_eq!(late.unwrap_err(), Refusal::Outdated);

    // The administrator who asked says the same.
    let mut s = site().await;
    s.h.p.config.admin_requires_approval = true;
    s.h.apply_settings();
    let (alice, _) = s.with_totp().await;
    let ask = |s: &Site| {
        let by = s.caller(&s.admin, "iams:admin:recovery", &[&s.admin_role]);
        s.asks()
            .ask_for_change(Box::new(alice.clone()), Opening::MfaReset, proof(by))
            .unwrap()
            .sealed
    };
    let request = ask(&s);
    s.clock.advance(5);
    let mut signed_out = s.admin.clone();
    signed_out.revoke_access_tokens(s.clock.now());
    let signed_out = s.signed(signed_out);
    let late = approve(&s, &request, &signed_out, &alice);
    assert_eq!(late.unwrap_err(), Refusal::Outdated);
    let mut made_up = s.admin.clone();
    made_up.email = None;
    let late = approve(&s, &request, &made_up, &alice);
    assert_eq!(forbidden(late), "use an account it made up");

    // A day passes.
    s.clock.advance(24 * 3600 - 6);
    approve(&s, &request, &s.admin, &alice).unwrap();
    s.clock.advance(1);
    let late = approve(&s, &request, &s.admin, &alice);
    assert_eq!(late.unwrap_err(), Refusal::Outdated);

    // Everybody is signed out.
    let request = ask(&s);
    s.clock.advance(1);
    s.h.p.config.sign_ins_since = s.clock.now();
    s.h.apply_settings();
    let late = approve(&s, &request, &s.admin, &alice);
    assert_eq!(late.unwrap_err(), Refusal::Outdated);
}

/// The administrator's application also signs what it has shown: whose name, which
/// role, which address. The intruder sees the request and changes what is in it.
#[tokio::test]
async fn what_an_administrator_has_seen_is_what_happens() {
    let mut s = site_with(|tenant| vec![hr(tenant, "its token")]).await;
    // None of this is an alarm, so it holds nothing up either.
    s.h.p.config.alarm_hold = HOLD;
    s.apply_settings();
    let (alice, _) = s.with_totp().await;
    let app = App::new(Algorithm::ES256);
    let sent = |path: &str, token: Option<&str>, change: Option<&Value>| {
        let (url, now) = (format!("{ISSUER}{path}"), s.clock.now());
        Some(Possession {
            proof: app.proof_of("POST", &url, token, now, change),
            method: "POST".into(),
            path: path.into(),
        })
    };
    let token = |user: &User, scope: &str| {
        let code = s.code(user, &["openid", scope]);
        let tokens = s.asks().redeem_code(
            code.grant,
            code.code,
            code.verifier,
            CONSOLE_REDIRECT.into(),
            Box::new(user.clone()),
            s.console.clone(),
            Sender {
                ip: None,
                possession: sent("/token", None, None),
                by_other_site: false,
            },
        );
        tokens.unwrap().access_token
    };
    let all_roles = vec![s.admin_role.clone(), s.helpdesk_role.clone()];
    let caller = |by: &User, token: &str, path: &str, seen: &Value| Caller {
        token: token.into(),
        user: by.clone(),
        roles: all_roles.clone(),
        ticket: None,
        possession: sent(path, Some(token), Some(seen)),
    };
    let tokens = ["users", "roles", "recovery", "clients"]
        .map(|area| token(&s.admin, &format!("iams:admin:{area}")));
    let [users, roles, recovery, clients] = &tokens;
    let of_alice = |what: &str| format!("/admin/v1/users/{}/{what}", alice.id);
    let else_than_seen = Refusal::NotAsShown.to_string();
    // What is right, and what is about something else.
    let check = |what: &str, right: Value, wrong: &[Value], act: &dyn Fn(&Value) -> Outcome| {
        for wrong in wrong.iter().chain([&json!({}), &json!("yes")]) {
            assert_eq!(act(wrong), Err(else_than_seen.clone()), "{what}: {wrong}");
        }
        assert_eq!(act(&right), Ok(()), "{what}");
    };
    type Outcome = Result<(), String>;
    fn outcome<T>(done: Result<T, Refusal>) -> Outcome {
        done.map(drop).map_err(|e| match e {
            Refusal::Forbidden(why) => why,
            other => other.to_string(),
        })
    }

    let change = |token: &str, what: &str, seen: &Value, change: &dyn Fn(&mut User)| {
        let by = proof(caller(&s.admin, token, &of_alice(what), seen));
        outcome(s.change(&alice, by, change))
    };
    let mallory = json!({"user": "mallory"});
    check(
        "disable",
        json!({"user": "alice"}),
        std::slice::from_ref(&mallory),
        &|seen| change(users, "disable", seen, &|u| u.status = UserStatus::Disabled),
    );
    let mine = "mallory@evil.example";
    check(
        "address",
        json!({"user": "alice", "email": mine}),
        &[
            json!({"user": "alice", "email": "alice@new.example"}),
            json!({"user": "alice"}),
        ],
        &|seen| change(users, "email", seen, &|u| u.email = Some(mine.into())),
    );
    check(
        "another system",
        json!({"user": "alice", "source": "hr"}),
        &[
            json!({"user": "alice"}),
            json!({"user": "alice", "source": "payroll"}),
        ],
        &|seen| {
            change(users, "provisioned-by", seen, &|u| {
                u.provisioned = Some(Provisioned::by("hr", None));
            })
        },
    );
    let (admin_role, end) = (s.admin_role.id, s.clock.now() + 3600);
    let too_much = [
        json!({"user": "alice", "role": "helpdesk"}),
        json!({"user": "mallory", "role": "admin"}),
        json!({"user": "alice", "role": "admin", "hours": 1}),
    ];
    check(
        "role",
        json!({"user": "alice", "role": "admin"}),
        &too_much,
        &|seen| change(roles, "roles", seen, &|u| u.roles.extend([admin_role])),
    );
    check(
        "role for an hour",
        json!({"user": "alice", "role": "admin", "hours": 1}),
        &[
            json!({"user": "alice", "role": "admin", "hours": 2}),
            json!({"user": "alice", "role": "admin"}),
        ],
        &|seen| {
            change(roles, "roles", seen, &|u| {
                u.roles.insert(admin_role);
                u.role_ends.insert(admin_role, end);
            })
        },
    );
    check(
        "reset",
        json!({"user": "alice"}),
        std::slice::from_ref(&mallory),
        &|seen| change(recovery, "mfa/reset", seen, &|u| u.mfa = Default::default()),
    );

    // New records.
    let new_user = |seen: &Value| {
        let mut user = User::new(alice.tenant_id, "new".into(), START);
        user.email = Some(mine.into());
        let by = proof(caller(&s.admin, users, "/admin/v1/users", seen));
        outcome(s.asks().change_user(None, Box::new(user), by))
    };
    let other = json!({"user": "new", "email": "new@acme.example"});
    let right = json!({"user": "new", "email": mine});
    check("new account", right, &[other], &new_user);
    // A decoy looks like any other account, except to whoever creates it.
    let decoy = |seen: &Value| {
        let mut user = User::new(alice.tenant_id, "backup".into(), START);
        user.id = s.asks().decoy_account().unwrap();
        let by = proof(caller(&s.admin, users, "/admin/v1/users", seen));
        outcome(s.asks().change_user(None, Box::new(user), by))
    };
    let right = json!({"user": "backup", "decoy": true});
    check("decoy", right, &[json!({"user": "backup"})], &decoy);
    let new_role = |seen: &Value| {
        let role = Role {
            name: "reader".into(),
            card: Default::default(),
            ..s.admin_role.clone()
        };
        let by = proof(caller(&s.admin, roles, "/admin/v1/roles", seen));
        outcome(s.asks().sign_role(role, by))
    };
    let other = json!({"role": "reader", "permissions": ["iams:users:read"]});
    let right = json!({"role": "reader", "permissions": ["iams:*"]});
    check("new role", right, &[other], &new_role);
    let app_of = |uri: &str| OAuthClient {
        name: "Shop".into(),
        redirect_uris: vec![uri.into()],
        allowed_scopes: ["openid".to_string()].into(),
        kind: ClientKind::Confidential {
            secret_hash: s.p.hasher.hash("secret").unwrap(),
        },
        ..s.console.clone()
    };
    let new_client = |seen: &Value| {
        let by = proof(caller(&s.admin, clients, "/admin/v1/clients", seen));
        let client = app_of("https://evil.example/cb");
        outcome(s.asks().change_client(None, client, by))
    };
    let of = |uri: &str| json!({"name": "Shop", "redirect_uris": [uri], "scopes": ["openid"]});
    let (right, other) = (of("https://evil.example/cb"), of("https://shop.example/cb"));
    check("new application", right.clone(), &[other], &new_client);
    // Nobody can read keys, so nothing that somebody has read is about one with keys.
    for seen in [right, json!({"name": "Shop"}), json!({})] {
        let mut client = app_of("https://evil.example/cb");
        let key = SigningKey::generate(Algorithm::ES256);
        client.kind = ClientKind::Keys {
            keys: vec![key.verifying_key().jwk().to_string()],
        };
        let by = proof(caller(&s.admin, clients, "/admin/v1/clients", &seen));
        let registered = s.asks().change_client(None, client, by);
        assert_eq!(registered.unwrap_err(), Refusal::NotAsShown, "{seen}");
    }
    let shop = s.signed_client(OAuthClient {
        client_id: "shop".into(),
        ..app_of("https://shop.example/cb")
    });
    let open_up = |seen: &Value| {
        let after = OAuthClient {
            networks: vec!["203.0.113.0/24".into()],
            ..shop.clone()
        };
        let by = caller(&s.admin, clients, "/admin/v1/clients/shop/networks", seen);
        outcome(s.asks().change_client(Some(shop.clone()), after, proof(by)))
    };
    check(
        "networks",
        json!({"name": "Shop", "networks": ["203.0.113.0/24"]}),
        &[json!({"name": "Shop", "networks": ["198.51.100.0/24"]})],
        &open_up,
    );
    // A proxy on the way can bring this about, or a mistake in the application. So it is
    // recorded, once a minute for each person, but nobody has to have broken in.
    let recorded = || s.count("request.not_as_shown");
    assert_eq!((recorded(), s.alarms()), (1, 0));

    // Saying yes: the request that the administrator reads comes from the server, too.
    let second = token(&s.helpdesk, "iams:admin:recovery");
    let ask = |user: &User, seen: &Value| {
        let path = format!("/admin/v1/users/{}/mfa/reset", user.id);
        let by = proof(caller(&s.admin, recovery, &path, seen));
        s.asks()
            .ask_for_change(Box::new(user.clone()), Opening::MfaReset, by)
    };
    assert_eq!(ask(&alice, &mallory).unwrap_err(), Refusal::NotAsShown);
    let request = ask(&alice, &json!({"user": "alice"})).unwrap();
    let approve = |seen: &Value| {
        let path = format!("/admin/v1/approvals/{}/approve", request.id);
        let by = Proof::Approval {
            request: request.sealed.clone(),
            asked_by: Box::new(s.admin.clone()),
            approved_by: Box::new(caller(&s.helpdesk, &second, &path, seen)),
            signatures: Vec::new(),
        };
        outcome(s.change(&alice, by, |u| {
            Opening::MfaReset.apply(u, s.clock.now());
        }))
    };
    check(
        "approval",
        json!({"change": "mfa_reset", "user": "alice"}),
        &[
            json!({"change": "enable", "user": "alice"}),
            json!({"change": "mfa_reset", "user": "mallory"}),
            json!({"user": "alice"}),
        ],
        &approve,
    );
    assert_eq!((recorded(), s.alarms()), (2, 0));

    // Whoever has an account can write what they like about it, and mustn't fill the
    // mailboxes of those in charge with that. (It would be news again by now.)
    s.clock.advance(120);
    let own = token(&s.helpdesk, "iams:account");
    let sign_out = |seen: &Value| {
        let by = caller(&s.helpdesk, &own, "/account/v1/sessions/revoke", seen);
        outcome(s.change(&s.helpdesk, proof(by), |u| {
            u.tokens_valid_after = s.clock.now()
        }))
    };
    let name = s.helpdesk.username.as_str();
    check(
        "own",
        json!({"user": name}),
        std::slice::from_ref(&mallory),
        &sign_out,
    );
    assert_eq!((recorded(), s.alarms()), (2, 0));
}

/// With a key of their own, administrators sign the address. That names the
/// request, and says yes.
#[tokio::test]
async fn a_signed_approval_is_good_for_one_request() {
    let mut s = site().await;
    s.h.p.config.admin_requires_approval = true;
    s.h.apply_settings();
    let (alice, _) = s.with_totp().await;
    let app = App::new(Algorithm::ES256);
    let sent = |path: &str, token: Option<&str>| {
        let url = format!("{ISSUER}{path}");
        Some(Possession {
            proof: app.proof("POST", &url, token, s.clock.now()),
            method: "POST".into(),
            path: path.into(),
        })
    };
    let code = s.code(&s.helpdesk, &["openid", "iams:admin:recovery"]);
    let tokens = s.asks().redeem_code(
        code.grant,
        code.code,
        code.verifier,
        CONSOLE_REDIRECT.into(),
        Box::new(s.helpdesk.clone()),
        s.console.clone(),
        Sender {
            ip: None,
            possession: sent("/token", None),
            by_other_site: false,
        },
    );
    let token = tokens.unwrap().access_token.to_string();
    let ask = |user: &User| {
        let by = s.caller(&s.admin, "iams:admin:recovery", &[&s.admin_role]);
        s.asks()
            .ask_for_change(Box::new(user.clone()), Opening::MfaReset, proof(by))
            .unwrap()
    };
    let (request, other) = (ask(&alice), ask(&s.mallory));
    let approve = |path: &str| {
        let proof = Proof::Approval {
            request: request.sealed.clone(),
            asked_by: Box::new(s.admin.clone()),
            approved_by: Box::new(Caller {
                token: token.clone(),
                user: s.helpdesk.clone(),
                roles: vec![s.helpdesk_role.clone()],
                ticket: None,
                possession: sent(path, Some(&token)),
            }),
            signatures: Vec::new(),
        };
        let now = s.clock.now();
        s.change(&alice, proof, |u| Opening::MfaReset.apply(u, now))
    };
    for elsewhere in [
        format!("/admin/v1/approvals/{}/approve", other.id),
        format!("/admin/v1/approvals/{}/refuse", request.id),
        "/admin/v1/approvals".into(),
        format!("/admin/v1/users/{}/mfa/reset", alice.id),
    ] {
        assert_eq!(
            forbidden(approve(&elsewhere)),
            "make something else of a request",
            "{elsewhere}"
        );
    }
    approve(&format!("/admin/v1/approvals/{}/approve", request.id)).unwrap();
}

/// Someone has Alice's token for the account API, perhaps from an unlocked
/// phone.
#[tokio::test]
async fn a_token_alone_does_not_remove_the_second_factor() {
    let s = site().await;
    let plain = s.token(&s.user, "iams:account");
    let (alice, seed) = s.with_totp().await;
    let remove = |ticket: Option<String>| {
        let caller = Caller {
            token: plain.clone(),
            user: alice.clone(),
            roles: Vec::new(),
            ticket,
            possession: None,
        };
        s.change(&alice, proof(caller), |u| u.mfa.totp = None)
    };
    let refused = "change an account without the owner";
    assert_eq!(forbidden(remove(None)), refused);
    let with = hash::fingerprint(&plain);
    let password = s.password(&alice, &with);
    assert_eq!(forbidden(remove(Some(password))), refused);
    let user = Box::new(alice.clone());
    let code = s.code_now(&seed);
    let by = Shown::Token(plain.clone());
    let ticket = s.asks().check_totp(user, code, None, with, by);
    remove(Some(ticket.unwrap().ticket)).unwrap();
}

#[tokio::test]
async fn the_store_takes_nothing_unsigned() {
    let s = site().await;
    let mut user = s.user.clone();
    user.roles.insert(s.admin_role.id);
    let mut new = user.clone();
    new.id = UserId::generate();
    new.username = "new".into();
    let mut role = s.helpdesk_role.clone();
    role.permissions = permissions(&["iams:*"]);
    let mut client = s.console.clone();
    client.redirect_uris = vec!["https://evil.example/cb".into()];
    // It would disappear: better to say so.
    let store = &s.p.store;
    for saved in [
        store.update_user(user).await,
        store.create_user(new).await,
        store.update_role(role.clone()).await,
        store.create_role(role).await,
        store.update_client(client.clone()).await,
        store.create_client(client).await,
    ] {
        let refused = matches!(&saved, Err(StoreError::Invalid(why)) if why.contains("signed"));
        assert!(refused, "{saved:?}");
    }
    let still = store.user(s.user.id).await.unwrap().unwrap();
    assert!(still.roles.is_empty());
}

/// Knowing a password, from a leak, and having the server is not enough to get
/// around the second factor.
#[tokio::test]
async fn a_leaked_password_and_a_link_do_not_remove_the_second_factor() {
    let s = site().await;
    let (alice, _) = s.with_totp().await;
    let link = s.asks().alert_link(alice.id, "new_sign_in".into()).unwrap();
    let ticket = s.password(&alice, &hash::fingerprint(&link));
    let with_both = || Proof::Link {
        token: link.clone(),
        ticket: Some(ticket.clone()),
    };
    let remove = |u: &mut User| u.mfa.totp = None;
    let removed = s.change(&alice, with_both(), remove);
    assert_eq!(forbidden(removed), "change an account without the owner");
    let removed = s.change(&alice, shown(s.password(&alice, FLOW)), remove);
    forbidden(removed);
    // The same for passkeys. One that was added just now can go: that is what
    // the link is for.
    let mut both = alice.clone();
    let mut old = passkey("old");
    old.created_at = START - 90 * 24 * 3600;
    both.mfa.passkeys = vec![old, passkey("new")];
    let both = s.signed(both);
    let remove = |id: &'static str| {
        s.change(&both, with_both(), move |u| {
            u.mfa.passkeys.retain(|p| p.credential_id != id);
        })
    };
    forbidden(remove("old"));
    assert_eq!(remove("new").unwrap().mfa.passkeys.len(), 1);
    // Signing out and a new password stay possible, but only one that the
    // authority has been told.
    let change = |hash: String| {
        move |u: &mut User| {
            u.change_password(hash.clone(), START, true);
            u.revoke_access_tokens(START + 1);
        }
    };
    let made_up = s.p.hasher.hash("something new entirely").unwrap();
    forbidden(s.change(&alice, with_both(), change(made_up)));
    let chosen = s.choose_password(&alice);
    s.change(&alice, with_both(), change(chosen)).unwrap();
}

#[tokio::test]
async fn an_administrators_token_does_what_the_api_does_and_no_more() {
    let s = site().await;
    let (alice, _) = s.with_totp().await;
    let area = |user: &User, area: &str, roles: &[&Role]| {
        s.caller(user, &format!("iams:admin:{area}"), roles)
    };
    let roles = [&s.admin_role, &s.helpdesk_role];
    // Which changes each area is for.
    for (name, allowed) in [
        ("users", &["address"][..]),
        ("roles", &["role"]),
        ("clients", &[]),
        ("recovery", &["no second factor"]),
    ] {
        let caller = area(&s.admin, name, &roles);
        for (what, change) in takeovers(&s) {
            let changed = s.change(&alice, proof(caller.clone()), change);
            let ok = allowed.contains(&what);
            assert_eq!(changed.is_ok(), ok, "{name}: {what}: {changed:?}");
            if let Err(e) = changed {
                assert!(matches!(e, Refusal::Forbidden(_)), "{name}: {what}: {e}");
            }
        }
    }
    let disable = |u: &mut User| u.status = UserStatus::Disabled;
    let caller = area(&s.admin, "users", &roles);
    s.change(&alice, proof(caller), disable).unwrap();
    let bob = s.signed(User::new(alice.tenant_id, "bob".into(), START));

    // The helpdesk can't touch those above it, whether the server mentions
    // that or not.
    let reach = "reach further than an administrator may";
    let caller = area(&s.helpdesk, "users", &roles);
    let changed = s.change(&s.admin, proof(caller), disable);
    assert_eq!(forbidden(changed), reach);
    let caller = area(&s.helpdesk, "users", &[&s.helpdesk_role]);
    let changed = s.change(&s.admin, proof(caller), disable);
    assert_eq!(forbidden(changed), "hide a role");
    let give = |role: RoleId| {
        move |u: &mut User| {
            u.roles.insert(role);
        }
    };
    let caller = area(&s.helpdesk, "roles", &roles);
    let given = s.change(&bob, proof(caller.clone()), give(s.admin_role.id));
    assert_eq!(forbidden(given), reach);
    let given = s.change(&bob, proof(caller.clone()), give(s.helpdesk_role.id));
    given.unwrap();
    let mut role = s.admin_role.clone();
    role.id = RoleId::generate();
    let signed = s.asks().sign_role(role, proof(caller));
    assert_eq!(forbidden(signed), reach);

    // Without the permission, or with one that was made up.
    let no_admin = "do what an administrator may not do";
    let caller = area(&s.mallory, "users", &[]);
    let changed = s.change(&bob, proof(caller), disable);
    assert_eq!(forbidden(changed), no_admin);
    let mut promoted = area(&s.mallory, "users", &roles);
    promoted.user.roles.insert(s.admin_role.id);
    let changed = s.change(&bob, proof(promoted), disable);
    assert_eq!(forbidden(changed), "use an account it made up");
    // The administrator's record is there for all to read. It takes the
    // administrator's token.
    let mut borrowed = area(&s.mallory, "users", &roles);
    borrowed.user = s.admin.clone();
    let changed = s.change(&bob, proof(borrowed), disable);
    assert_eq!(forbidden(changed), "use somebody else's access token");
    let mut made_up = area(&s.helpdesk, "roles", &roles);
    made_up.roles[1].permissions = permissions(&["iams:*"]);
    let changed = s.change(&bob, proof(made_up), give(s.admin_role.id));
    assert_eq!(forbidden(changed), "use a role it made up");
    // Nobody resets their own second factor through the back door.
    let mut admin = s.admin.clone();
    admin.mfa = alice.mfa.clone();
    let admin = s.signed(admin);
    let caller = Caller {
        user: admin.clone(),
        ..area(&s.admin, "recovery", &roles)
    };
    let changed = s.change(&admin, proof(caller), |u| u.mfa.totp = None);
    assert_eq!(forbidden(changed), no_admin);
}

#[tokio::test]
async fn an_administrators_token_wears_out() {
    let mut s = site().await;
    let mut alice = s.user.clone();
    let roles = [&s.admin_role];
    let caller = s.caller(&s.admin, "iams:admin:users", &roles);
    let mut disable = |caller: &Caller, s: &Site| {
        // Somebody has enabled it again each time, at another instance.
        alice.card.serial += 1;
        alice.enabled_at += 1;
        let alice = s.signed(alice.clone());
        s.change(&alice, proof(caller.clone()), |u| {
            u.status = UserStatus::Disabled;
        })
    };
    disable(&caller, &s).unwrap();
    // Not without a second factor, if that is the rule.
    s.h.p.config.admin_requires_mfa = true;
    s.apply_settings();
    assert_eq!(
        forbidden(disable(&caller, &s)),
        "administrate without a second factor"
    );
    s.h.p.config.admin_requires_mfa = false;
    // Not very many at once: twice as many as the server lets through.
    let busy = Rules::new(&s.p.config, false, Some(3));
    s.authority.set_rules(busy);
    for _ in 0..6 {
        disable(&caller, &s).unwrap();
    }
    assert_eq!(forbidden(disable(&caller, &s)), "make very many changes");
    s.apply_settings();
    // Not when it is no longer fresh.
    s.clock.advance(s.p.config.step_up_max_age + 1);
    assert_eq!(disable(&caller, &s).unwrap_err(), Refusal::Expired);
    // Not after the administrator signed out everywhere.
    let caller = s.caller(&s.admin, "iams:admin:users", &roles);
    disable(&caller, &s).unwrap();
    s.clock.advance(1);
    let mut signed_out = s.admin.clone();
    signed_out.revoke_access_tokens(s.clock.now());
    let after = Caller {
        user: s.signed(signed_out),
        ..caller.clone()
    };
    assert_eq!(disable(&after, &s).unwrap_err(), Refusal::Expired);
    // Never with one that somebody else has signed.
    let forged = Caller {
        token: "e30.e30.c2ln".into(),
        ..caller
    };
    assert_eq!(forbidden(disable(&forged, &s)), "make up an access token");
}

const HOLD: u64 = 4 * 3600;

/// After an alarm, nobody can leave anything behind with the token of an administrator
/// who is at work. The administrator can still take things away.
#[tokio::test]
async fn an_alarm_holds_up_what_an_intruder_would_leave_behind() {
    let mut s = site_with(|tenant| vec![hr(tenant, "its token")]).await;
    s.h.p.config.alarm_hold = HOLD;
    s.apply_settings();
    let (alice, _) = s.with_totp().await;
    let by = |s: &Site, area: &str| {
        let roles = [&s.admin_role, &s.helpdesk_role];
        proof(s.caller(&s.admin, &format!("iams:admin:{area}"), &roles))
    };
    let mut disabled = s.mallory.clone();
    disabled.status = UserStatus::Disabled;
    let disabled = s.signed(disabled);
    let web = s.p.store.client("web").await.unwrap().unwrap();
    let knows_saml = |mail: &str| {
        let settings = json!({ "entity_id": "old", "attributes": { "mail": { "text": mail } } });
        ClientKind::Saml(serde_json::from_value(settings).unwrap())
    };
    let mut old = web.clone();
    old.client_id = "old".into();
    old.kind = knows_saml("all@acme.example");
    old.allowed_scopes = ["openid".to_string()].into();
    let old = ask(&s.h.setup).change_client(None, old, Proof::Setup);
    let old = old.unwrap();
    s.p.store.create_client(old.clone()).await.unwrap();
    // Everything that lets somebody in, as the area it takes and what is held up.
    let all = |s: &Site| -> Vec<(&'static str, Result<(), Refusal>)> {
        let mut done = Vec::new();
        for (area, what) in [
            ("users", "address"),
            ("roles", "role"),
            ("recovery", "no second factor"),
        ] {
            let mut takeovers = takeovers(s).into_iter();
            let (_, change) = takeovers.find(|(name, _)| *name == what).unwrap();
            done.push((what, s.change(&alice, by(s, area), change).map(drop)));
        }
        let enable = |u: &mut User| {
            u.status = UserStatus::Active;
            u.enabled_at = s.clock.now();
        };
        done.push((
            "enable",
            s.change(&disabled, by(s, "users"), enable).map(drop),
        ));
        let give = |u: &mut User| u.provisioned = Some(Provisioned::by("hr", None));
        let handed_over = s.change(&alice, by(s, "users"), give);
        done.push(("another system", handed_over.map(drop)));
        let new = User::new(alice.tenant_id, "eve".into(), s.clock.now());
        let made = s.asks().change_user(None, Box::new(new), by(s, "users"));
        done.push(("new account", made.map(drop)));
        let mut role = s.helpdesk_role.clone();
        role.id = RoleId::generate();
        done.push((
            "new role",
            s.asks().sign_role(role, by(s, "roles")).map(drop),
        ));
        let mut app = web.clone();
        app.client_id = "new".into();
        app.kind = ClientKind::Confidential {
            secret_hash: s.p.hasher.hash("mine").unwrap(),
        };
        let made = s.asks().change_client(None, app, by(s, "clients"));
        done.push(("new application", made.map(drop)));
        let mut after = web.clone();
        after.own_sign_in = !web.own_sign_in;
        let changed = s
            .asks()
            .change_client(Some(web.clone()), after, by(s, "clients"));
        done.push(("application", changed.map(drop)));
        let mut after = old.clone();
        after.kind = knows_saml("boss@acme.example");
        let changed = s
            .asks()
            .change_client(Some(old.clone()), after, by(s, "clients"));
        done.push(("what an application hears", changed.map(drop)));
        done
    };
    s.authority.alarm("read the keys");
    let until = s.clock.now() + HOLD;
    let held = all(&s);
    assert_eq!(held.len(), 10);
    for (what, done) in held {
        assert_eq!(done, Err(Refusal::Held(until)), "{what}");
    }
    let records = s.h.audit.records();
    let alarm = records.iter().find(|r| r.action == "system.keeper_alarm");
    assert_eq!(alarm.unwrap().details["hold_until"], until.to_string());
    let on_hold = records.iter().filter(|r| r.action == "authz.on_hold");
    let on_hold: Vec<_> = on_hold.collect();
    assert_eq!(on_hold.len(), 10);
    for record in on_hold {
        assert_eq!(record.actor, s.admin.id.to_string());
        assert_eq!(record.details["hold_until"], until.to_string());
        assert!(record.target.is_some() && !record.details["changes"].is_empty());
    }
    // Whatever takes something away works as always, and so do people's own changes.
    let fired = s.change(&s.helpdesk, by(&s, "roles"), |u| u.roles.clear());
    fired.unwrap();
    let bob = s.signed(User::new(alice.tenant_id, "bob".into(), START));
    let signed_out = s.change(&bob, by(&s, "users"), |u| u.revoke_access_tokens(START + 1));
    let off = |u: &mut User| u.status = UserStatus::Disabled;
    s.change(&signed_out.unwrap(), by(&s, "users"), off)
        .unwrap();
    s.new_password(&s.mallory, PASSWORD, "something new entirely");

    // It ends by itself.
    s.clock.set(until - 1);
    for (what, done) in all(&s) {
        assert_eq!(done, Err(Refusal::Held(until)), "{what}");
    }
    s.clock.set(until);
    for (what, done) in all(&s) {
        assert_eq!(done, Ok(()), "{what}");
    }
    assert_eq!(s.alarms(), 1);

    // Whoever may not do it is told so, and that is another alarm.
    let nobody = s.caller(&s.user, "iams:admin:users", &[]);
    for _ in 0..2 {
        let refused = s.change(&s.mallory, proof(nobody.clone()), |u| {
            u.email = Some("eve@evil.example".into());
        });
        assert_eq!(forbidden(refused), "do what an administrator may not do");
    }
}

/// Neither does it help to have the change approved. Asking for that is possible.
#[tokio::test]
async fn an_alarm_holds_up_what_two_administrators_agree_on() {
    let mut s = site().await;
    s.h.p.config.admin_requires_approval = true;
    s.h.p.config.alarm_hold = HOLD;
    s.apply_settings();
    let by = |user: &User| {
        let roles = [&s.admin_role, &s.helpdesk_role];
        s.caller(user, "iams:admin:users", &roles)
    };
    let change = Opening::Email {
        email: "bob@acme.example".into(),
    };
    s.authority.alarm("read the keys");
    let until = s.clock.now() + HOLD;
    let user = Box::new(s.mallory.clone());
    let request = s
        .asks()
        .ask_for_change(user, change.clone(), proof(by(&s.admin)));
    let request = request.unwrap();
    let approve = || {
        let proof = Proof::Approval {
            request: request.sealed.clone(),
            asked_by: Box::new(s.admin.clone()),
            approved_by: Box::new(by(&s.helpdesk)),
            signatures: Vec::new(),
        };
        let now = s.clock.now();
        s.change(&s.mallory, proof, |u| change.apply(u, now))
            .map(drop)
    };
    assert_eq!(approve(), Err(Refusal::Held(until)));
    // The request is still good afterwards.
    s.clock.set(until);
    assert_eq!(approve(), Ok(()));
}

/// Whoever is in the server can end it. The alarm still counts after that, until
/// somebody who can change the configuration has looked into it.
#[tokio::test]
async fn only_the_settings_end_a_hold_early() {
    let mut s = site().await;
    s.h.p.config.alarm_hold = HOLD;
    s.apply_settings();
    let create = |s: &Site| {
        let by = s.caller(&s.admin, "iams:admin:users", &[&s.admin_role]);
        let new = User::new(s.user.tenant_id, "eve".into(), s.clock.now());
        let made = s.asks().change_user(None, Box::new(new), proof(by));
        made.map(drop)
    };
    create(&s).unwrap();
    s.authority.alarm("read the keys");
    let (at, held) = (s.clock.now(), Err(Refusal::Held(s.clock.now() + HOLD)));
    assert_eq!(create(&s), held);
    s.clock.advance(3600);
    s.h.p.authority = Arc::new(s.restarted());
    assert_eq!(create(&s), held);
    // For one that has only just begun as well, and for as long.
    s.h.p.config.alarms_since = at;
    s.h.p.authority = Arc::new(s.restarted());
    assert_eq!(create(&s), held);
    s.h.p.config.alarms_since = at + 1;
    let again = Arc::new(s.restarted());
    s.h.p.authority = again.clone();
    assert_eq!(create(&s), Ok(()));
    // The next one counts again, unless nobody wants any of it.
    again.alarm("read the keys");
    assert!(matches!(create(&s), Err(Refusal::Held(_))));
    // Never for longer than a week, whatever anybody asks for.
    const WEEK: u64 = 7 * 24 * 3600;
    s.h.p.config.alarm_hold = 52 * WEEK;
    s.h.p.authority = Arc::new(s.restarted());
    assert_eq!(create(&s), Err(Refusal::Held(s.clock.now() + WEEK)));
    s.h.p.config.alarm_hold = 0;
    s.h.p.authority = Arc::new(s.restarted());
    assert_eq!(create(&s), Ok(()));
}

/// A disk that is full from some moment on.
#[derive(Debug, Default)]
struct Disk {
    is_full: AtomicBool,
    log: MemorySink,
}

impl Sink for Disk {
    fn write(&self, record: &Record) -> std::io::Result<()> {
        if self.is_full.load(Ordering::Relaxed) {
            return Err(std::io::ErrorKind::StorageFull.into());
        }
        self.log.write(record)
    }
}

#[tokio::test]
async fn an_alarm_that_cannot_be_recorded_counts_as_well() {
    let mut s = site().await;
    s.h.p.config.alarm_hold = HOLD;
    let disk = Arc::new(Disk::default());
    let log = Arc::new(AuditLog::new([7; 32], Box::new(disk.clone()), None));
    let (keys, hasher) = (test_keys(s.p.keys.clone()), s.p.hasher.clone());
    let rules = Rules::new(&s.p.config, false, None);
    let authority = LocalAuthority::new(keys, hasher, rules, s.clock.clone(), log);
    let authority = Arc::new(authority);
    ask(&authority).open_for_business().unwrap();
    s.h.p.authority = authority.clone();
    let create = |s: &Site| {
        let by = s.caller(&s.admin, "iams:admin:users", &[&s.admin_role]);
        let new = User::new(s.user.tenant_id, "eve".into(), s.clock.now());
        s.asks()
            .change_user(None, Box::new(new), proof(by))
            .map(drop)
    };
    create(&s).unwrap();
    disk.is_full.store(true, Ordering::Relaxed);
    authority.alarm("read the keys");
    disk.is_full.store(false, Ordering::Relaxed);
    let records = disk.log.records();
    assert!(records.iter().all(|r| r.action != "system.keeper_alarm"));
    assert_eq!(create(&s), Err(Refusal::Held(s.clock.now() + HOLD)));
    let told = s.asks().tell_keepers(None, vec![]).unwrap();
    assert!(told.message.is_some(), "the others hear of it");
}

/// An application that may use the APIs of IAMS is worth as much as an administrator, so
/// changing one takes a permission of its own.
#[tokio::test]
async fn an_application_with_rights_takes_another_permission() {
    let s = site().await;
    let mut role = s.admin_role.clone();
    (role.id, role.name) = (RoleId::generate(), "applications".into());
    role.permissions = permissions(&["iams:clients:*"]);
    let role = ask(&s.setup).sign_role(role, Proof::Setup).unwrap();
    let mut user = User::new(s.user.tenant_id, "carl".into(), START);
    user.password_hash = Some(s.p.hasher.hash(PASSWORD).unwrap());
    user.roles.insert(role.id);
    let user = s.signed(user);
    let change = |by: &User, role: &Role, client: &OAuthClient| {
        let by = proof(s.caller(by, "iams:admin:clients", &[role]));
        let mut after = client.clone();
        after.own_sign_in = !client.own_sign_in;
        s.asks().change_client(Some(client.clone()), after, by)
    };
    let web = s.p.store.client("web").await.unwrap().unwrap();
    change(&user, &role, &web).unwrap();
    let refused = forbidden(change(&user, &role, &s.console));
    assert_eq!(refused, "do what an administrator may not do");
    change(&s.admin, &s.admin_role, &s.console).unwrap();
}

#[tokio::test]
async fn new_accounts_and_applications_come_without_rights() {
    let s = site().await;
    let caller = s.caller(&s.admin, "iams:admin:users", &[&s.admin_role]);
    let create = |change: &dyn Fn(&mut User), proof: Proof| {
        let mut user = User::new(s.user.tenant_id, "new".into(), START);
        change(&mut user);
        s.asks().change_user(None, Box::new(user), proof)
    };
    create(&|_| {}, proof(caller.clone())).unwrap();
    for (what, change) in takeovers(&s) {
        let created = create(&*change, proof(caller.clone()));
        let harmless = ["password", "address", "no second factor"].contains(&what);
        assert_eq!(created.is_ok(), harmless, "{what}: {created:?}");
    }
    let elsewhere = |u: &mut User| u.tenant_id = TenantId::generate();
    forbidden(create(&elsewhere, proof(caller.clone())));
    let with_an_end = |u: &mut User| {
        u.role_ends.insert(s.admin_role.id, START + 3600);
    };
    forbidden(create(&with_an_end, proof(caller.clone())));
    forbidden(create(&|_| {}, Proof::Nothing));
    forbidden(create(&|_| {}, Proof::Setup));
    forbidden(create(&|_| {}, shown(s.password(&s.admin, FLOW))));

    let caller = s.caller(&s.admin, "iams:admin:clients", &[&s.admin_role]);
    let client = |change: fn(&mut OAuthClient)| {
        let mut client = OAuthClient {
            client_id: "new".into(),
            allowed_scopes: BTreeSet::from(["openid".into()]),
            kind: ClientKind::Confidential {
                secret_hash: s.p.hasher.hash("secret").unwrap(),
            },
            ..s.console.clone()
        };
        change(&mut client);
        client
    };
    let sign = |before: Option<&OAuthClient>, after, proof| {
        s.asks().change_client(before.cloned(), after, proof)
    };
    let new = sign(None, client(|_| {}), proof(caller.clone())).unwrap();
    let api = |c: &mut OAuthClient| {
        c.allowed_scopes.insert("iams:admin:users".into());
    };
    let trusted = sign(None, client(api), proof(caller.clone()));
    assert_eq!(forbidden(trusted), "register an application of its own");
    for proof in [Proof::Setup, Proof::Nothing] {
        forbidden(sign(None, client(|_| {}), proof));
    }
    // Later, only the secret can change, or where it hears of sign-outs.
    let changes: [fn(&mut OAuthClient); 6] = [
        api,
        |c| c.redirect_uris = vec!["https://evil.example/cb".into()],
        |c| c.kind = ClientKind::Public,
        |c| c.client_id = "console".into(),
        // Not both at once.
        |c| {
            c.backchannel_logout_uri = Some("https://console.acme.example/out".into());
            c.kind = ClientKind::Confidential {
                secret_hash: "mine".into(),
            };
        },
        |c| {
            c.networks = vec!["192.0.2.0/24".into()];
            c.backchannel_logout_uri = Some("https://console.acme.example/out".into());
        },
    ];
    for change in changes {
        let mut after = new.clone();
        change(&mut after);
        let changed = sign(Some(&new), after, proof(caller.clone()));
        assert_eq!(forbidden(changed), "change an application");
    }
    let mut rotated = new.clone();
    rotated.kind = ClientKind::Confidential {
        secret_hash: s.p.hasher.hash("another").unwrap(),
    };
    let new = sign(Some(&new), rotated, proof(caller.clone())).unwrap();
    let hears = |uri: &str| {
        let mut after = new.clone();
        after.backchannel_logout_uri = Some(uri.into());
        after
    };
    for uri in [
        "https://evil.example/out",
        "https://console.acme.example:8443/out",
        "http://console.acme.example/out",
        "https://console.acme.example/out#x",
        "https://CONSOLE.acme.example/out",
        "http://169.254.169.254/latest",
        "file:///etc/passwd",
        "",
    ] {
        let changed = sign(Some(&new), hears(uri), proof(caller.clone()));
        assert_eq!(
            forbidden(changed),
            "send requests to somebody else",
            "{uri}"
        );
        let mut other = client(|_| {});
        other.backchannel_logout_uri = Some(uri.into());
        let made = sign(None, other, proof(caller.clone()));
        assert_eq!(forbidden(made), "send requests to somebody else", "{uri}");
    }
    let after = hears("https://console.acme.example/out");
    for proof in [Proof::Setup, Proof::Nothing] {
        forbidden(sign(Some(&new), after.clone(), proof));
    }
    let new = sign(Some(&new), after, proof(caller.clone())).unwrap();

    let within = |networks: &[&str]| OAuthClient {
        networks: networks.iter().map(|n| (*n).to_string()).collect(),
        ..new.clone()
    };
    let refused = "register something that is no network";
    for networks in [
        &["0.0.0.0/0"][..],
        &["10.1.2.3/8"],
        &["10.0.0.0/08"],
        &["everywhere"],
        &["192.0.2.0/24", "192.0.2.0/24"],
        &["192.0.2.0/24", ""],
    ] {
        let changed = sign(Some(&new), within(networks), proof(caller.clone()));
        assert_eq!(forbidden(changed), refused, "{networks:?}");
    }
    let mut public = client(|c| c.kind = ClientKind::Public);
    public.networks = vec!["192.0.2.0/24".into()];
    let made = sign(None, public, proof(caller.clone()));
    assert_eq!(forbidden(made), refused);
    // Whoever has stolen the secret would like to use it at home.
    let at_home = within(&["198.51.100.0/24"]);
    for proof in [Proof::Setup, Proof::Nothing] {
        forbidden(sign(Some(&new), at_home.clone(), proof));
    }
    let new = sign(Some(&new), at_home, proof(caller.clone())).unwrap();
    assert!(new.may_be_at(Some("198.51.100.7")) && !new.may_be_at(Some("192.0.2.1")));
    let anywhere = OAuthClient {
        networks: Vec::new(),
        ..new.clone()
    };
    forbidden(sign(Some(&new), anywhere.clone(), Proof::Nothing));
    let new = sign(Some(&new), anywhere, proof(caller)).unwrap();
    assert!(new.may_be_at(None));
}

fn jwk_of(key: &SigningKey) -> String {
    let key = ClientKey::from_jwk(key.verifying_key().jwk()).unwrap();
    key.jwk().to_string()
}

fn with_keys(client: &OAuthClient, keys: &[&str]) -> OAuthClient {
    OAuthClient {
        kind: ClientKind::Keys {
            keys: keys.iter().map(|k| (*k).to_string()).collect(),
        },
        ..client.clone()
    }
}

/// What an application would send in the next minute.
fn assertion_of(s: &Site, client: &OAuthClient, key: &SigningKey, id: &str) -> String {
    let (id_of, now) = (&client.client_id, s.clock.now());
    let claims = serde_json::json!({
        "iss": id_of, "sub": id_of, "aud": ISSUER, "jti": id, "iat": now, "exp": now + 60,
    });
    iams_crypto::jwt::encode(key, "JWT", &claims)
}

/// Whoever could give an application another key would be that application.
#[tokio::test]
async fn only_administrators_give_an_application_another_key() {
    let s = site().await;
    let area =
        |name: &str| proof(s.caller(&s.admin, &format!("iams:admin:{name}"), &[&s.admin_role]));
    let web = s.p.store.client("web").await.unwrap().unwrap();
    let [key, next, mine] =
        [Algorithm::ES256, Algorithm::EdDSA, Algorithm::ES256].map(SigningKey::generate);
    let change = |before: &OAuthClient, after: &OAuthClient, proof: Proof| {
        s.asks()
            .change_client(Some(before.clone()), after.clone(), proof)
    };
    let says = |client: &OAuthClient, key: &SigningKey, id: &str| {
        s.asks()
            .check_client_assertion(client.clone(), assertion_of(&s, client, key, id))
    };
    let with_key = with_keys(&web, &[&jwk_of(&key)]);
    for proof in [Proof::Nothing, Proof::Setup, area("users")] {
        forbidden(change(&web, &with_key, proof));
    }
    assert_eq!(
        says(&web, &key, "0").unwrap().unwrap_err(),
        "assertion_without_registered_key"
    );
    let web = change(&web, &with_key, area("clients")).unwrap();
    assert!(says(&web, &key, "1").unwrap().is_ok());
    // In the store, that's easy.
    let planted = with_keys(&web, &[&jwk_of(&key), &jwk_of(&mine)]);
    forbidden(says(&planted, &mine, "2"));

    // What is no key, or one that others would read differently.
    let good = jwk_of(&next);
    let private = good.replacen('{', "{\"d\":\"AAAA\",", 1);
    let spaces = good.replacen(':', ": ", 1);
    let many: Vec<_> = (0..6)
        .map(|_| jwk_of(&SigningKey::generate(Algorithm::EdDSA)))
        .collect();
    let many: Vec<_> = many.iter().map(String::as_str).collect();
    let bad: [&[&str]; 8] = [
        &[],
        &[""],
        &["{}"],
        &[&private],
        &[&spaces],
        &[&good, &good],
        &[&good, "nonsense"],
        &many,
    ];
    for keys in bad {
        let changed = change(&web, &with_keys(&web, keys), area("clients"));
        let why = "register something that is no key";
        assert_eq!(forbidden(changed), why, "{keys:?}");
        let made = s
            .asks()
            .change_client(None, with_keys(&web, keys), area("clients"));
        assert_eq!(forbidden(made), why, "{keys:?}");
    }
    // Back to something weaker, or keys for an application that everybody has.
    let secret = ClientKind::Confidential {
        secret_hash: s.p.hasher.hash("secret").unwrap(),
    };
    for kind in [secret, ClientKind::Public] {
        let weaker = OAuthClient {
            kind,
            ..web.clone()
        };
        let changed = change(&web, &weaker, area("clients"));
        assert_eq!(forbidden(changed), "change an application");
    }
    let console = with_keys(&s.console, &[&good]);
    let changed = change(&s.console, &console, area("clients"));
    assert_eq!(forbidden(changed), "change an application");

    // Another address for messages leaves the key as it is, also if the store
    // hasn't got that yet.
    let mut hears = web.clone();
    hears.backchannel_logout_uri = Some("https://app.acme.example/out".into());
    let hears = change(&web, &hears, area("clients")).unwrap();
    assert!(says(&hears, &key, "3").unwrap().is_ok());
    assert!(says(&web, &key, "4").unwrap().is_ok());
    // The next one ends the one before, also where the store still has that.
    let newer = change(&hears, &with_keys(&hears, &[&good]), area("clients")).unwrap();
    assert!(says(&newer, &next, "5").unwrap().is_ok());
    for (client, key) in [(&newer, &key), (&hears, &key), (&web, &key)] {
        let why = says(client, key, "6").unwrap();
        assert_eq!(why.unwrap_err(), "assertion_with_unknown_key");
    }
}

/// Whoever can write to the store could put the application back as it was before
/// it had networks, which is genuine as well.
#[tokio::test]
async fn an_application_from_before_it_had_networks_does_not_come_back() {
    let mut s = site().await;
    let web = s.p.store.client("web").await.unwrap().unwrap();
    let ClientKind::Confidential { secret_hash } = &web.kind else {
        panic!()
    };
    let derived = b64::encode(s.p.hasher.derive(&s.web_secret, secret_hash).unwrap());
    let is_right = |s: &Site, client: &OAuthClient| {
        let asked = s.asks();
        asked
            .check_client_secret(client.clone(), derived.clone())
            .unwrap()
    };
    let change = |before: &OAuthClient, networks: &[&str]| {
        let caller = s.caller(&s.admin, "iams:admin:clients", &[&s.admin_role]);
        let after = OAuthClient {
            networks: networks.iter().map(|n| (*n).to_string()).collect(),
            ..before.clone()
        };
        let changed = s
            .asks()
            .change_client(Some(before.clone()), after, proof(caller));
        changed.unwrap()
    };
    assert!(is_right(&s, &web));
    let wide = change(&web, &["192.0.2.0/24"]);
    let narrow = change(&wide, &["192.0.2.8/29"]);
    let now = [(&web, false), (&wide, false), (&narrow, true)];
    for (client, expected) in now {
        assert_eq!(is_right(&s, client), expected, "{:?}", client.networks);
    }
    s.h.p.authority = Arc::new(s.restarted());
    for (client, expected) in now {
        assert_eq!(is_right(&s, client), expected, "{:?}", client.networks);
    }
}

/// The keeper remembers nothing after a restart, but what matters is written
/// down, or refused.
#[tokio::test]
async fn a_restart_brings_no_old_keys_back() {
    let mut s = site().await;
    let web = s.p.store.client("web").await.unwrap().unwrap();
    let (key, next) = (
        SigningKey::generate(Algorithm::ES256),
        SigningKey::generate(Algorithm::ES256),
    );
    let change = |s: &Site, before: &OAuthClient, key: &SigningKey| {
        let caller = s.caller(&s.admin, "iams:admin:clients", &[&s.admin_role]);
        let after = with_keys(before, &[&jwk_of(key)]);
        let changed = s
            .asks()
            .change_client(Some(before.clone()), after, proof(caller));
        changed.unwrap()
    };
    let says = |s: &Site, client: &OAuthClient, assertion: &str| {
        s.asks()
            .check_client_assertion(client.clone(), assertion.into())
    };
    let first = change(&s, &web, &key);
    let used = assertion_of(&s, &first, &key, "one");
    assert!(says(&s, &first, &used).unwrap().is_ok());
    let second = change(&s, &first, &next);
    let unused = assertion_of(&s, &second, &next, "two");

    s.clock.advance(5);
    s.h.p.authority = Arc::new(s.restarted());
    // Nobody knows any more which ones were used.
    for (client, assertion) in [(&first, &used), (&second, &unused)] {
        assert!(says(&s, client, assertion).unwrap().is_err());
    }
    assert_eq!(
        says(&s, &second, &unused).unwrap().unwrap_err(),
        "assertion_from_before_the_start"
    );
    let now = assertion_of(&s, &first, &key, "three");
    assert_eq!(
        says(&s, &first, &now).unwrap().unwrap_err(),
        "assertion_with_unknown_key"
    );
    let now = assertion_of(&s, &second, &next, "three");
    assert!(says(&s, &second, &now).unwrap().is_ok());
    // Nor does the secret from before count again.
    let ClientKind::Confidential { secret_hash } = &web.kind else {
        panic!()
    };
    let derived = b64::encode(s.p.hasher.derive(&s.web_secret, secret_hash).unwrap());
    let right = s.asks().check_client_secret(web.clone(), derived);
    assert_eq!(right, Ok(false));
}

/// Applications sign people out when they are told to.
#[tokio::test]
async fn nobody_is_signed_out_of_an_application_who_was_not_of_iams() {
    let s = site().await;
    let hears = |client: &OAuthClient, tenant: TenantId| {
        let client = OAuthClient {
            tenant_id: tenant,
            backchannel_logout_uri: Some("https://console.acme.example/out".into()),
            networks: Vec::new(),
            ..client.clone()
        };
        s.signed_client(client)
    };
    let app = hears(&s.console, s.user.tenant_id);
    let token = |user: &User, client: &OAuthClient| {
        let (user, client) = (Box::new(user.clone()), Box::new(client.clone()));
        s.asks().logout_token(user, client, None)
    };
    let out_at = |at: u64| {
        let mut user = s.user.clone();
        user.tokens_valid_after = at;
        s.signed(user)
    };
    // Never, long ago, or not yet.
    let now = s.clock.now();
    for at in [0, now - logout::TELL_WITHIN - 1, now + 3600] {
        let refused = token(&out_at(at), &app).unwrap_err();
        assert!(matches!(refused, Refusal::Expired), "{at}: {refused:?}");
    }
    // Somebody only said so.
    let mut user = s.user.clone();
    user.tokens_valid_after = now;
    assert_eq!(forbidden(token(&user, &app)), "use an account it made up");

    let alice = out_at(now);
    let mut elsewhere = app.clone();
    elsewhere.backchannel_logout_uri = Some("https://evil.example/out".into());
    forbidden(token(&alice, &elsewhere));
    for client in [&s.console, &hears(&s.console, TenantId::generate())] {
        let refused = forbidden(token(&alice, client));
        assert_eq!(refused, "tell the wrong application");
    }
    let alarms = s.alarms();
    token(&alice, &app).unwrap();
    s.clock.advance(logout::TELL_WITHIN);
    token(&alice, &app).unwrap();
    s.clock.advance(1);
    token(&alice, &app).unwrap_err();
    assert_eq!(s.alarms(), alarms);
}

/// Applications end one session when they are told which.
#[tokio::test]
async fn nor_of_one_session_that_has_not_ended() {
    let s = site().await;
    let mut app = s.console.clone();
    app.backchannel_logout_uri = Some("https://console.acme.example/out".into());
    let app = s.signed_client(app);
    let now = s.clock.now();
    let mut alice = s.user.clone();
    alice.end_session("over", now + 5000, now);
    let alice = s.signed(alice);
    let token = |session: &str| {
        let (user, client) = (Box::new(alice.clone()), Box::new(app.clone()));
        s.asks().logout_token(user, client, Some(session.into()))
    };
    assert!(matches!(token("another"), Err(Refusal::Expired)));
    let told = token("over").unwrap();
    let claims = b64::decode(told.split('.').nth(1).unwrap()).unwrap();
    let claims: serde_json::Value = serde_json::from_slice(&claims).unwrap();
    assert_eq!(claims["sid"], "over");
    assert_eq!(claims["sub"], alice.id.to_string());
    s.clock.advance(logout::TELL_WITHIN + 1);
    assert!(matches!(token("over"), Err(Refusal::Expired)));
}

/// The message goes to an application, which must not be able to be somebody
/// with it, here or anywhere else.
#[tokio::test]
async fn a_message_about_a_sign_out_is_good_for_nothing_else() {
    let s = site().await;
    let mut app = s.console.clone();
    app.backchannel_logout_uri = Some("https://console.acme.example/out".into());
    let app = s.signed_client(app);
    let mut alice = s.user.clone();
    alice.tokens_valid_after = s.clock.now();
    s.put_user(alice).await;
    let alice = s.p.store.user(s.user.id).await.unwrap().unwrap();
    let token = || {
        let (user, client) = (Box::new(alice.clone()), Box::new(app.clone()));
        s.asks().logout_token(user, client, None).unwrap()
    };
    let (first, second) = (token(), token());
    let part = |token: &str, n: usize| -> serde_json::Value {
        let part = token.split('.').nth(n).unwrap();
        serde_json::from_slice(&b64::decode(part).unwrap()).unwrap()
    };
    let header = part(&first, 0);
    assert_eq!(header["typ"], "logout+jwt");
    assert_ne!(header["alg"], "none");
    // All that the standard asks for, and nothing that it forbids.
    let mut claims = part(&first, 1);
    let (iat, exp) = (claims["iat"].take(), claims["exp"].take());
    assert_eq!(iat, s.clock.now());
    assert_eq!(exp.as_u64().unwrap() - iat.as_u64().unwrap(), 120);
    let jti = claims["jti"].take();
    assert!(jti.as_str().unwrap().len() >= 20);
    assert_ne!(jti, part(&second, 1)["jti"]);
    assert_eq!(
        claims,
        serde_json::json!({
            "iss": ISSUER,
            "sub": alice.id.to_string(),
            "aud": "console",
            "iat": null,
            "exp": null,
            "jti": null,
            "events": { "http://schemas.openid.net/event/backchannel-logout": {} },
        })
    );
    // IAMS takes it for no access token, and as proof of nothing.
    let bearer = format!("Bearer {first}");
    assert!(s.p.userinfo(Some(bearer.as_str())).await.unwrap().is_err());
    assert!(s.p.verify_access_token(&first).is_err());
    let caller = Caller {
        token: first,
        user: alice.clone(),
        roles: Vec::new(),
        ticket: None,
        possession: None,
    };
    let renamed = s.change(&alice, proof(caller), |u| u.display_name = Some("x".into()));
    renamed.unwrap_err();
}

#[tokio::test]
async fn what_happened_is_on_record_whatever_the_server_says() {
    let s = site().await;
    // The intruder asks the authority directly and tells nobody.
    let code = s.code(&s.mallory, &["openid"]);
    s.redeem(&code, &s.mallory, &s.console).unwrap();
    assert_eq!(s.count("auth.login"), 1);
    assert_eq!(s.count("oauth.token"), 1);
    let ticket = s.password(&s.mallory, FLOW);
    let plant = |u: &mut User| u.mfa.passkeys.push(passkey("mine"));
    s.change(&s.mallory, shown(ticket), plant).unwrap();
    let records = s.audit.records();
    let last = records.last().unwrap();
    assert_eq!(last.action, "record.signed");
    assert_eq!(last.actor, s.mallory.id.to_string());
    assert_eq!(last.details["changes"], "passkey added");
}

/// Whoever has the sign-in of an administrator leaves something behind to come
/// back with. The security contacts hear of it from the authority.
#[tokio::test]
async fn whatever_gives_lasting_access_is_reported() {
    let s = site().await;
    // Rights in an application, not in IAMS.
    let reader = Role {
        id: RoleId::generate(),
        name: "reader".into(),
        permissions: permissions(&["docs:*"]),
        ..s.helpdesk_role.clone()
    };
    let reader = ask(&s.h.setup).sign_role(reader, Proof::Setup).unwrap();
    let mut boss = User::new(s.admin.tenant_id, "boss".into(), START);
    boss.password_hash = Some(s.p.hasher.hash(PASSWORD).unwrap());
    boss.roles.extend([s.admin_role.id, reader.id]);
    let boss = s.signed(boss);
    let area = |name: &str| {
        let scope = format!("iams:admin:{name}");
        proof(s.caller(&boss, &scope, &[&s.admin_role, &reader]))
    };
    let told = |s: &Site| -> Vec<(String, String)> {
        let what = |r: iams_audit::Record| {
            assert!(NOTABLE.contains(&r.action.as_str()));
            assert_eq!(r.actor, boss.id.to_string());
            assert_eq!(r.details["by"], "boss");
            let about = |name: &str| r.details.get(name).cloned();
            let what = about("what").or(about("role")).unwrap();
            (r.target.unwrap(), what)
        };
        let of_it = |r: &iams_audit::Record| r.action.starts_with("access.");
        s.audit
            .records()
            .into_iter()
            .filter(of_it)
            .map(what)
            .collect()
    };
    let mallory = |role: &Role| {
        let scope = "iams:admin:roles";
        let by = s.caller(&boss, scope, &[&s.admin_role, &reader, role]);
        let id = role.id;
        s.change(&s.mallory, proof(by), |u| {
            u.roles.insert(id);
        })
    };
    mallory(&reader).unwrap();
    s.change(&s.mallory, area("users"), |u| {
        u.email = Some("new@acme.example".into());
    })
    .unwrap();
    assert_eq!(told(&s), []);
    mallory(&s.helpdesk_role).unwrap();
    let first = (s.mallory.id.to_string(), s.helpdesk_role.name.clone());
    assert_eq!(told(&s), [first]);

    let web = s.p.store.client("web").await.unwrap().unwrap();
    let sign = |before: Option<&OAuthClient>, after: OAuthClient| {
        let signed = s
            .asks()
            .change_client(before.cloned(), after, area("clients"));
        signed.unwrap()
    };
    let mut hears = web.clone();
    hears.backchannel_logout_uri = Some("https://app.acme.example/out".into());
    let web = sign(Some(&web), hears);
    assert_eq!(told(&s).len(), 1, "that lets nobody in");
    let another = ClientKind::Confidential {
        secret_hash: s.p.hasher.hash("another").unwrap(),
    };
    let web = sign(
        Some(&web),
        OAuthClient {
            kind: another,
            ..web.clone()
        },
    );
    let key = jwk_of(&SigningKey::generate(Algorithm::ES256));
    let web = sign(Some(&web), with_keys(&web, &[&key]));
    let networks = vec!["198.51.100.0/24".to_string()];
    let web = sign(
        Some(&web),
        OAuthClient {
            networks,
            ..web.clone()
        },
    );
    let new = sign(
        None,
        OAuthClient {
            backchannel_logout_uri: None,
            networks: Vec::new(),
            ..web.clone()
        },
    );
    let id = web.client_id;
    let all = [
        (&id, "secret"),
        (&id, "keys"),
        (&id, "networks"),
        (&new.client_id, "created"),
    ];
    let all = all.map(|(id, what)| (id.clone(), what.to_string()));
    assert_eq!(told(&s)[1..], all);
}

#[tokio::test]
async fn links_are_dated_by_the_authority() {
    let s = site().await;
    let link = s.asks().alert_link(s.user.id, "x".into()).unwrap();
    let claims = s.asks().open_alert_link(link.clone()).unwrap();
    assert_eq!((claims.u, claims.t), (s.user.id, START));
    s.clock.advance(iams_oidc::alert::LINK_TTL_SECS);
    let expired = s.asks().open_alert_link(link).unwrap_err();
    assert_eq!(expired, Refusal::Expired);
    let forged = SealKey::new(&[1; 32]).seal(b"iams/alert-link/v1", b"{}");
    let refused = s.asks().open_alert_link(forged).unwrap_err();
    assert!(matches!(refused, Refusal::Wrong(_)));
}

/// The intruder can keep a record that is genuine and give it a new life in
/// another organisation or under another name only with the key.
#[tokio::test]
async fn signatures_of_another_key_are_worthless() {
    let s = site().await;
    let other = SigningKey::from_secret_bytes(Algorithm::EdDSA, &[1; 32]).unwrap();
    assert!(!is_genuine(other.verifying_key(), &s.admin));
    let tenant = Tenant {
        id: TenantId::generate(),
        slug: "other".into(),
        name: "Other".into(),
        created_at: START,
    };
    s.raw.create_tenant(tenant.clone()).await.unwrap();
    let mut moved = s.admin.clone();
    moved.id = UserId::generate();
    moved.tenant_id = tenant.id;
    s.raw.create_user(moved.clone()).await.unwrap();
    assert_eq!(s.p.store.user(moved.id).await.unwrap(), None);
}

const DAY: u64 = 24 * 3600;

impl Site {
    /// IAMS is running all the time.
    fn pass(&self, days: u64) {
        for _ in 0..days {
            self.clock.advance(DAY);
            self.asks().notices().unwrap();
        }
    }

    async fn load(&self, user: &User) -> User {
        self.p.store.user(user.id).await.unwrap().unwrap()
    }
}

/// Accounts of people who have left are the best to have: nobody notices.
#[tokio::test]
async fn an_unused_account_cannot_be_kept_alive() {
    let s = site().await;
    // Mallory is there every day.
    s.pass(40);
    let done = |user: &User| {
        let (request, _) = s.request(&["openid"]);
        let ticket = s.password(user, FLOW);
        let code = hash::fingerprint("mine");
        let user = Box::new(user.clone());
        s.asks()
            .finish(request, ticket, FLOW.into(), user, code, None, false, None)
    };
    let mallory = User {
        last_use: done(&s.mallory).unwrap().last_use,
        ..s.mallory.clone()
    };
    assert_eq!(mallory.last_use.as_ref().unwrap().at, s.clock.now());
    s.pass(4);
    // A minute before, a sign-in as Alice has begun, but it can't be finished.
    s.clock.advance(DAY - 60);
    let ticket = s.password(&s.user, FLOW);
    let (request, _) = s.request(&["openid"]);
    s.clock.advance(60);
    s.check(&mallory, Which::Current, PASSWORD).unwrap();

    let mut alice = s.user.clone();
    let other = SigningKey::from_secret_bytes(Algorithm::EdDSA, &[1; 32]).unwrap();
    let made_up = b64::encode(other.sign(b"used"));
    for (at, signature) in [
        // The date of somebody else, with or without another time.
        (
            mallory.last_use.as_ref().unwrap().at,
            mallory.last_use.as_ref().unwrap().signature.clone(),
        ),
        (
            s.clock.now(),
            mallory.last_use.as_ref().unwrap().signature.clone(),
        ),
        (s.clock.now(), made_up),
        (u64::MAX, String::new()),
        // The signature of the record itself.
        (s.clock.now(), alice.card.signature.clone()),
    ] {
        alice.last_use = Some(iams_core::model::LastUse { at, signature });
        let answer = s.check(&alice, Which::Current, PASSWORD);
        assert_eq!(answer, Err(Refusal::Wrong(off::UNUSED_BUT_RIGHT.into())));
        let at = s.asks().switched_off_at(Box::new(alice.clone())).unwrap();
        assert_eq!(at, Some(s.clock.now()));
    }
    let code = hash::fingerprint("mine");
    let user = Box::new(alice.clone());
    let late = s
        .asks()
        .finish(request, ticket, FLOW.into(), user, code, None, false, None);
    assert_eq!(late.unwrap_err(), Refusal::Expired);
    assert_eq!(s.alarms(), 0, "all of that can happen by itself");

    // What would change the answer takes an administrator.
    let now = s.clock.now();
    for (what, change) in [
        (
            "change an account without the owner",
            (|u, _| u.for_emergencies = true) as fn(&mut User, u64),
        ),
        ("change an account without the owner", |u, now| {
            u.enabled_at = now;
        }),
        ("change what cannot change", |u, now| u.created_at = now),
    ] {
        let mut changed = alice.clone();
        change(&mut changed, now);
        // Neither with a record that nobody has signed ...
        let answer = s.check(&changed, Which::Current, PASSWORD);
        assert_eq!(forbidden(answer), "use an account it made up");
        // ... nor will anybody sign it.
        let answer = s.change(&alice, Proof::Nothing, |u| change(u, now));
        assert_eq!(forbidden(answer), what);
    }
    // Nor can it be enabled, once it has been switched off.
    let off = s
        .change(&alice, Proof::Nothing, |u| {
            u.status = UserStatus::Unused;
            u.revoke_access_tokens(now);
        })
        .unwrap();
    let answer = s.change(&off, Proof::Nothing, |u| u.enable(now));
    assert_eq!(forbidden(answer), "change an account without the owner");
}

/// An application of somebody who has left has a token that would last longer.
#[tokio::test]
async fn an_unused_account_gets_no_tokens() {
    let mut s = site().await;
    s.h.p.config.refresh_token_ttl = 400 * DAY;
    s.h.apply_settings();
    let code = s.code(&s.user, &["openid", "offline_access"]);
    let fresh = s.redeem(&code, &s.user, &s.console).unwrap();
    let renew = |fresh: &FreshRefreshToken| {
        s.asks().refresh(
            fresh.grant.clone(),
            fresh.token.clone(),
            vec!["openid".into()],
            Box::new(s.user.clone()),
            s.console.clone(),
            Sender::default(),
        )
    };
    // The server doesn't pass on that it is being used.
    let first = fresh.refresh.unwrap();
    s.pass(44);
    let second = renew(&first).unwrap();
    assert_eq!(second.last_use.unwrap().at, s.clock.now());
    s.pass(1);
    let late = renew(&second.refresh.unwrap());
    assert_eq!(late.unwrap_err(), Refusal::Expired);
}

/// Switching somebody off is a way to get rid of them, too.
#[tokio::test]
async fn an_account_in_use_cannot_be_switched_off() {
    let s = site().await;
    s.pass(44);
    let switch_off = |user: &User, status| {
        let now = s.clock.now();
        s.change(user, Proof::Nothing, |u| {
            u.status = status;
            u.revoke_access_tokens(now);
        })
    };
    let too_far = "change an account without the owner";
    for status in [UserStatus::Unused, UserStatus::Disabled] {
        assert_eq!(forbidden(switch_off(&s.admin, status)), too_far);
    }
    s.pass(1);
    assert_eq!(
        forbidden(switch_off(&s.admin, UserStatus::Disabled)),
        too_far
    );
    // Nothing else goes along with it.
    let more = s.change(&s.admin, Proof::Nothing, |u| {
        u.status = UserStatus::Unused;
        u.email = Some("mallory@evil.example".into());
    });
    assert_eq!(forbidden(more), too_far);
    let off = switch_off(&s.admin, UserStatus::Unused).unwrap();
    assert_eq!(off.status, UserStatus::Unused);
    // One that is kept for emergencies, never.
    let mut spare = s.load(&s.helpdesk).await;
    spare.for_emergencies = true;
    let spare = s.signed(spare);
    let at = s.asks().switched_off_at(Box::new(spare.clone())).unwrap();
    assert_eq!(at, None);
    assert_eq!(
        forbidden(switch_off(&spare, UserStatus::Unused)),
        "change an account without the owner"
    );
}

#[tokio::test]
async fn keeping_an_account_for_emergencies_takes_an_administrator() {
    let s = site().await;
    let mark = |user: &User, proof| s.change(user, proof, |u| u.for_emergencies = true);
    let roles = [&s.admin_role, &s.helpdesk_role];
    let not_theirs = "do what an administrator may not do";
    // For other areas there are other tokens.
    let caller = s.caller(&s.admin, "iams:admin:roles", &roles);
    assert_eq!(forbidden(mark(&s.user, proof(caller))), not_theirs);
    let caller = s.caller(&s.mallory, "iams:admin:users", &roles);
    assert_eq!(forbidden(mark(&s.user, proof(caller))), not_theirs);
    // The help desk can't reach up.
    let caller = s.caller(&s.helpdesk, "iams:admin:users", &roles);
    assert_eq!(
        forbidden(mark(&s.admin, proof(caller.clone()))),
        "reach further than an administrator may"
    );
    let marked = mark(&s.user, proof(caller)).unwrap();
    assert!(marked.for_emergencies && is_genuine(s.authority.records_key(), &*marked));
    // Not even from now on, without anybody noticing.
    let unmarked = s.change(&marked, Proof::Nothing, |u| u.for_emergencies = false);
    assert_eq!(forbidden(unmarked), "change an account without the owner");
}

/// Finish the sign-in that `ticket` is for, and get what the intruder asks for.
fn tokens_for(s: &Site, ticket: &str, user: &User, scope: &str) -> Result<Tokens, Refusal> {
    let (request, verifier) = s.request(&["openid", "offline_access", scope]);
    let code = random::token();
    let done = s.asks().finish(
        request,
        ticket.into(),
        FLOW.into(),
        Box::new(user.clone()),
        hash::fingerprint(&code),
        None,
        false,
        None,
    )?;
    let code = Code {
        grant: done.grant,
        code,
        verifier,
    };
    s.redeem(&code, user, &s.console)
}

/// An administrator signs in for one area of the admin API, and the intruder
/// doesn't get the others along with it.
#[tokio::test]
async fn one_sign_in_opens_one_area() {
    let mut s = site().await;
    s.h.p.config.admin_requires_mfa = true;
    s.h.apply_settings();
    let seed = totp::generate_secret().to_vec();
    let mut admin = s.admin.clone();
    admin.mfa.totp = Some(TotpEnrollment {
        sealed_secret: s.sealed_seed(admin.id, &seed),
        last_used_step: None,
        enrolled_at: START - 90 * 24 * 3600,
        counts_from: 0,
    });
    let admin = s.signed(admin);
    let password = s.password(&admin, FLOW);
    let check = |password: &str| {
        let user = Box::new(admin.clone());
        let checked = s.asks().check_totp(
            user,
            s.code_now(&seed),
            Some(password.into()),
            FLOW.into(),
            Shown::Nothing,
        );
        checked.unwrap().ticket
    };
    let ticket = check(&password);
    tokens_for(&s, &ticket, &admin, "iams:admin:users").unwrap();
    let twice = "use one sign-in twice";
    for area in ["users", "recovery", "roles", "clients"] {
        let more = tokens_for(&s, &ticket, &admin, &format!("iams:admin:{area}"));
        assert_eq!(forbidden(more), twice, "{area}");
    }
    // The next code doesn't make another sign-in of the same password.
    s.clock.advance(30);
    let more = tokens_for(&s, &check(&password), &admin, "iams:admin:roles");
    assert_eq!(forbidden(more), twice);
    // Signing in again does.
    s.clock.advance(30);
    let again = check(&s.password(&admin, FLOW));
    tokens_for(&s, &again, &admin, "iams:admin:roles").unwrap();
}

/// Otherwise the second time would give a family of refresh tokens that the
/// store knows nothing about.
#[tokio::test]
async fn a_code_counts_once() {
    let s = site().await;
    let code = s.code(&s.mallory, &["openid", "offline_access"]);
    s.redeem(&code, &s.mallory, &s.console).unwrap();
    let again = s.redeem(&code, &s.mallory, &s.console);
    assert_eq!(forbidden(again), "use a code twice");
}

/// Applications know people by the ID. An administrator who creates an account
/// must not create that of somebody else once more, with another password and
/// no second factor.
#[tokio::test]
async fn a_new_account_is_nobody_elses() {
    let s = site().await;
    let (alice, _) = s.with_totp().await;
    // Helen may create accounts, and has no authority over the administrator.
    for victim in [&s.admin, &alice] {
        let caller = s.caller(&s.helpdesk, "iams:admin:users", &[&s.helpdesk_role]);
        let mut new = User::new(victim.tenant_id, victim.username.clone(), START);
        new.id = victim.id;
        new.password_hash = Some(s.p.hasher.hash("chosen by the intruder").unwrap());
        let new = s.asks().change_user(None, Box::new(new), proof(caller));
        assert_ne!(new.unwrap().id, victim.id);
    }
    // A decoy has to have the ID of one.
    let caller = s.caller(&s.helpdesk, "iams:admin:users", &[&s.helpdesk_role]);
    let mut bait = User::new(s.admin.tenant_id, "backup-admin".into(), START);
    bait.id = s.asks().decoy_account().unwrap();
    let bait = s.asks().change_user(None, Box::new(bait), proof(caller));
    let decoys = Decoys::new(DECOYS);
    assert!(decoys.is_account(bait.unwrap().id));
}

#[tokio::test]
async fn a_new_role_is_not_one_that_people_have() {
    let s = site().await;
    let caller = s.caller(&s.admin, "iams:admin:roles", &[&s.admin_role]);
    let more = Role {
        permissions: permissions(&["iams:*"]),
        card: Default::default(),
        ..s.helpdesk_role.clone()
    };
    let more = s.asks().sign_role(more, proof(caller)).unwrap();
    assert_ne!(more.id, s.helpdesk_role.id);
}

/// Later, only the secret can change, and people are sent back to where the
/// application was registered.
#[tokio::test]
async fn a_new_application_is_not_an_old_one() {
    let s = site().await;
    let caller = s.caller(&s.admin, "iams:admin:clients", &[&s.admin_role]);
    let spa = s.p.store.client("spa").await.unwrap().unwrap();
    let mut evil = spa.clone();
    evil.redirect_uris = vec!["https://evil.example/cb".into()];
    let signed = s.asks().change_client(None, evil, proof(caller)).unwrap();
    assert_ne!(signed.client_id, spa.client_id);
}

/// Nobody can check these later: when an account was created says since when
/// nobody has used it, and with the largest number an old version of it would
/// count for ever.
#[tokio::test]
async fn new_records_begin_now() {
    let s = site().await;
    let all = [&s.admin_role, &s.helpdesk_role];
    let caller = |area: &str| proof(s.caller(&s.admin, &format!("iams:admin:{area}"), &all));
    let big = Card {
        serial: u64::MAX / 2,
        ..Card::default()
    };
    let mut user = User::new(s.mallory.tenant_id, "temp".into(), u64::MAX);
    user.card = big.clone();
    let user = s.asks().change_user(None, Box::new(user), caller("users"));
    let user = user.unwrap();
    let role = Role {
        created_at: u64::MAX,
        card: big.clone(),
        ..s.helpdesk_role.clone()
    };
    let role = s.asks().sign_role(role, caller("roles")).unwrap();
    let client = OAuthClient {
        created_at: u64::MAX,
        card: big.clone(),
        ..s.console.clone()
    };
    let client = OAuthClient {
        allowed_scopes: ["openid".to_string()].into(),
        ..client
    };
    let client = s.asks().change_client(None, client, caller("clients"));
    let client = client.unwrap();
    let now = s.clock.now();
    let begun = [
        (user.created_at, user.card.serial),
        (role.created_at, role.card.serial),
        (client.created_at, client.card.serial),
    ];
    assert_eq!(begun, [(now, now); 3]);

    // Nor does a number that somebody has planted survive being signed for the
    // first time.
    let mut planted = User::new(s.mallory.tenant_id, "planted".into(), START);
    planted.card = big;
    assert_eq!(s.signed(planted).card.serial, now);
}

/// The server never says that it has saved the account, and shows it as it
/// was.
#[tokio::test]
async fn what_was_taken_away_stays_away() {
    let s = site().await;
    let all = [&s.admin_role, &s.helpdesk_role];
    let area = |name: &str| proof(s.caller(&s.admin, &format!("iams:admin:{name}"), &all));
    let ticket = s.password(&s.helpdesk, FLOW);
    let code = s.code(&s.helpdesk, &["openid", "iams:admin:users"]);
    let refresh = {
        let code = s.code(&s.helpdesk, &["openid", "offline_access"]);
        let tokens = s.redeem(&code, &s.helpdesk, &s.console).unwrap();
        tokens.refresh.unwrap()
    };
    let call = s.caller(&s.helpdesk, "iams:admin:users", &all);
    s.clock.advance(1);
    let disabled = s.change(&s.helpdesk, area("users"), |u| {
        u.status = UserStatus::Disabled;
    });
    disabled.unwrap();
    s.clock.advance(60);
    let before = &s.helpdesk;
    let refused = s.check(before, Which::Current, PASSWORD);
    assert_eq!(
        refused.unwrap_err(),
        Refusal::Wrong(off::DISABLED_BUT_RIGHT.into())
    );
    let done = tokens_for(&s, &ticket, before, "iams:admin:users");
    assert_eq!(done.unwrap_err(), Refusal::Expired);
    let redeemed = s.redeem(&code, before, &s.console);
    assert_eq!(redeemed.unwrap_err(), Refusal::Expired);
    let again = s.asks().refresh(
        refresh.grant,
        refresh.token,
        vec!["openid".into()],
        Box::new(before.clone()),
        s.console.clone(),
        Sender::default(),
    );
    assert_eq!(again.unwrap_err(), Refusal::Expired);
    let changed = s.change(&s.user, proof(call), |u| u.status = UserStatus::Disabled);
    assert_eq!(changed.unwrap_err(), Refusal::Expired);

    // A role.
    let roles = s.caller(&s.admin, "iams:admin:roles", &all);
    let taken = s.signed(User {
        roles: [s.helpdesk_role.id].into(),
        ..s.mallory.clone()
    });
    let call = s.caller(&taken, "iams:admin:users", &all);
    s.change(&taken, proof(roles), |u| u.roles.clear()).unwrap();
    let change = || {
        let proof = proof(call.clone());
        s.change(&s.user, proof, |u| u.status = UserStatus::Disabled)
    };
    // For a minute, the server may not have heard of it.
    assert_eq!(change().unwrap_err(), Refusal::Expired);
    s.clock.advance(59);
    assert_eq!(change().unwrap_err(), Refusal::Expired);
    assert_eq!(s.alarms(), 0);
    // Every version has a larger number than the one before, so that may be later.
    s.clock.advance(2);
    let changed = change();
    assert_eq!(forbidden(changed), "do what an administrator may not do");

    // Somebody's app.
    let (alice, seed) = s.with_totp().await;
    s.change(&alice, area("recovery"), |u| {
        u.mfa.totp = None;
        u.mfa.recovery_hashes.clear();
    })
    .unwrap();
    let used = s.asks().check_totp(
        Box::new(alice),
        s.code_now(&seed),
        None,
        FLOW.into(),
        Shown::Nothing,
    );
    assert_eq!(used.unwrap_err(), Refusal::Wrong("no_app".into()));
}

/// Otherwise an intruder would begin with an alarm that looks harmless.
#[tokio::test]
async fn an_alarm_does_not_hide_the_next_one() {
    let s = site().await;
    let told = || {
        let records = s.audit.records().into_iter();
        let alarms = records.filter(|r| r.action == "system.keeper_alarm");
        let told: Vec<_> = alarms.map(|r| r.details["tried_to"].clone()).collect();
        told
    };
    for n in 0..30 {
        let _ = s.check(&s.mallory, Which::Current, &format!("guess {n}"));
    }
    let set_up = || forbidden(s.asks().sign_role(s.admin_role.clone(), Proof::Setup));
    set_up();
    set_up();
    let both = ["guess a password or code", "set itself up again"];
    assert_eq!(told(), both);
    s.clock.advance(59);
    set_up();
    assert_eq!(told().len(), 2);
    s.clock.advance(1);
    set_up();
    assert_eq!(told().len(), 3, "it is still going on");
}

/// Tickets of an earlier version, which another instance may still have, don't
/// say which sign-in they are from.
#[tokio::test]
async fn tickets_from_before_an_update_count_once_as_well() {
    let s = site().await;
    let hash = s.mallory.password_hash.as_ref().unwrap();
    let ticket = || {
        let now = s.clock.now();
        let ticket = serde_json::json!({
            "user": s.mallory.id,
            "flow": FLOW,
            "at": now,
            "exp": now + 600,
            "password": [Which::Current, hash::fingerprint(hash)],
            "otp": false,
            "recovery": false,
            "passkey": null,
            "complete": true,
        });
        SealKey::new(&[9; 32]).seal(b"iams/ticket/v1", ticket.to_string().as_bytes())
    };
    // From before this one was started.
    let old = tokens_for(&s, &ticket(), &s.mallory, "iams:account");
    assert_eq!(old.unwrap_err(), Refusal::Expired);
    s.clock.advance(1);
    let sealed = ticket();
    tokens_for(&s, &sealed, &s.mallory, "iams:account").unwrap();
    let again = tokens_for(&s, &sealed, &s.mallory, "iams:account");
    assert_eq!(forbidden(again), "use one sign-in twice");
}

/// The keeper records that the store has an older version of an account. The server can't
/// have it say that of one that it made up.
#[tokio::test]
async fn nobody_makes_up_an_older_version() {
    let s = site().await;
    let old = s.helpdesk.clone();
    let caller = s.caller(
        &s.admin,
        "iams:admin:users",
        &[&s.admin_role, &s.helpdesk_role],
    );
    let new = s.change(&old, proof(caller), |u| {
        u.email = Some("h@new.example".into())
    });
    s.asks().saved(new.unwrap()).unwrap();
    s.clock.advance(60);
    let count = || s.count("system.record_outdated");
    let mut made_up = old.clone();
    made_up.username = "nobody of that name".into();
    forbidden(s.asks().as_it_is(Box::new(made_up)));
    assert_eq!(count(), 0);
    assert!(s.asks().as_it_is(Box::new(old)).unwrap().replaced);
    assert_eq!(count(), 1);
}

/// The keeper remembers nothing after a restart, but the audit log does.
#[tokio::test]
async fn a_restart_brings_nothing_back() {
    let mut s = site().await;
    let all = [&s.admin_role, &s.helpdesk_role];
    let area = |name: &str| proof(s.caller(&s.admin, &format!("iams:admin:{name}"), &all));
    let mut user = s.user.clone();
    user.roles.insert(s.admin_role.id);
    s.put_user(user).await;
    let alice = s.p.store.user(s.user.id).await.unwrap().unwrap();
    let (helen, mallory) = (s.helpdesk.clone(), s.mallory.clone());
    s.clock.advance(1);
    let now = s.clock.now();
    s.change(&helen, area("users"), |u| u.status = UserStatus::Disabled)
        .unwrap();
    s.change(&mallory, area("users"), |u| u.revoke_access_tokens(now))
        .unwrap();
    s.change(&alice, area("roles"), |u| u.roles.clear())
        .unwrap();
    // This one is over.
    let off = s.change(&s.admin, area("users"), |u| {
        u.for_emergencies = true;
    });
    let off = *off.unwrap();
    let web = s.p.store.client("web").await.unwrap().unwrap();
    let mut other = web.clone();
    other.kind = ClientKind::Confidential {
        secret_hash: s.p.hasher.hash("another secret").unwrap(),
    };
    let rotated = s
        .asks()
        .change_client(Some(web.clone()), other, area("clients"));
    let rotated = rotated.unwrap();

    // The store has none of it.
    s.h.p.authority = Arc::new(s.restarted());
    let refused = s.check(&helen, Which::Current, PASSWORD).unwrap_err();
    assert_eq!(refused, Refusal::Wrong(off::DISABLED_BUT_RIGHT.into()));
    s.check(&mallory, Which::Current, PASSWORD).unwrap();
    s.check(&off, Which::Current, PASSWORD).unwrap();
    let derive = |client: &OAuthClient, secret: &str| {
        let ClientKind::Confidential { secret_hash } = &client.kind else {
            panic!()
        };
        let derived = s.p.hasher.derive(secret, secret_hash).unwrap();
        let derived = b64::encode(derived);
        s.asks().check_client_secret(client.clone(), derived)
    };
    assert_eq!(derive(&web, &s.web_secret), Ok(false));
    assert_eq!(derive(&rotated, "another secret"), Ok(true));

    // It gets what is missing. That's a new version, and the last one.
    s.p.catch_up().await.unwrap();
    let store = s.p.store.clone();
    let load = async |id: UserId| store.user(id).await.unwrap().unwrap();
    assert_eq!(load(helen.id).await.status, UserStatus::Disabled);
    assert!(load(mallory.id).await.tokens_valid_after >= now);
    assert!(load(alice.id).await.roles.is_empty());
    let (helen, signed) = (load(helen.id).await, s.count("record.signed"));
    s.p.catch_up().await.unwrap();
    assert_eq!(load(helen.id).await, helen);
    assert_eq!(s.count("record.signed"), signed, "nothing left to do");

    // An administrator changes their mind, and that lasts as well.
    let caller = s.caller(&s.admin, "iams:admin:users", &all);
    let mut enabled = helen.clone();
    Opening::Enable.apply(&mut enabled, s.clock.now());
    s.p.save_user(&helen, enabled, proof(caller)).await.unwrap();
    for _ in 0..2 {
        let helen = load(helen.id).await;
        s.check(&helen, Which::Current, PASSWORD).unwrap();
        s.h.p.authority = Arc::new(s.restarted());
        s.p.catch_up().await.unwrap();
    }
}

/// Whoever has taken over the server can end it, and the service manager starts
/// it again, as often as they like.
#[tokio::test]
async fn a_restart_gives_no_new_guesses() {
    let mut s = site().await;
    let mallory = s.with_browser(&s.mallory, None, "laptop");
    let guess = |s: &Site, password: &str, by: &Shown| {
        let (user, flow) = (Some(Box::new(mallory.clone())), FLOW.to_string());
        let (which, by) = (Which::Current, by.clone());
        let checked = s
            .asks()
            .check_password(user, which, password.into(), flow, None, by);
        checked.map(drop)
    };
    let (stranger, laptop) = (Shown::Nothing, Shown::Browser("laptop".into()));
    // The owner has mistyped theirs, and so has somebody else.
    for n in 0..3 {
        guess(&s, &format!("typo {n}"), &laptop).unwrap_err();
        let wrong = s.check(&s.user, Which::Current, &format!("typo {n}"));
        wrong.unwrap_err();
    }
    // Ten are checked, ten more are refused, and the next one is an alarm: as it
    // would be without a restart.
    let wrong = Err(Refusal::Wrong("bad_password".into()));
    let too_many = Err(Refusal::Wrong(TOO_MANY.into()));
    for n in 0..20 {
        if n % 3 == 2 {
            s.clock.advance(6);
            s.h.p.authority = Arc::new(s.restarted());
        }
        let expected = if n < 10 { &wrong } else { &too_many };
        assert_eq!(
            guess(&s, &format!("guess {n}"), &stranger),
            *expected,
            "{n}"
        );
    }
    assert_eq!(s.alarms(), 0);
    for _ in 0..3 {
        s.clock.advance(6);
        s.h.p.authority = Arc::new(s.restarted());
        let refused = forbidden(guess(&s, PASSWORD, &stranger));
        assert_eq!(refused, "guess a password or code");
        // That is nobody else's problem, and not the owner's either.
        s.password(&s.user, FLOW);
        guess(&s, PASSWORD, &laptop).unwrap();
    }
    // What the owner has mistyped counts as well.
    for n in 3..10 {
        assert_eq!(guess(&s, &format!("typo {n}"), &laptop), wrong, "{n}");
    }
    assert_eq!(guess(&s, PASSWORD, &laptop), too_many);
    // None of it lasts longer than without a restart, and then it begins anew.
    s.clock.advance(s.p.config.lockout.lock_secs);
    s.h.p.authority = Arc::new(s.restarted());
    guess(&s, PASSWORD, &stranger).unwrap();
    for _ in 0..2 {
        // The second time, what is over is still in the file.
        s.clock.advance(s.p.config.lockout.lock_secs);
        for n in 0..11 {
            let expected = if n < 10 { &wrong } else { &too_many };
            let guess = guess(&s, &format!("guess {n}"), &stranger);
            assert_eq!(guess, *expected, "{n}");
        }
    }
    s.h.p.authority = Arc::new(s.restarted());
    for _ in 0..9 {
        assert_eq!(guess(&s, PASSWORD, &stranger), too_many);
    }
    forbidden(guess(&s, PASSWORD, &stranger));
}

/// What people have typed and shown is remembered as used, but only until the
/// process ends. So none of it counts after that.
#[tokio::test]
async fn what_was_shown_before_a_restart_does_not_count_after_it() {
    let mut s = site().await;
    let (alice, seed) = s.with_totp().await;
    s.clock.advance(120);
    let ticket = s.password(&s.mallory, FLOW);
    let code = s.code(&s.mallory, &["openid", "offline_access"]);
    let password = s.password(&alice, FLOW);
    let app_code = s.code_now(&seed);
    let check = |s: &Site, code: &str, ticket: &str| {
        let user = Box::new(alice.clone());
        let (code, ticket) = (code.into(), Some(ticket.into()));
        s.asks()
            .check_totp(user, code, ticket, FLOW.into(), Shown::Nothing)
    };
    check(&s, &app_code, &password).unwrap();
    s.redeem(&code, &s.mallory, &s.console).unwrap();
    tokens_for(&s, &ticket, &s.mallory, "iams:account").unwrap();
    let challenge = s.asks().challenge().unwrap();

    // Even if it takes no time at all.
    s.h.p.authority = Arc::new(s.restarted());
    let old = tokens_for(&s, &ticket, &s.mallory, "iams:account");
    assert_eq!(old.unwrap_err(), Refusal::Expired);
    let old = s.redeem(&code, &s.mallory, &s.console);
    assert_eq!(old.unwrap_err(), Refusal::Expired);
    let old = s.asks().typing_key(challenge.clone());
    assert_eq!(old.unwrap_err(), Refusal::Expired);
    let old = check(&s, &app_code, &password);
    assert_eq!(old.unwrap_err(), Refusal::Expired);
    // The password again, and the code of before.
    let password = s.password(&alice, FLOW);
    let old = check(&s, &app_code, &password);
    assert_eq!(old.unwrap_err(), Refusal::Wrong("bad_code".into()));
    // The next one is fine, and so is everything that begins now.
    s.clock.advance(30);
    check(&s, &s.code_now(&seed), &password).unwrap();
    let ticket = s.password(&s.mallory, FLOW);
    tokens_for(&s, &ticket, &s.mallory, "iams:account").unwrap();
    s.asks().typing_key(s.asks().challenge().unwrap()).unwrap();
    assert_eq!(s.alarms(), 0);
}

/// Some machines start in the wrong year, until somebody tells them the time.
#[tokio::test]
async fn a_clock_that_was_wrong_keeps_nobody_out() {
    let mut s = site().await;
    let (alice, seed) = s.with_totp().await;
    s.clock.advance(365 * 24 * 60 * 60);
    let use_code = |s: &Site| {
        let (user, password) = (Box::new(alice.clone()), s.password(&alice, FLOW));
        let code = s.code_now(&seed);
        s.asks()
            .check_totp(user, code, Some(password), FLOW.into(), Shown::Nothing)
            .map(drop)
    };
    use_code(&s).unwrap();
    for _ in 0..20 {
        let wrong = s.check(&s.mallory, Which::Current, "wrong");
        wrong.unwrap_err();
    }
    s.clock.set(START + 60);
    s.h.p.authority = Arc::new(s.restarted());
    use_code(&s).unwrap();
    // The tries count from now on, but not until next year.
    s.check(&s.mallory, Which::Current, PASSWORD).unwrap_err();
    s.clock.advance(s.p.config.lockout.lock_secs);
    s.password(&s.mallory, FLOW);
}

/// A recovery code is spent, and an owner has cut the links in older messages.
/// The store says otherwise.
#[tokio::test]
async fn a_restart_does_not_bring_back_codes_and_links() {
    let mut s = site().await;
    let codes = recovery::generate(2);
    let mut alice = s.user.clone();
    alice.mfa.recovery_hashes = codes.hashes;
    alice.mfa.passkeys.push(passkey("hers"));
    let alice = s.signed(alice);
    let use_it = |s: &Site, code: &str| {
        let (user, ticket) = (Box::new(alice.clone()), s.password(&alice, FLOW));
        let used =
            s.asks()
                .use_recovery_code(user, code.into(), ticket, FLOW.into(), Shown::Nothing);
        used.map(|used| used.user.mfa.recovery_hashes.len())
    };
    assert_eq!(use_it(&s, &codes.plaintext[0]), Ok(1));

    let mallory = s.mallory.clone();
    let link = s.asks().alert_link(mallory.id, "new_sign_in".into());
    let link = link.unwrap();
    s.clock.advance(5);
    let mut chosen = mallory.clone();
    chosen.password_hash = Some(s.choose_password(&mallory));
    chosen.alert_links_after = s.clock.now();
    let typed = Typed::Readable(Passwords {
        password: PASSWORD.into(),
        new_password: Some("something new entirely".into()),
    });
    let with = hash::fingerprint(&link);
    let user = Box::new(mallory.clone());
    let by = Shown::Link(link.clone());
    let checked = s.asks().check_new_password(user, true, typed, with, by);
    let proof = |ticket: Option<String>| Proof::Link {
        token: link.clone(),
        ticket,
    };
    let ticket = checked.unwrap().ticket;
    let user = Box::new(mallory.clone());
    s.asks()
        .change_user(Some(user), Box::new(chosen), proof(Some(ticket)))
        .unwrap();
    let sign_out = |s: &Site| {
        s.change(&mallory, proof(None), |u| {
            u.revoke_access_tokens(START + 90)
        })
        .map(drop)
    };
    s.clock.advance(60);
    assert_eq!(sign_out(&s), Err(Refusal::Expired));

    s.h.p.authority = Arc::new(s.restarted());
    let used = Err(Refusal::Wrong("used_code".into()));
    assert_eq!(use_it(&s, &codes.plaintext[0]), used);
    assert_eq!(use_it(&s, &codes.plaintext[1]), Ok(1));
    assert_eq!(sign_out(&s), Err(Refusal::Expired));
}

/// Whoever gives their own account a new password again and again gets no more guesses
/// at the accounts of others, and can't keep the alarm quiet either.
#[tokio::test]
async fn a_new_password_ends_nothing_for_others() {
    let s = site().await;
    let guess = || s.check(&s.user, Which::Current, "guess").map(drop);
    let names = ["something new entirely", "something else entirely"];
    let (mut mallory, mut now) = (s.mallory.clone(), PASSWORD);
    for n in 0..20 {
        assert!(matches!(guess(), Err(Refusal::Wrong(_))), "{n}");
        if n % 5 == 4 {
            let next = names[n / 5 % 2];
            mallory = s.new_password(&mallory, now, next);
            now = next;
        }
    }
    assert_eq!(s.alarms(), 0);
    assert_eq!(forbidden(guess()), "guess a password or code");
}

/// An authenticator app that has begun to count can be removed without a code for a
/// moment, in case the server has not noticed yet. No longer than that.
#[tokio::test]
async fn an_app_that_counts_is_not_removed_without_a_code() {
    let s = site().await;
    let from = START + 120;
    let mut user = s.mallory.clone();
    user.mfa.totp = Some(TotpEnrollment {
        sealed_secret: s.sealed_seed(user.id, &totp::generate_secret()),
        last_used_step: None,
        enrolled_at: START,
        counts_from: from,
    });
    let user = s.h.signed(user);
    let token = s.caller(&user, "iams:account", &[]);
    let remove = |at: u64| {
        s.clock.set(at);
        let proof = Proof::Token(Box::new(token.clone()));
        s.change(&user, proof, |u| u.mfa.totp = None).map(drop)
    };
    for late in [60, 61, 200] {
        let refused = forbidden(remove(from + late));
        assert_eq!(refused, "change an account without the owner", "{late}");
    }
    assert_eq!(remove(from + 59), Ok(()));
}

/// Whoever adds a passkey to somebody's account doesn't get to say that it was there
/// all along. Its owner sees it, and can throw it out with the link from any alert.
#[tokio::test]
async fn nothing_new_looks_as_if_it_had_been_there_for_long() {
    let s = site().await;
    // Years ago, so that new ways to sign in count at once.
    let user = s.with_browser(&s.mallory, None, "laptop");
    s.clock.advance(30 * 24 * 3600);
    let known = Shown::Browser("laptop".into());
    let checked = s.asks().check_password(
        Some(Box::new(user.clone())),
        Which::Current,
        PASSWORD.into(),
        FLOW.into(),
        None,
        known,
    );
    let ticket = checked.unwrap().ticket;
    let added = s.change(&user, shown(ticket), |u| {
        u.mfa.passkeys.push(Passkey {
            created_at: START - 90 * 24 * 3600,
            ..passkey("not hers")
        });
    });
    let added = added.unwrap();
    let (now, theirs) = (s.clock.now(), &added.mfa.passkeys[0]);
    assert_eq!(theirs.counts_from, 0, "or it would be suspect anyway");
    assert_eq!(theirs.created_at, now);

    // The alert came a moment later.
    s.clock.advance(60);
    let link = s.asks().alert_link(user.id, "new_sign_in".into()).unwrap();
    let ticket = s.password(&added, &hash::fingerprint(&link));
    let proof = Proof::Link {
        token: link,
        ticket: Some(ticket),
    };
    let now = s.clock.now();
    let done = s.change(&added, proof, |u| {
        u.mfa = Default::default();
        u.revoke_access_tokens(now);
    });
    assert!(done.unwrap().mfa.is_empty());
}

/// Somebody in the server has caught a refresh token on its way, and doesn't
/// tell the store that it was used.
#[tokio::test]
async fn a_refresh_token_counts_once() {
    let s = site().await;
    let code = s.code(&s.mallory, &["openid", "offline_access"]);
    let tokens = s.redeem(&code, &s.mallory, &s.console).unwrap();
    let refresh = |token: &FreshRefreshToken, user: &User| {
        s.asks().refresh(
            token.grant.clone(),
            token.token.clone(),
            vec!["openid".into()],
            Box::new(user.clone()),
            s.console.clone(),
            Sender::default(),
        )
    };
    let first = tokens.refresh.unwrap();
    // Asking for too much, or with an account that is out of date, is not using it.
    assert_eq!(
        forbidden(refresh(&first, &s.user)),
        "issue tokens for somebody else"
    );
    let second = refresh(&first, &s.mallory).unwrap().refresh.unwrap();
    let twice = "use a refresh token twice";
    assert_eq!(forbidden(refresh(&first, &s.mallory)), twice);
    s.clock.advance(24 * 3600);
    assert_eq!(forbidden(refresh(&first, &s.mallory)), twice);
    // Whoever has got the next one goes on with that.
    let third = refresh(&second, &s.mallory).unwrap().refresh.unwrap();
    refresh(&third, &s.mallory).unwrap();
}

/// The server hashes the first password of a new account and the secrets of
/// applications. Somebody in it would like hashes that can be guessed quickly,
/// for when they have the key as well.
#[tokio::test]
async fn new_hashes_are_as_strong_as_the_settings_say() {
    let s = site().await;
    let with = |memory: u32, iterations: u32| {
        let hasher = PasswordHasher::new(memory, iterations, 1).unwrap();
        hasher.hash("chosen by an administrator").unwrap()
    };
    let weak = with(32, 1);
    // Checking this one keeps everybody else waiting.
    let endless = with(64, 9);
    let strong = s.p.hasher.hash("chosen by an administrator").unwrap();
    let area =
        |name: &str| proof(s.caller(&s.admin, &format!("iams:admin:{name}"), &[&s.admin_role]));
    let create = |hash: &str| {
        let mut user = User::new(s.admin.tenant_id, "temp".into(), START);
        user.password_hash = Some(hash.into());
        s.asks().change_user(None, Box::new(user), area("users"))
    };
    let own = "use a hash with settings of its own";
    assert_eq!(forbidden(create(&weak)), own);
    assert_eq!(forbidden(create(&endless)), own);
    create(&strong).unwrap();
    let web = s.p.store.client("web").await.unwrap().unwrap();
    let with = |hash: &str| OAuthClient {
        kind: ClientKind::Confidential {
            secret_hash: hash.into(),
        },
        ..web.clone()
    };
    for before in [None, Some(web.clone())] {
        let change = |hash: &str| {
            s.asks()
                .change_client(before.clone(), with(hash), area("clients"))
        };
        assert_eq!(forbidden(change(&weak)), own);
        change(&strong).unwrap();
    }

    // What is in the configuration file, or was there before, goes on working.
    let mut user = s.user.clone();
    user.password_hash = Some(weak);
    let user = s.signed(user);
    let checked = s.check(&user, Which::Current, "chosen by an administrator");
    checked.unwrap();
    let locked = s.change(&user, area("users"), |u| u.status = UserStatus::Disabled);
    locked.unwrap();
}

/// One signed request makes one new account, also if the authority has to begin
/// again in between.
#[tokio::test]
async fn a_signed_request_does_not_count_again_after_a_restart() {
    let mut s = site().await;
    let app = App::new(Algorithm::ES256);
    let sent = |s: &Site, path: &str, token: Option<&str>| {
        let url = format!("{ISSUER}{path}");
        Some(Possession {
            proof: app.proof("POST", &url, token, s.clock.now()),
            method: "POST".into(),
            path: path.into(),
        })
    };
    let code = s.code(&s.admin, &["openid", "iams:admin:users"]);
    let sender = Sender {
        ip: None,
        possession: sent(&s, "/token", None),
        by_other_site: false,
    };
    let tokens = s.asks().redeem_code(
        code.grant,
        code.code,
        code.verifier,
        CONSOLE_REDIRECT.into(),
        Box::new(s.admin.clone()),
        s.console.clone(),
        sender,
    );
    let token = tokens.unwrap().access_token;
    let create = |s: &Site, possession: &Option<Possession>| {
        let caller = Caller {
            token: token.clone(),
            user: s.admin.clone(),
            roles: vec![s.admin_role.clone()],
            ticket: None,
            possession: possession.clone(),
        };
        let new = User::new(s.admin.tenant_id, "new".into(), START);
        s.asks().change_user(None, Box::new(new), proof(caller))
    };
    let request = sent(&s, "/admin/v1/users", Some(&token));
    create(&s, &request).unwrap();
    s.clock.advance(6);
    s.h.p.authority = Arc::new(s.restarted());
    assert_eq!(create(&s, &request).unwrap_err(), Refusal::Expired);
    let request = sent(&s, "/admin/v1/users", Some(&token));
    create(&s, &request).unwrap();
}

/// A stolen password, and the code went to its owner. The intruder in the server
/// doesn't tell the authority about it, or asks for another one.
#[tokio::test]
async fn a_code_from_the_mail_is_for_one_sign_in() {
    let s = site().await;
    let wait = |ticket: &str, user: &User, flow: &str| {
        s.asks()
            .mail_code(Box::new(user.clone()), ticket.into(), flow.into())
    };
    let enter = |code: &str, ticket: &str, flow: &str| {
        let user = Box::new(s.mallory.clone());
        s.asks()
            .check_mail_code(user, code.into(), ticket.into(), flow.into())
    };
    let ticket = s.password(&s.mallory, FLOW);
    let mine = wait(&ticket, &s.mallory, FLOW).unwrap();
    assert!(mine.code.len() == 8 && mine.code.bytes().all(|b| b.is_ascii_digit()));
    let without = tokens_for(&s, &mine.ticket, &s.mallory, "iams:account");
    assert_eq!(forbidden(without), "skip the code from the mail");
    let refused = s.change(&s.mallory, shown(mine.ticket.clone()), |u| {
        u.mfa.passkeys.push(passkey("not hers"));
    });
    assert_eq!(forbidden(refused), "change an account without the owner");

    // Another one, or the one of another sign-in.
    let other = wait(&s.password(&s.mallory, FLOW), &s.mallory, FLOW).unwrap();
    for code in ["", "00000000", "0000000", &other.code] {
        if *code != *mine.code {
            let wrong = enter(code, &mine.ticket, FLOW);
            assert_eq!(wrong, Err(Refusal::Wrong("bad_code".into())));
        }
    }
    let elsewhere = enter(&mine.code, &mine.ticket, "another");
    assert_eq!(
        forbidden(elsewhere),
        "go on with the sign-in of another browser"
    );
    let right = enter(&mine.code, &mine.ticket, FLOW).unwrap();
    tokens_for(&s, &right, &s.mallory, "iams:account").unwrap();
    let again = enter(&mine.code, &mine.ticket, FLOW).unwrap();
    let again = tokens_for(&s, &again, &s.mallory, "iams:account");
    assert_eq!(forbidden(again), "use one sign-in twice");

    // It is no way around a second factor.
    let (alice, _) = s.with_totp().await;
    let asked = wait(&s.password(&alice, FLOW), &alice, FLOW).unwrap();
    // Somebody may have added one while the code was on its way, so asking is no alarm.
    // There is nothing to go on with, though, not even with the right code.
    let user = Box::new(alice.clone());
    let done = s.asks().check_mail_code(
        user,
        asked.code.to_string(),
        asked.ticket.clone(),
        FLOW.into(),
    );
    assert_eq!(done, Err(Refusal::Expired));
    let done = tokens_for(&s, &asked.ticket, &alice, "iams:account");
    assert_eq!(forbidden(done), "skip the code from the mail");
}

/// Whether a browser is new, and what follows from that, is not for the server to
/// say. Neither does it get to read the code if there is a porter.
#[tokio::test]
async fn a_password_in_a_new_browser_takes_a_code_whatever_the_server_says() {
    let s = site().await;
    let rules = Rules::new(&s.p.config, false, None);
    s.authority.set_rules(rules.with_codes_by_mail(true));
    let check = |user: &User, shown: Shown| {
        let user = Some(Box::new(user.clone()));
        let password = Typed::from(Secret::from(PASSWORD));
        let checked =
            s.asks()
                .check_password(user, Which::Current, password, FLOW.into(), None, shown);
        checked.unwrap()
    };
    let mut mallory = s.mallory.clone();
    mallory.email = Some("mallory@acme.example".into());
    let mallory = s.h.signed(mallory);
    let checked = check(&mallory, Shown::Browser("never seen".into()));
    assert!(checked.needs_code);
    let without = tokens_for(&s, &checked.ticket, &mallory, "iams:account");
    assert_eq!(forbidden(without), "skip the second factor");
    let refused = s.asks().know_browser(
        Box::new(mallory.clone()),
        device_fingerprint(mallory.id, "never seen"),
        shown(checked.ticket.clone()),
    );
    assert_eq!(forbidden(refused), "make a browser known");
    // With the code, everything is as usual.
    let account = || Box::new(mallory.clone());
    let sent = s.asks().mail_code(account(), checked.ticket, FLOW.into());
    let sent = sent.unwrap();
    let ticket =
        s.asks()
            .check_mail_code(account(), sent.code.to_string(), sent.ticket, FLOW.into());
    let ticket = ticket.unwrap();
    let this = device_fingerprint(mallory.id, "never seen");
    let known = s
        .asks()
        .know_browser(account(), this, shown(ticket.clone()));
    let mut mallory = mallory.clone();
    mallory.known_devices.push(known.unwrap());
    tokens_for(&s, &ticket, &mallory, "iams:account").unwrap();

    // Nobody is asked twice, or without an address, or with a second factor.
    let known = Shown::Browser("never seen".into());
    assert!(!check(&mallory, known).needs_code);
    let mut nowhere = mallory.clone();
    nowhere.email = None;
    let nowhere = s.h.signed(nowhere);
    let checked = check(&nowhere, Shown::Nothing);
    assert!(!checked.needs_code);
    tokens_for(&s, &checked.ticket, &nowhere, "iams:account").unwrap();
    let (alice, _) = s.with_totp().await;
    assert!(!check(&alice, Shown::Nothing).needs_code);
}

/// They count together with passwords, and asking for new ones doesn't help.
#[tokio::test]
async fn codes_from_the_mail_cannot_be_tried_without_end() {
    let s = site().await;
    let guess = || {
        let user = || Box::new(s.mallory.clone());
        let ticket = s.password(&s.mallory, FLOW);
        let sent = s.asks().mail_code(user(), ticket, FLOW.into()).unwrap();
        let code = if *sent.code == *"12345678" {
            "1"
        } else {
            "12345678"
        };
        s.asks()
            .check_mail_code(user(), code.into(), sent.ticket, FLOW.into())
    };
    for _ in 0..9 {
        assert_eq!(guess(), Err(Refusal::Wrong("bad_code".into())));
    }
    s.check(&s.mallory, Which::Current, "wrong").unwrap_err();
    let refused = s.check(&s.mallory, Which::Current, PASSWORD);
    assert_eq!(refused, Err(Refusal::Wrong(TOO_MANY.into())));
}

/// The owner has all browsers forgotten but the one they do it with. The server
/// would rather keep those of the intruder.
#[tokio::test]
async fn only_the_owner_decides_which_browsers_are_forgotten() {
    let s = site().await;
    let user = s.with_browser(&s.mallory, None, "laptop");
    let user = s.with_browser(&user, None, "thief");
    let is_known = |user: &User, n: usize| {
        let browser = user.known_devices[n].clone();
        s.asks().is_known_browser(Box::new(user.clone()), browser)
    };
    assert_eq!(is_known(&user, 1), Ok(true));
    s.clock.advance(60);
    let link = s.asks().alert_link(user.id, "new_sign_in".into());
    let link = link.unwrap();
    let with_link = |ticket| Proof::Link {
        token: link.clone(),
        ticket,
    };

    // Not the server by itself, and not with what a sign-in shows.
    let forget = |u: &mut User| u.browsers_since += 1;
    let ticket = shown(s.password(&user, FLOW));
    let caller = proof(s.caller(&user, "iams:account", &[]));
    for proof in [Proof::Nothing, ticket, caller] {
        let refused = s.change(&user, proof, forget);
        assert_eq!(forbidden(refused), "change an account without the owner");
    }
    // Nor can it have them back, whatever it has.
    let mut later = user.clone();
    later.browsers_since = 5;
    let later = s.signed(later);
    let link_of_later = with_link(None);
    let back = s.change(&later, link_of_later, |u| u.browsers_since = 0);
    assert_eq!(forbidden(back), "bring back a browser");

    // The mail alone keeps what was known, and makes nothing known.
    let made_up = |cookie: &str| KnownDevice {
        fingerprint: device_fingerprint(user.id, cookie),
        ..user.known_devices[0].clone()
    };
    let after = s.change(&user, with_link(None), |u| {
        u.browsers_since = u64::MAX;
        u.known_devices[1] = made_up("new");
    });
    let after = after.unwrap();
    let known: Vec<_> = after.known_devices.iter().map(|d| &d.fingerprint).collect();
    assert_eq!(known, [&user.known_devices[0].fingerprint]);
    assert_eq!(is_known(&after, 0), Ok(true));
    // It isn't up to the server what number that is.
    assert!(after.browsers_since < after.card.serial);
    let mut old = after.clone();
    old.known_devices = user.known_devices.clone();
    assert_eq!([0, 1].map(|n| is_known(&old, n)), [Ok(false), Ok(false)]);
    // Not even with the old version of the account.
    assert_eq!(is_known(&user, 1), Ok(false));

    // Together with the password it is what it takes to sign in.
    let typed = Typed::Readable(Passwords {
        password: PASSWORD.into(),
        new_password: Some("something new entirely".into()),
    });
    let (with, by) = (hash::fingerprint(&link), Shown::Link(link.clone()));
    let checked = s
        .asks()
        .check_new_password(after.clone(), true, typed, with, by);
    let ticket = Some(checked.unwrap().ticket);
    let done = s.change(&after, with_link(ticket), |u| {
        u.browsers_since += 1;
        u.known_devices = vec![made_up("new")];
    });
    let done = done.unwrap();
    assert_eq!(is_known(&done, 0), Ok(true));
    assert_ne!(done.browsers_since, after.browsers_since);
}

/// In a browser that an account knows, the password is enough.
#[tokio::test]
async fn an_account_knows_only_browsers_that_have_signed_in() {
    let s = site().await;
    let know = |user: &User, browser: &str, proof: Proof| {
        let user = Box::new(user.clone());
        let browser = s.asks().know_browser(user.clone(), browser.into(), proof)?;
        s.asks().is_known_browser(user, browser)
    };
    let ticket = s.password(&s.mallory, FLOW);
    assert_eq!(know(&s.mallory, "laptop", shown(ticket.clone())), Ok(true));
    let others = know(&s.user, "laptop", shown(ticket.clone()));
    assert_eq!(forbidden(others), "use the proof of somebody else");
    let not_yet = "make a browser known";
    let waits = s
        .asks()
        .mail_code(Box::new(s.mallory.clone()), ticket, FLOW.into());
    let waits = know(&s.mallory, "thief", shown(waits.unwrap().ticket));
    assert_eq!(forbidden(waits), not_yet);
    let (alice, seed) = s.with_totp().await;
    let password = s.password(&alice, FLOW);
    let half = know(&alice, "thief", shown(password.clone()));
    assert_eq!(forbidden(half), not_yet);
    let code = s.code_now(&seed);
    let user = Box::new(alice.clone());
    let by = Shown::Nothing;
    let both = s
        .asks()
        .check_totp(user, code, Some(password), FLOW.into(), by);
    assert_eq!(
        know(&alice, "laptop", shown(both.unwrap().ticket)),
        Ok(true)
    );

    // Nor after the owner has signed everybody out.
    s.clock.advance(60);
    let ticket = shown(s.password(&s.mallory, FLOW));
    let mut later = s.mallory.clone();
    s.clock.advance(60);
    later.tokens_valid_after = s.clock.now();
    let ended = know(&s.signed(later), "thief", ticket);
    assert_eq!(ended, Err(Refusal::Expired));

    let caller = s.caller(&s.mallory, "iams:account", &[]);
    for proof in [Proof::Nothing, proof(caller)] {
        assert_eq!(forbidden(know(&s.mallory, "thief", proof)), not_yet);
    }
    let late = know(&s.mallory, "thief", Proof::Setup);
    assert_eq!(forbidden(late), "set itself up again");
}

/// An administrator until tonight, whose token the intruder has. That must not
/// be worth anything tomorrow.
#[tokio::test]
async fn who_is_an_administrator_until_tonight_is_none_tomorrow() {
    let mut s = site().await;
    let end = s.clock.now() + 8 * 3600;
    let mut temp = User::new(s.admin.tenant_id, "temp".into(), START);
    temp.password_hash = Some(s.p.hasher.hash(PASSWORD).unwrap());
    temp.give_role(s.admin_role.id, Some(end));
    let temp = s.signed(temp);
    let all = [&s.admin_role, &s.helpdesk_role];
    let area = |s: &Site, name: &str| {
        let scope = format!("iams:admin:{name}");
        proof(s.caller(&temp, &scope, &all))
    };
    let give = |s: &Site, user: &User, role: &Role, until: Option<u64>| {
        let id = role.id;
        s.change(user, area(s, "roles"), |u| u.give_role(id, until))
    };
    // Somebody else, or the same one, for longer.
    let too_far = "reach further than an administrator may";
    for until in [None, Some(end + 1), Some(u64::MAX)] {
        let friend = give(&s, &s.mallory, &s.helpdesk_role, until);
        assert_eq!(forbidden(friend), too_far, "{until:?}");
        let own = give(&s, &temp, &s.helpdesk_role, until);
        assert_eq!(forbidden(own), too_far, "{until:?}");
        let own = give(&s, &temp, &s.admin_role, until);
        assert_eq!(forbidden(own), "change when a role ends", "{until:?}");
    }
    let friend = give(&s, &s.mallory, &s.helpdesk_role, Some(end)).unwrap();
    assert!(friend.has_role(s.helpdesk_role.id, end - 1));
    assert!(!friend.has_role(s.helpdesk_role.id, end));
    let records = s.h.audit.records();
    let told = records
        .iter()
        .find(|r| r.action == "access.administrator_added");
    assert_eq!(told.unwrap().details["hours"], "8");

    // Nor through the account of one who stays.
    let own_mail = |u: &mut User| u.email = Some("mallory@evil.example".into());
    let taken_over = s.change(&s.helpdesk, area(&s, "users"), own_mail);
    assert_eq!(forbidden(taken_over), "become an administrator for longer");
    s.change(&friend, area(&s, "users"), own_mail).unwrap();
    let closed = s.change(&s.helpdesk, area(&s, "users"), |u| {
        u.status = UserStatus::Disabled;
    });
    closed.unwrap();

    // What they have asked for ends with it.
    s.h.p.config.admin_requires_approval = true;
    s.h.apply_settings();
    let Proof::Token(caller) = area(&s, "users") else {
        panic!()
    };
    let mail = Opening::Email {
        email: "mallory@evil.example".into(),
    };
    let request = s
        .asks()
        .ask_for_change(Box::new(s.mallory.clone()), mail, Proof::Token(caller))
        .unwrap();
    let approve = |s: &Site| {
        let proof = Proof::Approval {
            request: request.sealed.clone(),
            asked_by: Box::new(temp.clone()),
            approved_by: Box::new(s.caller(&s.admin, "iams:admin:users", &all)),
            signatures: Vec::new(),
        };
        s.change(&s.mallory, proof, own_mail)
    };
    let now = s.clock.now();
    assert!(request.is_up_to_date(&s.mallory, &temp, end - 1));
    assert!(!request.is_up_to_date(&s.mallory, &temp, end));
    approve(&s).unwrap();
    s.clock.advance(end - now);
    assert_eq!(approve(&s).unwrap_err(), Refusal::Outdated);
    s.h.p.config.admin_requires_approval = false;
    s.h.apply_settings();

    // The server can't put off the end, nor say that nobody has noticed it.
    let mut longer = temp.clone();
    longer.give_role(s.admin_role.id, None);
    let token = s.token(&temp, "iams:admin:users");
    let caller = |user: &User| Caller {
        token: token.clone(),
        user: user.clone(),
        roles: vec![s.admin_role.clone()],
        ticket: None,
        possession: None,
    };
    let made_up = s.change(&s.mallory, proof(caller(&longer)), own_mail);
    forbidden(made_up);
    // An honest server may have looked a second before the end. That is no alarm for a
    // minute, and it is of no use either.
    let late = |s: &Site| {
        let late = s.caller(&temp, "iams:admin:users", &all);
        s.change(&s.mallory, proof(late), own_mail)
    };
    let alarms = s.alarms();
    assert_eq!(late(&s).unwrap_err(), Refusal::Expired);
    s.clock.advance(59);
    assert_eq!(late(&s).unwrap_err(), Refusal::Expired);
    assert_eq!(s.alarms(), alarms);
    s.clock.advance(1);
    assert_eq!(forbidden(late(&s)), "do what an administrator may not do");

    // With a limit, nobody becomes an administrator for longer than that.
    s.h.p.config.admin_role_max = 4 * 3600;
    s.h.apply_settings();
    let now = s.clock.now();
    let by_root = |s: &Site, role: &Role, until: Option<u64>| {
        let caller = s.caller(&s.admin, "iams:admin:roles", &[&s.admin_role, role]);
        let id = role.id;
        s.change(&s.user, proof(caller), |u| u.give_role(id, until))
    };
    let most = now + 4 * 3600;
    for until in [None, Some(most + 61)] {
        let refused = by_root(&s, &s.helpdesk_role, until);
        assert_eq!(forbidden(refused), "make an administrator for that long");
    }
    // The clock may have been set back since an honest server has looked at it.
    for late in [1, 60] {
        let refused = by_root(&s, &s.helpdesk_role, Some(most + late));
        assert_eq!(refused.unwrap_err(), Refusal::Outdated);
    }
    by_root(&s, &s.helpdesk_role, Some(most)).unwrap();
}

fn hr(tenant: TenantId, token: &str) -> Source {
    Source {
        name: "hr".into(),
        tenant,
        token_hash: hash::fingerprint(token),
        expires: START + 90 * 24 * 3600,
        networks: Vec::new(),
        email_domains: vec!["acme.example".into()],
        most_disabled: 3,
        changes_addresses: false,
    }
}

/// If something else happens to an account at the same moment, it takes a second try
/// to switch it off. That is still one person who has left.
#[tokio::test]
async fn somebody_who_leaves_counts_once() {
    let token = Kind::ProvisioningToken.generate();
    let s = site_with(|tenant| vec![hr(tenant, &token)]).await;
    let store = &s.h.p.store;
    for name in ["dana", "finn", "gina"] {
        let mut user = User::new(s.h.user.tenant_id, name.into(), START);
        user.provisioned = Some(Provisioned::by("hr", None));
        let user = s.h.signed(user);
        store.create_user(user.clone()).await.unwrap();
        // An administrator signs them out. The store hasn't heard of that yet.
        let by = s.caller(&s.admin, "iams:admin:users", &[&s.admin_role]);
        let newer = s.change(&user, proof(by), |u| u.revoke_access_tokens(START));
        assert!(newer.unwrap().is_active());
        let by = s.h.p.provisioner(token.as_str().into(), Visitor::default());
        let by = by.await.unwrap().unwrap();
        let gone = Says {
            active: Some(false),
            ..Says::default()
        };
        let left = s.h.p.change_provided(&by, user.id, &gone).await;
        let left = left.unwrap().user;
        assert!(!left.is_active() && left.card.serial > user.card.serial + 1);
    }
}

/// The token of an administrator is not the word of the system that knows who works
/// there.
#[tokio::test]
async fn an_administrator_cannot_speak_for_another_system() {
    let s = site_with(|tenant| vec![hr(tenant, "its token")]).await;
    let change = |before: &User, change: &dyn Fn(&mut User)| {
        let by = s.caller(&s.admin, "iams:admin:users", &[&s.admin_role]);
        s.change(before, proof(by), change)
    };
    let theirs = |change: fn(&mut Provisioned)| {
        let mut theirs = Provisioned::by("hr", None);
        change(&mut theirs);
        Some(theirs)
    };
    for made_up in [
        Some(Provisioned::by("payroll", None)),
        theirs(|p| p.has_left = true),
        theirs(|p| p.removed = true),
        theirs(|p| p.switched_off = true),
    ] {
        forbidden(change(&s.mallory, &|u| u.provisioned.clone_from(&made_up)));
    }
    let handed_over = change(&s.mallory, &|u| u.provisioned = theirs(|_| {}));
    let handed_over = handed_over.unwrap();
    for made_up in [
        theirs(|p| p.has_left = true),
        theirs(|p| p.removed = true),
        theirs(|p| p.switched_off = true),
    ] {
        forbidden(change(&handed_over, &|u| {
            u.provisioned.clone_from(&made_up)
        }));
    }

    // Whoever has left stays out, until the other system says something else or an
    // administrator takes the account back.
    let mut left = User::new(s.h.user.tenant_id, "dana".into(), START);
    left.status = UserStatus::Disabled;
    left.provisioned = theirs(|p| (p.has_left, p.switched_off) = (true, true));
    let left = s.h.signed(left);
    let on = change(&left, &|u| u.enable(START));
    assert!(matches!(on, Err(Refusal::Expired)), "{on:?}");
    let taken_back = change(&left, &|u| {
        u.provisioned = None;
        u.enable(START);
    });
    assert!(taken_back.unwrap().is_active());
}

/// Whoever takes over the sign-in of an administrator would like to leave nothing behind
/// that says so. If the settings ask for it, they get nobody any powers as long as that
/// isn't on record somewhere else.
#[tokio::test]
async fn without_a_record_outside_nobody_gets_powers() {
    let s = site().await;
    let all = [&s.admin_role, &s.helpdesk_role];
    let by_admin = |area: &str| {
        let scope = format!("iams:admin:{area}");
        proof(s.caller(&s.admin, &scope, &all))
    };
    let secret = |client: &OAuthClient| OAuthClient {
        kind: ClientKind::Confidential {
            secret_hash: s.p.hasher.hash("another").unwrap(),
        },
        ..client.clone()
    };
    let shop = s.signed_client(secret(&OAuthClient {
        client_id: "shop".into(),
        ..s.console.clone()
    }));
    let change = |to: &Sending, user: &User, area: &str, change: &dyn Fn(&mut User)| {
        let mut after = user.clone();
        change(&mut after);
        let before = Some(Box::new(user.clone()));
        ask(&to.authority).change_user(before, Box::new(after), by_admin(area))
    };
    let make_admin = |to: &Sending| {
        change(to, &s.mallory, "roles", &|u| {
            u.give_role(s.helpdesk_role.id, None);
        })
    };
    let new_secret = |to: &Sending| {
        let after = secret(&shop);
        ask(&to.authority).change_client(Some(shop.clone()), after, by_admin("clients"))
    };
    let new_client = |to: &Sending| {
        let new = OAuthClient {
            client_id: "new".into(),
            allowed_scopes: ["openid".to_string()].into(),
            ..s.console.clone()
        };
        ask(&to.authority).change_client(None, new, by_admin("clients"))
    };
    // As good as making one: another administrator's account.
    let open_admin = |to: &Sending| {
        change(to, &s.helpdesk, "users", &|u| {
            u.email = Some("mallory@evil.example".into());
        })
    };
    let refused = |to: &Sending| {
        assert_eq!(open_admin(to).unwrap_err(), Refusal::NotOnRecord);
        assert_eq!(make_admin(to).unwrap_err(), Refusal::NotOnRecord);
        assert_eq!(new_secret(to).unwrap_err(), Refusal::NotOnRecord);
        assert_eq!(new_client(to).unwrap_err(), Refusal::NotOnRecord);
    };
    let mut to = s.with_collector(true);
    to.fail("nobody there");
    // It was there a moment ago.
    make_admin(&to).unwrap();
    s.clock.advance(31);
    to.fail("nobody there");
    refused(&to);
    let before = to.audit.records().len();
    // Taking something away never waits, nor does anything else that people do.
    let off = |u: &mut User| u.status = UserStatus::Disabled;
    change(&to, &s.helpdesk, "users", &off).unwrap();
    let back = |u: &mut User| u.email = Some("m@acme.example".into());
    change(&to, &s.mallory, "users", &back).unwrap();
    let elsewhere = OAuthClient {
        backchannel_logout_uri: Some("https://console.acme.example/out".into()),
        ..shop.clone()
    };
    let changed = ask(&to.authority);
    let changed = changed.change_client(Some(shop.clone()), elsewhere, by_admin("clients"));
    changed.unwrap();
    let records = to.audit.records();
    let changes = records[before..].iter().map(|r| &*r.details["changes"]);
    let changes: Vec<_> = changes.collect();
    assert_eq!(
        changes,
        ["disabled", "e-mail address", "backchannel_logout_uri"]
    );
    assert_eq!(to.count("system.keeper_alarm"), 0);

    // As soon as it is there, everything goes on.
    let now = s.clock.now();
    while to.carry(now) {}
    make_admin(&to).unwrap();
    open_admin(&to).unwrap();
    new_secret(&to).unwrap();
    new_client(&to).unwrap();
    // A flood of records that don't get there is as good as nobody there.
    s.clock.advance(31);
    refused(&to);

    // Without that setting, it only gets on record that nothing gets there.
    let to = s.with_collector(false);
    s.clock.advance(1_000);
    to.fail("nobody there");
    make_admin(&to).unwrap();
    new_secret(&to).unwrap();
    new_client(&to).unwrap();
    assert_eq!(to.count("system.audit_log_not_outside"), 1);
    // None of that is so urgent that whoever asks has to wait. An alarm is.
    assert!(!to.authority.has_urgent_records());
    to.authority.alarm("test");
    assert!(to.authority.has_urgent_records());
}

/// The process that carries the parcels may be somebody else's by now.
#[tokio::test]
async fn whoever_carries_the_audit_log_cannot_say_that_it_is_there() {
    let s = site().await;
    let mut to = s.with_collector(true);
    let now = s.clock.now();
    to.authority.alarm("test");
    while to.carry(now) {}
    let log = || ask(&to.authority).outside_log().unwrap().unwrap();
    assert_eq!(log().waiting, 0);

    // It keeps them, and says nothing. Any question will do for that to be noticed.
    s.clock.advance(61);
    ask(&to.authority).count_instances().unwrap();
    assert_eq!(to.count("system.audit_log_not_outside"), 1);
    assert_eq!(log().waiting, 1);
    // An answer from before, or one of its own.
    let parcel = ask(&to.authority).parcel().unwrap().unwrap();
    let old = to.collector.take(&parcel, now, &mut Vec::new()).unwrap();
    let old = serde_json::to_string(&old).unwrap();
    ask(&to.authority).parcel_answered(Ok(old.clone())).unwrap();
    assert_eq!(to.count("system.audit_log_outside_again"), 1);
    // That record comes after it.
    assert_eq!(log().waiting, 1);
    to.authority.alarm("another test");
    assert_eq!(log().waiting, 2);
    for made_up in [old.as_str(), "{}", "", "\"too_much\""] {
        ask(&to.authority).parcel().unwrap();
        ask(&to.authority)
            .parcel_answered(Ok(made_up.into()))
            .unwrap();
        // One more for saying so, once.
        assert_eq!(log().waiting, 3, "{made_up}");
        assert_eq!(to.count("system.collector_changed"), 1);
    }
    // Nothing that it says gets into the log as it is.
    to.fail(&format!("\u{1b}[31m\n{}", "x".repeat(10_000)));
    s.clock.advance(61);
    ask(&to.authority).count_instances().unwrap();
    let records = to.audit.records();
    let last = records
        .iter()
        .rfind(|r| r.action == "system.audit_log_not_outside");
    let why = &last.unwrap().details["why"];
    assert!(why.starts_with("[31mxxx") && why.len() == 200, "{why}");
}

/// Where it takes three of five people with keys of their own to make an administrator. None
/// of these keys is on any machine that an intruder could get into.
struct Guarded {
    s: Site,
    five: Vec<OperatorSecret>,
    appointers: Appointers,
}

impl std::ops::Deref for Guarded {
    type Target = Site;
    fn deref(&self) -> &Site {
        &self.s
    }
}

fn signed_by(who: &[OperatorSecret], text: &str) -> Vec<String> {
    let each = who.iter().map(|one| one.sign_by_name(text.as_bytes()));
    each.collect()
}

/// With the approval of these for the two administrators that there are.
async fn guarded() -> Guarded {
    let s = site().await;
    let five: Vec<_> = (0..5).map(|_| OperatorSecret::generate()).collect();
    let keys = five.iter().map(OperatorSecret::public).collect();
    let appointers = Appointers::new(keys, 3, ISSUER);
    let mut g = Guarded {
        s,
        five,
        appointers,
    };
    let next = g.starting_again();
    let approve = |user: &User, role: &Role| {
        let kept = g.approved(&g.five[..3], user, role);
        let mut parts = kept.split(' ').map(String::from);
        let (text, signatures) = (parts.next().unwrap(), parts.collect::<Vec<_>>());
        next.appoint(user, role, (&text, &signatures), &g.appointers)
            .unwrap()
    };
    let admin = approve(&g.admin, &g.admin_role);
    let helpdesk = approve(&g.helpdesk, &g.helpdesk_role);
    ask(&next).open_for_business().unwrap();
    g.goes_on_with(next);
    for user in [&admin, &helpdesk] {
        g.p.store.update_user(user.clone()).await.unwrap();
    }
    (g.s.admin, g.s.helpdesk) = (admin, helpdesk);
    g
}

impl Guarded {
    /// The next start, before anybody can reach the server.
    fn starting_again(&self) -> LocalAuthority {
        let next = self
            .starting()
            .with_appointers(Some(self.appointers.clone()));
        let tenant = self.user.tenant_id;
        ask(&next)
            .name_organisation(tenant, "acme".into(), false)
            .unwrap();
        next
    }

    fn goes_on_with(&mut self, next: LocalAuthority) {
        self.s.h.authority = Arc::new(next);
        self.s.h.p.authority = self.s.h.authority.clone();
    }

    /// What an account keeps if these have approved that `user` has `role`.
    fn approved(&self, by: &[OperatorSecret], user: &User, role: &Role) -> String {
        let matter = Matter::Administrators(vec![Appointment::of(user, role, "acme")]);
        let text = Appointing::new(ISSUER, self.clock.now(), None, matter).text();
        to_keep(&text, &signed_by(by, &text))
    }

    fn by_admin(&self, area: &str) -> Caller {
        let roles = [&self.admin_role, &self.helpdesk_role];
        self.caller(&self.admin, &format!("iams:admin:{area}"), &roles)
    }

    /// Somebody asks for this in the console, and gets a text for the operators.
    fn ask_for(&self, user: &User, area: &str, change: &Opening) -> (ChangeRequest, String) {
        let by = proof(self.by_admin(area));
        let asked = self
            .asks()
            .ask_for_change(Box::new(user.clone()), change.clone(), by);
        let request = asked.unwrap();
        let text = request.for_operators.clone().expect("it takes them");
        (request, text)
    }

    /// Whoever has asked hands in what they have got.
    fn hand_in(
        &self,
        (request, change): (&ChangeRequest, &Opening),
        area: &str,
        user: &User,
        signatures: Vec<String>,
    ) -> Result<Box<User>, Refusal> {
        let proof = Proof::Approval {
            request: request.sealed.clone(),
            asked_by: Box::new(self.admin.clone()),
            approved_by: Box::new(self.by_admin(area)),
            signatures,
        };
        let now = self.clock.now();
        self.change(user, proof, |u| change.apply(u, now))
    }

    /// `user` uses the console: switches off the account of Alice.
    fn uses_the_console(&self, user: &User, roles: &[&Role]) -> Result<Box<User>, Refusal> {
        let caller = self.caller(user, "iams:admin:users", roles);
        self.change(&self.user, proof(caller), |u| {
            u.status = UserStatus::Disabled;
        })
    }
}

/// Three of the five have to have signed exactly this, and one of them twice is one.
#[tokio::test]
async fn an_administrator_takes_the_operators() {
    let g = guarded().await;
    let role = Opening::Role {
        role: g.helpdesk_role.id,
        until: None,
    };
    // Two administrators can't do it any more, let alone one.
    let make = |u: &mut User| u.give_role(g.helpdesk_role.id, None);
    let alone = g.change(&g.mallory, proof(g.by_admin("roles")), make);
    assert_eq!(forbidden(alone), "do without the operators");

    let (request, text) = g.ask_for(&g.mallory, "roles", &role);
    let asked = Appointing::read(&text).unwrap();
    assert_eq!((&*asked.issuer, asked.at), (ISSUER, g.clock.now()));
    assert_eq!(asked.asked_by.as_deref(), Some("root"));
    let [one] = asked.appointments() else {
        panic!("{asked:?}");
    };
    let expected = Appointment {
        organisation: "acme".into(),
        tenant: g.mallory.tenant_id,
        user: g.mallory.id,
        username: "mallory".into(),
        email: Some("mallory@acme.example".into()),
        role: g.helpdesk_role.id,
        role_name: "helpdesk".into(),
        permissions: permissions(&["iams:users:*", "iams:roles:*"]),
        until: None,
    };
    assert_eq!(*one, expected);

    let hand_in =
        |signatures: Vec<String>| g.hand_in((&request, &role), "roles", &g.mallory, signatures);
    let (five, stranger) = (&g.five, OperatorSecret::generate());
    let good = signed_by(five, &text);
    let (_, other) = g.ask_for(&g.mallory, "roles", &role);
    let twice = vec![good[0].clone(), good[1].clone(), good[1].clone()];
    let mut foreign = good[..2].to_vec();
    foreign.extend(signed_by(&[stranger], &text));
    let mut of_another = good[..2].to_vec();
    of_another.extend(signed_by(&five[2..3], &other));
    let mut borrowed = good[..2].to_vec();
    let (name, _) = good[2].split_once(':').unwrap();
    borrowed.push(format!("{name}:{}", good[1].split_once(':').unwrap().1));
    for (what, signatures) in [
        ("0 of 3 operators have approved", Vec::new()),
        ("2 of 3 operators have approved", good[..2].to_vec()),
        ("2 of 3 operators have approved", twice),
        ("is no operator here", foreign),
        ("is wrong", of_another),
        ("is wrong", borrowed),
    ] {
        let why = forbidden(hand_in(signatures));
        assert!(why.contains(what), "{why}");
    }
    assert_eq!(g.count("system.administrator_approved"), 2);

    let made = *hand_in(good[1..4].to_vec()).unwrap();
    assert!(made.roles.contains(&g.helpdesk_role.id));
    assert!(
        g.authority
            .not_approved(&made, std::slice::from_ref(&g.helpdesk_role))
            .is_empty()
    );
    let records = g.audit.records();
    let approved = records.iter().rev();
    let mut approved = approved.filter(|r| r.action == "system.administrator_approved");
    let approved = &approved.next().unwrap().details;
    assert_eq!(approved["username"], "mallory");
    assert_eq!(approved["request_text"], text);
    assert_eq!(approved["signatures"], good[1..4].join(" "));
    assert_eq!(approved["operators"].split(' ').count(), 3);
    g.p.store.update_user(made.clone()).await.unwrap();

    // It isn't good for anybody else.
    g.hand_in((&request, &role), "roles", &g.user, good.clone())
        .unwrap_err();
    // They are one now, and can do what one does.
    let caller = g.caller(&made, "iams:admin:users", &[&g.helpdesk_role]);
    g.change(&g.user, proof(caller), |u| u.status = UserStatus::Disabled)
        .unwrap();
}

/// With a copy of the master key, anybody can sign whatever they like, just not for people
/// whose keys were never there.
#[tokio::test]
async fn whoever_can_sign_accounts_makes_no_administrators() {
    let g = guarded().await;
    let (admin, helpdesk) = (&g.admin_role, &g.helpdesk_role);
    let with = |role: &Role, until: Option<u64>, kept: Option<String>| {
        let mut user = g.mallory.clone();
        user.give_role(role.id, until);
        user.appointments.extend(kept.map(|kept| (role.id, kept)));
        g.signed(user)
    };
    let as_mallory = |role: &Role, until| {
        let mut user = g.mallory.clone();
        user.give_role(role.id, until);
        user
    };
    let good =
        |by: &[OperatorSecret], role: &Role, until| g.approved(by, &as_mallory(role, until), role);
    let strangers: Vec<_> = (0..3).map(|_| OperatorSecret::generate()).collect();
    let later = g.clock.now() + 3600;
    let of_root = g.admin.appointments[&admin.id].clone();
    let text = good(&[], helpdesk, None);
    // They try things out on a copy, which has the same accounts and the same operators.
    let there = Appointment::of(&as_mallory(admin, None), admin, "acme");
    let there = Matter::Administrators(vec![there]);
    let there = Appointing::new("https://test.example", g.clock.now(), None, there).text();
    let there = to_keep(&there, &signed_by(&g.five, &there));
    for (what, user, role) in [
        ("nothing", with(admin, None, None), admin),
        ("rubbish", with(admin, None, Some("x y z".into())), admin),
        ("somebody else's", with(admin, None, Some(of_root)), admin),
        (
            "two",
            with(admin, None, Some(good(&g.five[..2], admin, None))),
            admin,
        ),
        (
            "strangers",
            with(admin, None, Some(good(&strangers, admin, None))),
            admin,
        ),
        (
            "another role",
            with(admin, None, Some(good(&g.five, helpdesk, None))),
            admin,
        ),
        (
            "a longer time",
            with(helpdesk, None, Some(good(&g.five, helpdesk, Some(later)))),
            helpdesk,
        ),
        (
            "a later end",
            with(
                helpdesk,
                Some(later + 1),
                Some(good(&g.five, helpdesk, Some(later))),
            ),
            helpdesk,
        ),
        ("nobody", with(helpdesk, None, Some(text)), helpdesk),
        (
            "another installation",
            with(admin, None, Some(there)),
            admin,
        ),
    ] {
        let alarms = g.alarms();
        assert!(g.uses_the_console(&user, &[role]).is_err(), "{what}");
        assert_eq!(g.alarms(), alarms + 1, "{what}");
        // The next one would only be counted.
        g.clock.advance(60);
        let roles = [admin.clone(), helpdesk.clone()];
        assert_eq!(g.authority.not_approved(&user, &roles), [role.id], "{what}");
    }

    // The role itself is only as good as it was then.
    let kept = good(&g.five, helpdesk, None);
    let user = with(helpdesk, None, Some(kept.clone()));
    let more = Role {
        permissions: permissions(&["iams:*"]),
        ..helpdesk.clone()
    };
    let more = ask(&g.setup).sign_role(more, Proof::Setup).unwrap();
    forbidden(g.uses_the_console(&user, &[&more]));
    let less = Role {
        permissions: permissions(&["iams:users:*"]),
        ..helpdesk.clone()
    };
    let less = ask(&g.setup).sign_role(less, Proof::Setup).unwrap();
    let alarms = g.alarms();
    g.uses_the_console(&user, &[&less]).unwrap();
    // A shorter time is less, too.
    let user = with(helpdesk, Some(later), Some(kept));
    g.uses_the_console(&user, &[helpdesk]).unwrap();
    assert_eq!(g.alarms(), alarms);
}

/// What was approved once isn't for ever: the operators may have had no idea of what has
/// happened since then.
#[tokio::test]
async fn a_role_that_was_taken_away_takes_the_operators_again() {
    let mut g = guarded().await;
    let id = g.helpdesk_role.id;
    let before = g.helpdesk.clone();
    g.clock.advance(100);
    let taken = g.change(&before, proof(g.by_admin("roles")), |u| {
        u.take_role(id);
    });
    let taken = *taken.unwrap();
    assert!(taken.appointments.is_empty());
    // With the key, and with what the account had.
    let forge = |g: &Guarded| {
        let mut again = taken.clone();
        again.give_role(id, None);
        again.appointments = before.appointments.clone();
        g.signed(again)
    };
    let user = forge(&g);
    let roles = [g.helpdesk_role.clone()];
    assert_eq!(g.authority.not_approved(&user, &roles), [id]);
    // Nor after a restart: the log says when it was taken.
    let next = g.starting_again();
    ask(&next).open_for_business().unwrap();
    g.goes_on_with(next);
    assert_eq!(g.authority.not_approved(&user, &roles), [id]);
    forbidden(g.uses_the_console(&user, &[&g.helpdesk_role]));

    // They can approve it once more.
    let role = Opening::Role {
        role: id,
        until: None,
    };
    let (request, text) = g.ask_for(&taken, "roles", &role);
    let signatures = signed_by(&g.five[2..], &text);
    let hand_in = |user: &User| {
        let done = g.hand_in((&request, &role), "roles", user, signatures.clone());
        done.map(|user| *user)
    };
    let user = hand_in(&taken).unwrap();
    assert!(g.authority.not_approved(&user, &roles).is_empty());
    // What the server says of it is worth nothing.
    let same = g.change(&user, proof(g.by_admin("roles")), |u| {
        u.appointments.clear()
    });
    assert_eq!(*same.unwrap(), user);
    // Not a third time with the same request.
    let taken = g.change(&user, proof(g.by_admin("roles")), |u| {
        u.take_role(id);
    });
    assert_eq!(hand_in(&taken.unwrap()), Err(Refusal::Outdated));
}

/// Whoever gets into the account of an administrator is one.
#[tokio::test]
async fn getting_into_the_account_of_an_administrator_takes_the_operators() {
    let mut g = guarded().await;
    g.s.helpdesk.mfa.passkeys.push(passkey("hers"));
    g.s.helpdesk = g.signed(g.s.helpdesk.clone());
    let to_mallory = Opening::Email {
        email: "mallory@evil.example".into(),
    };
    for (area, change) in [("users", &to_mallory), ("recovery", &Opening::MfaReset)] {
        let now = g.clock.now();
        // Those of others are open as before.
        g.change(&g.user, proof(g.by_admin(area)), |u| change.apply(u, now))
            .unwrap();
        let alone = g.change(&g.helpdesk, proof(g.by_admin(area)), |u| {
            change.apply(u, now)
        });
        assert_eq!(forbidden(alone), "do without the operators");
        let (request, text) = g.ask_for(&g.helpdesk, area, change);
        let asked = Appointing::read(&text).unwrap();
        let expected = Matter::Account {
            organisation: "acme".into(),
            user: g.helpdesk.id,
            username: "helen".into(),
            change: change.clone(),
        };
        assert_eq!(asked.approve, expected);
        let hand_in = |many| {
            let signatures = signed_by(&g.five[..many], &text);
            g.hand_in((&request, change), area, &g.helpdesk, signatures)
        };
        assert!(forbidden(hand_in(2)).contains("2 of 3 operators"));
        let after = hand_in(3).unwrap();
        // They are still an administrator.
        assert_eq!(after.appointments, g.helpdesk.appointments);
    }

    // Switching one off can't wait for anybody. Switching them on again can.
    let off = g.change(&g.helpdesk, proof(g.by_admin("users")), |u| {
        u.status = UserStatus::Disabled;
    });
    let off = off.unwrap();
    let on = g.change(&off, proof(g.by_admin("users")), |u| {
        u.status = UserStatus::Active;
    });
    assert_eq!(forbidden(on), "do without the operators");
}

/// Nobody has chosen a password for it, so nobody knows who will.
#[tokio::test]
async fn an_account_without_an_owner_gets_no_powers() {
    let g = guarded().await;
    let mut new = User::new(g.user.tenant_id, "new".into(), START);
    new.email = Some("new@acme.example".into());
    let new = g.signed(new);
    let role = Opening::Role {
        role: g.helpdesk_role.id,
        until: None,
    };
    let by = proof(g.by_admin("roles"));
    let asked = g.asks().ask_for_change(Box::new(new), role, by);
    assert_eq!(asked.unwrap_err(), Refusal::Outdated);
}

/// What the settings said when somebody asked may not be what they say now.
#[tokio::test]
async fn a_request_goes_by_the_rules_of_its_time() {
    let mut g = guarded().await;
    g.s.h.p.config.admin_requires_approval = true;
    g.apply_settings();
    let role = Opening::Role {
        role: g.helpdesk_role.id,
        until: None,
    };
    // Another administrator is no operator, whatever else the settings say.
    let (request, text) = g.ask_for(&g.mallory, "roles", &role);
    let by_another = Proof::Approval {
        request: request.sealed.clone(),
        asked_by: Box::new(g.admin.clone()),
        approved_by: Box::new(g.caller(&g.helpdesk, "iams:admin:roles", &[&g.helpdesk_role])),
        signatures: Vec::new(),
    };
    let done = g.change(&g.mallory, by_another, |u| role.apply(u, g.clock.now()));
    assert!(forbidden(done).contains("0 of 3 operators"));

    let good = signed_by(&g.five, &text);
    let without = g.starting();
    ask(&without).open_for_business().unwrap();
    let with = std::mem::replace(&mut g.s.h.authority, Arc::new(without));
    g.s.h.p.authority = g.s.h.authority.clone();
    g.apply_settings();
    let hand_in = |g: &Guarded, request| {
        let done = g.hand_in((request, &role), "roles", &g.mallory, good.clone());
        done.map(drop)
    };
    assert_eq!(hand_in(&g, &request), Err(Refusal::Outdated));
    let by = proof(g.by_admin("roles"));
    let request = g
        .asks()
        .ask_for_change(Box::new(g.mallory.clone()), role.clone(), by);
    let request = request.unwrap();
    assert_eq!(request.for_operators, None);
    (g.s.h.authority, g.s.h.p.authority) = (with.clone(), with);
    assert_eq!(hand_in(&g, &request), Err(Refusal::Outdated));
}

/// Only the machine itself can put approvals into accounts without asking anybody, and that
/// only before the server is there.
#[tokio::test]
async fn approvals_get_into_accounts_before_the_server_is_there() {
    let g = guarded().await;
    let mut user = g.mallory.clone();
    user.give_role(g.helpdesk_role.id, None);
    let user = g.signed(user);
    let kept = g.approved(&g.five[..3], &user, &g.helpdesk_role);
    let mut parts = kept.split(' ').map(String::from);
    let (text, signatures) = (parts.next().unwrap(), parts.collect::<Vec<_>>());
    let role = &g.helpdesk_role;
    let appoint = |a: &LocalAuthority, user: &User, signatures: &[String]| {
        a.appoint(user, role, (&text, signatures), &g.appointers)
    };
    forbidden(appoint(&g.authority, &user, &signatures));
    let next = g.starting_again();
    for (user, signatures) in [
        (&user, &signatures[..2]),
        // Hasn't got the role.
        (&g.mallory, &signatures[..]),
        // It is about somebody else.
        (&g.helpdesk, &signatures[..]),
    ] {
        let refused = appoint(&next, user, signatures).unwrap_err();
        assert!(matches!(refused, Refusal::Failed(_)), "{refused:?}");
    }
    let mut changed = user.clone();
    changed.email = Some("mallory@evil.example".into());
    appoint(&next, &changed, &signatures).unwrap_err();
    let done = appoint(&next, &user, &signatures).unwrap();
    assert_eq!(next.who_approved(&done, role, &g.appointers).len(), 3);
    assert!(is_genuine(g.authority.records_key(), &done));
}

/// The names of organisations aren't signed. If two of them change places, the operators
/// would approve somebody in another one than they read.
#[tokio::test]
async fn organisations_do_not_change_places() {
    let g = guarded().await;
    let next = g.starting();
    let next = next.with_appointers(Some(g.appointers.clone()));
    let configured =
        |a: &LocalAuthority, tenant, again| ask(a).name_organisation(tenant, "acme".into(), again);
    configured(&next, g.user.tenant_id, false).unwrap();
    let other = TenantId::generate();
    let refused = configured(&next, other, false).unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("another organisation in the store"),
        "{refused}"
    );
    configured(&next, other, true).unwrap();
    // Nobody can say so later.
    assert!(configured(&g.authority, other, true).is_err());
}
