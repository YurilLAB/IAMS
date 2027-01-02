//! Applications that only know SAML: from their request to the statement. The sign-in in
//! between is the same as for all others, and so are the rules about it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::*;
use iams_audit::{Outcome, Record};
use iams_core::hours::Hours;
use iams_core::model::{Card, ClientKind, OAuthClient, Role, TotpEnrollment, User};
use iams_core::password::PasswordHasher;
use iams_core::saml::{Fact, NameBy, Saml};
use iams_core::{Permission, RoleId, TenantId};
use iams_mfa::totp;
use iams_oidc::alert::Visitor;
use iams_oidc::authority::policies::{Doors, SignIn, Takes};
use iams_oidc::authority::{Authority, Policy, Proof, Refusal, Shown, Which, Wish};
use iams_oidc::authorize::AuthorizeOutcome;
use iams_oidc::login::{LoginOutcome, PasswordForm, SecondFactorForm};
use iams_oidc::saml::{Answer, Answered};
use iams_oidc::token::TokenRequest;
use iams_saml::context;
use iams_saml::request::AuthnRequest;
use iams_saml::statement::No;
use iams_saml::xml::{self, Element};

const ACS: &str = "https://old.acme.example/saml/acs?a=1&b=2";
const OTHER_ACS: &str = "https://old.acme.example/saml/other";
const ENTITY: &str = "https://old.acme.example/metadata";
const OFFICE: &str = "203.0.113.9";
const CAFE: &str = "198.51.100.7";
const HOUR: u64 = 60 * 60;
const MFA: &str = "https://refeds.org/profile/mfa";
/// What a browser has in its cookie.
const LAPTOP: &str = "bGFwdG9wLWxhcHRvcC1sYXB0b3AtbGFwdG9wLWxhcHQ";

fn settings() -> Saml {
    Saml {
        entity_id: ENTITY.into(),
        name: NameBy::Id,
        attributes: Default::default(),
        certificate: 1,
        starts_here: false,
    }
}

fn app(id: &str, tenant: TenantId, saml: Saml) -> OAuthClient {
    OAuthClient {
        client_id: id.into(),
        tenant_id: tenant,
        name: format!("Acme {id}"),
        kind: ClientKind::Saml(saml),
        redirect_uris: vec![ACS.into(), OTHER_ACS.into()],
        allowed_scopes: ["openid".into()].into(),
        backchannel_logout_uri: None,
        networks: Vec::new(),
        post_logout_redirect_uris: Vec::new(),
        own_sign_in: false,
        created_at: 0,
        card: Card::default(),
    }
}

async fn add(h: &H, app: OAuthClient) -> OAuthClient {
    let app = ask(&h.setup)
        .change_client(None, app, Proof::Setup)
        .unwrap();
    h.p.store.create_client(app.clone()).await.unwrap();
    app
}

/// Acme with an application that only knows SAML, and these rules.
async fn site(saml: Saml, takes: Option<Takes>) -> H {
    let policy = |authority: &dyn Authority, user: &User| {
        let policy = |takes| Policy {
            name: "Office only".into(),
            tenant: user.tenant_id,
            to: Doors {
                applications: ["old".into()].into(),
                administration: false,
            },
            who: BTreeSet::new(),
            except: BTreeSet::new(),
            takes,
        };
        if let Some(policy) = takes.map(policy) {
            authority.add_policy(policy, "acme".into(), false).unwrap();
        }
    };
    let hasher = PasswordHasher::insecure_fast_for_tests();
    let mut h = harness_before(hasher, default_store().await, policy).await;
    (h.p.config.session_max, h.p.config.session_idle) = (8 * HOUR, 8 * HOUR);
    h.apply_settings();
    add(&h, app("old", h.user.tenant_id, saml)).await;
    h
}

fn request() -> AuthnRequest {
    AuthnRequest {
        id: "_asked".into(),
        issuer: ENTITY.into(),
        answer_to: None,
        destination: None,
        force: false,
        passive: false,
        name_format: None,
        contexts: Vec::new(),
    }
}

fn at(ip: &str) -> Visitor {
    Visitor {
        ip: Some(ip.into()),
        device: Some(LAPTOP.into()),
        ..Visitor::default()
    }
}

async fn begin(h: &H, request: AuthnRequest, visitor: &Visitor) -> AuthorizeOutcome {
    let relay = Some("deep link?".into());
    let begun = h.p.begin_saml("old", Some(request), relay, LAPTOP, visitor);
    begun.await.unwrap()
}

fn rejected(outcome: AuthorizeOutcome) -> &'static str {
    match outcome {
        AuthorizeOutcome::Reject(why) => why,
        other => panic!("{other:?}"),
    }
}

/// Alice signs in on the page that she gets. The address where she goes with the code.
async fn sign_in(h: &H, begun: AuthorizeOutcome) -> Result<String, String> {
    let AuthorizeOutcome::Login {
        page,
        flow_secret,
        client_name,
        ..
    } = begun
    else {
        panic!("{begun:?}");
    };
    assert_eq!(client_name, "Acme old");
    let form = PasswordForm {
        pending: page,
        username: "alice".into(),
        password: PASSWORD.into(),
        sealed: String::new(),
    };
    let done = h.p.submit_password(form, Some(&flow_secret), at(OFFICE));
    match done.await.unwrap() {
        LoginOutcome::Redirect(url, _) => Ok(url),
        LoginOutcome::NotAllowed(why) => Err(why),
        LoginOutcome::SecondFactorForm { pending_id, .. } => {
            let code = totp::code_at(&SEED, h.p.now(), &h.p.config.totp);
            let form = SecondFactorForm {
                pending: pending_id,
                code: code.into(),
            };
            let done =
                h.p.submit_second_factor(form, Some(&flow_secret), at(OFFICE));
            match done.await.unwrap() {
                LoginOutcome::Redirect(url, _) => Ok(url),
                other => panic!("{other:?}"),
            }
        }
        other => panic!("{other:?}"),
    }
}

const SEED: [u8; 20] = [7; 20];

async fn answer(h: &H, url: &str, browser: &str, ip: &str) -> Result<Answer, String> {
    let to = format!("{ISSUER}/saml/old/answer?");
    assert!(url.starts_with(&to), "{url}");
    let (code, state) = (query_param(url, "code"), query_param(url, "state"));
    let (code, state) = (code.unwrap(), state.unwrap());
    let visitor = at(ip);
    let done = h.p.answer_saml("old", &code, &state, browser, &visitor);
    match done.await.unwrap() {
        Answered::With(answer) => Ok(answer),
        Answered::Not(why) => Err(why),
    }
}

/// All of it, by somebody who does everything right.
async fn state(h: &H, request: AuthnRequest) -> Element {
    let page = begin(h, request, &at(OFFICE)).await;
    let url = sign_in(h, page).await.unwrap();
    let answer = answer(h, &url, LAPTOP, OFFICE).await.unwrap();
    assert_eq!(answer.relay_state.as_deref(), Some("deep link?"));
    assert_eq!(answer.to, ACS);
    xml::read(&answer.document).unwrap()
}

/// The element that one gets to by these names.
fn find<'a>(root: &'a Element, path: &str) -> Option<&'a Element> {
    path.split('/').try_fold(root, |e, name| {
        let mut found = e.children.iter().filter(|c| c.name == name);
        let first = found.next();
        assert!(found.next().is_none(), "{name} twice");
        first
    })
}

fn text<'a>(root: &'a Element, path: &str) -> &'a str {
    &find(root, path).unwrap_or_else(|| panic!("no {path}")).text
}

fn about<'a>(root: &'a Element, path: &str, name: &str) -> Option<&'a str> {
    let element = if path.is_empty() {
        Some(root)
    } else {
        find(root, path)
    };
    element
        .unwrap_or_else(|| panic!("no {path}"))
        .attribute(name)
}

fn attributes(root: &Element) -> Vec<(String, Vec<String>)> {
    let all = find(root, "Assertion/AttributeStatement");
    let all = all.into_iter().flat_map(|a| &a.children);
    let one = |a: &Element| {
        let values = a.children.iter().map(|v| v.text.clone()).collect();
        (a.attribute("Name").unwrap().to_owned(), values)
    };
    all.map(one).collect()
}

/// The reason in a refusal. Nobody is named in it.
fn refusal(document: &str) -> String {
    let read = xml::read(document).unwrap();
    assert!(find(&read, "Assertion").is_none());
    assert_eq!(about(&read, "", "InResponseTo"), Some("_asked"));
    let code = about(&read, "Status/StatusCode/StatusCode", "Value").unwrap();
    code.rsplit(':').next().unwrap().to_owned()
}

fn recorded(h: &H, action: &str) -> Vec<Record> {
    let records = h.audit.records().into_iter();
    records.filter(|r| r.action == action).collect()
}

/// It never looks as if the server were in somebody else's hands.
fn no_alarm(h: &H) {
    let alarms = recorded(h, "system.keeper_alarm");
    assert!(alarms.is_empty(), "{alarms:?}");
}

#[tokio::test]
async fn a_sign_in_ends_with_a_statement_for_one_application() {
    let h = site(settings(), None).await;
    let said = state(&h, request()).await;
    let name = format!("{ISSUER}/saml/old");
    assert_eq!(text(&said, "Issuer"), name);
    assert_eq!(text(&said, "Assertion/Issuer"), name);
    assert_eq!(about(&said, "", "Destination"), Some(ACS));
    assert_eq!(about(&said, "", "InResponseTo"), Some("_asked"));
    let status = "urn:oasis:names:tc:SAML:2.0:status:Success";
    assert_eq!(about(&said, "Status/StatusCode", "Value"), Some(status));
    let audience = "Assertion/Conditions/AudienceRestriction/Audience";
    assert_eq!(text(&said, audience), ENTITY);
    let brought = "Assertion/Subject/SubjectConfirmation/SubjectConfirmationData";
    assert_eq!(about(&said, brought, "Recipient"), Some(ACS));
    assert_eq!(about(&said, brought, "InResponseTo"), Some("_asked"));
    // It is about Alice, by the name that stays hers.
    assert_eq!(
        text(&said, "Assertion/Subject/NameID"),
        h.user.id.to_string()
    );
    let kind = "Assertion/AuthnStatement/AuthnContext/AuthnContextClassRef";
    assert_eq!(text(&said, kind), context::PASSWORD);
    assert_eq!(attributes(&said), []);
    // After as long as a session lasts, she signs in again.
    let ends = about(&said, "Assertion/AuthnStatement", "SessionNotOnOrAfter");
    let ends: jiff::Timestamp = ends.unwrap().parse().unwrap();
    assert_eq!(ends.as_second() as u64, START + 8 * HOUR);

    // The application can know the certificate from the metadata.
    let metadata = h.p.saml_metadata("old").await.unwrap().unwrap();
    let metadata = xml::read(&metadata).unwrap();
    assert_eq!(metadata.attribute("entityID"), Some(&*name));
    let at = "IDPSSODescriptor/KeyDescriptor/KeyInfo/X509Data/X509Certificate";
    let certificate = text(&metadata, at);
    for signature in ["Signature", "Assertion/Signature"] {
        let shown = text(
            &said,
            &format!("{signature}/KeyInfo/X509Data/X509Certificate"),
        );
        assert_eq!(shown, certificate);
    }
    assert_eq!(h.p.saml_metadata("web").await.unwrap(), None);
    assert_eq!(h.p.saml_metadata("nobody").await.unwrap(), None);

    let on_record = recorded(&h, "saml.statement");
    assert_eq!(on_record.len(), 1);
    let r = &on_record[0];
    assert_eq!((r.actor.as_str(), r.outcome), ("old", Outcome::Success));
    assert_eq!(r.target.as_deref(), Some(&*h.user.id.to_string()));
    assert_eq!(r.source_ip.as_deref(), Some(OFFICE));
    no_alarm(&h);
}

#[tokio::test]
async fn the_application_hears_what_was_registered_and_no_more() {
    let by_role = Fact::ByRole(
        [("cloud", "arn:1"), ("auditor", "arn:2"), ("boss", "arn:3")]
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .into(),
    );
    let attributes_of = |facts: &[(&str, Fact)]| {
        let facts = facts.iter().map(|(n, f)| (n.to_string(), f.clone()));
        facts.collect()
    };
    let saml = Saml {
        name: NameBy::Email,
        attributes: attributes_of(&[
            ("1", Fact::Id),
            ("2", Fact::Username),
            ("3", Fact::Email),
            ("4", Fact::Name),
            ("5", Fact::Roles),
            ("6", Fact::Text("a & <b>".into())),
            ("urn:7", by_role),
        ]),
        ..settings()
    };
    let h = site(saml, None).await;
    let role = |name: &str, tenant_id| Role {
        id: RoleId::generate(),
        tenant_id,
        name: name.into(),
        description: None,
        permissions: [Permission::parse("wiki:page:read").unwrap()].into(),
        created_at: 0,
        card: Card::default(),
    };
    let mut roles = ["cloud", "auditor", "boss"].map(|name| role(name, h.user.tenant_id));
    for role in &mut roles {
        *role = ask(&h.setup).sign_role(role.clone(), Proof::Setup).unwrap();
        h.p.store.create_role(role.clone()).await.unwrap();
    }
    let mut alice = h.p.store.user(h.user.id).await.unwrap().unwrap();
    alice.display_name = Some("Alice \"A\" Example".into());
    alice.give_role(roles[0].id, None);
    // She has this one until noon.
    alice.give_role(roles[1].id, Some(START + HOUR));
    h.put_user(alice).await;

    let said = state(&h, request()).await;
    let name = "Assertion/Subject/NameID";
    assert_eq!(text(&said, name), "alice@acme.example");
    let format = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
    assert_eq!(about(&said, name, "Format"), Some(format));
    let id = h.user.id.to_string();
    let expected = |roles: &[&str], texts: &[&str]| {
        let all = [
            ("1", &[&*id][..]),
            ("2", &["alice"]),
            ("3", &["alice@acme.example"]),
            ("4", &["Alice \"A\" Example"]),
            ("5", roles),
            ("6", &["a & <b>"]),
            ("urn:7", texts),
        ];
        let all = all.map(|(name, values)| {
            let values: Vec<_> = values.iter().map(ToString::to_string).collect();
            (name.to_string(), values)
        });
        all.to_vec()
    };
    assert_eq!(
        attributes(&said),
        expected(&["auditor", "cloud"], &["arn:2", "arn:1"])
    );
    h.clock.advance(HOUR);
    let said = state(&h, request()).await;
    assert_eq!(attributes(&said), expected(&["cloud"], &["arn:1"]));

    // Without an address, there is no name for the application.
    let mut alice = h.p.store.user(h.user.id).await.unwrap().unwrap();
    alice.email = None;
    h.put_user(alice).await;
    let page = begin(&h, request(), &at(OFFICE)).await;
    let url = sign_in(&h, page).await.unwrap();
    let why = answer(&h, &url, LAPTOP, OFFICE).await.unwrap_err();
    assert!(why.contains("your account has none"), "{why}");
    let last = recorded(&h, "saml.statement").pop().unwrap();
    assert_eq!(last.outcome, Outcome::Denied);
    no_alarm(&h);
}

#[tokio::test]
async fn an_address_is_for_requests_of_one_application() {
    let h = site(settings(), None).await;
    let visitor = at(OFFICE);
    let open = async |change: fn(&mut AuthnRequest)| {
        let mut request = request();
        change(&mut request);
        begin(&h, request, &visitor).await
    };
    let other = |r: &mut AuthnRequest| r.issuer = "https://evil.example".into();
    assert!(rejected(open(other).await).contains("Issuer"));
    let elsewhere = |r: &mut AuthnRequest| r.destination = Some("https://evil.example".into());
    assert!(rejected(open(elsewhere).await).contains("Destination"));
    for to in [
        "https://evil.example/acs",
        "https://old.acme.example/saml/acs",
        "",
    ] {
        let request = AuthnRequest {
            answer_to: Some(to.into()),
            ..request()
        };
        let why = rejected(begin(&h, request, &visitor).await);
        assert!(why.contains("not registered"), "{to}: {why}");
    }
    let fine = |r: &mut AuthnRequest| {
        r.destination = Some(format!("{ISSUER}/saml/old/sso"));
        r.answer_to = Some(OTHER_ACS.into());
    };
    let url = sign_in(&h, open(fine).await).await.unwrap();
    assert_eq!(
        answer(&h, &url, LAPTOP, OFFICE).await.unwrap().to,
        OTHER_ACS
    );

    let relay = |n: usize| {
        let relay = Some("a".repeat(n));
        h.p.begin_saml("old", Some(request()), relay, LAPTOP, &visitor)
    };
    assert!(matches!(
        relay(2048).await.unwrap(),
        AuthorizeOutcome::Login { .. }
    ));
    assert!(rejected(relay(2049).await.unwrap()).contains("RelayState"));
    for id in ["web", "nobody"] {
        let begun = h.p.begin_saml(id, Some(request()), None, LAPTOP, &visitor);
        assert_eq!(rejected(begun.await.unwrap()), "Unknown application.");
    }
    no_alarm(&h);
}

/// It would be easy to have somebody sign in as somebody else, without their noticing.
#[tokio::test]
async fn nobody_turns_up_there_without_having_been_sent() {
    for starts_here in [false, true] {
        let saml = Saml {
            starts_here,
            ..settings()
        };
        let h = site(saml, None).await;
        let visitor = at(OFFICE);
        let begun = h.p.begin_saml("old", None, None, LAPTOP, &visitor).await;
        let begun = begun.unwrap();
        if !starts_here {
            assert!(rejected(begun).contains("Open the application itself"));
            continue;
        }
        let url = sign_in(&h, begun).await.unwrap();
        let answer = answer(&h, &url, LAPTOP, OFFICE).await.unwrap();
        assert_eq!((answer.to.as_str(), answer.relay_state), (ACS, None));
        let said = xml::read(&answer.document).unwrap();
        assert_eq!(about(&said, "", "InResponseTo"), None);
        let brought = "Assertion/Subject/SubjectConfirmation/SubjectConfirmationData";
        assert_eq!(about(&said, brought, "InResponseTo"), None);
    }
}

#[tokio::test]
async fn a_code_is_for_the_browser_that_has_come_with_the_request() {
    let h = site(settings(), None).await;
    let url = async || {
        let page = begin(&h, request(), &at(OFFICE)).await;
        sign_in(&h, page).await.unwrap()
    };
    // Somebody sends Bob to an address of their own sign-in, or has got hold of his.
    for browser in ["", "cGhvbmUtcGhvbmUtcGhvbmUtcGhvbmUtcGhvbmUtcGhv"] {
        let url = url().await;
        assert!(
            answer(&h, &url, browser, OFFICE)
                .await
                .unwrap_err()
                .contains("expired")
        );
        // It was good once, even so.
        assert!(answer(&h, &url, LAPTOP, OFFICE).await.is_err());
    }
    // The name of the sign-in belongs to it.
    let (one, two) = (url().await, url().await);
    let mixed = |code: &str, state: &str| {
        let [code, state] = [(code, "code"), (state, "state")];
        let part = |(url, name): (&str, &str)| query_param(url, name).unwrap();
        (part(code), part(state))
    };
    let (code, state) = mixed(&one, &two);
    let visitor = at(OFFICE);
    let done = h.p.answer_saml("old", &code, &state, LAPTOP, &visitor);
    assert!(matches!(done.await.unwrap(), Answered::Not(_)));
    let (code, state) = mixed(&two, &two);
    let nameless = state.replace('.', "");
    let done = h.p.answer_saml("old", &code, &nameless, LAPTOP, &visitor);
    assert!(matches!(done.await.unwrap(), Answered::Not(_)));

    // The right one gets there, once.
    assert!(answer(&h, &two, LAPTOP, OFFICE).await.is_ok());
    let why = answer(&h, &two, LAPTOP, OFFICE).await.unwrap_err();
    assert!(why.contains("only good once"), "{why}");
    let late = url().await;
    h.clock.advance(h.p.config.code_ttl + 1);
    assert!(
        answer(&h, &late, LAPTOP, OFFICE)
            .await
            .unwrap_err()
            .contains("expired")
    );
    no_alarm(&h);
}

#[tokio::test]
async fn a_code_is_for_one_application() {
    let h = site(settings(), None).await;
    let other = Saml {
        entity_id: "https://other.example".into(),
        ..settings()
    };
    add(&h, app("other", h.user.tenant_id, other)).await;
    let page = begin(&h, request(), &at(OFFICE)).await;
    let url = sign_in(&h, page).await.unwrap();
    let (code, state) = (query_param(&url, "code"), query_param(&url, "state"));
    let (code, state) = (code.unwrap(), state.unwrap());
    let visitor = at(OFFICE);
    let done = h.p.answer_saml("other", &code, &state, LAPTOP, &visitor);
    assert!(matches!(done.await.unwrap(), Answered::Not(_)));
    no_alarm(&h);
}

/// Whoever knows both ways could try to have the best of each.
#[tokio::test]
async fn there_are_no_tokens_for_it() {
    let h = site(settings(), None).await;
    let (_, challenge) = pkce();
    let asked =
        h.p.authorize(params("old", ACS, "openid", &challenge))
            .await;
    assert!(rejected(asked.unwrap()).contains("SAML"));
    let page = begin(&h, request(), &at(OFFICE)).await;
    let url = sign_in(&h, page).await.unwrap();
    let request = TokenRequest {
        client_id: Some("old".into()),
        ..code_request(&query_param(&url, "code").unwrap(), &"v".repeat(43), ACS)
    };
    let done = h.p.token(request, None, None).await;
    assert_eq!(oauth_error(done), "invalid_client");
    no_alarm(&h);
}

#[tokio::test]
async fn whoever_has_signed_in_goes_on() {
    let h = site(settings(), None).await;
    let begun = begin(&h, request(), &at(OFFICE)).await;
    let AuthorizeOutcome::Login {
        page, flow_secret, ..
    } = begun
    else {
        panic!("{begun:?}");
    };
    let form = PasswordForm {
        pending: page,
        username: "alice".into(),
        password: PASSWORD.into(),
        sealed: String::new(),
    };
    let done =
        h.p.submit_password(form, Some(&flow_secret), at(OFFICE))
            .await;
    let LoginOutcome::Redirect(_, Some(session)) = done.unwrap() else {
        panic!("no session");
    };
    let visitor = Visitor {
        session: Some(session.cookie),
        ..at(OFFICE)
    };
    h.clock.advance(HOUR);
    let passive = AuthnRequest {
        passive: true,
        ..request()
    };
    for request in [request(), passive.clone()] {
        let AuthorizeOutcome::GoOn(url, _) = begin(&h, request, &visitor).await else {
            panic!("a page");
        };
        let answer = answer(&h, &url, LAPTOP, OFFICE).await.unwrap();
        let said = xml::read(&answer.document).unwrap();
        // It is still the sign-in of an hour ago, and it ends when that does.
        let how = "Assertion/AuthnStatement";
        let at = |name: &str| {
            let at: jiff::Timestamp = about(&said, how, name).unwrap().parse().unwrap();
            at.as_second() as u64
        };
        assert_eq!(at("AuthnInstant"), START);
        assert_eq!(at("SessionNotOnOrAfter"), START + 8 * HOUR);
    }
    // They have to sign in now.
    let force = AuthnRequest {
        force: true,
        ..request()
    };
    let page = begin(&h, force.clone(), &visitor).await;
    assert!(matches!(
        page,
        AuthorizeOutcome::Login { known_as: None, .. }
    ));
    // Then there would have to be a page, and that isn't allowed.
    let no = |outcome: AuthorizeOutcome| match outcome {
        AuthorizeOutcome::Statement(answer) => {
            assert_eq!(
                (answer.to.as_str(), &answer.relay_state),
                (ACS, &Some("deep link?".into()))
            );
            refusal(&answer.document)
        }
        other => panic!("{other:?}"),
    };
    let force = AuthnRequest {
        passive: true,
        ..force
    };
    assert_eq!(no(begin(&h, force, &visitor).await), "NoPassive");
    assert_eq!(no(begin(&h, passive, &at(OFFICE)).await), "NoPassive");
    no_alarm(&h);
}

#[tokio::test]
async fn as_strong_a_sign_in_as_the_application_asks_for() {
    let h = site(settings(), None).await;
    let with = |contexts: &[&str]| AuthnRequest {
        contexts: contexts.iter().map(ToString::to_string).collect(),
        ..request()
    };
    // Nobody signs in with a smart card here, so nobody has to try.
    let card = "urn:oasis:names:tc:SAML:2.0:ac:classes:SmartcardPKI";
    let AuthorizeOutcome::Statement(no) = begin(&h, with(&[card]), &at(OFFICE)).await else {
        panic!("a page");
    };
    assert_eq!(refusal(&no.document), "NoAuthnContext");

    let kind = "Assertion/AuthnStatement/AuthnContext/AuthnContextClassRef";
    let plain = "urn:oasis:names:tc:SAML:2.0:ac:classes:Password";
    assert_eq!(
        text(&state(&h, with(&[card, plain, MFA])).await, kind),
        plain
    );
    // Alice only has a password.
    let page = begin(&h, with(&[MFA]), &at(OFFICE)).await;
    let url = sign_in(&h, page).await.unwrap();
    let no = answer(&h, &url, LAPTOP, OFFICE).await.unwrap();
    assert_eq!(
        (no.to.as_str(), refusal(&no.document)),
        (ACS, "NoAuthnContext".into())
    );
    let last = recorded(&h, "saml.statement").pop().unwrap();
    assert_eq!(last.outcome, Outcome::Denied);

    let mut alice = h.p.store.user(h.user.id).await.unwrap().unwrap();
    alice.mfa.totp = Some(TotpEnrollment {
        sealed_secret: h.sealed_seed(alice.id, &SEED),
        last_used_step: None,
        enrolled_at: START,
        counts_from: 0,
    });
    h.put_user(alice).await;
    for contexts in [&[MFA][..], &[plain, MFA], &[]] {
        assert_eq!(text(&state(&h, with(contexts)).await, kind), MFA);
        h.clock.advance(60);
    }
    assert_eq!(text(&state(&h, with(&[plain])).await, kind), plain);
    no_alarm(&h);
}

#[tokio::test]
async fn the_rules_of_the_organisation_are_about_these_too() {
    let office = Takes {
        networks: vec!["203.0.113.0/24".into()],
        ..Takes::default()
    };
    let h = site(settings(), Some(office)).await;
    assert!(find(&state(&h, request()).await, "Assertion").is_some());
    let url = async || {
        let page = begin(&h, request(), &at(OFFICE)).await;
        sign_in(&h, page).await
    };
    // The application isn't where the rules look: the browser that brings the statement is.
    let why = answer(&h, &url().await.unwrap(), LAPTOP, CAFE)
        .await
        .unwrap_err();
    assert!(
        why.contains("Office only") && why.contains("networks"),
        "{why}"
    );
    assert_eq!(recorded(&h, "policy.refused").len(), 1);

    // The tests begin on a Friday, at four in the afternoon in Perth. The application has
    // to ask again at five.
    let hours = Hours::new(&["Mon-Fri 07:00-17:00".into()], "Australia/Perth");
    let until_five = Takes {
        hours: Some(hours.unwrap()),
        ..Takes::default()
    };
    let h = site(settings(), Some(until_five)).await;
    let said = state(&h, request()).await;
    let ends = about(&said, "Assertion/AuthnStatement", "SessionNotOnOrAfter");
    let ends: jiff::Timestamp = ends.unwrap().parse().unwrap();
    assert_eq!(ends.as_second() as u64, START + HOUR);

    let passkey = Takes {
        sign_in: Some(SignIn::Passkey),
        ..Takes::default()
    };
    let h = site(settings(), Some(passkey)).await;
    let page = begin(&h, request(), &at(OFFICE)).await;
    let why = sign_in(&h, page).await.unwrap_err();
    assert!(why.contains("passkey"), "{why}");
    no_alarm(&h);
}

/// An application asks again when a session would be over, or earlier if the password has to
/// be checked by then. Where there are no sessions, it is as long as tokens last elsewhere.
#[tokio::test]
async fn it_has_to_ask_again_some_time() {
    let mut h = site(settings(), None).await;
    let week = h.p.config.refresh_token_ttl;
    assert!(week > 8 * HOUR);
    for (session, recheck, expected) in [
        (8 * HOUR, 2 * HOUR, 2 * HOUR),
        (8 * HOUR, 9 * HOUR, 8 * HOUR),
        (0, 365 * 24 * HOUR, week),
        (0, 3 * HOUR, 3 * HOUR),
    ] {
        (h.p.config.session_max, h.p.config.password_recheck) = (session, recheck);
        // There is a list of leaked passwords.
        let rules = iams_oidc::authority::Rules::new(&h.p.config, true, None);
        h.authority.set_rules(rules);
        let now = h.p.now();
        let said = state(&h, request()).await;
        let ends = about(&said, "Assertion/AuthnStatement", "SessionNotOnOrAfter");
        let ends: jiff::Timestamp = ends.unwrap().parse().unwrap();
        let after = ends.as_second() as u64 - now;
        assert_eq!(after, expected, "{session} {recheck}");
    }
}

/// Whoever uses nothing but this application uses their account all the same, and it isn't
/// switched off because nobody does.
#[tokio::test]
async fn it_is_a_use_of_the_account() {
    let h = site(settings(), None).await;
    for day in 0..3 {
        let now = START + day * 24 * HOUR;
        let _ = state(&h, request()).await;
        let alice = h.p.store.user(h.user.id).await.unwrap().unwrap();
        assert_eq!(alice.last_use.unwrap().at, now, "{day}");
        h.clock.advance(24 * HOUR);
    }
}

/// The application should hear why, if there is to be no page.
#[tokio::test]
async fn without_a_page_the_application_hears_that_they_may_not() {
    let nobody = Takes {
        roles: [RoleId::generate()].into(),
        ..Takes::default()
    };
    let h = site(settings(), Some(nobody)).await;
    // The session is from another application.
    let (_, challenge) = pkce();
    let (pending, cookie) = start(&h, "web", WEB_REDIRECT, "openid", &challenge).await;
    let LoginOutcome::Redirect(_, Some(session)) = password(&h, &pending, &cookie, PASSWORD).await
    else {
        panic!("no session");
    };
    let visitor = Visitor {
        session: Some(session.cookie),
        ..at(OFFICE)
    };
    let request = AuthnRequest {
        passive: true,
        ..request()
    };
    let AuthorizeOutcome::Statement(no) = begin(&h, request, &visitor).await else {
        panic!("a page");
    };
    assert_eq!(refusal(&no.document), "RequestDenied");
    no_alarm(&h);
}

#[tokio::test]
async fn what_happens_in_between_counts() {
    type Change = fn(&mut User, u64);
    let changes: [Change; 2] = [
        |u, _| u.status = iams_core::model::UserStatus::Disabled,
        // "This wasn't me."
        |u, now| u.revoke_access_tokens(now),
    ];
    for change in changes {
        let h = site(settings(), None).await;
        let page = begin(&h, request(), &at(OFFICE)).await;
        let url = sign_in(&h, page).await.unwrap();
        h.clock.advance(1);
        let mut alice = h.p.store.user(h.user.id).await.unwrap().unwrap();
        change(&mut alice, iams_core::Clock::now(&*h.clock));
        h.put_user(alice).await;
        assert!(answer(&h, &url, LAPTOP, OFFICE).await.is_err());
        assert!(recorded(&h, "saml.statement").is_empty());
        no_alarm(&h);
    }
}

// ---- a server that somebody has taken over ---------------------------------

fn forbidden<T: std::fmt::Debug>(done: Result<T, Refusal>) -> String {
    match done {
        Err(Refusal::Forbidden(why)) => why,
        other => panic!("{other:?}"),
    }
}

/// What the key keeper needs for a statement, from a real sign-in.
struct Parts {
    grant: String,
    code: String,
    verifier: String,
}

/// The server that signs Alice in does so with codes and verifiers of its own.
fn parts(h: &H, client: &OAuthClient, nonce: &str) -> Parts {
    let authority = &h.p.authority;
    let (verifier, challenge) = pkce();
    let (flow, code) = (iams_crypto::random::token(), iams_crypto::random::token());
    let flow = iams_crypto::hash::fingerprint(&flow);
    let requested = authority.request(
        client.clone(),
        client.redirect_uris[0].clone(),
        vec!["openid".into()],
        Some(nonce.into()),
        challenge,
        flow.clone(),
        Wish::default(),
    );
    let requested = requested.unwrap();
    let user = Box::new(h.user.clone());
    let checked = authority.check_password(
        Some(user.clone()),
        Which::Current,
        PASSWORD.into(),
        flow.clone(),
        None,
        Shown::Nothing,
    );
    let ticket = checked.unwrap().ticket;
    let finished = authority.finish(
        requested.request,
        ticket,
        flow,
        user,
        iams_crypto::hash::fingerprint(&code),
        None,
        false,
        None,
    );
    Parts {
        grant: finished.unwrap().grant,
        code,
        verifier,
    }
}

const NOTHING_SPECIAL: &str = r#"{"request":"_asked","contexts":[]}"#;

#[tokio::test]
async fn an_intruder_gets_no_statement_that_the_browser_would_not_get() {
    let h = site(settings(), None).await;
    let client = h.p.store.client("old").await.unwrap().unwrap();
    let state = |p: &Parts, verifier: &str, user: &User, client: &OAuthClient, roles: Vec<Role>| {
        let (grant, code) = (p.grant.clone(), p.code.clone());
        let user = Box::new(user.clone());
        let ip = Some(OFFICE.to_string());
        let client = client.clone();
        h.p.authority
            .state(grant, code, verifier.into(), user, roles, client, ip)
    };
    let alice = &h.user;
    let p = parts(&h, &client, NOTHING_SPECIAL);
    // For somebody else, or for whoever knows less.
    let mut bob = alice.clone();
    bob.username = "bob".into();
    forbidden(state(&p, &p.verifier, &bob, &client, vec![]));
    let mut other = parts(&h, &client, NOTHING_SPECIAL);
    other.code = p.code.clone();
    forbidden(state(&other, &other.verifier, alice, &client, vec![]));
    forbidden(state(&p, &"v".repeat(43), alice, &client, vec![]));
    // An application that has other settings than those that were signed.
    type Change = fn(&mut OAuthClient, &mut Saml);
    let changes: [Change; 6] = [
        |c, _| c.redirect_uris = vec!["https://evil.example/acs".into()],
        |c, _| c.name = "Another".into(),
        |_, s| s.entity_id = "https://bank.example".into(),
        |_, s| s.name = NameBy::Email,
        |_, s| s.certificate = 2,
        |_, s| {
            let boss = Fact::Text("boss@acme.example".into());
            s.attributes = [("mail".to_string(), boss)].into();
        },
    ];
    for change in changes {
        let (mut client, mut saml) = (client.clone(), settings());
        change(&mut client, &mut saml);
        client.kind = ClientKind::Saml(saml);
        let why = forbidden(state(&p, &p.verifier, alice, &client, vec![]));
        assert!(why.contains("made up"), "{why}");
        forbidden(h.p.authority.certificate(client.clone(), false));
        let id = "_asked".to_string();
        forbidden(
            h.p.authority
                .refuse_statement(client, ACS.into(), id, No::Passive),
        );
    }
    // One that is too old, whatever the server says about it.
    let late = parts(&h, &client, NOTHING_SPECIAL);
    h.clock.advance(h.p.config.code_ttl + 1);
    let done = state(&late, &late.verifier, alice, &client, vec![]);
    assert_eq!(done.unwrap_err(), Refusal::Expired);
    let p = parts(&h, &client, NOTHING_SPECIAL);
    // Then the real one, once.
    assert_eq!(
        state(&p, &p.verifier, alice, &client, vec![])
            .unwrap()
            .answer_to,
        ACS
    );
    forbidden(state(&p, &p.verifier, alice, &client, vec![]));

    // Neither kind of application gets what the other one does.
    let web = h.p.store.client("web").await.unwrap().unwrap();
    let p = parts(&h, &web, "n");
    forbidden(state(&p, &p.verifier, alice, &web, vec![]));
    let p = parts(&h, &client, NOTHING_SPECIAL);
    let why = forbidden(h.p.authority.redeem_code(
        p.grant.clone(),
        p.code.clone(),
        p.verifier.clone(),
        ACS.into(),
        Box::new(alice.clone()),
        client.clone(),
        Default::default(),
    ));
    assert!(why.contains("takes none"), "{why}");
    let p = parts(&h, &client, "something else");
    forbidden(state(&p, &p.verifier, alice, &client, vec![]));
}

/// Whoever can write to the store could put the application back as it was before somebody
/// has taken something out of its settings. That is genuine as well.
#[tokio::test]
async fn settings_from_before_do_not_come_back() {
    let boss = Fact::Text("boss@acme.example".into());
    let too_much = Saml {
        attributes: [("mail".to_string(), boss)].into(),
        ..settings()
    };
    let mut h = site(too_much, None).await;
    let old = h.p.store.client("old").await.unwrap().unwrap();
    let after = OAuthClient {
        kind: ClientKind::Saml(settings()),
        ..old.clone()
    };
    h.clock.advance(5);
    let new = ask(&h.setup).change_client(Some(old.clone()), after, Proof::Setup);
    let new = new.unwrap();
    h.p.authority = Arc::new(h.restarted());
    for (client, is_good) in [(&old, false), (&new, true)] {
        let p = parts(&h, client, NOTHING_SPECIAL);
        let authority = &h.p.authority;
        let stated = authority.state(
            p.grant,
            p.code,
            p.verifier,
            Box::new(h.user.clone()),
            vec![],
            client.clone(),
            Some(OFFICE.into()),
        );
        let refused =
            authority.refuse_statement(client.clone(), ACS.into(), "_a".into(), No::Passive);
        let certificate = authority.certificate(client.clone(), false);
        if is_good {
            assert!(stated.is_ok() && refused.is_ok() && certificate.is_ok());
        } else {
            assert!(matches!(stated, Err(Refusal::Outdated)), "{stated:?}");
            assert!(matches!(refused, Err(Refusal::Outdated)), "{refused:?}");
            assert!(
                matches!(certificate, Err(Refusal::Outdated)),
                "{certificate:?}"
            );
        }
    }
    no_alarm(&h);
}

/// Something signed without a name in it could still be good for something else.
#[tokio::test]
async fn refusals_only_go_where_they_belong() {
    let h = site(settings(), None).await;
    let client = h.p.store.client("old").await.unwrap().unwrap();
    let refuse = |to: &str, id: &str| {
        let authority = &h.p.authority;
        authority.refuse_statement(client.clone(), to.into(), id.into(), No::Context)
    };
    assert!(refuse(ACS, "_asked").is_ok() && refuse(OTHER_ACS, "_asked").is_ok());
    forbidden(refuse("https://evil.example/", "_asked"));
    for id in ["", "a b", "\"/><saml:Assertion", "1"] {
        forbidden(refuse(ACS, id));
    }
}

#[tokio::test]
async fn roles_that_nobody_has_signed_are_none() {
    let saml = Saml {
        attributes: [("groups".to_string(), Fact::Roles)].into(),
        ..settings()
    };
    let h = site(saml, None).await;
    let client = h.p.store.client("old").await.unwrap().unwrap();
    let role = Role {
        id: RoleId::generate(),
        tenant_id: h.user.tenant_id,
        name: "helpdesk".into(),
        description: None,
        permissions: [Permission::parse("wiki:page:read").unwrap()].into(),
        created_at: 0,
        card: Card::default(),
    };
    // Another organisation has one of the same name.
    let elsewhere = Role {
        id: RoleId::generate(),
        tenant_id: TenantId::generate(),
        ..role.clone()
    };
    let [role, elsewhere] =
        [role, elsewhere].map(|r| ask(&h.setup).sign_role(r, Proof::Setup).unwrap());
    let mut alice = h.user.clone();
    alice.give_role(role.id, Some(START + HOUR));
    alice.give_role(elsewhere.id, None);
    let alice = h.signed(alice);
    let groups = |roles: Vec<Role>| {
        let p = parts(&h, &client, NOTHING_SPECIAL);
        let user = Box::new(alice.clone());
        let done = h.p.authority.state(
            p.grant,
            p.code,
            p.verifier,
            user,
            roles,
            client.clone(),
            None,
        );
        attributes(&xml::read(&done.unwrap().document).unwrap())
    };
    let helpdesk = [("groups".to_string(), vec!["helpdesk".to_string()])];
    assert_eq!(groups(vec![role.clone()]), helpdesk);
    // Another name, one of somebody else's, or none.
    let boss = Role {
        name: "boss".into(),
        ..role.clone()
    };
    let not_theirs = Role {
        id: RoleId::generate(),
        ..role.clone()
    };
    assert_eq!(groups(vec![boss]), []);
    assert_eq!(groups(vec![not_theirs]), []);
    assert_eq!(groups(vec![elsewhere]), []);
    assert_eq!(groups(vec![]), []);
    // Nor is it theirs any longer than it should be, whatever the server says.
    h.clock.advance(HOUR - 1);
    assert_eq!(groups(vec![role.clone()]), helpdesk);
    h.clock.advance(1);
    assert_eq!(groups(vec![role]), []);
}

/// The public key in a certificate. Two certificates can have the same one and differ
/// in the name.
fn key_in(certificate: &str) -> Vec<u8> {
    let der = STANDARD.decode(certificate).unwrap();
    // The head of a positive number of 3072 bits. There is no other one.
    let head = [2, 0x82, 1, 0x81, 0];
    let mut found = (0..der.len()).filter(|n| der[*n..].starts_with(&head));
    let start = found.next().unwrap() + head.len();
    assert_eq!(found.next(), None);
    der[start..][..384].to_vec()
}

#[tokio::test]
async fn every_application_has_its_own_key() {
    let h = site(settings(), None).await;
    let old = h.p.store.client("old").await.unwrap().unwrap();
    let other = add(&h, app("other", h.user.tenant_id, settings())).await;
    let certificate = |client: &OAuthClient, next| {
        let der = h.p.authority.certificate(client.clone(), next).unwrap();
        assert!(STANDARD.decode(&der).unwrap().len() > 800);
        der
    };
    let (first, second) = (certificate(&old, false), certificate(&old, true));
    let all = [
        &first,
        &second,
        &certificate(&other, false),
        &certificate(&other, true),
    ];
    let keys: BTreeSet<_> = all.into_iter().map(|c| key_in(c)).collect();
    assert_eq!(keys.len(), 4);
    // The next one can be shown to the application before it counts.
    let saml = Saml {
        certificate: 2,
        ..settings()
    };
    let after = OAuthClient {
        kind: ClientKind::Saml(saml),
        ..old.clone()
    };
    let after = ask(&h.setup).change_client(Some(old.clone()), after, Proof::Setup);
    let after = after.unwrap();
    assert_eq!(certificate(&after, false), second);
    h.p.store.update_client(after).await.unwrap();
    let said = state(&h, request()).await;
    let shown = text(&said, "Signature/KeyInfo/X509Data/X509Certificate");
    assert_eq!(shown, second);
    // It is the same at every instance, and after a restart.
    let (elsewhere, _) = h.elsewhere();
    let there = ask(&elsewhere).certificate(old, false).unwrap();
    assert_eq!(there, first);
    let web = h.p.store.client("web").await.unwrap().unwrap();
    forbidden(h.p.authority.certificate(web, false));
}

#[tokio::test]
async fn it_has_nothing_that_it_has_no_use_for() {
    let h = site(settings(), None).await;
    let tenant = h.user.tenant_id;
    let register = |change: fn(&mut OAuthClient)| {
        let mut client = app("more", tenant, settings());
        change(&mut client);
        ask(&h.setup).change_client(None, client, Proof::Setup)
    };
    assert!(register(|_| {}).is_ok());
    let changes: [fn(&mut OAuthClient); 6] = [
        |c| c.allowed_scopes = ["openid", "email"].map(String::from).into(),
        |c| c.allowed_scopes = BTreeSet::new(),
        |c| c.networks = vec!["203.0.113.0/24".into()],
        |c| c.backchannel_logout_uri = Some("https://old.acme.example/out".into()),
        |c| c.post_logout_redirect_uris = vec!["https://old.acme.example/bye".into()],
        |c| {
            c.kind = ClientKind::Saml(Saml {
                entity_id: "a b".into(),
                ..settings()
            });
        },
    ];
    for change in changes {
        forbidden(register(change));
    }
}
