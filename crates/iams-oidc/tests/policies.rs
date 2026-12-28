//! Policies: who gets into what, when, from where and how. The authority decides, for
//! each code and each token, and people hear why.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;

use common::*;
use iams_audit::Outcome;
use iams_core::hours::Hours;
use iams_core::model::{ClientKind, OAuthClient, User};
use iams_core::password::PasswordHasher;
use iams_core::store::Redemption;
use iams_core::{RoleId, TenantId};
use iams_crypto::b64;
use iams_crypto::hash::fingerprint;
use iams_oidc::alert::Visitor;
use iams_oidc::authority::policies::{Device, Doors, SignIn, Takes};
use iams_oidc::authority::{Authority, NewSession, Policy, Proof, Refusal, Sender};
use iams_oidc::authorize::{AuthorizeOutcome, AuthorizeParams};
use iams_oidc::bearer::BearerError;
use iams_oidc::login::{LoginOutcome, PasswordForm};
use iams_oidc::token::{TokenError, TokenRequest, TokenResponse};
use serde_json::Value;

const WIKI: &str = "https://wiki.acme.example/callback";
const OFFICE: &str = "203.0.113.9";
const CAFE: &str = "198.51.100.7";
const MINUTE: u64 = 60;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;

/// A policy about one application.
fn about(user: &User, client: &str, takes: Takes) -> Policy {
    Policy {
        name: format!("The {client}"),
        tenant: user.tenant_id,
        to: Doors {
            applications: [client.to_string()].into(),
            administration: false,
        },
        who: Default::default(),
        except: Default::default(),
        takes,
    }
}

fn in_the_office() -> Takes {
    Takes {
        networks: vec!["203.0.113.0/24".into()],
        ..Takes::default()
    }
}

/// The tests begin on a Friday, at four in the afternoon in Perth.
fn until_five() -> Takes {
    Takes {
        hours: Some(Hours::new(&["Mon-Fri 07:00-17:00".into()], "Australia/Perth").unwrap()),
        ..Takes::default()
    }
}

/// Acme with these policies, one sign-in for all applications, and a wiki that takes
/// refresh tokens. Its users run it on their own computers if it is `public`.
async fn site(policies: impl FnOnce(&User) -> Vec<Policy>) -> H {
    let add = |authority: &dyn Authority, user: &User| {
        for policy in policies(user) {
            authority.add_policy(policy, "acme".into(), false).unwrap();
        }
    };
    let hasher = PasswordHasher::insecure_fast_for_tests();
    let mut h = harness_before(hasher, default_store().await, add).await;
    (h.p.config.session_max, h.p.config.session_idle) = (8 * HOUR, 8 * HOUR);
    h.apply_settings();
    for (id, public) in [("wiki", false), ("mobile", true)] {
        let mut app = h.p.store.client("web").await.unwrap().unwrap();
        app.client_id = id.into();
        app.redirect_uris = vec![WIKI.into()];
        app.kind = if public {
            ClientKind::Public
        } else {
            ClientKind::Confidential {
                secret_hash: h.p.hasher.hash(&h.web_secret).unwrap(),
            }
        };
        let app: Result<OAuthClient, _> = ask(&h.setup).change_client(None, app, Proof::Setup);
        h.p.store.create_client(app.unwrap()).await.unwrap();
    }
    h
}

fn at(ip: &str) -> Visitor {
    Visitor {
        ip: Some(ip.into()),
        ..Visitor::default()
    }
}

/// Where a request for tokens comes from.
fn from(ip: &str) -> Sender {
    Sender {
        ip: Some(ip.into()),
        possession: None,
        by_other_site: false,
    }
}

struct In {
    code: String,
    verifier: String,
    session: Option<NewSession>,
}

/// Alice signs in with her password. Why not, if she can't.
async fn sign_in(h: &H, client: &str, visitor: &Visitor) -> Result<In, String> {
    let redirect = if client == "web" { WEB_REDIRECT } else { WIKI };
    let (verifier, challenge) = pkce();
    let scope = "openid offline_access";
    let (pending, cookie) = start(h, client, redirect, scope, &challenge).await;
    let form = PasswordForm {
        pending,
        username: "alice".into(),
        password: PASSWORD.into(),
        sealed: String::new(),
    };
    let done = h.p.submit_password(form, Some(&cookie), visitor.clone());
    match done.await.unwrap() {
        LoginOutcome::Redirect(url, session) => Ok(In {
            code: query_param(&url, "code").unwrap(),
            verifier,
            session,
        }),
        LoginOutcome::NotAllowed(why) => Err(why),
        other => panic!("{other:?}"),
    }
}

fn as_client(h: &H, client: &str, request: TokenRequest) -> TokenRequest {
    let is_public = client == "mobile";
    TokenRequest {
        client_id: Some(client.into()),
        client_secret: (!is_public).then(|| h.web_secret.as_str().into()),
        ..request
    }
}

fn in_words(done: Result<TokenResponse, TokenError>) -> Result<TokenResponse, String> {
    done.map_err(|e| match e {
        TokenError::OAuth(e) => format!("{}: {}", e.error, e.description),
        other => panic!("{other:?}"),
    })
}

async fn redeem(h: &H, client: &str, signed_in: In, ip: &str) -> Result<TokenResponse, String> {
    let request = code_request(&signed_in.code, &signed_in.verifier, WIKI);
    let done = h.p.token(as_client(h, client, request), None, from(ip));
    in_words(done.await)
}

async fn renew(h: &H, client: &str, token: &str, ip: &str) -> Result<TokenResponse, String> {
    let request = TokenRequest {
        grant_type: Some("refresh_token".into()),
        refresh_token: Some(token.into()),
        ..TokenRequest::default()
    };
    let done = h.p.token(as_client(h, client, request), None, from(ip));
    in_words(done.await)
}

fn claims(token: &str) -> Value {
    let claims = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&b64::decode(claims).unwrap()).unwrap()
}

/// What is on record about refusals.
fn refused(h: &H) -> Vec<(String, String, String)> {
    let records = h.audit.records();
    let refused = records.iter().filter(|r| r.action == "policy.refused");
    let detail = |r: &iams_audit::Record, name: &str| {
        r.details
            .get(name)
            .map(|v| v.to_string().replace('"', ""))
            .unwrap_or_default()
    };
    let refused = refused.inspect(|r| {
        assert_eq!(
            (r.outcome, r.tenant.clone()),
            (Outcome::Denied, Some(h.user.tenant_id.to_string()))
        );
        assert_eq!(r.actor, h.user.id.to_string());
    });
    refused
        .map(|r| {
            (
                detail(r, "client_id"),
                detail(r, "policy"),
                detail(r, "missing"),
            )
        })
        .collect()
}

fn record(client: &str, missing: &str) -> (String, String, String) {
    (client.into(), format!("The {client}"), missing.into())
}

/// No token is good after closing time, and nobody gets a new one.
#[tokio::test]
async fn doors_close_at_five() {
    let h = site(|alice| vec![about(alice, "wiki", until_five())]).await;
    h.clock.advance(50 * MINUTE);
    let signed_in = sign_in(&h, "wiki", &at(OFFICE)).await.unwrap();
    h.clock.advance(MINUTE / 2);
    let tokens = redeem(&h, "wiki", signed_in, CAFE).await.unwrap();
    let five = START + HOUR;
    let left = 10 * MINUTE - MINUTE / 2;
    assert_eq!(tokens.expires_in, left);
    for token in [&tokens.access_token, tokens.id_token.as_ref().unwrap()] {
        assert_eq!(claims(token)["exp"], five);
    }
    // The others have as long as always.
    let web = sign_in_web(&h, "openid").await;
    assert_eq!(web.expires_in, h.p.config.access_token_ttl);

    h.clock.advance(left - 1);
    let refresh = tokens.refresh_token.unwrap();
    let last = renew(&h, "wiki", &refresh, CAFE).await.unwrap();
    assert_eq!(
        (last.expires_in, claims(&last.access_token)["exp"].as_u64()),
        (1, Some(five))
    );
    h.clock.advance(1);
    let shown = format!("Bearer {}", last.access_token);
    // Clocks may differ by so much.
    h.clock.advance(h.p.config.leeway + 1);
    let shown =
        h.p.authenticate_bearer(Some(shown.as_str()), "openid")
            .await;
    assert!(matches!(shown.unwrap(), Err(BearerError::InvalidToken(_))));
    let refresh = last.refresh_token.unwrap();
    let why = renew(&h, "wiki", &refresh, CAFE).await.unwrap_err();
    assert!(why.contains("policy"), "{why}");
    assert_eq!(refused(&h), [record("wiki", "hours")]);
    // That was it for this sign-in, also for a renewal that is under way elsewhere.
    let used = h.raw.consume_refresh(&fingerprint(&refresh)).await.unwrap();
    assert!(matches!(used, Redemption::Replayed(token) if token.revoked));
    // An application that goes on trying is no thief, and fills no log.
    for _ in 0..3 {
        renew(&h, "wiki", &refresh, CAFE).await.unwrap_err();
    }
    assert_eq!(refused(&h).len(), 1);

    let why = sign_in(&h, "wiki", &at(OFFICE)).await.err().unwrap();
    assert!(why.contains("The wiki") && why.contains("Mon-Fri 07:00-17:00 (Australia/Perth)"));
    assert!(sign_in(&h, "web", &at(OFFICE)).await.is_ok());
    // On Monday morning, it is open again.
    h.clock.advance(2 * DAY + 13 * HOUR);
    assert!(sign_in(&h, "wiki", &at(OFFICE)).await.is_err());
    h.clock.advance(HOUR);
    assert!(sign_in(&h, "wiki", &at(OFFICE)).await.is_ok());
}

/// The server of an application is somewhere else than the people who use it. A program
/// on their own computer is where they are.
#[tokio::test]
async fn the_network_is_that_of_the_people() {
    let h = site(|alice| {
        let policies = ["wiki", "mobile"].map(|app| about(alice, app, in_the_office()));
        policies.into()
    })
    .await;
    for app in ["wiki", "mobile"] {
        let why = sign_in(&h, app, &at(CAFE)).await.err().unwrap();
        assert!(why.contains("network"), "{why}");
        assert!(sign_in(&h, app, &Visitor::default()).await.is_err());
    }
    let missing = |app| record(app, "network");
    let four = [
        missing("wiki"),
        missing("wiki"),
        missing("mobile"),
        missing("mobile"),
    ];
    assert_eq!(refused(&h), four);

    let signed_in = sign_in(&h, "wiki", &at(OFFICE)).await.unwrap();
    let tokens = redeem(&h, "wiki", signed_in, CAFE).await.unwrap();
    let refresh = tokens.refresh_token.unwrap();
    assert!(renew(&h, "wiki", &refresh, CAFE).await.is_ok());

    let signed_in = sign_in(&h, "mobile", &at(OFFICE)).await.unwrap();
    let why = redeem(&h, "mobile", signed_in, CAFE).await.unwrap_err();
    assert!(why.contains("policy"), "{why}");
    let signed_in = sign_in(&h, "mobile", &at(OFFICE)).await.unwrap();
    let tokens = redeem(&h, "mobile", signed_in, OFFICE).await.unwrap();
    let refresh = tokens.refresh_token.unwrap();
    let tokens = renew(&h, "mobile", &refresh, OFFICE).await.unwrap();
    let refresh = tokens.refresh_token.unwrap();
    let why = renew(&h, "mobile", &refresh, CAFE).await.unwrap_err();
    assert!(why.contains("policy"), "{why}");
    // That was the end of it.
    assert!(renew(&h, "mobile", &refresh, OFFICE).await.is_err());
    assert_eq!(refused(&h).len(), 6);
}

/// Whoever loses a role loses what it opened, without signing out.
#[tokio::test]
async fn a_role_opens_an_application_for_as_long_as_somebody_has_it() {
    let editor = RoleId::generate();
    let h = site(|alice| {
        let takes = Takes {
            roles: [editor].into(),
            ..Takes::default()
        };
        vec![about(alice, "wiki", takes)]
    })
    .await;
    let why = sign_in(&h, "wiki", &at(OFFICE)).await.err().unwrap();
    assert!(why.contains("certain roles"), "{why}");
    let mut alice = h.p.store.user(h.user.id).await.unwrap().unwrap();
    alice.give_role(editor, Some(START + HOUR));
    h.put_user(alice).await;
    let signed_in = sign_in(&h, "wiki", &at(OFFICE)).await.unwrap();
    let tokens = redeem(&h, "wiki", signed_in, OFFICE).await.unwrap();
    let refresh = tokens.refresh_token.unwrap();
    let tokens = renew(&h, "wiki", &refresh, OFFICE).await.unwrap();
    h.clock.advance(HOUR);
    let refresh = tokens.refresh_token.unwrap();
    assert!(renew(&h, "wiki", &refresh, OFFICE).await.is_err());
    assert_eq!(
        refused(&h),
        [record("wiki", "role"), record("wiki", "role")]
    );
}

/// The computers of the organisation have certificates, and the proxy says so.
#[tokio::test]
async fn a_managed_computer() {
    let takes = Takes {
        device: Some(Device::Managed),
        ..Takes::default()
    };
    let h = site(|alice| vec![about(alice, "wiki", takes)]).await;
    let why = sign_in(&h, "wiki", &at(OFFICE)).await.err().unwrap();
    assert!(why.contains("looks after"), "{why}");
    let managed = Visitor {
        managed: true,
        ..at(OFFICE)
    };
    let signed_in = sign_in(&h, "wiki", &managed).await.unwrap();
    // It is the same computer for as long as the application renews its tokens.
    let tokens = redeem(&h, "wiki", signed_in, CAFE).await.unwrap();
    let refresh = tokens.refresh_token.unwrap();
    assert!(renew(&h, "wiki", &refresh, CAFE).await.is_ok());
}

/// Somebody who has only just got hold of a password has a browser that the account
/// doesn't know yet.
#[tokio::test]
async fn a_browser_has_to_be_known_for_a_while() {
    let takes = Takes {
        device: Some(Device::Known),
        ..Takes::default()
    };
    let mut h = site(|alice| vec![about(alice, "wiki", takes)]).await;
    h.p.config.new_method_wait = DAY;
    h.apply_settings();
    let own = Visitor {
        device: Some("the browser of alice".into()),
        ..at(OFFICE)
    };
    let why = sign_in(&h, "wiki", &own).await.err().unwrap();
    assert!(why.contains("new to your account"), "{why}");
    // They have shown who they are, so it is their browser, even if they can't go on.
    h.clock.advance(DAY - MINUTE);
    assert!(sign_in(&h, "wiki", &own).await.is_err());
    h.clock.advance(MINUTE);
    let other = Visitor {
        device: Some("another one".into()),
        ..at(OFFICE)
    };
    assert!(sign_in(&h, "wiki", &other).await.is_err());
    let now = sign_in(&h, "wiki", &own).await.unwrap();
    assert!(redeem(&h, "wiki", now, OFFICE).await.is_ok());
    // A session is as good as the browser was in which it began.
    for (browser, opens) in [(other, false), (own, true)] {
        let session = sign_in(&h, "web", &browser).await.unwrap().session;
        let visitor = Visitor {
            session: Some(session.unwrap().cookie),
            ..browser
        };
        let done = h.p.authorize_from(request("wiki", None), &visitor).await;
        let goes_on = matches!(done.unwrap(), AuthorizeOutcome::GoOn(..));
        assert_eq!(goes_on, opens);
    }
}

fn request(client: &str, prompt: Option<&str>) -> AuthorizeParams {
    AuthorizeParams {
        prompt: prompt.map(String::from),
        ..params(client, WIKI, "openid", &pkce().1)
    }
}

/// One sign-in opens the applications that it is good enough for.
#[tokio::test]
async fn a_session_is_no_way_around() {
    let passkey = Takes {
        sign_in: Some(SignIn::Passkey),
        ..Takes::default()
    };
    let h = site(|alice| {
        vec![
            about(alice, "wiki", until_five()),
            about(alice, "mobile", passkey),
        ]
    })
    .await;
    let session = sign_in(&h, "web", &at(OFFICE)).await.unwrap().session;
    let visitor = Visitor {
        session: Some(session.unwrap().cookie),
        ..at(OFFICE)
    };
    let open = async |client: &str, prompt: Option<&str>| {
        let done = h.p.authorize_from(request(client, prompt), &visitor).await;
        match done.unwrap() {
            AuthorizeOutcome::GoOn(..) => "in".into(),
            AuthorizeOutcome::RedirectError(url) => query_param(&url, "error").unwrap(),
            AuthorizeOutcome::Login {
                known_as,
                not_allowed,
                ..
            } => {
                assert_eq!(known_as, None);
                not_allowed.unwrap_or_else(|| "sign in".into())
            }
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(open("wiki", None).await, "in");
    // With a passkey, they would get in.
    assert_eq!(open("mobile", None).await, "sign in");
    assert_eq!(open("mobile", Some("none")).await, "login_required");
    assert_eq!(refused(&h), []);
    // At five, it doesn't help to sign in again.
    h.clock.advance(HOUR);
    assert!(open("wiki", None).await.contains("The wiki"));
    assert_eq!(open("wiki", Some("none")).await, "access_denied");
    assert_eq!(
        refused(&h),
        [record("wiki", "hours"), record("wiki", "hours")]
    );
    // Signing in with a password isn't enough for the other one, either.
    let why = sign_in(&h, "mobile", &at(OFFICE)).await.err().unwrap();
    assert!(why.contains("passkey"), "{why}");
}

/// A policy that is new counts for everybody who has signed in before, too.
#[tokio::test]
async fn renewals_go_by_the_policies_of_today() {
    let mut h = site(|_| Vec::new()).await;
    let mut tokens = Vec::new();
    for (app, ip) in [("wiki", OFFICE), ("wiki", CAFE), ("mobile", OFFICE)] {
        let signed_in = sign_in(&h, app, &at(ip)).await.unwrap();
        let answer = redeem(&h, app, signed_in, ip).await.unwrap();
        tokens.push(answer.refresh_token.unwrap());
    }
    let passkey = Takes {
        sign_in: Some(SignIn::Passkey),
        ..Takes::default()
    };
    let policies = [
        about(&h.user, "wiki", in_the_office()),
        about(&h.user, "mobile", passkey),
    ];
    let after = h.restarted_with(|authority| {
        for policy in policies {
            authority.add_policy(policy, "acme".into(), false).unwrap();
        }
    });
    h.p.authority = Arc::new(after);
    // The application asks from a third place.
    let elsewhere = "192.0.2.1";
    assert!(renew(&h, "wiki", &tokens[0], elsewhere).await.is_ok());
    assert!(renew(&h, "wiki", &tokens[1], elsewhere).await.is_err());
    assert!(renew(&h, "mobile", &tokens[2], OFFICE).await.is_err());
    assert_eq!(
        refused(&h),
        [record("wiki", "network"), record("mobile", "passkey")]
    );
}

/// Whoever takes over the server can't make up a policy, and whoever can write to the
/// store can't have two organisations change places.
#[tokio::test]
async fn policies_come_from_the_configuration_file() {
    let h = site(|_| Vec::new()).await;
    let policy = about(&h.user, "wiki", until_five());
    let late =
        h.p.authority
            .add_policy(policy.clone(), "acme".into(), true);
    assert!(matches!(late, Err(Refusal::Forbidden(_))), "{late:?}");

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("configured");
    let other = Policy {
        tenant: TenantId::generate(),
        ..policy.clone()
    };
    let start = |policies: &[&Policy], again: bool| {
        let mut options = std::fs::File::options();
        let file = options.read(true).append(true).create(true).open(&path);
        let configured = iams_oidc::authority::Configured::read(file.unwrap()).unwrap();
        let mut outcome = Ok(());
        h.starting_with(configured, |authority| {
            for policy in policies {
                let done = authority.add_policy((*policy).clone(), "acme".into(), again);
                outcome = outcome.clone().and(done);
            }
        });
        outcome
    };
    let second = Policy {
        name: "another".into(),
        ..policy.clone()
    };
    assert_eq!(start(&[&policy, &second], false), Ok(()));
    assert_eq!(start(&[&policy], false), Ok(()));
    let swapped = start(&[&other], false).unwrap_err().to_string();
    assert!(swapped.contains("another organisation"), "{swapped}");
    assert!(start(&[&policy, &policy], false).is_err());
    // Somebody has looked, and says that it is right.
    assert_eq!(start(&[&other], true), Ok(()));
    assert_eq!(start(&[&other], false), Ok(()));
    assert!(start(&[&policy], false).is_err());
}
