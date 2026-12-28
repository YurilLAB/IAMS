//! Browsers that administrators have confirmed by mail. The server passes on
//! everything that a browser sends, so if somebody else has taken it over, it can
//! use the sign-in of an administrator with a key of its own. It can't read their mail,
//! and what is in there is no use to it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::{Arc, Mutex};

use common::*;
use iams_audit::Outcome;
use iams_core::Clock;
use iams_core::model::{ClientKind, KnownDevice, OAuthClient, User};
use iams_core::password::PasswordHasher;
use iams_crypto::dpop::testing::App;
use iams_crypto::{Algorithm, b64, hash};
use iams_oidc::SCOPE_ADMIN_USERS;
use iams_oidc::alert::{Alert, AlertKind, AlertSink};
use iams_oidc::authority::policies::{Device, Doors, Takes};
use iams_oidc::authority::{Authority, Policy, Possession, Proof, Sender};
use iams_oidc::login::LoginOutcome;
use iams_oidc::token::{CONFIRM_BROWSER, TokenError, TokenRequest, TokenResponse};

const CONSOLE: &str = "iams-console.acme";
const PAGE: &str = "https://admin.acme.example/acme";
const OFFICE: &str = "203.0.113.9";
const CAFE: &str = "198.51.100.7";
const MINUTE: u64 = 60;

#[derive(Debug, Default)]
struct Inbox(Mutex<Vec<Alert>>);

impl AlertSink for Inbox {
    fn deliver(&self, alert: Alert) {
        self.0.lock().unwrap().push(alert);
    }
}

impl Inbox {
    /// The code in the link of the last message, if it is about a browser. Takes all of
    /// them out.
    fn code(&self) -> Option<String> {
        let last = self.0.lock().unwrap().drain(..).next_back()?;
        assert_eq!(last.to, "alice@acme.example");
        match last.kind {
            AlertKind::ConfirmBrowser { code, page } => {
                assert_eq!(page, PAGE);
                Some(code.to_string())
            }
            _ => None,
        }
    }
}

struct Site {
    h: H,
    inbox: Arc<Inbox>,
}

/// Whoever administrates IAMS needs a browser that is confirmed, and `takes` as well.
async fn site(takes: Takes) -> Site {
    let policy = |name: &str, user: &User, takes| Policy {
        name: name.into(),
        tenant: user.tenant_id,
        to: Doors {
            applications: Default::default(),
            administration: true,
        },
        who: Default::default(),
        except: Default::default(),
        takes,
    };
    let add = |authority: &dyn Authority, user: &User| {
        let confirmed = Takes {
            device: Some(Device::Confirmed),
            ..Takes::default()
        };
        let mut all = vec![policy("Administrators", user, confirmed)];
        if takes != Takes::default() {
            all.push(policy("More", user, takes));
        }
        for policy in all {
            authority.add_policy(policy, "acme".into(), false).unwrap();
        }
    };
    let hasher = PasswordHasher::insecure_fast_for_tests();
    let mut h = harness_before(hasher, default_store().await, add).await;
    h.p.config.admin_requires_mfa = false;
    h.apply_settings();
    let inbox = Arc::new(Inbox::default());
    h.p.alerts = Some(inbox.clone());
    for id in [CONSOLE, "tool"] {
        let mut app = h.p.store.client("web").await.unwrap().unwrap();
        app.client_id = id.into();
        app.redirect_uris = vec![PAGE.into()];
        app.kind = ClientKind::Public;
        app.allowed_scopes = ["openid", SCOPE_ADMIN_USERS].map(String::from).into();
        let app: Result<OAuthClient, _> = ask(&h.setup).change_client(None, app, Proof::Setup);
        h.p.store.create_client(app.unwrap()).await.unwrap();
    }
    Site { h, inbox }
}

/// What the page makes of the code in the link. As in `page.js`.
fn answer(code: &str, key: &App) -> String {
    let text = format!("iams/confirmed-key/v1.{}", key.0.verifying_key().kid());
    b64::encode(hash::hmac_sha256(code.as_bytes(), text.as_bytes()))
}

fn browser() -> App {
    App::new(Algorithm::ES256)
}

impl Site {
    async fn user(&self) -> User {
        let user = self.h.p.store.user(self.h.user.id).await;
        user.unwrap().unwrap()
    }

    /// Alice enters her password. What the application gets for it.
    async fn sign_in(&self, client: &str, scope: &str) -> TokenRequest {
        let (verifier, challenge) = pkce();
        let scope = format!("openid {scope}");
        let (pending, cookie) = start(&self.h, client, PAGE, &scope, &challenge).await;
        let code = match password(&self.h, &pending, &cookie, PASSWORD).await {
            LoginOutcome::Redirect(url, _) => query_param(&url, "code").unwrap(),
            other => panic!("{other:?}"),
        };
        TokenRequest {
            client_id: Some(client.into()),
            ..code_request(&code, &verifier, PAGE)
        }
    }

    async fn ask_from(
        &self,
        request: TokenRequest,
        key: Option<&App>,
        ip: &str,
    ) -> Result<TokenResponse, TokenError> {
        let url = format!("{ISSUER}/token");
        let sender = Sender {
            ip: Some(ip.into()),
            possession: key.map(|key| Possession {
                proof: key.proof("POST", &url, None, self.h.clock.now()),
                method: "POST".into(),
                path: "/token".into(),
            }),
            by_other_site: false,
        };
        self.h.p.token(request, None, sender).await
    }

    /// Tokens, or what the browser has to keep until its user has read their mail, or
    /// why there is nothing to be done.
    async fn ask(&self, request: TokenRequest, key: Option<&App>) -> Result<(), String> {
        match self.ask_from(request, key, OFFICE).await {
            Ok(tokens) => {
                assert_eq!(tokens.token_type, "DPoP");
                Ok(())
            }
            Err(TokenError::OAuth(e)) => Err(e.description.into()),
            Err(other) => panic!("{other:?}"),
        }
    }

    /// Sign in to the console, in a browser that isn't confirmed. What it keeps, and the
    /// code in the message.
    async fn begin(&self, key: &App) -> (String, String) {
        let request = self.sign_in(CONSOLE, SCOPE_ADMIN_USERS).await;
        match self.ask_from(request, Some(key), OFFICE).await {
            Err(TokenError::Unconfirmed {
                waiting,
                expires_in,
            }) => {
                assert_eq!(expires_in, 30 * MINUTE);
                (waiting, self.inbox.code().unwrap())
            }
            other => panic!("{other:?}"),
        }
    }

    async fn is_confirmed(&self, key: &App) -> bool {
        let request = self.sign_in(CONSOLE, SCOPE_ADMIN_USERS).await;
        let answer = self.ask_from(request, Some(key), OFFICE).await;
        match &answer {
            Ok(_) => assert_eq!(self.inbox.code(), None),
            Err(TokenError::Unconfirmed { .. }) => assert!(self.inbox.code().is_some()),
            other => panic!("{other:?}"),
        }
        answer.is_ok()
    }

    fn recorded(&self, action: &str) -> Vec<Outcome> {
        let records = self.h.audit.records();
        let records = records.iter().filter(|r| r.action == action);
        records.map(|r| r.outcome).collect()
    }
}

fn confirm(waiting: &str, answer: String) -> TokenRequest {
    TokenRequest {
        grant_type: Some(CONFIRM_BROWSER.into()),
        client_id: Some(CONSOLE.into()),
        waiting: Some(waiting.into()),
        answer: Some(answer),
        ..TokenRequest::default()
    }
}

#[tokio::test]
async fn an_administrator_confirms_each_browser_once() {
    let s = site(Takes::default()).await;
    let laptop = browser();
    let (waiting, code) = s.begin(&laptop).await;
    assert_eq!(s.recorded("policy.refused"), [Outcome::Denied]);
    assert_eq!(s.recorded("account.browser_confirmed"), []);
    let request = confirm(&waiting, answer(&code, &laptop));
    let done = s.ask_from(request.clone(), Some(&laptop), OFFICE).await;
    let tokens = done.unwrap();
    assert_eq!(tokens.scope, format!("openid {SCOPE_ADMIN_USERS}"));
    let claims = tokens.access_token.split('.').nth(1).unwrap();
    let claims: serde_json::Value = serde_json::from_slice(&b64::decode(claims).unwrap()).unwrap();
    assert_eq!(claims["cnf"]["jkt"], laptop.0.verifying_key().kid());
    assert_eq!(claims["sub"], s.h.user.id.to_string());
    assert_eq!(s.recorded("account.browser_confirmed"), [Outcome::Success]);

    // From then on, a sign-in is all it takes there, and nowhere else.
    assert!(s.is_confirmed(&laptop).await);
    let phone = browser();
    assert!(!s.is_confirmed(&phone).await);
    // The link was for once.
    let again = s.ask(request, Some(&laptop)).await;
    assert!(again.unwrap_err().contains("too late"));
    let (waiting, code) = s.begin(&phone).await;
    let request = confirm(&waiting, answer(&code, &phone));
    assert_eq!(s.ask(request, Some(&phone)).await, Ok(()));
    assert!(s.is_confirmed(&phone).await && s.is_confirmed(&laptop).await);
}

/// It has the code of the sign-in, and shows its own key along with it.
#[tokio::test]
async fn a_server_gets_nothing_for_a_key_of_its_own() {
    let s = site(Takes::default()).await;
    let (laptop, mallory) = (browser(), browser());
    let (waiting, code) = s.begin(&mallory).await;
    // Alice opens the link. Her browser never says what the code is, only what it makes
    // of that and of its own key.
    let alice = answer(&code, &laptop);
    let no = s.ask(confirm(&waiting, alice.clone()), Some(&laptop)).await;
    assert!(no.unwrap_err().contains("another browser"));
    assert_eq!(s.recorded("account.browser_swapped"), [Outcome::Denied]);
    // The server has all of that now.
    let guess = answer("the code", &mallory);
    for (answer, key) in [
        (alice.clone(), &mallory),
        (guess.clone(), &mallory),
        (guess, &laptop),
        (String::new(), &mallory),
    ] {
        let no = s.ask(confirm(&waiting, answer), Some(key)).await;
        assert!(no.unwrap_err().contains("another message"));
    }
    let no = s.ask(confirm(&waiting, alice.clone()), None).await;
    assert!(no.unwrap_err().contains("show its key"));
    for made_up in ["", "v1.abc", &waiting[1..]] {
        let no = s.ask(confirm(made_up, alice.clone()), Some(&mallory)).await;
        assert!(no.unwrap_err().contains("too late"));
    }
    assert_eq!(s.user().await.confirmed_keys, []);
    assert!(!s.is_confirmed(&mallory).await && !s.is_confirmed(&laptop).await);
    // Each of these is on record.
    assert_eq!(
        s.recorded("account.browser_confirmed"),
        [Outcome::Failure; 4]
    );
    // With the right browser, it still works.
    let (waiting, code) = s.begin(&laptop).await;
    let request = confirm(&waiting, answer(&code, &laptop));
    assert_eq!(s.ask(request, Some(&laptop)).await, Ok(()));
}

#[tokio::test]
async fn a_link_is_for_one_sign_in_that_still_counts() {
    let s = site(Takes::default()).await;
    let laptop = browser();
    let (waiting, code) = s.begin(&laptop).await;
    let (other, other_code) = s.begin(&laptop).await;
    let no = s.ask(
        confirm(&waiting, answer(&other_code, &laptop)),
        Some(&laptop),
    );
    assert!(no.await.unwrap_err().contains("another message"));
    s.h.clock.advance(30 * MINUTE - 1);
    let last = confirm(&other, answer(&other_code, &laptop));
    assert_eq!(s.ask(last, Some(&laptop)).await, Ok(()));
    s.h.clock.advance(1);
    let late = s.ask(confirm(&waiting, answer(&code, &laptop)), Some(&laptop));
    assert!(late.await.unwrap_err().contains("too late"));

    // Alice has pressed "This wasn't me", which signs her out everywhere.
    let phone = browser();
    let (waiting, code) = s.begin(&phone).await;
    s.h.clock.advance(1);
    let mut user = s.user().await;
    user.revoke_access_tokens(s.h.clock.now());
    s.h.put_user(user).await;
    let late = s.ask(confirm(&waiting, answer(&code, &phone)), Some(&phone));
    assert!(late.await.is_err());
    assert_eq!(s.user().await.confirmed_keys.len(), 1);
}

/// Another application has no page that a link could lead to, and somebody without an
/// address has no mail.
#[tokio::test]
async fn whoever_cannot_confirm_a_browser_stays_out() {
    let s = site(Takes::default()).await;
    let laptop = browser();
    for key in [Some(&laptop), None] {
        let request = s.sign_in("tool", SCOPE_ADMIN_USERS).await;
        let no = s.ask(request, key).await.unwrap_err();
        assert!(no.contains("takes the IAMS console"), "{no}");
    }
    let request = s.sign_in(CONSOLE, SCOPE_ADMIN_USERS).await;
    let no = s.ask(request, None).await.unwrap_err();
    assert!(no.contains("takes the IAMS console"), "{no}");
    assert_eq!(s.inbox.code(), None);
    // Without that scope, it is an application like all others.
    let request = s.sign_in("tool", "").await;
    assert_eq!(s.ask(request, Some(&laptop)).await, Ok(()));

    let mut user = s.user().await;
    let email = user.email.take();
    s.h.put_user(user.clone()).await;
    let request = s.sign_in(CONSOLE, SCOPE_ADMIN_USERS).await;
    let no = s.ask(request, Some(&laptop)).await.unwrap_err();
    assert!(no.contains("without an address"), "{no}");

    // The mail server doesn't answer.
    let mut s = s;
    let mut user = s.user().await;
    user.email = email;
    s.h.put_user(user).await;
    s.h.p.alerts = None;
    let request = s.sign_in(CONSOLE, SCOPE_ADMIN_USERS).await;
    let no = s.ask(request, Some(&laptop)).await.unwrap_err();
    assert!(no.contains("try again later"), "{no}");
}

/// Whoever can write to the store can put things into an account, but nothing that
/// counts.
#[tokio::test]
async fn a_link_that_was_used_at_one_instance_is_no_good_at_another() {
    let mut s = site(Takes::default()).await;
    let (other, _) = s.h.elsewhere();
    s.h.clock.advance(1);
    let laptop = browser();
    let (waiting, code) = s.begin(&laptop).await;
    let (unused, its_code) = s.begin(&laptop).await;
    let request = || confirm(&waiting, answer(&code, &laptop));
    assert_eq!(s.ask(request(), Some(&laptop)).await, Ok(()));
    s.h.p.authority = Arc::new(other);
    // As long as it would be good.
    s.h.clock.advance(30 * MINUTE - 1);
    let again = s.ask(request(), Some(&laptop)).await;
    assert!(again.unwrap_err().contains("too late"));
    // This is because of the first time, and not because it is another instance.
    let request = confirm(&unused, answer(&its_code, &laptop));
    assert_eq!(s.ask(request, Some(&laptop)).await, Ok(()));
}

#[tokio::test]
async fn after_a_restart_nobody_knows_whether_a_link_was_used() {
    let mut s = site(Takes::default()).await;
    let laptop = browser();
    let (waiting, code) = s.begin(&laptop).await;
    let old = confirm(&waiting, answer(&code, &laptop));
    s.h.clock.advance(1);
    s.h.p.authority = Arc::new(s.h.restarted());
    let late = s.ask(old, Some(&laptop)).await;
    assert!(late.unwrap_err().contains("too late"));
    assert_eq!(s.user().await.confirmed_keys, []);
}

#[tokio::test]
async fn what_is_forgotten_or_made_up_doesnt_count() {
    let s = site(Takes::default()).await;
    let laptop = browser();
    let (waiting, code) = s.begin(&laptop).await;
    let request = confirm(&waiting, answer(&code, &laptop));
    assert_eq!(s.ask(request, Some(&laptop)).await, Ok(()));
    let kept = s.user().await.confirmed_keys;
    assert_eq!(kept.len(), 1);

    let put = async |keys: Vec<KnownDevice>| {
        let mut user = s.h.raw.user(s.h.user.id).await.unwrap().unwrap();
        user.confirmed_keys = keys;
        s.h.raw.update_user(user).await.unwrap();
    };
    // For another key.
    let mallory = browser();
    let name = |key: &App| {
        let key = key.0.verifying_key().kid();
        hash::fingerprint(&format!("iams-key:{}:{key}", s.h.user.id))
    };
    assert_eq!(kept[0].fingerprint, name(&laptop));
    let mut other = kept[0].clone();
    other.fingerprint = name(&mallory);
    put(vec![other.clone()]).await;
    assert!(!s.is_confirmed(&mallory).await);
    // The authority signs which browsers an account knows, too, and the server chooses
    // what it calls those.
    let ticket_for = |fingerprint: String| {
        let user = Box::new(s.h.user.clone());
        ask(&s.h.setup).know_browser(user, fingerprint, Proof::Setup)
    };
    let known = ticket_for(name(&mallory)).unwrap();
    put(vec![known]).await;
    assert!(!s.is_confirmed(&mallory).await);
    put(kept.clone()).await;
    assert!(s.is_confirmed(&laptop).await);

    // "This wasn't me" again. Then somebody puts it back.
    let mut user = s.user().await;
    user.forget_places_but(None);
    assert_eq!(user.confirmed_keys, []);
    s.h.put_user(user).await;
    assert_eq!(s.user().await.confirmed_keys, []);
    put(kept).await;
    assert!(!s.is_confirmed(&laptop).await);
}

/// By the time that they have read their mail, they may be somewhere else.
#[tokio::test]
async fn the_other_policies_still_hold_when_the_link_is_opened() {
    let office = Takes {
        networks: vec!["203.0.113.0/24".into()],
        ..Takes::default()
    };
    let s = site(office).await;
    let laptop = browser();
    let (waiting, code) = s.begin(&laptop).await;
    let request = confirm(&waiting, answer(&code, &laptop));
    let there = s.ask_from(request.clone(), Some(&laptop), CAFE).await;
    assert!(matches!(there, Err(TokenError::OAuth(e)) if e.description.contains("policy")));
    assert_eq!(s.user().await.confirmed_keys, []);
    assert_eq!(s.recorded("account.browser_confirmed"), []);
    // Back in the office, the link is still good.
    assert_eq!(s.ask(request, Some(&laptop)).await, Ok(()));

    // Nobody gets mail who couldn't get in anyway.
    let request = s.sign_in(CONSOLE, SCOPE_ADMIN_USERS).await;
    let there = s.ask_from(request, Some(&browser()), CAFE).await;
    assert!(matches!(there, Err(TokenError::OAuth(e)) if e.description.contains("policy")));
    assert_eq!(s.inbox.code(), None);
}
