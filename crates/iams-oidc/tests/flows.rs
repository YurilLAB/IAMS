//! End-to-end protocol tests against the provider (no HTTP).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use iams_audit::Outcome;
use iams_core::ManualClock;
use iams_core::model::{Browser, TotpEnrollment};
use iams_crypto::jwt::{self, JwtError, Validation};
use iams_crypto::{b64, hash};
use iams_mfa::{recovery, totp};
use iams_oidc::authorize::{AuthorizeOutcome, AuthorizeParams};
use iams_oidc::bearer::BearerError;
use iams_oidc::claims::IdClaims;
use iams_oidc::login::{self, LoginOutcome, PasswordForm, SecondFactorForm};
use iams_oidc::token::{BasicCredentials, TokenError, TokenRequest};

#[tokio::test]
async fn authorization_code_flow_issues_valid_tokens() {
    let h = harness().await;
    let tokens = sign_in_web(&h, "openid profile email offline_access").await;
    assert_eq!(tokens.token_type, "Bearer");
    assert!(tokens.refresh_token.is_some());

    let claims = h.p.verify_access_token(&tokens.access_token).unwrap();
    assert_eq!(claims.sub, h.user.id);
    assert_eq!(claims.client_id, "web");
    assert!(claims.has_scope("email"));

    let id: IdClaims = jwt::decode(
        &h.p.keys,
        tokens.id_token.as_deref().unwrap(),
        &Validation {
            issuer: ISSUER,
            audience: "web",
            typ: jwt::TYP_ID_TOKEN,
            now: START,
            leeway: 0,
        },
    )
    .unwrap();
    assert_eq!(id.nonce.as_deref(), Some("n0nce"));
    assert_eq!(id.amr, vec!["pwd"]);
    assert_eq!(id.email.as_deref(), Some("alice@acme.example"));
    assert_eq!(id.preferred_username.as_deref(), Some("alice"));

    let info =
        h.p.userinfo(Some(format!("Bearer {}", tokens.access_token).as_str()))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(info["sub"], h.user.id.to_string());
    assert_eq!(info["email"], "alice@acme.example");

    // An ID token is not an access token.
    assert_eq!(
        h.p.verify_access_token(tokens.id_token.as_deref().unwrap())
            .unwrap_err(),
        JwtError::WrongType
    );

    let records = h.audit.records();
    // What was set up at the start is on record as well.
    let since = records.iter().skip_while(|r| r.actor == "system");
    let actions: Vec<_> = since.map(|r| r.action.as_str()).collect();
    let run = "system.run_began";
    assert_eq!(actions, ["auth.password", "auth.login", "oauth.token", run]);
    assert!(iams_audit::verify(&[7; 32], &h.audit.records()).is_ok());
}

#[tokio::test]
async fn scopes_control_claims_and_refresh_tokens() {
    let h = harness().await;
    let tokens = sign_in_web(&h, "openid").await;
    assert!(tokens.refresh_token.is_none());
    let info =
        h.p.userinfo(Some(format!("Bearer {}", tokens.access_token).as_str()))
            .await
            .unwrap()
            .unwrap();
    assert!(info.get("email").is_none());
    assert!(info.get("preferred_username").is_none());
}

#[tokio::test]
async fn public_client_with_pkce() {
    let h = harness().await;
    let (verifier, challenge) = pkce();
    let (pending, cookie) = start(&h, "spa", SPA_REDIRECT, "openid", &challenge).await;
    let code = code_from(password(&h, &pending, &cookie, PASSWORD).await);
    let mut req = code_request(&code, &verifier, SPA_REDIRECT);
    req.client_id = Some("spa".into());
    assert!(h.p.token(req, None, None).await.is_ok());
}

#[tokio::test]
async fn authorize_rejects_bad_clients_without_redirecting() {
    let h = harness().await;
    let (_, challenge) = pkce();
    for p in [
        params("nope", WEB_REDIRECT, "openid", &challenge),
        params("web", "https://evil.example/cb", "openid", &challenge),
        params(
            "web",
            "https://app.acme.example/callback/extra",
            "openid",
            &challenge,
        ),
        AuthorizeParams {
            redirect_uri: None,
            ..params("web", WEB_REDIRECT, "openid", &challenge)
        },
    ] {
        assert!(matches!(
            h.p.authorize(p).await.unwrap(),
            AuthorizeOutcome::Reject(_)
        ));
    }
}

#[tokio::test]
async fn authorize_redirects_protocol_errors_to_the_client() {
    let h = harness().await;
    let (_, challenge) = pkce();
    let cases = [
        (
            AuthorizeParams {
                code_challenge_method: Some("plain".into()),
                ..params("web", WEB_REDIRECT, "openid", &challenge)
            },
            "invalid_request",
        ),
        (
            AuthorizeParams {
                code_challenge: None,
                ..params("web", WEB_REDIRECT, "openid", &challenge)
            },
            "invalid_request",
        ),
        (
            AuthorizeParams {
                response_type: Some("token".into()),
                ..params("web", WEB_REDIRECT, "openid", &challenge)
            },
            "unsupported_response_type",
        ),
        (
            params("web", WEB_REDIRECT, "openid admin", &challenge),
            "invalid_scope",
        ),
        (
            AuthorizeParams {
                prompt: Some("none".into()),
                ..params("web", WEB_REDIRECT, "openid", &challenge)
            },
            "login_required",
        ),
    ];
    for (p, want) in cases {
        match h.p.authorize(p).await.unwrap() {
            AuthorizeOutcome::RedirectError(url) => {
                assert!(url.starts_with(WEB_REDIRECT));
                assert_eq!(query_param(&url, "error").as_deref(), Some(want));
                assert_eq!(query_param(&url, "state").as_deref(), Some("st4te"));
                assert_eq!(query_param(&url, "iss").as_deref(), Some(ISSUER));
            }
            other => panic!("expected redirect error {want}, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn login_flow_is_bound_to_the_starting_browser() {
    let h = harness().await;
    let (_, challenge) = pkce();
    let (pending, _cookie) = start(&h, "web", WEB_REDIRECT, "openid", &challenge).await;
    // Login CSRF: attacker's flow handle submitted from a browser without its cookie.
    assert_eq!(
        password(&h, &pending, "attacker-cannot-know-this", PASSWORD).await,
        LoginOutcome::Failed(login::MSG_EXPIRED)
    );
    let no_cookie =
        h.p.submit_password(
            PasswordForm {
                pending: pending.clone(),
                username: "alice".into(),
                password: PASSWORD.into(),
                sealed: String::new(),
            },
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(no_cookie, LoginOutcome::Failed(login::MSG_EXPIRED));
}

#[tokio::test]
async fn login_flow_expires() {
    let h = harness().await;
    let (_, challenge) = pkce();
    let (pending, cookie) = start(&h, "web", WEB_REDIRECT, "openid", &challenge).await;
    h.clock.advance(h.p.config.login_ttl + 1);
    assert_eq!(
        password(&h, &pending, &cookie, PASSWORD).await,
        LoginOutcome::Failed(login::MSG_EXPIRED)
    );
}

#[tokio::test]
async fn wrong_password_unknown_user_and_flow_attempt_limit() {
    let h = harness().await;
    let (_, challenge) = pkce();
    let (pending, cookie) = start(&h, "web", WEB_REDIRECT, "openid", &challenge).await;
    let unknown =
        h.p.submit_password(
            PasswordForm {
                pending: pending.clone(),
                username: "nobody".into(),
                password: PASSWORD.into(),
                sealed: String::new(),
            },
            Some(&cookie),
            None,
        )
        .await
        .unwrap();
    let wrong = password(&h, &pending, &cookie, "wrong password here").await;
    // Same message either way: no account enumeration.
    for outcome in [&unknown, &wrong] {
        assert!(matches!(
            outcome,
            LoginOutcome::PasswordForm {
                error: Some(login::MSG_BAD_CREDENTIALS),
                ..
            }
        ));
    }
    for _ in 0..2 {
        password(&h, &pending, &cookie, "wrong password here").await;
    }
    assert_eq!(
        password(&h, &pending, &cookie, "wrong password here").await,
        LoginOutcome::Failed(login::MSG_TOO_MANY)
    );
    assert_eq!(
        password(&h, &pending, &cookie, PASSWORD).await,
        LoginOutcome::Failed(login::MSG_EXPIRED)
    );
}

#[tokio::test]
async fn account_lockout_survives_new_flows() {
    let h = harness().await;
    let (_, challenge) = pkce();
    for _ in 0..5 {
        let (pending, cookie) = start(&h, "web", WEB_REDIRECT, "openid", &challenge).await;
        password(&h, &pending, &cookie, "wrong password here").await;
    }
    // Correct password is now refused with the generic message.
    let (pending, cookie) = start(&h, "web", WEB_REDIRECT, "openid", &challenge).await;
    assert!(matches!(
        password(&h, &pending, &cookie, PASSWORD).await,
        LoginOutcome::PasswordForm {
            error: Some(login::MSG_BAD_CREDENTIALS),
            ..
        }
    ));
    assert!(h.audit.records().iter().any(|r| r.action == "auth.lockout"));
    // After the lock expires the user can sign in.
    h.clock.advance(h.p.config.lockout.lock_secs);
    let (pending, cookie) = start(&h, "web", WEB_REDIRECT, "openid", &challenge).await;
    assert!(matches!(
        password(&h, &pending, &cookie, PASSWORD).await,
        LoginOutcome::Redirect(_, _)
    ));
}

#[tokio::test]
async fn token_endpoint_enforces_pkce_redirect_and_client_binding() {
    let h = harness().await;
    let (verifier, challenge) = pkce();

    // Wrong verifier.
    let (pending, cookie) = start(&h, "web", WEB_REDIRECT, "openid", &challenge).await;
    let code = code_from(password(&h, &pending, &cookie, PASSWORD).await);
    let (other_verifier, _) = pkce();
    assert_eq!(
        oauth_error(
            h.p.token(
                code_request(&code, &other_verifier, WEB_REDIRECT),
                web_creds(&h),
                None
            )
            .await
        ),
        "invalid_grant"
    );

    // Redirect URI mismatch.
    let (pending, cookie) = start(&h, "web", WEB_REDIRECT, "openid", &challenge).await;
    let code = code_from(password(&h, &pending, &cookie, PASSWORD).await);
    assert_eq!(
        oauth_error(
            h.p.token(
                code_request(&code, &verifier, "https://app.acme.example/other"),
                web_creds(&h),
                None
            )
            .await
        ),
        "invalid_grant"
    );

    // Code issued to `web` redeemed by `spa`.
    let (pending, cookie) = start(&h, "web", WEB_REDIRECT, "openid", &challenge).await;
    let code = code_from(password(&h, &pending, &cookie, PASSWORD).await);
    let mut req = code_request(&code, &verifier, WEB_REDIRECT);
    req.client_id = Some("spa".into());
    assert_eq!(
        oauth_error(h.p.token(req, None, None).await),
        "invalid_grant"
    );

    // Expired code.
    let (pending, cookie) = start(&h, "web", WEB_REDIRECT, "openid", &challenge).await;
    let code = code_from(password(&h, &pending, &cookie, PASSWORD).await);
    h.clock.advance(h.p.config.code_ttl + 1);
    assert_eq!(
        oauth_error(
            h.p.token(
                code_request(&code, &verifier, WEB_REDIRECT),
                web_creds(&h),
                None
            )
            .await
        ),
        "invalid_grant"
    );
}

#[tokio::test]
async fn client_authentication() {
    let h = harness().await;
    let (verifier, _) = pkce();
    let req = || code_request("whatever", &verifier, WEB_REDIRECT);

    let bad_secret = Some(BasicCredentials {
        client_id: "web".into(),
        client_secret: "wrong".into(),
    });
    match h.p.token(req(), bad_secret, None).await {
        Err(TokenError::OAuth(e)) => {
            assert_eq!(e.error, "invalid_client");
            assert_eq!(e.status, 401);
            assert!(e.basic_challenge);
        }
        other => panic!("{other:?}"),
    }
    // Confidential client without a secret.
    let mut r = req();
    r.client_id = Some("web".into());
    assert_eq!(
        oauth_error(h.p.token(r, None, None).await),
        "invalid_client"
    );
    // Public client sending a secret.
    let mut r = req();
    r.client_id = Some("spa".into());
    r.client_secret = Some("x".into());
    assert_eq!(
        oauth_error(h.p.token(r, None, None).await),
        "invalid_client"
    );
    // Two methods at once.
    let mut r = req();
    r.client_secret = Some(h.web_secret.as_str().into());
    assert_eq!(
        oauth_error(h.p.token(r, web_creds(&h), None).await),
        "invalid_request"
    );
    // client_secret_post works.
    let mut r = req();
    r.client_id = Some("web".into());
    r.client_secret = Some(h.web_secret.as_str().into());
    assert_eq!(oauth_error(h.p.token(r, None, None).await), "invalid_grant");
}

#[tokio::test]
async fn code_replay_revokes_issued_refresh_tokens() {
    let h = harness().await;
    let (verifier, challenge) = pkce();
    let (pending, cookie) =
        start(&h, "web", WEB_REDIRECT, "openid offline_access", &challenge).await;
    let code = code_from(password(&h, &pending, &cookie, PASSWORD).await);
    let first =
        h.p.token(
            code_request(&code, &verifier, WEB_REDIRECT),
            web_creds(&h),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        oauth_error(
            h.p.token(
                code_request(&code, &verifier, WEB_REDIRECT),
                web_creds(&h),
                None
            )
            .await
        ),
        "invalid_grant"
    );
    let refresh = TokenRequest {
        grant_type: Some("refresh_token".into()),
        refresh_token: first.refresh_token.map(Into::into),
        ..TokenRequest::default()
    };
    assert_eq!(
        oauth_error(h.p.token(refresh, web_creds(&h), None).await),
        "invalid_grant"
    );
    let replay = h
        .audit
        .records()
        .into_iter()
        .find(|r| r.action == "oauth.code_replay")
        .unwrap();
    assert_eq!(replay.outcome, Outcome::Denied);
    assert_eq!(replay.details["revoked_refresh_tokens"], "1");
}

#[tokio::test]
async fn refresh_tokens_rotate_and_reuse_kills_the_family() {
    let h = harness().await;
    let tokens = sign_in_web(&h, "openid offline_access").await;
    let rt1 = tokens.refresh_token.unwrap();
    let refresh = |rt: &str| TokenRequest {
        grant_type: Some("refresh_token".into()),
        refresh_token: Some(rt.into()),
        ..TokenRequest::default()
    };

    let second = h.p.token(refresh(&rt1), web_creds(&h), None).await.unwrap();
    let rt2 = second.refresh_token.unwrap();
    assert_ne!(rt1, rt2);
    assert!(second.id_token.is_some());

    // Attacker replays the old token: invalid, and rt2 dies with it.
    assert_eq!(
        oauth_error(h.p.token(refresh(&rt1), web_creds(&h), None).await),
        "invalid_grant"
    );
    assert_eq!(
        oauth_error(h.p.token(refresh(&rt2), web_creds(&h), None).await),
        "invalid_grant"
    );
    assert!(
        h.audit
            .records()
            .iter()
            .any(|r| r.action == "oauth.refresh_reuse")
    );
}

#[tokio::test]
async fn refresh_scope_can_narrow_but_not_widen() {
    let h = harness().await;
    let rt = sign_in_web(&h, "openid email offline_access")
        .await
        .refresh_token
        .unwrap();
    let narrow = TokenRequest {
        grant_type: Some("refresh_token".into()),
        refresh_token: Some(rt.into()),
        scope: Some("openid".into()),
        ..TokenRequest::default()
    };
    let resp = h.p.token(narrow, web_creds(&h), None).await.unwrap();
    assert_eq!(resp.scope, "openid");
    // The rotated refresh token keeps the original grant.
    let widen = TokenRequest {
        grant_type: Some("refresh_token".into()),
        refresh_token: resp.refresh_token.map(Into::into),
        scope: Some("openid profile".into()),
        ..TokenRequest::default()
    };
    assert_eq!(
        oauth_error(h.p.token(widen, web_creds(&h), None).await),
        "invalid_scope"
    );
}

#[tokio::test]
async fn refresh_has_an_absolute_lifetime() {
    let h = harness().await;
    let rt = sign_in_web(&h, "openid offline_access")
        .await
        .refresh_token
        .unwrap();
    h.clock.advance(h.p.config.refresh_token_ttl - 10);
    let resp =
        h.p.token(
            TokenRequest {
                grant_type: Some("refresh_token".into()),
                refresh_token: Some(rt.into()),
                ..TokenRequest::default()
            },
            web_creds(&h),
            None,
        )
        .await
        .unwrap();
    h.clock.advance(20);
    let expired = TokenRequest {
        grant_type: Some("refresh_token".into()),
        refresh_token: resp.refresh_token.map(Into::into),
        ..TokenRequest::default()
    };
    assert_eq!(
        oauth_error(h.p.token(expired, web_creds(&h), None).await),
        "invalid_grant"
    );
}

#[tokio::test]
async fn disabled_users_lose_access() {
    let h = harness().await;
    let tokens = sign_in_web(&h, "openid offline_access").await;
    let mut user = h.p.store.user(h.user.id).await.unwrap().unwrap();
    user.status = iams_core::model::UserStatus::Disabled;
    h.put_user(user).await;
    assert_eq!(
        h.p.userinfo(Some(format!("Bearer {}", tokens.access_token).as_str()))
            .await
            .unwrap()
            .unwrap_err(),
        BearerError::InactiveUser
    );
    let refresh = TokenRequest {
        grant_type: Some("refresh_token".into()),
        refresh_token: tokens.refresh_token.map(Into::into),
        ..TokenRequest::default()
    };
    assert_eq!(
        oauth_error(h.p.token(refresh, web_creds(&h), None).await),
        "invalid_grant"
    );
}

#[tokio::test]
async fn revocation_kills_the_family_and_is_client_bound() {
    let h = harness().await;
    let rt = sign_in_web(&h, "openid offline_access")
        .await
        .refresh_token
        .unwrap();
    // Another client cannot revoke it.
    h.p.revoke(
        iams_oidc::token::RevokeRequest {
            token: Some(rt.as_str().into()),
            client_id: Some("spa".into()),
            ..Default::default()
        },
        None,
        None,
    )
    .await
    .unwrap();
    assert!(
        !h.p.store
            .refresh(&hash::fingerprint(&rt))
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    // The owner can.
    h.p.revoke(
        iams_oidc::token::RevokeRequest {
            token: Some(rt.as_str().into()),
            ..Default::default()
        },
        web_creds(&h),
        None,
    )
    .await
    .unwrap();
    assert!(
        h.p.store
            .refresh(&hash::fingerprint(&rt))
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
}

#[tokio::test]
async fn bearer_tokens_need_the_right_scope_and_issuer() {
    let h = harness().await;
    let tokens = sign_in_web(&h, "openid").await;
    let header = format!("Bearer {}", tokens.access_token);
    assert!(matches!(
        h.p.authenticate_bearer(Some(header.as_str()), "iams:admin")
            .await
            .unwrap(),
        Err(BearerError::InsufficientScope("iams:admin"))
    ));
    // Token signed by a different key ring (e.g. another IAMS deployment).
    let other = harness().await;
    let foreign = sign_in_web(&other, "openid").await;
    assert!(matches!(
        h.p.authenticate_bearer(
            Some(format!("Bearer {}", foreign.access_token).as_str()),
            "openid"
        )
        .await
        .unwrap(),
        Err(BearerError::InvalidToken(JwtError::UnknownKey))
    ));
    h.clock
        .advance(h.p.config.access_token_ttl + h.p.config.leeway + 1);
    assert!(matches!(
        h.p.authenticate_bearer(Some(header.as_str()), "openid")
            .await
            .unwrap(),
        Err(BearerError::InvalidToken(JwtError::Expired))
    ));
}

async fn enroll_totp(h: &H) -> (Vec<u8>, Vec<String>) {
    let secret = totp::generate_secret().to_vec();
    let codes = recovery::generate(3);
    let mut user = h.p.store.user(h.user.id).await.unwrap().unwrap();
    user.mfa.totp = Some(TotpEnrollment {
        sealed_secret: h.sealed_seed(user.id, &secret),
        last_used_step: None,
        enrolled_at: START,
        counts_from: 0,
    });
    user.mfa.recovery_hashes = codes.hashes;
    h.put_user(user).await;
    (secret, codes.plaintext)
}

async fn second_factor(h: &H, pending: &str, cookie: &str, code: &str) -> LoginOutcome {
    h.p.submit_second_factor(
        SecondFactorForm {
            pending: pending.into(),
            code: code.into(),
        },
        Some(cookie),
        None,
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn totp_second_factor_flow() {
    let h = harness().await;
    let (secret, _) = enroll_totp(&h).await;
    let (verifier, challenge) = pkce();
    let (pending, cookie) = start(&h, "web", WEB_REDIRECT, "openid", &challenge).await;
    assert!(matches!(
        password(&h, &pending, &cookie, PASSWORD).await,
        LoginOutcome::SecondFactorForm { error: None, .. }
    ));
    // The password step alone cannot produce a code: password form is closed.
    assert_eq!(
        password(&h, &pending, &cookie, PASSWORD).await,
        LoginOutcome::Failed(login::MSG_EXPIRED)
    );
    assert!(matches!(
        second_factor(&h, &pending, &cookie, "000000").await,
        LoginOutcome::SecondFactorForm {
            error: Some(login::MSG_BAD_CODE),
            ..
        }
    ));
    let code = totp::code_at(&secret, START, &h.p.config.totp);
    let auth_code = code_from(second_factor(&h, &pending, &cookie, &code).await);
    let tokens =
        h.p.token(
            code_request(&auth_code, &verifier, WEB_REDIRECT),
            web_creds(&h),
            None,
        )
        .await
        .unwrap();
    let id: IdClaims = jwt::decode(
        &h.p.keys,
        tokens.id_token.as_deref().unwrap(),
        &Validation {
            issuer: ISSUER,
            audience: "web",
            typ: jwt::TYP_ID_TOKEN,
            now: START,
            leeway: 0,
        },
    )
    .unwrap();
    assert_eq!(id.amr, vec!["pwd", "otp", "mfa"]);

    // The same TOTP code cannot be replayed in a new sign-in.
    let (pending, cookie) = start(&h, "web", WEB_REDIRECT, "openid", &challenge).await;
    password(&h, &pending, &cookie, PASSWORD).await;
    assert!(matches!(
        second_factor(&h, &pending, &cookie, &code).await,
        LoginOutcome::SecondFactorForm {
            error: Some(login::MSG_BAD_CODE),
            ..
        }
    ));
}

#[tokio::test]
async fn recovery_codes_work_once() {
    let h = harness().await;
    let (_, codes) = enroll_totp(&h).await;
    let (_, challenge) = pkce();
    let (pending, cookie) = start(&h, "web", WEB_REDIRECT, "openid", &challenge).await;
    password(&h, &pending, &cookie, PASSWORD).await;
    assert!(matches!(
        second_factor(&h, &pending, &cookie, &codes[0]).await,
        LoginOutcome::Redirect(_, _)
    ));
    let (pending, cookie) = start(&h, "web", WEB_REDIRECT, "openid", &challenge).await;
    password(&h, &pending, &cookie, PASSWORD).await;
    assert!(matches!(
        second_factor(&h, &pending, &cookie, &codes[0]).await,
        LoginOutcome::SecondFactorForm {
            error: Some(login::MSG_BAD_CODE),
            ..
        }
    ));
    let user = h.p.store.user(h.user.id).await.unwrap().unwrap();
    assert_eq!(user.mfa.recovery_hashes.len(), 2);
}

#[tokio::test]
async fn totp_guessing_locks_the_account_even_with_the_password() {
    let h = harness().await;
    enroll_totp(&h).await;
    let (_, challenge) = pkce();
    let mut locked = false;
    // Each new flow re-enters the password, which must NOT reset the counter.
    for _ in 0..3 {
        let (pending, cookie) = start(&h, "web", WEB_REDIRECT, "openid", &challenge).await;
        if !matches!(
            password(&h, &pending, &cookie, PASSWORD).await,
            LoginOutcome::SecondFactorForm { .. }
        ) {
            locked = true;
            break;
        }
        for _ in 0..2 {
            if second_factor(&h, &pending, &cookie, "000000").await
                == LoginOutcome::Failed(login::MSG_TOO_MANY)
            {
                locked = true;
            }
        }
    }
    assert!(locked, "TOTP brute force must trigger the account lockout");
    let user = h.p.store.user(h.user.id).await.unwrap().unwrap();
    assert!(user.is_locked(Browser::New, h.clock.now_for_test()));
}

trait NowForTest {
    fn now_for_test(&self) -> u64;
}
impl NowForTest for ManualClock {
    fn now_for_test(&self) -> u64 {
        iams_core::Clock::now(self)
    }
}

#[tokio::test]
async fn discovery_document() {
    let h = harness().await;
    let d = h.p.discovery();
    assert_eq!(d["issuer"], ISSUER);
    assert_eq!(d["token_endpoint"], format!("{ISSUER}/token"));
    assert_eq!(
        d["code_challenge_methods_supported"],
        serde_json::json!(["S256"])
    );
    assert_eq!(
        d["id_token_signing_alg_values_supported"],
        serde_json::json!(["EdDSA"])
    );
    let jwks = h.p.jwks();
    assert_eq!(jwks["keys"][0]["kid"], h.p.keys.active().kid());
    assert!(b64::decode(jwks["keys"][0]["x"].as_str().unwrap()).is_some());
}
