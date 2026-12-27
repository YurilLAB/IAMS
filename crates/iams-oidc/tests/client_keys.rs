//! Applications that sign in with a key instead of a secret (`private_key_jwt`).

#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;

use common::*;
use iams_core::model::{ClientKind, OAuthClient};
use iams_crypto::client_key::{ASSERTION_TYPE, ClientKey};
use iams_crypto::{Algorithm, SigningKey, b64};
use iams_oidc::authority::Proof;
use iams_oidc::defence::APPLICATION_ELSEWHERE;
use iams_oidc::introspect::IntrospectRequest;
use iams_oidc::token::{BasicCredentials, RevokeRequest, TokenError, TokenRequest};
use serde_json::{Value, json};

fn public(keys: &[&SigningKey]) -> ClientKind {
    let jwks: Vec<_> = keys
        .iter()
        .map(|k| k.verifying_key().jwk().clone())
        .collect();
    let keys = ClientKey::all(&jwks).unwrap();
    ClientKind::Keys {
        keys: keys.iter().map(|k| k.jwk().to_string()).collect(),
    }
}

/// The application `web`, with a key from now on.
async fn with_key(h: &H, keys: &[&SigningKey]) -> OAuthClient {
    let web = h.p.store.client("web").await.unwrap().unwrap();
    let web = OAuthClient {
        kind: public(keys),
        ..web
    };
    let web = ask(&h.setup)
        .change_client(None, web, Proof::Setup)
        .unwrap();
    h.raw.update_client(web.clone()).await.unwrap();
    web
}

fn claims(h: &H, id: &str) -> Value {
    let now = h.p.now();
    json!({ "iss": "web", "sub": "web", "aud": ISSUER, "jti": id, "iat": now, "exp": now + 60 })
}

fn sign(key: &SigningKey, claims: &Value) -> String {
    let header = json!({ "alg": key.alg().as_str(), "typ": "JWT" });
    let text = [&header, claims].map(|part| b64::encode(part.to_string()));
    let text = text.join(".");
    let sig = b64::encode(key.sign(text.as_bytes()));
    format!("{text}.{sig}")
}

fn with(assertion: &str, request: TokenRequest) -> TokenRequest {
    TokenRequest {
        client_assertion_type: Some(ASSERTION_TYPE.into()),
        client_assertion: Some(assertion.into()),
        ..request
    }
}

fn renew(token: &str) -> TokenRequest {
    TokenRequest {
        grant_type: Some("refresh_token".into()),
        refresh_token: Some(token.into()),
        ..TokenRequest::default()
    }
}

/// What the log says about the last application that wasn't let in.
fn reason(h: &H) -> String {
    let records = h.audit.records();
    let last = records
        .iter()
        .rev()
        .find(|r| r.action == "oauth.client_auth");
    last.unwrap().details["reason"].clone()
}

#[tokio::test]
async fn an_application_signs_in_with_its_key_everywhere() {
    for alg in [Algorithm::EdDSA, Algorithm::ES256] {
        let h = harness().await;
        let key = SigningKey::generate(alg);
        with_key(&h, &[&key]).await;
        let fresh = |id: &str| sign(&key, &claims(&h, id));

        let (verifier, challenge) = pkce();
        let scope = "openid offline_access";
        let (pending, cookie) = start(&h, "web", WEB_REDIRECT, scope, &challenge).await;
        let code = code_from(password(&h, &pending, &cookie, PASSWORD).await);
        let request = code_request(&code, &verifier, WEB_REDIRECT);
        let tokens =
            h.p.token(with(&fresh("1"), request), None, None)
                .await
                .unwrap();

        let request = with(&fresh("2"), renew(tokens.refresh_token.as_deref().unwrap()));
        // Some libraries send that as well.
        let request = TokenRequest {
            client_id: Some("web".into()),
            ..request
        };
        let tokens = h.p.token(request, None, None).await.unwrap();

        let describe = |id: &str, token: &str| IntrospectRequest {
            token: Some(token.into()),
            client_assertion_type: Some(ASSERTION_TYPE.into()),
            client_assertion: Some(fresh(id).as_str().into()),
            ..IntrospectRequest::default()
        };
        let refresh = tokens.refresh_token.unwrap();
        for (id, token) in [("3", &tokens.access_token), ("4", &refresh)] {
            let found = h.p.introspect(describe(id, token), None, None).await;
            assert_eq!(found.unwrap()["active"], true);
        }
        let request = RevokeRequest {
            token: Some(refresh.as_str().into()),
            client_assertion_type: Some(ASSERTION_TYPE.into()),
            client_assertion: Some(fresh("5").as_str().into()),
            ..RevokeRequest::default()
        };
        h.p.revoke(request, None, None).await.unwrap();
        let found = h.p.introspect(describe("6", &refresh), None, None).await;
        assert_eq!(found.unwrap()["active"], false);
    }
}

#[tokio::test]
async fn what_an_application_has_signed_counts_once() {
    let h = harness().await;
    let refresh = sign_in_web(&h, "openid offline_access")
        .await
        .refresh_token
        .unwrap();
    let key = SigningKey::generate(Algorithm::ES256);
    with_key(&h, &[&key]).await;
    let assertion = sign(&key, &claims(&h, "one"));
    let tokens =
        h.p.token(with(&assertion, renew(&refresh)), None, None)
            .await
            .unwrap();
    let refresh = tokens.refresh_token.unwrap();

    let again = || h.p.token(with(&assertion, renew(&refresh)), None, None);
    assert_eq!(oauth_error(again().await), "invalid_client");
    assert_eq!(reason(&h), "assertion_used_before");
    // Neither somewhere else, nor with another signature or other dates.
    let request = IntrospectRequest {
        token: Some(tokens.access_token.as_str().into()),
        client_assertion_type: Some(ASSERTION_TYPE.into()),
        client_assertion: Some(assertion.as_str().into()),
        ..IntrospectRequest::default()
    };
    let found = h.p.introspect(request, None, None).await;
    assert!(matches!(found, Err(TokenError::OAuth(e)) if e.error == "invalid_client"));
    h.clock.advance(30);
    let similar = sign(&key, &claims(&h, "one"));
    let r = h.p.token(with(&similar, renew(&refresh)), None, None).await;
    assert_eq!(oauth_error(r), "invalid_client");
    // As long as it could count at all.
    h.clock.advance(60 + 60 - 30);
    assert_eq!(oauth_error(again().await), "invalid_client");
    assert_eq!(reason(&h), "assertion_used_before");
    h.clock.advance(1);
    assert_eq!(oauth_error(again().await), "invalid_client");
    assert_eq!(reason(&h), "assertion_expired");
    // None of that has cost anybody their sign-in.
    let next = sign(&key, &claims(&h, "two"));
    h.p.token(with(&next, renew(&refresh)), None, None)
        .await
        .unwrap();
}

#[tokio::test]
async fn nobody_else_is_this_application() {
    let h = harness().await;
    let refresh = sign_in_web(&h, "openid offline_access")
        .await
        .refresh_token
        .unwrap();
    let (key, other) = (
        SigningKey::generate(Algorithm::ES256),
        SigningKey::generate(Algorithm::ES256),
    );
    with_key(&h, &[&key]).await;
    let change = |name: &str, value: Value| {
        let mut claims = claims(&h, name);
        claims[name] = value;
        sign(&key, &claims)
    };
    let now = h.p.now();
    let token_endpoint = format!("{ISSUER}/token");
    let tries = [
        (
            sign(&other, &claims(&h, "x")),
            "assertion_with_bad_signature",
        ),
        (change("iss", json!("spa")), "assertion_of_somebody_else"),
        // What a server that the application also trusts could have it sign.
        (
            change("aud", json!("https://evil.example")),
            "assertion_for_somebody_else",
        ),
        (
            change("aud", json!([ISSUER, "https://evil.example"])),
            "assertion_for_somebody_else",
        ),
        (
            change("aud", json!(token_endpoint)),
            "assertion_for_somebody_else",
        ),
        (change("exp", json!(now - 61)), "assertion_expired"),
        (
            change("exp", json!(now + 3600)),
            "assertion_good_for_too_long",
        ),
        (change("jti", Value::Null), "assertion_without_id"),
        ("a.b.c".into(), "assertion_malformed"),
    ];
    for (assertion, why) in tries {
        let request = TokenRequest {
            client_id: Some("web".into()),
            ..with(&assertion, renew(&refresh))
        };
        assert_eq!(
            oauth_error(h.p.token(request, None, None).await),
            "invalid_client",
            "{why}"
        );
        assert_eq!(reason(&h), why);
    }
    // Its key is only for itself.
    for name in ["spa", "nobody"] {
        let mut as_other = claims(&h, name);
        (as_other["iss"], as_other["sub"]) = (json!(name), json!(name));
        let request = with(&sign(&key, &as_other), renew(&refresh));
        assert_eq!(
            oauth_error(h.p.token(request, None, None).await),
            "invalid_client"
        );
    }
    // Two ways at once, or half of one, are a mistake.
    let good = || sign(&key, &claims(&h, "good"));
    let basic = || BasicCredentials {
        client_id: "web".into(),
        client_secret: h.web_secret.as_str().into(),
    };
    let unclear = [
        (with(&good(), renew(&refresh)), Some(basic())),
        (
            TokenRequest {
                client_secret: Some(h.web_secret.as_str().into()),
                ..with(&good(), renew(&refresh))
            },
            None,
        ),
        (
            TokenRequest {
                client_id: Some("spa".into()),
                ..with(&good(), renew(&refresh))
            },
            None,
        ),
        (
            TokenRequest {
                client_assertion_type: None,
                ..with(&good(), renew(&refresh))
            },
            None,
        ),
        (
            TokenRequest {
                client_assertion_type: Some(
                    "urn:ietf:params:oauth:client-assertion-type:saml2-bearer".into(),
                ),
                ..with(&good(), renew(&refresh))
            },
            None,
        ),
        (
            TokenRequest {
                client_assertion: None,
                ..with(&good(), renew(&refresh))
            },
            None,
        ),
    ];
    for (request, basic) in unclear {
        assert_eq!(
            oauth_error(h.p.token(request, basic, None).await),
            "invalid_request"
        );
    }
    h.p.token(with(&good(), renew(&refresh)), None, None)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_key_takes_the_place_of_the_secret() {
    let h = harness().await;
    let refresh = sign_in_web(&h, "openid offline_access")
        .await
        .refresh_token
        .unwrap();
    let key = SigningKey::generate(Algorithm::EdDSA);
    // Not before it is registered.
    let r =
        h.p.token(
            with(&sign(&key, &claims(&h, "0")), renew(&refresh)),
            None,
            None,
        )
        .await;
    assert_eq!(oauth_error(r), "invalid_client");
    assert_eq!(reason(&h), "missing_secret");
    with_key(&h, &[&key]).await;
    let r = h.p.token(renew(&refresh), web_creds(&h), None).await;
    assert_eq!(oauth_error(r), "invalid_client");
    assert_eq!(reason(&h), "missing_assertion");
    let nothing = TokenRequest {
        client_id: Some("web".into()),
        ..renew(&refresh)
    };
    assert_eq!(
        oauth_error(h.p.token(nothing, None, None).await),
        "invalid_client"
    );
    // While a new one takes over, both do.
    let next = SigningKey::generate(Algorithm::ES256);
    with_key(&h, &[&key, &next]).await;
    let mut refresh = refresh;
    for (id, key) in [("1", &key), ("2", &next)] {
        let request = with(&sign(key, &claims(&h, id)), renew(&refresh));
        let tokens = h.p.token(request, None, None).await.unwrap();
        refresh = tokens.refresh_token.unwrap();
    }
    with_key(&h, &[&next]).await;
    let r =
        h.p.token(
            with(&sign(&key, &claims(&h, "3")), renew(&refresh)),
            None,
            None,
        )
        .await;
    assert_eq!(oauth_error(r), "invalid_client");
    assert_eq!(reason(&h), "assertion_with_unknown_key");
}

/// What a thief finds in a backup or on a developer's computer.
#[tokio::test]
async fn a_stolen_secret_is_no_good_outside_the_networks_of_the_application() {
    let h = harness().await;
    let refresh = sign_in_web(&h, "openid offline_access")
        .await
        .refresh_token
        .unwrap();
    let web = h.p.store.client("web").await.unwrap().unwrap();
    let web = OAuthClient {
        networks: vec!["203.0.113.0/28".into(), "2001:db8:5::/48".into()],
        ..web
    };
    let web = ask(&h.setup)
        .change_client(None, web, Proof::Setup)
        .unwrap();
    h.raw.update_client(web.clone()).await.unwrap();

    let wrong_secret = Some(BasicCredentials {
        client_id: "web".into(),
        client_secret: "wrong".into(),
    });
    let token = |token: &str| Some(token.into());
    let from = |ip: &str| Some(ip.to_string());
    let alarms = || {
        let records = h.audit.records();
        let all = records.iter().filter(|r| r.action == APPLICATION_ELSEWHERE);
        all.map(|r| r.source_ip.clone().unwrap_or_default())
            .collect::<Vec<_>>()
    };
    let wrong = h.p.token(renew(&refresh), wrong_secret, from("192.0.2.9"));
    let wrong = format!("{:?}", wrong.await.unwrap_err());
    assert_eq!(alarms().len(), 0, "anybody can send something wrong");

    // Everywhere that IAMS asks for it, and with the same answer.
    let elsewhere = [
        "203.0.113.16",
        "192.0.2.9",
        "2001:db8:6::1",
        "::ffff:192.0.2.9",
    ];
    for ip in elsewhere {
        let r = h.p.token(renew(&refresh), web_creds(&h), from(ip));
        assert_eq!(format!("{:?}", r.await.unwrap_err()), wrong, "{ip}");
        assert_eq!(reason(&h), "wrong_network");
        let request = IntrospectRequest {
            token: token(&refresh),
            ..IntrospectRequest::default()
        };
        let r = h.p.introspect(request, web_creds(&h), Some(ip)).await;
        assert_eq!(format!("{:?}", r.unwrap_err()), wrong, "{ip}");
        let request = RevokeRequest {
            token: token(&refresh),
            ..RevokeRequest::default()
        };
        let r = h.p.revoke(request, web_creds(&h), from(ip)).await;
        assert_eq!(format!("{:?}", r.unwrap_err()), wrong, "{ip}");
    }
    assert_eq!(alarms(), elsewhere.map(|ip| [ip; 3]).concat());
    // Nor if nobody knows where it is.
    for ip in [None, Some("unknown".to_string())] {
        let r = h.p.token(renew(&refresh), web_creds(&h), ip).await;
        assert_eq!(oauth_error(r), "invalid_client");
    }

    // None of that has cost anybody their sign-in.
    let mut refresh = refresh;
    for ip in ["203.0.113.15", "::ffff:203.0.113.1", "2001:db8:5:1::2"] {
        let r = h.p.token(renew(&refresh), web_creds(&h), from(ip));
        refresh = r.await.expect(ip).refresh_token.unwrap();
    }

    // The same goes for its key.
    let key = SigningKey::generate(Algorithm::ES256);
    let web = OAuthClient {
        kind: public(&[&key]),
        ..web
    };
    let web = ask(&h.setup)
        .change_client(None, web, Proof::Setup)
        .unwrap();
    h.raw.update_client(web).await.unwrap();
    let before = alarms().len();
    let signed = |id: &str| with(&sign(&key, &claims(&h, id)), renew(&refresh));
    let r = h.p.token(signed("1"), None, from("192.0.2.9")).await;
    assert_eq!(oauth_error(r), "invalid_client");
    assert_eq!(
        (reason(&h).as_str(), alarms().len()),
        ("wrong_network", before + 1)
    );
    // The thief has used it up.
    let r = h.p.token(signed("1"), None, from("203.0.113.1")).await;
    assert_eq!(oauth_error(r), "invalid_client");
    assert_eq!(alarms().len(), before + 1);
    h.p.token(signed("2"), None, from("203.0.113.1"))
        .await
        .unwrap();
}
