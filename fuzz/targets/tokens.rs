//! Signed tokens, proofs and assertions, from somebody who has a key of their own
//! or none at all. The input is three lines: what it is for, a header and claims.
//!
//! What isn't signed properly must never count, and what is signed only for what
//! it says.

#![no_main]

use std::sync::LazyLock;

use iams_crypto::client_key::{self, ClientKey};
use iams_crypto::dbsc;
use iams_crypto::dpop::{self, testing::App};
use iams_crypto::jwt::{self, Validation};
use iams_crypto::{Algorithm, KeyRing, SealKey, SigningKey, VerifyingKey, b64, hpke};
use libfuzzer_sys::fuzz_target;
use serde_json::{Map, Value};

const ISSUER: &str = "https://id.example";
const NOW: u64 = 1_800_000_000;
const BIND: &str = "https://id.example/session/bind";

struct Keys {
    ring: KeyRing,
    apps: [App; 2],
    typing: hpke::PrivateKey,
}

static KEYS: LazyLock<Keys> = LazyLock::new(|| {
    let key = |alg, n| SigningKey::from_secret_bytes(alg, &[n; 32]).expect("a key");
    Keys {
        ring: KeyRing::new(key(Algorithm::ES256, 1)),
        apps: [App(key(Algorithm::ES256, 2)), App(key(Algorithm::EdDSA, 3))],
        typing: hpke::PrivateKey::derive(&[4; 32]),
    }
});

fn validation() -> Validation<'static> {
    Validation {
        issuer: ISSUER,
        audience: ISSUER,
        typ: "at+jwt",
        now: NOW,
        leeway: 30,
    }
}

fn request(access_token: Option<&str>) -> dpop::Request<'_> {
    dpop::Request {
        method: "POST",
        url: "https://id.example/token",
        access_token,
        now: NOW,
    }
}

fn app_keys() -> Vec<ClientKey> {
    let jwks: Vec<_> = KEYS.apps.iter().map(App::jwk).collect();
    ClientKey::all(&jwks).expect("good keys")
}

fn key_of(app: &App) -> VerifyingKey {
    VerifyingKey::from_jwk(&app.jwk()).expect("a key")
}

/// From somebody without a key that counts.
fn not_signed(text: &str) {
    if let Some(proof) = dbsc::Proof::read(text) {
        assert!(proof.new_key(BIND).is_none(), "{text}");
        assert!(!KEYS.apps.iter().any(|a| proof.is_from(&key_of(a), BIND)));
    }
    assert!(jwt::decode::<Value>(&KEYS.ring, text, &validation()).is_err());
    assert!(dpop::verify(text, &request(None)).is_err(), "{text}");
    let _ = client_key::claimed_client(text);
    assert!(client_key::verify(text, &app_keys(), "portal", ISSUER, NOW).is_err());
    assert!(SealKey::new(&[7; 32]).open(b"fuzz", text).is_err());
    if let Some(message) = b64::decode(text) {
        assert!(KEYS.typing.open(b"info", b"aad", &message).is_none());
    }
    if let Ok(jwk) = serde_json::from_str::<Value>(text)
        && let Ok(key) = ClientKey::from_jwk(&jwk)
    {
        let again = ClientKey::parse(key.jwk()).expect("what was accepted");
        assert_eq!(again.jwk(), key.jwk());
        let kept: Map<String, Value> = serde_json::from_str(key.jwk()).expect("an object");
        assert!(
            ["d", "p", "q", "k"]
                .iter()
                .all(|private| !kept.contains_key(*private))
        );
        // Nobody has a key for which every signature is right.
        for signature in [vec![0; 64], vec![1; 64], vec![0; 256], vec![1; 256]] {
            let token = format!(
                "{}.{}.{}",
                part(&header()),
                part(&claims()),
                b64::encode(signature)
            );
            let got = client_key::verify(&token, &[key.clone()], "portal", ISSUER, NOW);
            assert!(got.is_err(), "{jwk}");
        }
    }
}

fn header() -> Value {
    serde_json::json!({ "alg": "ES256", "typ": "JWT" })
}

fn claims() -> Value {
    serde_json::json!({ "iss": "portal", "sub": "portal", "aud": ISSUER, "exp": NOW + 60, "jti": "1" })
}

fn part(json: &Value) -> String {
    b64::encode(json.to_string())
}

fuzz_target!(|text: &str| {
    not_signed(text);
    let mut lines = text.splitn(3, '\n');
    let (Some(kind), Some(header), Some(claims)) = (lines.next(), lines.next(), lines.next())
    else {
        return;
    };
    let object = |json| serde_json::from_str::<Map<String, Value>>(json).ok();
    let (Some(mut header), Some(claims)) = (object(header), object(claims)) else {
        return;
    };
    let is = |name: &str, what: &str| claims.get(name).and_then(Value::as_str) == Some(what);
    let app = &KEYS.apps[usize::from(kind.ends_with('2'))];
    match kind.trim_end_matches(['1', '2']) {
        "access" => {
            let key = KEYS.ring.active();
            header.entry("alg").or_insert(key.alg().as_str().into());
            header.entry("kid").or_insert(key.kid().into());
            let token =
                App(SigningKey::from_secret_bytes(Algorithm::ES256, &[1; 32]).expect("a key"))
                    .sign(&header.into(), &claims.clone().into());
            if jwt::decode::<Value>(&KEYS.ring, &token, &validation()).is_ok() {
                assert!(is("iss", ISSUER));
                let exp = claims.get("exp").and_then(Value::as_u64);
                assert!(
                    exp.is_some_and(|exp| exp.saturating_add(30) >= NOW),
                    "{claims:?}"
                );
            }
        }
        "proof" => {
            for (name, value) in app.header().as_object().expect("an object") {
                header.entry(name).or_insert(value.clone());
            }
            let proof = app.sign(&header.into(), &claims.clone().into());
            assert!(
                dpop::verify(&proof, &request(Some("a token"))).is_err()
                    || claims.contains_key("ath")
            );
            if let Ok(proof) = dpop::verify(&proof, &request(None)) {
                assert!(is("htm", "POST"), "{claims:?}");
                assert!(proof.expires >= NOW && proof.expires < NOW + 3600);
            }
        }
        // Of a browser, with its key.
        "browser" => {
            header.entry("alg").or_insert(app.header()["alg"].clone());
            let proof = app.sign(&header.into(), &claims.clone().into());
            let Some(proof) = dbsc::Proof::read(&proof) else {
                return;
            };
            let own = key_of(app);
            for other in &KEYS.apps {
                let other = key_of(other);
                let is_own = other.kid() == own.kid();
                assert!(is_own || !proof.is_from(&other, BIND), "{claims:?}");
            }
            if proof.is_from(&own, BIND) {
                assert!(!claims.contains_key("aud") || is("aud", BIND));
                assert_eq!(own.alg(), Algorithm::ES256);
            }
            // Nobody can say that somebody else's key is theirs.
            if let Some(key) = proof.new_key(BIND) {
                assert_eq!(key.kid(), own.kid(), "{claims:?}");
            }
            let challenge = claims.get("jti").and_then(Value::as_str);
            assert_eq!(proof.challenge(), challenge);
        }
        "assertion" => {
            header.entry("alg").or_insert(app.header()["alg"].clone());
            let token = app.sign(&header.into(), &claims.clone().into());
            for other in ["other", ""] {
                assert!(
                    client_key::verify(&token, &app_keys(), other, ISSUER, NOW).is_err()
                        || is("sub", other)
                );
            }
            if let Ok(good) = client_key::verify(&token, &app_keys(), "portal", ISSUER, NOW) {
                assert!(is("iss", "portal") && is("sub", "portal"), "{claims:?}");
                assert!(claims["aud"] == ISSUER || claims["aud"] == serde_json::json!([ISSUER]));
                assert!(good.expires.saturating_add(120) >= NOW && good.expires < NOW + 7200);
                assert_eq!(
                    client_key::claimed_client(&token).as_deref(),
                    Some("portal")
                );
            }
        }
        _ => {}
    }
});
