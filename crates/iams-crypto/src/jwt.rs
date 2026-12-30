//! Compact JWS / JWT encoding and strict verification.
//!
//! Verification rules, in order:
//!
//! 1. size limit, exactly three segments, canonical base64url;
//! 2. the protected header may only contain `alg`, `typ` and `kid` - anything
//!    else (`jku`, `jwk`, `x5u`, `crit`, ...) is rejected so a token can never
//!    point at its own key;
//! 3. `kid` must name a key in the ring and `alg` must equal that key's
//!    algorithm - the key decides the algorithm, never the token;
//! 4. signature, then `typ`, `iss`, `aud`, `exp`, `nbf`, `iat`.

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};

use crate::b64;
use crate::keys::{KeyError, KeyRing, SigningKey};

/// Upper bound on accepted token size.
pub const MAX_TOKEN_LEN: usize = 8 * 1024;

/// JWT `typ` for OAuth 2.0 access tokens (RFC 9068).
pub const TYP_ACCESS_TOKEN: &str = "at+jwt";
/// JWT `typ` for OpenID Connect ID tokens.
pub const TYP_ID_TOKEN: &str = "JWT";
/// JWT `typ` for the message that somebody was signed out (OpenID Connect
/// Back-Channel Logout).
pub const TYP_LOGOUT_TOKEN: &str = "logout+jwt";

/// Why a token was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum JwtError {
    /// Not a well-formed compact JWS.
    #[error("malformed token")]
    Malformed,
    /// `kid` does not match any trusted key.
    #[error("unknown signing key")]
    UnknownKey,
    /// `alg` does not match the algorithm bound to the key.
    #[error("algorithm mismatch")]
    AlgorithmMismatch,
    /// Signature verification failed.
    #[error("bad signature")]
    BadSignature,
    /// Wrong `typ` header (e.g. an ID token presented as an access token).
    #[error("wrong token type")]
    WrongType,
    /// `exp` is in the past.
    #[error("token expired")]
    Expired,
    /// `nbf` or `iat` is in the future.
    #[error("token not yet valid")]
    NotYetValid,
    /// `iss` mismatch.
    #[error("wrong issuer")]
    WrongIssuer,
    /// `aud` mismatch.
    #[error("wrong audience")]
    WrongAudience,
    /// Claims missing or of the wrong shape.
    #[error("invalid claims")]
    InvalidClaims,
}

/// Expected properties of a token being verified.
#[derive(Debug, Clone, Copy)]
pub struct Validation<'a> {
    /// Required `iss`.
    pub issuer: &'a str,
    /// Required member of `aud`.
    pub audience: &'a str,
    /// Required `typ` header (compared case-insensitively).
    pub typ: &'a str,
    /// Current Unix time in seconds.
    pub now: u64,
    /// Allowed clock skew in seconds.
    pub leeway: u64,
}

/// Sign `claims` with `key`, producing a compact JWS. For keys that are right here:
/// without one, nobody accepts what comes out.
pub fn encode<C: Serialize>(key: &SigningKey, typ: &str, claims: &C) -> String {
    let signing_input = signing_input(key, typ, claims);
    let sig = b64::encode(key.sign(signing_input.as_bytes()));
    format!("{signing_input}.{sig}")
}

/// The same with a key that may be somewhere else, which can fail.
pub fn issue<C: Serialize>(key: &SigningKey, typ: &str, claims: &C) -> Result<String, KeyError> {
    let claims = serde_json::to_vec(claims).expect("claims serialize");
    issue_json(key, typ, &claims)
}

fn signing_input<C: Serialize>(key: &SigningKey, typ: &str, claims: &C) -> String {
    let claims = serde_json::to_vec(claims).expect("claims serialize");
    with_header(key, typ, &claims)
}

fn with_header(key: &SigningKey, typ: &str, claims: &[u8]) -> String {
    let header = json!({ "alg": key.alg().as_str(), "typ": typ, "kid": key.kid() });
    let header = b64::encode(serde_json::to_vec(&header).expect("header serializes"));
    let payload = b64::encode(claims);
    format!("{header}.{payload}")
}

/// What was signed, as it is, without looking at the signature or anything else: see
/// [`decode`].
pub fn payload(token: &str) -> Option<Vec<u8>> {
    b64::decode(token.split('.').nth(1)?)
}

/// The same as [`issue`], for claims that are JSON already.
pub fn issue_json(key: &SigningKey, typ: &str, claims: &[u8]) -> Result<String, KeyError> {
    let signing_input = with_header(key, typ, claims);
    let sig = b64::encode(key.try_sign(signing_input.as_bytes())?);
    Ok(format!("{signing_input}.{sig}"))
}

/// Check the exact output of a separately administered issuer. The protected
/// header, key, token type and payload must match the original request byte for
/// byte. This does not check time or authorize the claims. Consumers still use
/// [`decode`] with their own policy.
pub fn matches_issued(key: &SigningKey, typ: &str, claims: &[u8], token: &str) -> bool {
    if token.len() > MAX_TOKEN_LEN || claims.len() > MAX_TOKEN_LEN {
        return false;
    }
    let Some((signed, signature)) = token.rsplit_once('.') else {
        return false;
    };
    signed == with_header(key, typ, claims)
        && b64::decode(signature).is_some_and(|s| key.verifying_key().verify(signed.as_bytes(), &s))
}

/// Verify a compact JWS against `ring` and `validation`, returning its claims.
pub fn decode<C: DeserializeOwned>(
    ring: &KeyRing,
    token: &str,
    validation: &Validation<'_>,
) -> Result<C, JwtError> {
    if token.len() > MAX_TOKEN_LEN {
        return Err(JwtError::Malformed);
    }
    let mut parts = token.split('.');
    let (Some(h64), Some(p64), Some(s64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(JwtError::Malformed);
    };

    let header: Map<String, Value> = b64::decode(h64)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or(JwtError::Malformed)?;
    if header
        .keys()
        .any(|k| !matches!(k.as_str(), "alg" | "typ" | "kid"))
    {
        return Err(JwtError::Malformed);
    }
    let field = |name: &str| header.get(name).and_then(Value::as_str);
    let (Some(alg), Some(kid)) = (field("alg"), field("kid")) else {
        return Err(JwtError::Malformed);
    };

    let key = ring.find(kid, validation.now).ok_or(JwtError::UnknownKey)?;
    if alg != key.alg().as_str() {
        return Err(JwtError::AlgorithmMismatch);
    }
    let sig = b64::decode(s64).ok_or(JwtError::Malformed)?;
    let signing_input_len = h64.len() + 1 + p64.len();
    if !key.verify(&token.as_bytes()[..signing_input_len], &sig) {
        return Err(JwtError::BadSignature);
    }
    if !field("typ").is_some_and(|t| t.eq_ignore_ascii_case(validation.typ)) {
        return Err(JwtError::WrongType);
    }

    let claims: Value = b64::decode(p64)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or(JwtError::Malformed)?;
    let obj = claims.as_object().ok_or(JwtError::InvalidClaims)?;

    if obj.get("iss").and_then(Value::as_str) != Some(validation.issuer) {
        return Err(JwtError::WrongIssuer);
    }
    let aud_ok = match obj.get("aud") {
        Some(Value::String(a)) => a == validation.audience,
        Some(Value::Array(list)) => list.iter().any(|a| a.as_str() == Some(validation.audience)),
        _ => false,
    };
    if !aud_ok {
        return Err(JwtError::WrongAudience);
    }
    let exp = obj
        .get("exp")
        .and_then(Value::as_u64)
        .ok_or(JwtError::InvalidClaims)?;
    if validation.now > exp.saturating_add(validation.leeway) {
        return Err(JwtError::Expired);
    }
    for name in ["nbf", "iat"] {
        if let Some(v) = obj.get(name) {
            let t = v.as_u64().ok_or(JwtError::InvalidClaims)?;
            if t > validation.now.saturating_add(validation.leeway) {
                return Err(JwtError::NotYetValid);
            }
        }
    }

    serde_json::from_value(claims).map_err(|_| JwtError::InvalidClaims)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{Algorithm, Retired};
    use serde::Deserialize;

    #[derive(Debug, Serialize, Deserialize, PartialEq)]
    struct Claims {
        iss: String,
        aud: String,
        sub: String,
        exp: u64,
        iat: u64,
    }

    const NOW: u64 = 1_700_000_000;

    fn claims() -> Claims {
        Claims {
            iss: "https://id.example".into(),
            aud: "client".into(),
            sub: "user".into(),
            exp: NOW + 600,
            iat: NOW,
        }
    }

    fn validation(now: u64) -> Validation<'static> {
        Validation {
            issuer: "https://id.example",
            audience: "client",
            typ: TYP_ID_TOKEN,
            now,
            leeway: 30,
        }
    }

    fn ring(alg: Algorithm) -> KeyRing {
        KeyRing::new(SigningKey::generate(alg))
    }

    #[test]
    fn a_verifier_has_no_signing_handle_and_checks_the_complete_requested_output() {
        for alg in [Algorithm::EdDSA, Algorithm::ES256] {
            let key = SigningKey::generate(alg);
            let public = SigningKey::held_elsewhere(key.verifying_key().clone());
            assert!(public.verification_only());
            assert!(!key.verification_only());
            let input = serde_json::to_vec(&claims()).unwrap();
            assert!(issue_json(&public, TYP_ACCESS_TOKEN, &input).is_err());
            let token = issue_json(&key, TYP_ACCESS_TOKEN, &input).unwrap();
            assert!(matches_issued(&public, TYP_ACCESS_TOKEN, &input, &token));
            assert!(!matches_issued(&public, TYP_ID_TOKEN, &input, &token));
            assert!(!matches_issued(&public, TYP_ACCESS_TOKEN, b"{}", &token));
            assert!(!matches_issued(
                &public,
                TYP_ACCESS_TOKEN,
                &input,
                &format!("{token}x")
            ));
            assert!(!matches_issued(
                &SigningKey::generate(alg),
                TYP_ACCESS_TOKEN,
                &input,
                &token
            ));
        }
    }

    fn forge(header: Value, payload: &Claims, key: &SigningKey) -> String {
        let h = b64::encode(serde_json::to_vec(&header).unwrap());
        let p = b64::encode(serde_json::to_vec(payload).unwrap());
        let sig = b64::encode(key.sign(format!("{h}.{p}").as_bytes()));
        format!("{h}.{p}.{sig}")
    }

    #[test]
    fn round_trip_both_algorithms() {
        for alg in [Algorithm::EdDSA, Algorithm::ES256] {
            let ring = ring(alg);
            let token = encode(ring.active(), TYP_ID_TOKEN, &claims());
            let back: Claims = decode(&ring, &token, &validation(NOW)).unwrap();
            assert_eq!(back, claims());
        }
    }

    #[test]
    fn tampered_payload_is_rejected() {
        let ring = ring(Algorithm::EdDSA);
        let token = encode(ring.active(), TYP_ID_TOKEN, &claims());
        let mut evil = claims();
        evil.sub = "admin".into();
        let parts: Vec<&str> = token.split('.').collect();
        let forged = format!(
            "{}.{}.{}",
            parts[0],
            b64::encode(serde_json::to_vec(&evil).unwrap()),
            parts[2]
        );
        assert_eq!(
            decode::<Claims>(&ring, &forged, &validation(NOW)).unwrap_err(),
            JwtError::BadSignature
        );
    }

    #[test]
    fn alg_none_and_alg_confusion_are_rejected() {
        let ring = ring(Algorithm::EdDSA);
        let kid = ring.active().kid().to_string();
        let p = b64::encode(serde_json::to_vec(&claims()).unwrap());

        let none_header = b64::encode(br#"{"alg":"none","typ":"JWT"}"#);
        let unsigned = format!("{none_header}.{p}.");
        assert!(decode::<Claims>(&ring, &unsigned, &validation(NOW)).is_err());

        let none_with_kid = json!({"alg": "none", "typ": "JWT", "kid": kid});
        let token = forge(none_with_kid, &claims(), ring.active());
        assert_eq!(
            decode::<Claims>(&ring, &token, &validation(NOW)).unwrap_err(),
            JwtError::AlgorithmMismatch
        );

        let es256_claim = json!({"alg": "ES256", "typ": "JWT", "kid": kid});
        let token = forge(es256_claim, &claims(), ring.active());
        assert_eq!(
            decode::<Claims>(&ring, &token, &validation(NOW)).unwrap_err(),
            JwtError::AlgorithmMismatch
        );
    }

    #[test]
    fn embedded_key_headers_are_rejected() {
        let ring = ring(Algorithm::EdDSA);
        let kid = ring.active().kid().to_string();
        for extra in ["jku", "jwk", "x5u", "x5c", "crit"] {
            let mut header = json!({"alg": "EdDSA", "typ": "JWT", "kid": kid});
            header[extra] = json!("https://attacker.example/keys");
            let token = forge(header, &claims(), ring.active());
            assert_eq!(
                decode::<Claims>(&ring, &token, &validation(NOW)).unwrap_err(),
                JwtError::Malformed,
                "{extra}"
            );
        }
    }

    #[test]
    fn unknown_key_is_rejected() {
        let ring_a = ring(Algorithm::EdDSA);
        let ring_b = ring(Algorithm::EdDSA);
        let token = encode(ring_a.active(), TYP_ID_TOKEN, &claims());
        assert_eq!(
            decode::<Claims>(&ring_b, &token, &validation(NOW)).unwrap_err(),
            JwtError::UnknownKey
        );
    }

    #[test]
    fn retired_key_still_verifies() {
        let old = SigningKey::generate(Algorithm::EdDSA);
        let token = encode(&old, TYP_ID_TOKEN, &claims());
        let rotated = KeyRing::with_retired(
            SigningKey::generate(Algorithm::EdDSA),
            vec![Retired {
                key: old.verifying_key().clone(),
                until: NOW + 9,
            }],
        );
        assert!(decode::<Claims>(&rotated, &token, &validation(NOW)).is_ok());
        // Whoever has a copy of the old key can sign whatever they like. Not for ever, though.
        assert_eq!(
            decode::<Claims>(&rotated, &token, &validation(NOW + 9)).unwrap_err(),
            JwtError::UnknownKey
        );
    }

    #[test]
    fn time_and_identity_checks() {
        let ring = ring(Algorithm::EdDSA);
        let token = encode(ring.active(), TYP_ID_TOKEN, &claims());
        assert_eq!(
            decode::<Claims>(&ring, &token, &validation(NOW + 600 + 31)).unwrap_err(),
            JwtError::Expired
        );
        assert!(decode::<Claims>(&ring, &token, &validation(NOW + 600 + 30)).is_ok());
        assert_eq!(
            decode::<Claims>(&ring, &token, &validation(NOW - 31)).unwrap_err(),
            JwtError::NotYetValid
        );

        let mut v = validation(NOW);
        v.issuer = "https://evil.example";
        assert_eq!(
            decode::<Claims>(&ring, &token, &v).unwrap_err(),
            JwtError::WrongIssuer
        );
        let mut v = validation(NOW);
        v.audience = "other-client";
        assert_eq!(
            decode::<Claims>(&ring, &token, &v).unwrap_err(),
            JwtError::WrongAudience
        );
        let mut v = validation(NOW);
        v.typ = TYP_ACCESS_TOKEN;
        assert_eq!(
            decode::<Claims>(&ring, &token, &v).unwrap_err(),
            JwtError::WrongType
        );
    }

    #[test]
    fn audience_array_is_supported() {
        #[derive(Serialize, Deserialize)]
        struct Multi {
            iss: String,
            aud: Vec<String>,
            exp: u64,
        }
        let ring = ring(Algorithm::EdDSA);
        let token = encode(
            ring.active(),
            TYP_ID_TOKEN,
            &Multi {
                iss: "https://id.example".into(),
                aud: vec!["a".into(), "client".into()],
                exp: NOW + 60,
            },
        );
        assert!(decode::<Multi>(&ring, &token, &validation(NOW)).is_ok());
    }

    #[test]
    fn structural_garbage_is_rejected() {
        let ring = ring(Algorithm::EdDSA);
        for bad in ["", "a", "a.b", "a.b.c.d", "!!.!!.!!"] {
            assert_eq!(
                decode::<Claims>(&ring, bad, &validation(NOW)).unwrap_err(),
                JwtError::Malformed,
                "{bad:?}"
            );
        }
        let huge = "a".repeat(MAX_TOKEN_LEN + 1);
        assert_eq!(
            decode::<Claims>(&ring, &huge, &validation(NOW)).unwrap_err(),
            JwtError::Malformed
        );
    }
}
