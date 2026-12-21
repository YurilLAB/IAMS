//! Property-based tests: invariants that must hold for *any* input.

#![allow(clippy::unwrap_used)]

use iams_crypto::jwt::{self, JwtError, Validation};
use iams_crypto::{Algorithm, KeyRing, SealKey, SigningKey, b64, hash};
use proptest::prelude::*;
use serde_json::{Value, json};
use std::sync::OnceLock;

fn ring() -> &'static KeyRing {
    static RING: OnceLock<KeyRing> = OnceLock::new();
    RING.get_or_init(|| KeyRing::new(SigningKey::generate(Algorithm::EdDSA)))
}

fn validation() -> Validation<'static> {
    Validation {
        issuer: "https://id.example",
        audience: "app",
        typ: jwt::TYP_ACCESS_TOKEN,
        now: 1_000,
        leeway: 0,
    }
}

fn valid_token(sub: &str) -> String {
    jwt::encode(
        ring().active(),
        jwt::TYP_ACCESS_TOKEN,
        &json!({"iss": "https://id.example", "aud": "app", "exp": 2_000, "sub": sub}),
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn jwt_decode_never_panics_on_garbage(s in ".{0,400}") {
        let _ = jwt::decode::<Value>(ring(), &s, &validation());
    }

    #[test]
    fn jwt_decode_never_panics_on_dotted_base64(a in "[A-Za-z0-9_-]{0,80}", b in "[A-Za-z0-9_-]{0,80}", c in "[A-Za-z0-9_-]{0,90}") {
        let _ = jwt::decode::<Value>(ring(), &format!("{a}.{b}.{c}"), &validation());
    }

    /// Changing any single character of a valid token must invalidate it.
    #[test]
    fn any_single_character_change_breaks_the_token(sub in "[a-z0-9]{1,24}", pos in any::<prop::sample::Index>(), repl in "[A-Za-z0-9_.-]") {
        let token = valid_token(&sub);
        prop_assert!(jwt::decode::<Value>(ring(), &token, &validation()).is_ok());
        let i = pos.index(token.len());
        let r = repl.chars().next().unwrap();
        prop_assume!(token.as_bytes()[i] as char != r);
        let mut mutated = token.clone();
        mutated.replace_range(i..=i, &r.to_string());
        prop_assert!(jwt::decode::<Value>(ring(), &mutated, &validation()).is_err(), "mutated token accepted: {mutated}");
    }

    /// Whatever header an attacker writes, only the ring key's own algorithm verifies.
    #[test]
    fn forged_headers_never_verify(alg in "[A-Za-z0-9]{0,10}", extra in prop::option::of("[a-z]{1,6}")) {
        let kid = ring().active().kid().to_string();
        let mut header = json!({"alg": alg, "typ": "at+jwt", "kid": kid});
        if let Some(k) = extra { header[k] = json!("x"); }
        let h = b64::encode(serde_json::to_vec(&header).unwrap());
        let p = b64::encode(br#"{"iss":"https://id.example","aud":"app","exp":2000}"#);
        // Signed with a *different* key: must never verify regardless of header.
        let other = SigningKey::generate(Algorithm::EdDSA);
        let sig = b64::encode(other.sign(format!("{h}.{p}").as_bytes()));
        let forged = format!("{h}.{p}.{sig}");
        let result = jwt::decode::<Value>(ring(), &forged, &validation());
        prop_assert!(result.is_err());
    }

    #[test]
    fn b64_round_trips(data in prop::collection::vec(any::<u8>(), 0..256)) {
        prop_assert_eq!(b64::decode(&b64::encode(&data)).unwrap(), data);
    }

    #[test]
    fn sealed_values_round_trip_and_resist_tampering(
        data in prop::collection::vec(any::<u8>(), 0..128),
        ctx in "[a-z/]{0,20}",
        flip in any::<prop::sample::Index>(),
    ) {
        let key = SealKey::new(&[3; 32]);
        let sealed = key.seal(ctx.as_bytes(), &data);
        prop_assert_eq!(&*key.open(ctx.as_bytes(), &sealed).unwrap(), &data[..]);
        let mut raw = b64::decode(&sealed[3..]).unwrap();
        let i = flip.index(raw.len());
        raw[i] ^= 0x01;
        let tampered = format!("v1.{}", b64::encode(raw));
        prop_assert!(key.open(ctx.as_bytes(), &tampered).is_err());
    }

    #[test]
    fn ct_eq_matches_ordinary_equality(a in prop::collection::vec(any::<u8>(), 0..32), b in prop::collection::vec(any::<u8>(), 0..32)) {
        prop_assert_eq!(hash::ct_eq(&a, &b), a == b);
    }
}

#[test]
fn expired_tokens_are_rejected_at_every_boundary() {
    let token = valid_token("u");
    for (now, ok) in [(1_999, true), (2_000, true), (2_001, false)] {
        let mut v = validation();
        v.now = now;
        let r = jwt::decode::<Value>(ring(), &token, &v);
        assert_eq!(r.is_ok(), ok, "now={now}");
        if !ok {
            assert_eq!(r.unwrap_err(), JwtError::Expired);
        }
    }
}
