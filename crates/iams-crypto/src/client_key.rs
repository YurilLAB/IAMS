//! Keys with which applications sign in, instead of a secret that both sides
//! know (`private_key_jwt`: OpenID Connect Core 1.0, section 9, RFC 7523 and
//! RFC 10070).
//!
//! IAMS has only the public part, so nothing that is taken from here signs in
//! anywhere. What the application sends is good for minutes, for this issuer and
//! for one request: that it is used only once is up to the caller, who has to
//! remember [`Assertion::id`].
//!
//! As elsewhere, **the key decides the algorithm**. An RSA key fits two, so its
//! `alg` says which.

use base64::Engine;
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::credential::rsa_parts;
use crate::jwt::MAX_TOKEN_LEN;
use crate::{Algorithm, KeyError, SigningKey, VerifyingKey, b64, hash};

/// Value of `client_assertion_type`.
pub const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/// Algorithms for discovery. ES256 and EdDSA are better, but many libraries for
/// older systems have only RSA.
pub const ALGORITHMS: [&str; 4] = ["EdDSA", "ES256", "PS256", "RS256"];
/// Keys of one application: the one in use, the next, and some room.
pub const MOST_KEYS: usize = 5;
/// How far in the future an assertion may expire.
pub const MAX_LIFETIME: u64 = 10 * 60;
/// Clocks of two machines are never quite the same.
const LEEWAY: u64 = 60;
/// What an application may call its key, or one assertion.
const MOST_ID: usize = 256;

/// Members that only private and symmetric keys have.
const PRIVATE: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/// Why a key can't be registered.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClientKeyError {
    /// Somebody has mixed up the two parts.
    #[error("this is the private part of the key; IAMS must only have the public one")]
    Private,
    /// Something that IAMS can't use.
    #[error(
        "not a public key as a JWK of type EC (P-256), OKP (Ed25519), or RSA with 2048 to 8192 \
         bits and \"alg\": \"PS256\" or \"RS256\""
    )]
    Unusable,
    /// `use`, `key_ops` or `alg` say that it is for something else.
    #[error("the key says that it is for something else (use, key_ops or alg)")]
    ForSomethingElse,
    /// Every key that nobody uses any more is one that somebody could find.
    #[error("an application needs between 1 and 5 keys, all of them different")]
    NotSoMany,
}

#[derive(Debug, Clone)]
enum Key {
    Curve(Box<VerifyingKey>),
    Rsa { n: Vec<u8>, e: Vec<u8>, pss: bool },
}

/// A public key of an application.
#[derive(Debug, Clone)]
pub struct ClientKey {
    key: Key,
    kid: Option<String>,
    jwk: String,
}

impl ClientKey {
    /// Take it from a JWK (RFC 7517).
    pub fn from_jwk(jwk: &Value) -> Result<Self, ClientKeyError> {
        let has = |name: &&str| jwk.get(name).is_some();
        if PRIVATE.iter().any(has) {
            return Err(ClientKeyError::Private);
        }
        let field = |name: &str| jwk.get(name).and_then(Value::as_str);
        let unusable = |_: KeyError| ClientKeyError::Unusable;
        let bytes = |name| field(name).and_then(b64::decode);
        let mut facts = Map::new();
        let key = if field("kty") == Some("RSA") {
            let pss = match field("alg") {
                Some("PS256") => true,
                Some("RS256") => false,
                Some(_) => return Err(ClientKeyError::ForSomethingElse),
                None => return Err(ClientKeyError::Unusable),
            };
            let (n, e) = bytes("n").zip(bytes("e")).ok_or(ClientKeyError::Unusable)?;
            let (n, e) = rsa_parts(&n, &e).map_err(unusable)?;
            facts.insert("kty".into(), json!("RSA"));
            facts.insert("n".into(), json!(b64::encode(&n)));
            facts.insert("e".into(), json!(b64::encode(&e)));
            Key::Rsa { n, e, pss }
        } else {
            let key = VerifyingKey::from_jwk(jwk).map_err(unusable)?;
            for name in ["kty", "crv", "x", "y"] {
                if let Some(value) = key.jwk().get(name) {
                    facts.insert(name.into(), value.clone());
                }
            }
            Key::Curve(key.into())
        };
        let ops = jwk.get("key_ops").and_then(Value::as_array);
        let for_signatures = field("use").is_none_or(|u| u == "sig")
            && ops.is_none_or(|ops| ops.iter().any(|op| op == "verify"))
            // RFC 9864 has a new name for the same thing.
            && field("alg").is_none_or(|a| a == key.alg() || a == "Ed25519" && key.alg() == "EdDSA");
        if !for_signatures {
            return Err(ClientKeyError::ForSomethingElse);
        }
        let kid = field("kid").map(str::to_string);
        if kid.as_ref().is_some_and(|k| !is_id(k)) {
            return Err(ClientKeyError::Unusable);
        }
        facts.insert("alg".into(), json!(key.alg()));
        if let Some(kid) = &kid {
            facts.insert("kid".into(), json!(kid));
        }
        // The same key always looks the same, whatever a library does with the
        // order of members.
        let mut facts: Vec<_> = facts.into_iter().collect();
        facts.sort_by(|a, b| a.0.cmp(&b.0));
        let members = facts.iter().map(|(k, v)| format!("{}:{v}", json!(k)));
        let jwk = format!("{{{}}}", members.collect::<Vec<_>>().join(","));
        Ok(Self { key, kid, jwk })
    }

    /// All keys of an application, from their JWKs.
    pub fn all(jwks: &[Value]) -> Result<Vec<Self>, ClientKeyError> {
        let keys: Vec<Self> = jwks.iter().map(Self::from_jwk).collect::<Result<_, _>>()?;
        let is_new = |(i, key): (usize, &Self)| keys[..i].iter().all(|k| k.jwk != key.jwk);
        if !(1..=MOST_KEYS).contains(&keys.len()) || !keys.iter().enumerate().all(is_new) {
            return Err(ClientKeyError::NotSoMany);
        }
        Ok(keys)
    }

    /// Read what [`jwk`](Self::jwk) has written.
    pub fn parse(jwk: &str) -> Result<Self, ClientKeyError> {
        let jwk = serde_json::from_str(jwk).map_err(|_| ClientKeyError::Unusable)?;
        Self::from_jwk(&jwk)
    }

    /// The key as a JWK with only what matters, always in the same form.
    pub fn jwk(&self) -> &str {
        &self.jwk
    }

    /// What the application calls it.
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    /// The only algorithm that it is good for.
    pub fn alg(&self) -> &'static str {
        self.key.alg()
    }

    fn fits(&self, alg: &str, kid: Option<&str>) -> bool {
        let is_it = |mine: &str| kid.is_none_or(|kid| kid == mine);
        // Whoever has registered it without a name can't expect one here.
        let alg = if alg == "Ed25519" { "EdDSA" } else { alg };
        self.alg() == alg && self.kid.as_deref().is_none_or(is_it)
    }
}

impl Key {
    fn alg(&self) -> &'static str {
        match self {
            Self::Curve(key) => key.alg().as_str(),
            Self::Rsa { pss: true, .. } => "PS256",
            Self::Rsa { pss: false, .. } => "RS256",
        }
    }

    fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        let (n, e, pss) = match self {
            Self::Curve(key) => return key.verify(msg, sig),
            Self::Rsa { n, e, pss } => (n, e, pss),
        };
        let how = match pss {
            true => &ring::signature::RSA_PSS_2048_8192_SHA256,
            false => &ring::signature::RSA_PKCS1_2048_8192_SHA256,
        };
        let key = ring::signature::RsaPublicKeyComponents { n, e };
        key.verify(how, msg, sig).is_ok()
    }
}

/// PKCS #8 (RFC 5208, RFC 5915) for a P-256 key: this, the secret number, ...
const BEFORE: [u8; 36] = [
    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
    0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30, 0x6b, 0x02,
    0x01, 0x01, 0x04, 0x20,
];
/// ... this, and the public key, both of its numbers.
const BETWEEN: [u8; 6] = [0xa1, 0x44, 0x03, 0x42, 0x00, 0x04];

/// A new key for an application, of the kind that every library knows (ES256):
/// the private part as PEM, for the application alone, and the public one.
pub fn new_key() -> (Zeroizing<String>, ClientKey) {
    let key = SigningKey::generate(Algorithm::ES256);
    let secret = key.secret_bytes().expect("it was made here");
    let mut jwk = key.verifying_key().jwk().clone();
    let number = |name: &str| jwk[name].as_str().and_then(b64::decode).unwrap_or_default();
    let (x, y) = (number("x"), number("y"));
    let der = Zeroizing::new([&BEFORE[..], &secret, &BETWEEN, &x, &y].concat());
    let text = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(&*der));
    let mut pem = Zeroizing::new(String::with_capacity(300));
    pem.push_str("-----BEGIN PRIVATE KEY-----\n");
    for line in text.as_bytes().chunks(64) {
        pem.extend(line.iter().map(|b| char::from(*b)));
        pem.push('\n');
    }
    pem.push_str("-----END PRIVATE KEY-----\n");
    jwk["kid"] = json!(key.kid());
    let public = ClientKey::from_jwk(&jwk).expect("a key of IAMS");
    (pem, public)
}

/// Printable, and not endless.
fn is_id(id: &str) -> bool {
    (1..=MOST_ID).contains(&id.len()) && id.chars().all(|c| c.is_ascii_graphic() || c == ' ')
}

/// What an application has signed to say who it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assertion {
    /// A fingerprint of this one, which counts only once.
    pub id: String,
    /// When it was made, or at least not before.
    pub made: u64,
    /// Until when somebody could use it again.
    pub expires: u64,
}

fn part(part: &str) -> Option<Map<String, Value>> {
    serde_json::from_slice(&b64::decode(part)?).ok()
}

/// Which application `token` claims to be from. Nobody has checked that yet.
pub fn claimed_client(token: &str) -> Option<String> {
    if token.len() > MAX_TOKEN_LEN {
        return None;
    }
    let mut parts = token.split('.');
    let claims = part(parts.nth(1)?)?;
    Some(claims.get("sub")?.as_str()?.to_string())
}

/// Whether the application `client_id`, which has these `keys`, has signed
/// `token` for this `issuer`. If not, says why, for the audit log.
pub fn verify(
    token: &str,
    keys: &[ClientKey],
    client_id: &str,
    issuer: &str,
    now: u64,
) -> Result<Assertion, &'static str> {
    if token.len() > MAX_TOKEN_LEN {
        return Err("assertion_malformed");
    }
    let mut parts = token.split('.');
    let (Some(h64), Some(p64), Some(s64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("assertion_malformed");
    };
    let header = part(h64).ok_or("assertion_malformed")?;
    // Extensions that would change what is signed. Keys in the header (`jwk`,
    // `x5c`) are of no interest: everybody can put one there.
    if header.contains_key("crit") || header.contains_key("b64") {
        return Err("assertion_malformed");
    }
    let field = |name: &str| header.get(name).and_then(Value::as_str);
    let typ = field("typ").map(str::to_ascii_lowercase);
    // Any other type is for something else. None at all is what most libraries
    // send, and RFC 10070 advises against refusing that.
    if !matches!(
        typ.as_deref(),
        None | Some("jwt" | "client-authentication+jwt")
    ) {
        return Err("assertion_of_another_type");
    }
    let sig = b64::decode(s64).ok_or("assertion_malformed")?;
    let alg = field("alg").ok_or("assertion_malformed")?;
    let signed = &token.as_bytes()[..h64.len() + 1 + p64.len()];
    let mut fitting = keys.iter().filter(|k| k.fits(alg, field("kid"))).peekable();
    if fitting.peek().is_none() {
        return Err("assertion_with_unknown_key");
    }
    if !fitting.any(|k| k.key.verify(signed, &sig)) {
        return Err("assertion_with_bad_signature");
    }

    let claims = part(p64).ok_or("assertion_malformed")?;
    let text = |name: &str| claims.get(name).and_then(Value::as_str);
    if text("iss") != Some(client_id) || text("sub") != Some(client_id) {
        return Err("assertion_of_somebody_else");
    }
    // Only the issuer, and nobody else with it. Otherwise, another server that
    // the application trusts could have it signed for here.
    let aud = match claims.get("aud") {
        Some(Value::Array(list)) if list.len() == 1 => list.first(),
        aud => aud,
    };
    if aud.and_then(Value::as_str) != Some(issuer) {
        return Err("assertion_for_somebody_else");
    }
    // Some libraries write fractions of a second.
    let time = |name: &str| match claims.get(name) {
        None => Ok(None),
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        Some(v) => match (v.as_u64(), v.as_f64()) {
            (Some(t), _) => Ok(Some(t)),
            (_, Some(t)) if t >= 0.0 => Ok(Some(t as u64)),
            _ => Err("assertion_malformed"),
        },
    };
    let expires = time("exp")?.ok_or("assertion_without_end")?;
    if now > expires.saturating_add(LEEWAY) {
        return Err("assertion_expired");
    }
    if expires > now.saturating_add(MAX_LIFETIME + LEEWAY) {
        return Err("assertion_good_for_too_long");
    }
    let (iat, nbf) = (time("iat")?, time("nbf")?);
    if [iat, nbf].into_iter().flatten().any(|t| t > now + LEEWAY) {
        return Err("assertion_from_the_future");
    }
    let id = text("jti").filter(|id| is_id(id));
    let id = id.ok_or("assertion_without_id")?;
    Ok(Assertion {
        id: hash::fingerprint(&format!("{client_id}\n{id}")),
        made: iat.or(nbf).unwrap_or(expires.saturating_sub(MAX_LIFETIME)),
        expires: expires + LEEWAY,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const ISSUER: &str = "https://id.example.com";
    const NOW: u64 = 1_800_000_000;
    /// Of a key that nobody has any more, and what it has signed.
    const N: &str = "qhtkhSmHADyQADj4hogZV0DMo67xHi_YnhsShomzEJz-kEGTfYTwNS1-2cx3kktGtae8HUHjKBqIHjsvPE9BCy\
        PdOyFfr4pCPEYB0zxhFGJLRTtao7w2DMYgfgVQU1bk2txP3kZn9SoQ-4kvGMFTI5TlX9UHQYkDiFfzhQ-n27Pg\
        B17E9c-Z_cSft5s5nsyyuCVXHVCSNwe18YBh1B-tEtgdfF6RBmJZH2du9TIpVpFrngICUXRodrfamBoyMJ4vUs\
        ehmW2Q7GOmo0Z02b0MdeDNWUKSIOOVPTN1mmpJuKU11McQniXqOw-1CkaM2cIOhc_gMboeeW1kxRanH8knSQ";
    const RS256: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJwb3J0YWwiLCJzdWIiOiJwb3J0YWwiLCJhdWQiO\
        iJodHRwczovL2lkLmV4YW1wbGUuY29tIiwianRpIjoib25lIiwiaWF0IjoxODAwMDAwMDAwLCJleHAiOjE4MDA\
        wMDAwNjB9.b2sHooZdReHlONv2SkBxRKaRwlaXfWetTvea30df-sBCbgYIsMrUd-uJx7yLrGictNuelogrEAc2\
        CirsmXhA-BpnoslDBffse6ymHTfzigWbCpF5STS6Wm1RuKvpClsp7MlfNIeNv0-nQ1kdI7aYSO9ppLodOQCzOn\
        vXM3H4YkL9Kyc3Q1IlTWRYU89xJXqIB8ekMY8Xe0ST46f4YLYhD1fH_WF4fD2TePSeI-t1AhTNEQmhXp0MRsUA\
        _Ce_kk0bhX2nbPMiNl2_lARmFIVkh8n-0EZfvYxkZYmxR4byhIR1uYJD3Pba1fq81pKvrO1CsEFiykmQi9NdaM\
        LuIhsUpw";
    const PS256: &str = "eyJhbGciOiJQUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJwb3J0YWwiLCJzdWIiOiJwb3J0YWwiLCJhdWQiO\
        iJodHRwczovL2lkLmV4YW1wbGUuY29tIiwianRpIjoib25lIiwiaWF0IjoxODAwMDAwMDAwLCJleHAiOjE4MDA\
        wMDAwNjB9.LeOeInOxM4ZcSO6C2IOX9_AgWXSYPuOj0DZwj_vp8Uf3aVYVrUsRrUrj5mEs-NiPYa-H3O05uIx6\
        71VLHaDUxOkKP1YraA-qmsAOn2gKkIBn9rl6UttQBnp0IDgpjsVdF_zPdXpZ2NgCQyojqrHdrBJwI8v1Rrxqfh\
        -3onLz-x9obJ8TpxgkI6tAhPDzwmAkKS4w9240RosSyypdwEKBlbwF9fHgbZof9N9Hrt4pwjoyT9qkIz3F_Zkt\
        YJ9pmK0VTfKqalwUUNrEC8AlikSPKzALE_rhsqpHU7ki-GHXr-nCQGxDZd_EIUXlVc5ETb9jzGyif-mFqu5WNs\
        yLn3yTqg";

    fn key(alg: Algorithm) -> (SigningKey, ClientKey) {
        let key = SigningKey::generate(alg);
        let public = ClientKey::from_jwk(key.verifying_key().jwk()).unwrap();
        (key, public)
    }

    fn claims() -> Value {
        json!({ "iss": "portal", "sub": "portal", "aud": ISSUER, "jti": "one",
                "iat": NOW, "exp": NOW + 60 })
    }

    fn signed(key: &SigningKey, header: &Value, claims: &Value) -> String {
        let text = [header, claims]
            .map(|v| b64::encode(v.to_string()))
            .join(".");
        format!("{text}.{}", b64::encode(key.sign(text.as_bytes())))
    }

    fn check(token: &str, keys: &[ClientKey]) -> Result<Assertion, &'static str> {
        verify(token, keys, "portal", ISSUER, NOW)
    }

    #[test]
    fn an_application_can_say_who_it_is() {
        for alg in [Algorithm::EdDSA, Algorithm::ES256] {
            let (key, public) = key(alg);
            let kid = key.verifying_key().kid();
            for header in [
                json!({ "alg": alg.as_str(), "typ": "client-authentication+jwt", "kid": kid }),
                json!({ "alg": alg.as_str(), "typ": "JWT" }),
                json!({ "alg": alg.as_str(), "x5t": "of interest to nobody" }),
            ] {
                let token = signed(&key, &header, &claims());
                assert_eq!(claimed_client(&token).as_deref(), Some("portal"));
                let found = check(&token, std::slice::from_ref(&public)).unwrap();
                assert_eq!((found.made, found.expires), (NOW, NOW + 120));
                // Also while it changes its key.
                let (_, other) = self::key(alg);
                assert_eq!(check(&token, &[other, public.clone()]), Ok(found));
            }
        }
        // The newer name of the same algorithm.
        let (key, public) = key(Algorithm::EdDSA);
        let token = signed(&key, &json!({ "alg": "Ed25519" }), &claims());
        check(&token, &[public]).unwrap();
    }

    #[test]
    fn rsa_keys_are_good_for_one_algorithm() {
        let public = |alg: &str| {
            let jwk = json!({ "kty": "RSA", "n": N, "e": "AQAB", "alg": alg });
            ClientKey::from_jwk(&jwk).unwrap()
        };
        let (rs, ps) = (public("RS256"), public("PS256"));
        check(RS256, std::slice::from_ref(&rs)).unwrap();
        check(PS256, std::slice::from_ref(&ps)).unwrap();
        for (token, key) in [(RS256, &ps), (PS256, &rs)] {
            let refused = check(token, std::slice::from_ref(key));
            assert_eq!(refused, Err("assertion_with_unknown_key"));
        }
        let changed = RS256.replacen("eyJhbGciOiJSUzI1NiI", "eyJhbGciOiJQUzI1NiI", 1);
        assert_ne!(changed, RS256);
        let refused = check(&changed, &[rs, ps]);
        assert_eq!(refused, Err("assertion_with_bad_signature"));
    }

    #[test]
    fn nothing_else_counts() {
        let (key, public) = key(Algorithm::ES256);
        let (other, _) = self::key(Algorithm::ES256);
        let keys = [public];
        let header = json!({ "alg": "ES256", "typ": "JWT" });
        let with = |name: &str, value: Value| {
            let mut claims = claims();
            claims[name] = value;
            claims
        };
        let without = |name: &str| {
            let mut claims = claims();
            claims.as_object_mut().unwrap().remove(name);
            claims
        };
        let endpoint = format!("{ISSUER}/token");
        for (claims, why) in [
            (with("iss", json!("shop")), "assertion_of_somebody_else"),
            (with("sub", json!("shop")), "assertion_of_somebody_else"),
            (without("iss"), "assertion_of_somebody_else"),
            (without("sub"), "assertion_of_somebody_else"),
            (without("aud"), "assertion_for_somebody_else"),
            // RFC 10070: only the issuer, and alone.
            (with("aud", json!(endpoint)), "assertion_for_somebody_else"),
            (with("aud", json!([])), "assertion_for_somebody_else"),
            (
                with("aud", json!([ISSUER, "https://evil.example"])),
                "assertion_for_somebody_else",
            ),
            (
                with("aud", json!([[ISSUER]])),
                "assertion_for_somebody_else",
            ),
            (
                with("aud", json!(format!("{ISSUER}/"))),
                "assertion_for_somebody_else",
            ),
            (without("exp"), "assertion_without_end"),
            (with("exp", json!(NOW - 61)), "assertion_expired"),
            (with("exp", json!(NOW + 661)), "assertion_good_for_too_long"),
            (with("exp", json!(u64::MAX)), "assertion_good_for_too_long"),
            (with("exp", json!("soon")), "assertion_malformed"),
            (with("exp", json!(-1)), "assertion_malformed"),
            (with("iat", json!(NOW + 61)), "assertion_from_the_future"),
            (with("nbf", json!(NOW + 61)), "assertion_from_the_future"),
            (without("jti"), "assertion_without_id"),
            (with("jti", json!("")), "assertion_without_id"),
            (with("jti", json!("x".repeat(257))), "assertion_without_id"),
            (with("jti", json!(7)), "assertion_without_id"),
        ] {
            let token = signed(&key, &header, &claims);
            assert_eq!(check(&token, &keys), Err(why), "{claims}");
        }
        for (header, why) in [
            (json!({ "alg": "none" }), "assertion_with_unknown_key"),
            (json!({ "alg": "HS256" }), "assertion_with_unknown_key"),
            (json!({ "alg": "EdDSA" }), "assertion_with_unknown_key"),
            (
                json!({ "alg": "ES256", "kid": "another" }),
                "assertion_with_unknown_key",
            ),
            (json!({ "typ": "JWT" }), "assertion_malformed"),
            (
                json!({ "alg": "ES256", "crit": ["b64"], "b64": false }),
                "assertion_malformed",
            ),
            // Everything else that is signed with keys like that.
            (
                json!({ "alg": "ES256", "typ": "dpop+jwt" }),
                "assertion_of_another_type",
            ),
            (
                json!({ "alg": "ES256", "typ": "at+jwt" }),
                "assertion_of_another_type",
            ),
        ] {
            let token = signed(&key, &header, &claims());
            assert_eq!(check(&token, &keys), Err(why), "{header}");
        }
        // A key that the token brings along.
        let own = json!({ "alg": "ES256", "jwk": other.verifying_key().jwk() });
        let forged = signed(&other, &own, &claims());
        assert_eq!(check(&forged, &keys), Err("assertion_with_bad_signature"));
        assert_eq!(check(&forged, &[]), Err("assertion_with_unknown_key"));

        let good = signed(&key, &header, &claims());
        check(&good, &keys).unwrap();
        let (text, _) = good.rsplit_once('.').unwrap();
        for bad in [
            "",
            "a",
            "..",
            text,
            &format!("{text}."),
            &format!("{good}.x"),
        ] {
            assert!(check(bad, &keys).is_err(), "{bad}");
            let _ = claimed_client(bad);
        }
        let long = signed(&key, &header, &with("x", json!("x".repeat(MAX_TOKEN_LEN))));
        assert_eq!(check(&long, &keys), Err("assertion_malformed"));
        assert_eq!(claimed_client(&long), None);
    }

    #[test]
    fn each_one_is_told_from_the_others() {
        let (key, public) = key(Algorithm::EdDSA);
        let keys = [public];
        let id = |client: &str, change: &dyn Fn(&mut Value)| {
            let mut claims = claims();
            (claims["iss"], claims["sub"]) = (json!(client), json!(client));
            change(&mut claims);
            let token = signed(&key, &json!({ "alg": "EdDSA" }), &claims);
            verify(&token, &keys, client, ISSUER, NOW).unwrap()
        };
        let one = id("portal", &|_| {});
        // The same ID counts once, whatever else is in there.
        assert_eq!(one.id, id("portal", &|c| c["exp"] = json!(NOW + 300)).id);
        assert_ne!(one.id, id("portal", &|c| c["jti"] = json!("two")).id);
        // Another application chooses its own.
        assert_ne!(one.id, id("shop", &|_| {}).id);
        // Without a date, it may be as old as the end allows.
        let undated = id("portal", &|c| {
            c.as_object_mut().unwrap().remove("iat");
        });
        assert_eq!(undated.made, NOW + 60 - MAX_LIFETIME);
        let nbf = id("portal", &|c| {
            c.as_object_mut().unwrap().remove("iat");
            c["nbf"] = json!(1_799_999_992.5);
        });
        assert_eq!(nbf.made, NOW - 8);
    }

    #[test]
    fn only_public_keys_that_can_be_used_are_taken() {
        let (_, public) = key(Algorithm::ES256);
        let jwk: Value = serde_json::from_str(public.jwk()).unwrap();
        // It always looks the same, and nothing superfluous is kept.
        let mut chatty = jwk.clone();
        chatty["use"] = json!("sig");
        chatty["key_ops"] = json!(["verify"]);
        chatty["x5c"] = json!(["..."]);
        assert_eq!(ClientKey::from_jwk(&chatty).unwrap().jwk(), public.jwk());
        assert_eq!(ClientKey::parse(public.jwk()).unwrap().jwk(), public.jwk());

        let with = |name: &str, value: Value| {
            let mut jwk = jwk.clone();
            jwk[name] = value;
            ClientKey::from_jwk(&jwk).map(|_| ()).unwrap_err()
        };
        for name in PRIVATE {
            assert_eq!(with(name, json!("AQAB")), ClientKeyError::Private, "{name}");
        }
        assert_eq!(with("use", json!("enc")), ClientKeyError::ForSomethingElse);
        assert_eq!(
            with("key_ops", json!(["wrapKey"])),
            ClientKeyError::ForSomethingElse
        );
        assert_eq!(
            with("alg", json!("EdDSA")),
            ClientKeyError::ForSomethingElse
        );
        assert_eq!(with("kid", json!("a\nb")), ClientKeyError::Unusable);
        assert_eq!(with("crv", json!("P-384")), ClientKeyError::Unusable);
        assert_eq!(with("y", json!("AQAB")), ClientKeyError::Unusable);
        assert_eq!(with("kty", json!("oct")), ClientKeyError::Unusable);
        for jwk in [
            json!({ "kty": "RSA", "n": N, "e": "AQAB" }),
            json!({ "kty": "RSA", "n": "AQAB", "e": "AQAB", "alg": "PS256" }),
            json!({ "kty": "RSA", "n": N, "e": "AQ", "alg": "PS256" }),
            json!({ "kty": "RSA", "alg": "PS256" }),
            json!([]),
            json!(null),
        ] {
            let refused = ClientKey::from_jwk(&jwk).unwrap_err();
            assert_eq!(refused, ClientKeyError::Unusable, "{jwk}");
        }
        assert_eq!(ClientKey::parse("{").unwrap_err(), ClientKeyError::Unusable);
    }

    #[test]
    fn a_new_key_is_one_that_others_can_read() {
        let (pem, public) = new_key();
        assert!(public.kid().is_some() && !public.jwk().contains("\"d\""));
        assert!(pem.lines().all(|l| l.len() <= 64) && pem.len() <= 300);
        let body: String = pem.lines().filter(|l| !l.starts_with('-')).collect();
        let der = base64::engine::general_purpose::STANDARD.decode(body);
        // Read by somebody else's code, which compares both parts.
        let how = &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING;
        let random = ring::rand::SystemRandom::new();
        let key = ring::signature::EcdsaKeyPair::from_pkcs8(how, &der.unwrap(), &random).unwrap();
        let header = json!({ "alg": "ES256", "kid": public.kid() });
        let text = [&header, &claims()]
            .map(|part| b64::encode(part.to_string()))
            .join(".");
        let sig = key.sign(&random, text.as_bytes()).unwrap();
        let token = format!("{text}.{}", b64::encode(sig.as_ref()));
        check(&token, std::slice::from_ref(&public)).unwrap();
        assert_ne!(new_key().1.jwk(), public.jwk());
    }

    #[test]
    fn an_application_has_a_few_different_keys() {
        let jwk = || {
            SigningKey::generate(Algorithm::EdDSA)
                .verifying_key()
                .jwk()
                .clone()
        };
        let some: Vec<_> = (0..=MOST_KEYS).map(|_| jwk()).collect();
        assert_eq!(ClientKey::all(&some[..MOST_KEYS]).unwrap().len(), MOST_KEYS);
        for wrong in [&some[..], &[], &[some[0].clone(), some[0].clone()]] {
            assert_eq!(
                ClientKey::all(wrong).unwrap_err(),
                ClientKeyError::NotSoMany
            );
        }
        let mixed = [some[0].clone(), json!({ "kty": "oct", "k": "AAAA" })];
        assert_eq!(ClientKey::all(&mixed).unwrap_err(), ClientKeyError::Private);
    }
}
