//! Demonstrating proof of possession (RFC 9449).
//!
//! An application can make a key pair and have its tokens tied to it. Every
//! request then carries a small signed note, the proof: this key, this method
//! and address, now. Whoever has only copied the token can't write that note.
//!
//! What is checked, in the order of section 4.3 of the RFC: form, type,
//! algorithm, that the key is a public one, signature, method, address, time,
//! and with a token, that the note was written for this one. That a note is
//! used only once is up to the caller, who has to remember [`Proof::id`].

use serde_json::{Map, Value};

use crate::keys::{Algorithm, VerifyingKey};
use crate::{b64, hash};

/// Longest accepted proof. They have one key and five short claims.
const MAX_LEN: usize = 4 * 1024;
/// JWT `typ` of a proof.
const TYP: &str = "dpop+jwt";
/// How old a proof can be, and how far ahead a clock.
pub const MAX_AGE: u64 = 60;
/// Algorithms for the `dpop_signing_alg_values_supported` of a server. The last
/// two are the same: RFC 9864 gave it a new name.
pub const ALGORITHMS: [&str; 3] = ["ES256", "EdDSA", "Ed25519"];
/// A claim of our own (the RFC allows more than its own): what the request
/// changes, in the words in which the application has shown it to somebody.
pub const CHANGE: &str = "iams_change";

/// What a request has to be for a proof to fit.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    /// HTTP method.
    pub method: &'a str,
    /// Address without query and fragment.
    pub url: &'a str,
    /// The access token sent along.
    pub access_token: Option<&'a str>,
    /// Current Unix time in seconds.
    pub now: u64,
}

/// A proof that fits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    /// Fingerprint of the key (RFC 7638).
    pub key: String,
    /// Unique to this proof and key. Refuse it the second time.
    pub id: String,
    /// When it was made, by the clock of whoever has the key.
    pub made: u64,
    /// It is no good after this time.
    pub expires: u64,
    /// See [`CHANGE`].
    pub change: Option<Value>,
}

/// Why a proof was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DpopError {
    /// Not a proof at all.
    #[error("malformed proof")]
    Malformed,
    /// Another key made the signature.
    #[error("bad signature")]
    BadSignature,
    /// For another method, address or token.
    #[error("proof for something else")]
    WrongRequest,
    /// Too old, or from the future.
    #[error("proof from another time")]
    WrongTime,
    /// For the caller to say.
    #[error("proof used before")]
    UsedBefore,
}

/// Check the proof that came with `request`.
pub fn verify(proof: &str, request: &Request<'_>) -> Result<Proof, DpopError> {
    use DpopError::{BadSignature, Malformed, WrongRequest, WrongTime};
    if proof.len() > MAX_LEN {
        return Err(Malformed);
    }
    let mut parts = proof.split('.');
    let (Some(header64), Some(claims64), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Malformed);
    };
    let object = |part: &str| -> Option<Map<String, Value>> {
        serde_json::from_slice(&b64::decode(part)?).ok()
    };
    let header = object(header64).ok_or(Malformed)?;
    let claims = object(claims64).ok_or(Malformed)?;
    let known = |k: &String| matches!(k.as_str(), "alg" | "typ" | "jwk");
    let field = |name: &str| header.get(name).and_then(Value::as_str);
    if !header.keys().all(known) || field("typ") != Some(TYP) {
        return Err(Malformed);
    }
    let jwk = header
        .get("jwk")
        .and_then(Value::as_object)
        .ok_or(Malformed)?;
    // Whoever sends the private key along has a problem that can't be ignored.
    if jwk.contains_key("d") || jwk.contains_key("k") {
        return Err(Malformed);
    }
    let key = VerifyingKey::from_jwk(&Value::Object(jwk.clone())).map_err(|_| Malformed)?;
    let names: &[&str] = match key.alg() {
        Algorithm::ES256 => &["ES256"],
        Algorithm::EdDSA => &["EdDSA", "Ed25519"],
    };
    if !field("alg").is_some_and(|alg| names.contains(&alg)) {
        return Err(Malformed);
    }
    let signature = b64::decode(signature).ok_or(Malformed)?;
    let signed = &proof.as_bytes()[..=header64.len() + claims64.len()];
    if !key.verify(signed, &signature) {
        return Err(BadSignature);
    }

    let claim = |name: &str| claims.get(name).and_then(Value::as_str);
    let id = claim("jti").filter(|id| !id.is_empty()).ok_or(Malformed)?;
    let written = claims.get("iat").and_then(Value::as_u64).ok_or(Malformed)?;
    if claim("htm") != Some(request.method)
        || !claim("htu").is_some_and(|url| same_address(url, request.url))
    {
        return Err(WrongRequest);
    }
    if let Some(token) = request.access_token {
        let expected = b64::encode(hash::sha256(token.as_bytes()));
        if claim("ath") != Some(expected.as_str()) {
            return Err(WrongRequest);
        }
    }
    if written > request.now + MAX_AGE || request.now > written.saturating_add(MAX_AGE) {
        return Err(WrongTime);
    }
    Ok(Proof {
        key: key.kid().to_string(),
        id: hash::fingerprint(&format!("{} {id}", key.kid())),
        made: written,
        expires: written.saturating_add(MAX_AGE),
        change: claims.get(CHANGE).cloned(),
    })
}

/// Whether `given`, without its query, is `expected`. Capitals make no
/// difference in the scheme and host.
fn same_address(given: &str, expected: &str) -> bool {
    let given = given.split(['?', '#']).next().unwrap_or_default();
    let host_ends = |url: &str| {
        let start = url.find("://").map_or(0, |i| i + 3);
        url[start..].find('/').map_or(url.len(), |i| start + i)
    };
    let (a, b) = (host_ends(given), host_ends(expected));
    given[..a].eq_ignore_ascii_case(&expected[..b]) && given[a..] == expected[b..]
}

/// An application with a key of its own, for tests.
#[cfg(any(test, feature = "test-util"))]
pub mod testing {
    use serde_json::{Value, json};

    use super::{CHANGE, TYP};
    use crate::keys::{Algorithm, SigningKey};
    use crate::{b64, hash, random};

    /// Its key.
    #[derive(Debug)]
    pub struct App(pub SigningKey);

    impl App {
        /// With a new key.
        pub fn new(alg: Algorithm) -> Self {
            Self(SigningKey::generate(alg))
        }

        /// The public key as it goes into a proof.
        pub fn jwk(&self) -> Value {
            let mut jwk = self.0.verifying_key().jwk().clone();
            for own in ["kid", "alg", "use"] {
                jwk.as_object_mut().expect("an object").remove(own);
            }
            jwk
        }

        /// Sign any header and claims.
        pub fn sign(&self, header: &Value, claims: &Value) -> String {
            let part = |v: &Value| b64::encode(v.to_string());
            let text = format!("{}.{}", part(header), part(claims));
            let signature = b64::encode(self.0.sign(text.as_bytes()));
            format!("{text}.{signature}")
        }

        /// The header of a correct proof.
        pub fn header(&self) -> Value {
            json!({ "typ": TYP, "alg": self.0.alg().as_str(), "jwk": self.jwk() })
        }

        /// A correct proof for a request.
        pub fn proof(&self, method: &str, url: &str, token: Option<&str>, now: u64) -> String {
            self.proof_of(method, url, token, now, None)
        }

        /// The same, which also says what the request changes.
        pub fn proof_of(
            &self,
            method: &str,
            url: &str,
            token: Option<&str>,
            now: u64,
            change: Option<&Value>,
        ) -> String {
            let mut claims = json!({
                "jti": random::token(), "htm": method, "htu": url, "iat": now
            });
            if let Some(token) = token {
                claims["ath"] = json!(b64::encode(hash::sha256(token.as_bytes())));
            }
            if let Some(change) = change {
                claims[CHANGE] = change.clone();
            }
            self.sign(&self.header(), &claims)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::App;
    use super::*;
    use crate::keys::Algorithm;
    use serde_json::json;

    const NOW: u64 = 1_800_000_000;
    const URL: &str = "https://id.example/token";

    fn request() -> Request<'static> {
        Request {
            method: "POST",
            url: URL,
            access_token: None,
            now: NOW,
        }
    }

    fn claims() -> Value {
        json!({ "jti": "1", "htm": "POST", "htu": URL, "iat": NOW })
    }

    #[test]
    fn a_proof_is_good_for_one_request_and_key() {
        for alg in [Algorithm::ES256, Algorithm::EdDSA] {
            let key = App::new(alg);
            let proof = key.sign(&key.header(), &claims());
            let good = verify(&proof, &request()).unwrap();
            assert_eq!(good.key, key.0.kid());
            assert_eq!((good.made, good.expires), (NOW, NOW + MAX_AGE));
            // The same number from somebody else is another proof.
            let other = App::new(alg);
            let theirs = other.sign(&other.header(), &claims());
            assert_ne!(verify(&theirs, &request()).unwrap().id, good.id);

            for wrong in [
                Request {
                    method: "GET",
                    ..request()
                },
                Request {
                    url: "https://id.example/revoke",
                    ..request()
                },
                Request {
                    url: "https://other.example/token",
                    ..request()
                },
                Request {
                    access_token: Some("token"),
                    ..request()
                },
            ] {
                assert_eq!(verify(&proof, &wrong), Err(DpopError::WrongRequest));
            }
            for (now, ok) in [
                (NOW + MAX_AGE, true),
                (NOW + MAX_AGE + 1, false),
                (NOW - MAX_AGE, true),
                (NOW - MAX_AGE - 1, false),
            ] {
                let at = Request { now, ..request() };
                assert_eq!(verify(&proof, &at).is_ok(), ok, "{now}");
            }
        }
    }

    #[test]
    fn ed25519_has_two_names() {
        for (alg, ok) in [(Algorithm::EdDSA, true), (Algorithm::ES256, false)] {
            let key = App::new(alg);
            let mut header = key.header();
            header["alg"] = json!("Ed25519");
            let proof = key.sign(&header, &claims());
            assert_eq!(verify(&proof, &request()).is_ok(), ok, "{alg:?}");
        }
    }

    #[test]
    fn it_belongs_to_one_access_token() {
        let key = App::new(Algorithm::ES256);
        let mut with = claims();
        with["ath"] = json!(b64::encode(hash::sha256(b"token")));
        let proof = key.sign(&key.header(), &with);
        let sent = |access_token| Request {
            access_token,
            ..request()
        };
        assert!(verify(&proof, &sent(Some("token"))).is_ok());
        let other = verify(&proof, &sent(Some("another")));
        assert_eq!(other, Err(DpopError::WrongRequest));
    }

    #[test]
    fn nothing_else_passes_for_a_proof() {
        let key = App::new(Algorithm::ES256);
        let other = App::new(Algorithm::ES256);
        let good = key.header();
        let with = |name: &str, value: Value| {
            let mut header = good.clone();
            header[name] = value;
            key.sign(&header, &claims())
        };
        let mut private = key.jwk();
        private["d"] = json!("AAAA");
        for (proof, why) in [
            (String::new(), DpopError::Malformed),
            ("a.b.c".into(), DpopError::Malformed),
            (with("typ", json!("JWT")), DpopError::Malformed),
            (with("typ", Value::Null), DpopError::Malformed),
            (with("alg", json!("none")), DpopError::Malformed),
            (with("alg", json!("EdDSA")), DpopError::Malformed),
            (with("alg", json!("HS256")), DpopError::Malformed),
            (with("crit", json!(["x"])), DpopError::Malformed),
            (
                with("jku", json!("https://evil.example")),
                DpopError::Malformed,
            ),
            (
                with("jwk", json!({ "kty": "oct", "k": "AAAA" })),
                DpopError::Malformed,
            ),
            (with("jwk", private), DpopError::Malformed),
            (with("jwk", other.jwk()), DpopError::BadSignature),
        ] {
            assert_eq!(verify(&proof, &request()), Err(why), "{proof}");
        }
        for missing in ["jti", "htm", "htu", "iat"] {
            let mut claims = claims();
            claims.as_object_mut().unwrap().remove(missing);
            let proof = key.sign(&good, &claims);
            assert!(verify(&proof, &request()).is_err(), "{missing}");
        }
        let mut empty = claims();
        empty["jti"] = json!("");
        assert!(verify(&key.sign(&good, &empty), &request()).is_err());
        let long = "x".repeat(MAX_LEN + 1);
        assert_eq!(verify(&long, &request()), Err(DpopError::Malformed));
    }

    #[test]
    fn addresses_are_compared_sensibly() {
        for same in [
            "https://id.example/token",
            "HTTPS://ID.Example/token",
            "https://id.example/token?x=1",
            "https://id.example/token#x",
        ] {
            assert!(same_address(same, URL), "{same}");
        }
        for other in [
            "",
            "/token",
            "https://id.example",
            "https://id.example/Token",
            "https://id.example/token/",
            "https://id.example.evil.example/token",
            "http://id.example/token",
        ] {
            assert!(!same_address(other, URL), "{other}");
        }
    }
}
