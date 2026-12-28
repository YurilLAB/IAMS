//! Device Bound Session Credentials: a browser shows that it is still on the
//! computer where somebody has signed in.
//!
//! It makes a key that can't be copied off the computer, and signs a challenge
//! with it whenever it is asked. Whoever has only stolen the cookies can't.
//!
//! The form of that comes from the W3C, whose text is a draft still: the first
//! one had the key among the claims, along with the address, and today's has it
//! in the header. Both are good here. What counts is the challenge, which says
//! everything else; it is up to the caller to check that it is theirs, for this
//! session, and new.

use serde_json::{Map, Value};

use crate::b64;
use crate::keys::{Algorithm, VerifyingKey};

/// Longest accepted proof. It has a key and a challenge.
const MAX_LEN: usize = 4 * 1024;
/// JWT `typ` of a proof.
const TYP: &str = "dbsc+jwt";
/// What keys browsers are asked for.
pub const ALGORITHM: &str = "ES256";

/// A proof as it came, which nobody has checked yet.
#[derive(Debug)]
pub struct Proof<'a> {
    signed: &'a str,
    signature: Vec<u8>,
    header: Map<String, Value>,
    claims: Map<String, Value>,
}

impl<'a> Proof<'a> {
    /// Nothing if this isn't one.
    pub fn read(proof: &'a str) -> Option<Self> {
        if proof.len() > MAX_LEN {
            return None;
        }
        let (signed, signature) = proof.rsplit_once('.')?;
        let (header, claims) = signed.split_once('.')?;
        let object = |part: &str| -> Option<Map<String, Value>> {
            serde_json::from_slice(&b64::decode(part)?).ok()
        };
        let proof = Self {
            signed,
            signature: b64::decode(signature)?,
            header: object(header)?,
            claims: object(claims)?,
        };
        let field = |name: &str| proof.header.get(name).and_then(Value::as_str);
        // Nobody asks for something that has to be understood.
        let is_one = field("typ") == Some(TYP)
            && field("alg") == Some(ALGORITHM)
            && !proof.header.contains_key("crit");
        is_one.then_some(proof)
    }

    /// The challenge that it answers. Anybody could have written that.
    pub fn challenge(&self) -> Option<&str> {
        self.claims.get("jti")?.as_str()
    }

    /// The key that a browser has made for a new session, if this is signed with
    /// it and was sent to `url`.
    pub fn new_key(&self, url: &str) -> Option<VerifyingKey> {
        let key = self.header.get("jwk").or_else(|| self.claims.get("key"))?;
        let key = key.as_object()?;
        // Whoever sends the private key along has a problem that can't be ignored.
        if key.contains_key("d") || key.contains_key("k") {
            return None;
        }
        let key = VerifyingKey::from_jwk(&Value::Object(key.clone())).ok()?;
        self.is_from(&key, url).then_some(key)
    }

    /// Whether whoever has that key has signed it, for `url`.
    pub fn is_from(&self, key: &VerifyingKey, url: &str) -> bool {
        let is_for_here = self.claims.get("aud").is_none_or(|aud| aud == url);
        is_for_here
            && key.alg() == Algorithm::ES256
            && key.verify(self.signed.as_bytes(), &self.signature)
    }
}

/// A browser, for tests.
#[cfg(any(test, feature = "test-util"))]
pub mod testing {
    use serde_json::{Value, json};

    use super::TYP;
    use crate::dpop::testing::App;
    use crate::keys::Algorithm;

    /// With the key of one session.
    #[derive(Debug)]
    pub struct Browser(pub App);

    impl Default for Browser {
        fn default() -> Self {
            Self(App::new(Algorithm::ES256))
        }
    }

    impl Browser {
        /// What it sends to begin a session.
        pub fn register(&self, challenge: &str) -> String {
            let header = json!({ "typ": TYP, "alg": "ES256", "jwk": self.0.jwk() });
            self.0.sign(&header, &json!({ "jti": challenge }))
        }

        /// The same as in the first draft.
        pub fn register_as_before(&self, challenge: &str, url: &str) -> String {
            let claims = json!({
                "aud": url, "jti": challenge, "iat": 1_725_579_055.0, "key": self.0.jwk()
            });
            self.0.sign(&Self::header(), &claims)
        }

        /// What it sends after that.
        pub fn answer(&self, challenge: &str) -> String {
            let claims = json!({ "jti": challenge });
            self.0.sign(&Self::header(), &claims)
        }

        fn header() -> Value {
            json!({ "typ": TYP, "alg": "ES256" })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::Browser;
    use super::*;
    use crate::dpop::testing::App;
    use proptest::prelude::*;
    use serde_json::json;

    const URL: &str = "https://id.example/session/bind";

    #[test]
    fn a_browser_registers_a_key_and_answers_with_it() {
        let browser = Browser::default();
        let same = |key: &VerifyingKey| key.kid() == browser.0.0.kid();
        for sent in [
            browser.register("c1"),
            browser.register_as_before("c1", URL),
        ] {
            let proof = Proof::read(&sent).unwrap();
            assert_eq!(proof.challenge(), Some("c1"));
            assert!(proof.new_key(URL).is_some_and(|key| same(&key)));
        }
        let key = browser.0.0.verifying_key();
        let sent = browser.answer("c2");
        let proof = Proof::read(&sent).unwrap();
        assert_eq!(proof.challenge(), Some("c2"));
        assert!(proof.is_from(key, URL));
        assert!(proof.new_key(URL).is_none(), "it doesn't bring one along");

        let other = Browser::default();
        assert!(!proof.is_from(other.0.0.verifying_key(), URL));
        let elsewhere = browser.register_as_before("c1", "https://other.example/session/bind");
        let proof = Proof::read(&elsewhere).unwrap();
        assert!(proof.new_key(URL).is_none() && !proof.is_from(key, URL));
    }

    #[test]
    fn what_is_not_quite_a_proof_is_none() {
        let browser = Browser::default();
        let app = &browser.0;
        let claims = json!({ "jti": "c" });
        let good = json!({ "typ": TYP, "alg": "ES256", "jwk": app.jwk() });
        let is_good = |header: &Value, claims: &Value| {
            let sent = app.sign(header, claims);
            Proof::read(&sent).is_some_and(|p| p.new_key(URL).is_some())
        };
        assert!(is_good(&good, &claims));
        for (name, value) in [
            ("typ", json!("dpop+jwt")),
            ("typ", json!("JWT")),
            ("alg", json!("none")),
            ("alg", json!("RS256")),
            ("alg", json!("HS256")),
            ("crit", json!(["exp"])),
            ("jwk", Value::Null),
            ("jwk", json!({ "kty": "oct", "k": "AAAA" })),
        ] {
            let mut header = good.clone();
            header[name] = value.clone();
            assert!(!is_good(&header, &claims), "{name}: {value}");
        }
        let mut private = good.clone();
        private["jwk"]["d"] = json!("AAAA");
        assert!(!is_good(&private, &claims));
        assert!(!is_good(&good, &json!({ "jti": "c", "aud": ["x"] })));

        // A key of another kind, which signs correctly.
        let other = App::new(Algorithm::EdDSA);
        let header = json!({ "typ": TYP, "alg": "ES256", "jwk": other.jwk() });
        let sent = other.sign(&header, &claims);
        assert!(Proof::read(&sent).unwrap().new_key(URL).is_none());

        let sent = browser.register("c");
        let (rest, _) = sent.rsplit_once('.').unwrap();
        for bad in [
            String::new(),
            "..".into(),
            rest.into(),
            format!("{rest}."),
            format!("{sent}.x"),
            format!("{sent}="),
            "a".repeat(MAX_LEN + 1),
        ] {
            let proof = Proof::read(&bad);
            assert!(proof.is_none_or(|p| p.new_key(URL).is_none()), "{bad}");
        }
        let long = browser.register(&"c".repeat(MAX_LEN));
        assert!(Proof::read(&long).is_none());
    }

    proptest! {
        #[test]
        fn a_single_changed_character_breaks_it(at in any::<prop::sample::Index>(), to in "[A-Za-z0-9_-]") {
            let browser = Browser::default();
            let sent = browser.register("challenge");
            let at = at.index(sent.len());
            let mut changed = sent.clone();
            changed.replace_range(at..=at, &to);
            prop_assume!(changed != sent && sent.as_bytes()[at] != b'.');
            let key = Proof::read(&changed).and_then(|p| p.new_key(URL));
            prop_assert!(key.is_none());
        }
    }
}
