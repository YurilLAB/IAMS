//! Token signing keys, JWKs and key rotation.
//!
//! Key IDs are RFC 7638 JWK thumbprints, so a `kid` is derived from the public
//! key itself and can never point at a different key.

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{Shielded, b64, hash, random};

/// JWS signing algorithms IAMS supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Algorithm {
    /// Ed25519 (RFC 8037). The default: fast, deterministic, misuse-resistant.
    EdDSA,
    /// ECDSA P-256 with SHA-256, for relying parties that lack Ed25519.
    ES256,
}

impl Algorithm {
    /// JOSE `alg` value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EdDSA => "EdDSA",
            Self::ES256 => "ES256",
        }
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Algorithm {
    type Err = KeyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "EdDSA" => Ok(Self::EdDSA),
            "ES256" => Ok(Self::ES256),
            _ => Err(KeyError::UnsupportedAlgorithm),
        }
    }
}

/// Key handling errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    /// The key bytes are not a valid key for the algorithm.
    #[error("invalid key material")]
    InvalidKey,
    /// The algorithm name is not supported.
    #[error("unsupported signing algorithm")]
    UnsupportedAlgorithm,
    /// Whoever has the key doesn't sign with it.
    #[error("no signature: {0}")]
    NotSigned(String),
}

/// Somebody else who has a private key, and signs with it when asked.
pub trait Signer: fmt::Debug + Send + Sync {
    /// The signature of `message`, as a JWS has it, or what went wrong.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String>;
}

enum SecretKey {
    /// The seed, or the scalar.
    Ed25519(Shielded),
    P256(Shielded),
    /// It never gets here, but can be used.
    With(Arc<dyn Signer>),
    /// Another process has it.
    Elsewhere,
}

/// A private signing key together with its derived public key and `kid`.
pub struct SigningKey {
    secret: SecretKey,
    public: VerifyingKey,
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("alg", &self.public.alg)
            .field("kid", &self.public.kid)
            .finish_non_exhaustive()
    }
}

impl SigningKey {
    /// Generate a fresh key from the OS CSPRNG.
    pub fn generate(alg: Algorithm) -> Self {
        loop {
            // Any 32 bytes is a valid Ed25519 seed. For P-256 the scalar must be
            // in [1, n-1]; a random value falls outside with probability ~2^-32,
            // in which case we simply draw again.
            if let Ok(key) = Self::from_secret_bytes(alg, &*random::bytes::<32>()) {
                return key;
            }
        }
    }

    /// Load a key from its raw secret scalar / seed (32 bytes for both algorithms).
    pub fn from_secret_bytes(alg: Algorithm, bytes: &[u8]) -> Result<Self, KeyError> {
        let bytes = bytes.try_into().map_err(|_| KeyError::InvalidKey)?;
        let shielded = Shielded::new(bytes);
        let (secret, public) = match alg {
            Algorithm::EdDSA => {
                let key = ed25519_dalek::SigningKey::from_bytes(bytes);
                let public = PublicKey::Ed25519(key.verifying_key());
                (SecretKey::Ed25519(shielded), public)
            }
            Algorithm::ES256 => {
                let key = p256::ecdsa::SigningKey::from_slice(bytes);
                let key = key.map_err(|_| KeyError::InvalidKey)?;
                let public = PublicKey::P256(*key.verifying_key());
                (SecretKey::P256(shielded), public)
            }
        };
        let public = VerifyingKey::new(public);
        Ok(Self { secret, public })
    }

    /// The key that belongs to `public`, with which `signer` signs.
    pub fn held_by(signer: Arc<dyn Signer>, public: VerifyingKey) -> Self {
        Self {
            secret: SecretKey::With(signer),
            public,
        }
    }

    /// The key that belongs to `public`, for a process that has to know of it
    /// but does not have it.
    pub fn held_elsewhere(public: VerifyingKey) -> Self {
        Self {
            secret: SecretKey::Elsewhere,
            public,
        }
    }

    /// True only when there is no local key and no general signing handle.
    pub fn verification_only(&self) -> bool {
        matches!(self.secret, SecretKey::Elsewhere)
    }

    /// Raw secret bytes for persistence, unless the key is held elsewhere.
    /// Handle with care.
    pub fn secret_bytes(&self) -> Option<Zeroizing<Vec<u8>>> {
        match &self.secret {
            SecretKey::Ed25519(k) | SecretKey::P256(k) => {
                Some(k.with(|bytes| Zeroizing::new(bytes.to_vec())))
            }
            SecretKey::With(_) | SecretKey::Elsewhere => None,
        }
    }

    /// Signing algorithm.
    pub fn alg(&self) -> Algorithm {
        self.public.alg
    }

    /// Key ID (RFC 7638 thumbprint).
    pub fn kid(&self) -> &str {
        &self.public.kid
    }

    /// Public half of this key.
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.public
    }

    /// Produce a JWS signature over `msg`, with a key that is right here. Empty,
    /// which no one accepts, if there is none; see [`SigningKey::try_sign`].
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.try_sign(msg).unwrap_or_default()
    }

    /// Produce a JWS signature over `msg`, wherever the key is.
    pub fn try_sign(&self, msg: &[u8]) -> Result<Vec<u8>, KeyError> {
        Ok(match &self.secret {
            SecretKey::Ed25519(k) => k.with(|seed| {
                let key = ed25519_dalek::SigningKey::from_bytes(seed);
                ed25519_dalek::Signer::sign(&key, msg).to_bytes().to_vec()
            }),
            SecretKey::P256(k) => {
                let key = k.with(|bytes| p256::ecdsa::SigningKey::from_slice(bytes));
                let key = key.map_err(|_| KeyError::InvalidKey)?;
                let sig: p256::ecdsa::Signature = p256::ecdsa::signature::Signer::sign(&key, msg);
                sig.to_bytes().to_vec()
            }
            SecretKey::With(signer) => {
                let signature = signer.sign(msg).map_err(KeyError::NotSigned)?;
                // With another key, or for something else: nobody would accept it.
                if !self.public.verify(msg, &signature) {
                    return Err(KeyError::NotSigned("the signature is wrong".into()));
                }
                signature
            }
            SecretKey::Elsewhere => {
                return Err(KeyError::NotSigned("another process has the key".into()));
            }
        })
    }
}

#[derive(Debug, Clone)]
enum PublicKey {
    Ed25519(ed25519_dalek::VerifyingKey),
    P256(p256::ecdsa::VerifyingKey),
}

/// A public verification key with its JWK representation.
#[derive(Debug, Clone)]
pub struct VerifyingKey {
    alg: Algorithm,
    kid: String,
    key: PublicKey,
    jwk: Value,
}

impl VerifyingKey {
    fn new(key: PublicKey) -> Self {
        // RFC 7638: required members only, lexicographic order, no whitespace.
        let (alg, canonical, mut jwk) = match &key {
            PublicKey::Ed25519(k) => {
                let x = b64::encode(k.as_bytes());
                (
                    Algorithm::EdDSA,
                    format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#),
                    json!({ "kty": "OKP", "crv": "Ed25519", "x": x }),
                )
            }
            PublicKey::P256(k) => {
                let point = k.to_sec1_point(false);
                let x = b64::encode(point.x().expect("uncompressed point has x"));
                let y = b64::encode(point.y().expect("uncompressed point has y"));
                (
                    Algorithm::ES256,
                    format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#),
                    json!({ "kty": "EC", "crv": "P-256", "x": x, "y": y }),
                )
            }
        };
        let kid = b64::encode(hash::sha256(canonical.as_bytes()));
        jwk["kid"] = json!(kid);
        jwk["alg"] = json!(alg.as_str());
        jwk["use"] = json!("sig");
        Self { alg, kid, key, jwk }
    }

    /// Read a public key as such: 32 bytes for Ed25519, a point (SEC 1) for P-256.
    pub fn from_bytes(alg: Algorithm, bytes: &[u8]) -> Result<Self, KeyError> {
        let invalid = |_| KeyError::InvalidKey;
        let key = match alg {
            Algorithm::EdDSA => {
                let bytes = bytes.try_into().map_err(|_| KeyError::InvalidKey)?;
                PublicKey::Ed25519(ed25519_dalek::VerifyingKey::from_bytes(bytes).map_err(invalid)?)
            }
            Algorithm::ES256 => {
                PublicKey::P256(p256::ecdsa::VerifyingKey::from_sec1_bytes(bytes).map_err(invalid)?)
            }
        };
        Ok(Self::new(key))
    }

    /// The key as such, as [`VerifyingKey::from_bytes`] reads it.
    pub fn to_bytes(&self) -> Vec<u8> {
        match &self.key {
            PublicKey::Ed25519(k) => k.as_bytes().to_vec(),
            PublicKey::P256(k) => k.to_sec1_point(false).as_bytes().to_vec(),
        }
    }

    /// Read a public key from its JWK. Only the key itself is taken from it:
    /// the `kid` and everything else are worked out again.
    pub fn from_jwk(jwk: &Value) -> Result<Self, KeyError> {
        let field = |name: &str| jwk.get(name).and_then(Value::as_str);
        let point = |name: &str| -> Result<[u8; 32], KeyError> {
            field(name)
                .and_then(b64::decode)
                .and_then(|b| b.try_into().ok())
                .ok_or(KeyError::InvalidKey)
        };
        match (field("kty"), field("crv")) {
            (Some("OKP"), Some("Ed25519")) => Self::from_bytes(Algorithm::EdDSA, &point("x")?),
            (Some("EC"), Some("P-256")) => {
                // SEC 1: 4 stands for "not compressed".
                let sec1 = [&[4][..], &point("x")?, &point("y")?].concat();
                Self::from_bytes(Algorithm::ES256, &sec1)
            }
            _ => Err(KeyError::UnsupportedAlgorithm),
        }
    }

    /// Algorithm this key is bound to.
    pub fn alg(&self) -> Algorithm {
        self.alg
    }

    /// Key ID (RFC 7638 thumbprint).
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Public JWK (RFC 7517) for publication in a JWKS document.
    pub fn jwk(&self) -> &Value {
        &self.jwk
    }

    /// Verify a JWS signature. Ed25519 uses strict verification (rejects
    /// small-order keys and malleable signatures).
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        match &self.key {
            PublicKey::Ed25519(k) => ed25519_dalek::Signature::from_slice(sig)
                .is_ok_and(|s| k.verify_strict(msg, &s).is_ok()),
            PublicKey::P256(k) => p256::ecdsa::Signature::from_slice(sig)
                .is_ok_and(|s| p256::ecdsa::signature::Verifier::verify(k, msg, &s).is_ok()),
        }
    }
}

/// A key that nothing is signed with any more.
#[derive(Debug, Clone)]
pub struct Retired {
    /// For what was signed with it.
    pub key: VerifyingKey,
    /// Unix time from which on nobody trusts it any more.
    pub until: u64,
}

/// The active signing key plus retired keys that are still trusted for
/// verification while tokens they signed are alive.
#[derive(Debug)]
pub struct KeyRing {
    active: SigningKey,
    retired: Vec<Retired>,
}

impl KeyRing {
    /// A ring with a single active key.
    pub fn new(active: SigningKey) -> Self {
        Self {
            active,
            retired: Vec::new(),
        }
    }

    /// A ring with an active key and previously used verification keys.
    pub fn with_retired(active: SigningKey, retired: Vec<Retired>) -> Self {
        let retired = retired
            .into_iter()
            .filter(|old| old.key.kid != active.kid())
            .collect();
        Self { active, retired }
    }

    /// Key used to sign new tokens.
    pub fn active(&self) -> &SigningKey {
        &self.active
    }

    /// Find a verification key by `kid` that is trusted at this time.
    pub fn find(&self, kid: &str, now: u64) -> Option<&VerifyingKey> {
        if self.active.kid() == kid {
            return Some(self.active.verifying_key());
        }
        self.trusted(now).find(|k| k.kid == kid)
    }

    /// Public keys that are only used for verification, for as long as they are.
    pub fn retired(&self) -> &[Retired] {
        &self.retired
    }

    fn trusted(&self, now: u64) -> impl Iterator<Item = &VerifyingKey> {
        let trusted = self.retired.iter().filter(move |old| now < old.until);
        trusted.map(|old| &old.key)
    }

    /// JWKS document (RFC 7517 §5) with every public key that is trusted at this time.
    pub fn jwks(&self, now: u64) -> Value {
        let mut keys = vec![self.active.verifying_key().jwk().clone()];
        keys.extend(self.trusted(now).map(|k| k.jwk().clone()));
        json!({ "keys": keys })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 8037 Appendix A.1-A.3.
    const RFC8037_D: &str = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A";
    const RFC8037_X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
    const RFC8037_THUMBPRINT: &str = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k";

    fn rfc8037_key() -> SigningKey {
        SigningKey::from_secret_bytes(Algorithm::EdDSA, &b64::decode(RFC8037_D).unwrap()).unwrap()
    }

    #[test]
    fn ed25519_public_key_and_thumbprint_match_rfc8037() {
        let key = rfc8037_key();
        assert_eq!(key.verifying_key().jwk()["x"], RFC8037_X);
        assert_eq!(key.kid(), RFC8037_THUMBPRINT);
    }

    #[test]
    fn ed25519_signature_matches_rfc8037_a4() {
        let key = rfc8037_key();
        let input = "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc";
        let expected = "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg";
        assert_eq!(b64::encode(key.sign(input.as_bytes())), expected);
        assert!(
            key.verifying_key()
                .verify(input.as_bytes(), &b64::decode(expected).unwrap())
        );
    }

    #[test]
    fn sign_verify_both_algorithms() {
        for alg in [Algorithm::EdDSA, Algorithm::ES256] {
            let key = SigningKey::generate(alg);
            let sig = key.sign(b"message");
            assert!(key.verifying_key().verify(b"message", &sig), "{alg}");
            assert!(!key.verifying_key().verify(b"messagE", &sig), "{alg}");
            assert!(!key.verifying_key().verify(b"message", &sig[1..]), "{alg}");
        }
    }

    #[derive(Debug)]
    struct Hsm(Result<Vec<u8>, &'static str>);

    impl Signer for Hsm {
        fn sign(&self, _: &[u8]) -> Result<Vec<u8>, String> {
            self.0.clone().map_err(String::from)
        }
    }

    #[test]
    fn a_signature_from_elsewhere_is_only_passed_on_if_it_is_right() {
        let key = SigningKey::generate(Algorithm::EdDSA);
        let with = |answer| {
            let hsm = Arc::new(Hsm(answer));
            SigningKey::held_by(hsm, key.verifying_key().clone())
        };
        let good = with(Ok(key.sign(b"message")));
        assert_eq!(good.try_sign(b"message"), Ok(key.sign(b"message")));
        assert!(good.secret_bytes().is_none());
        let not_signed = |why: &str| Err(KeyError::NotSigned(why.into()));
        assert_eq!(
            good.try_sign(b"other"),
            not_signed("the signature is wrong")
        );
        assert_eq!(
            with(Ok(vec![0; 64])).try_sign(b"message"),
            not_signed("the signature is wrong")
        );
        assert_eq!(
            with(Err("locked")).try_sign(b"message"),
            not_signed("locked")
        );
        assert!(with(Err("locked")).sign(b"message").is_empty());
        let gone = SigningKey::held_elsewhere(key.verifying_key().clone());
        assert!(gone.try_sign(b"message").is_err());
    }

    #[test]
    fn secret_bytes_round_trip() {
        for alg in [Algorithm::EdDSA, Algorithm::ES256] {
            let key = SigningKey::generate(alg);
            let bytes = key.secret_bytes().unwrap();
            let again = SigningKey::from_secret_bytes(alg, &bytes).unwrap();
            assert_eq!(key.kid(), again.kid());
        }
        assert_eq!(
            SigningKey::from_secret_bytes(Algorithm::EdDSA, &[1, 2, 3]).unwrap_err(),
            KeyError::InvalidKey
        );
    }

    #[test]
    fn es256_jwk_shape() {
        let key = SigningKey::generate(Algorithm::ES256);
        let jwk = key.verifying_key().jwk();
        assert_eq!(jwk["kty"], "EC");
        assert_eq!(jwk["crv"], "P-256");
        assert_eq!(jwk["alg"], "ES256");
        assert_eq!(jwk["x"].as_str().unwrap().len(), 43);
        assert_eq!(jwk["y"].as_str().unwrap().len(), 43);
        assert!(
            jwk.get("d").is_none(),
            "private part must never be published"
        );
    }

    #[test]
    fn key_ring_lookup_and_jwks() {
        let old = SigningKey::generate(Algorithm::EdDSA);
        let new = SigningKey::generate(Algorithm::ES256);
        let retired = |key: &SigningKey| Retired {
            key: key.verifying_key().clone(),
            until: 100,
        };
        // The same key can't be both.
        let ring = vec![retired(&old), retired(&new)];
        let ring = KeyRing::with_retired(new, ring);
        for (now, is_trusted) in [(0, true), (99, true), (100, false), (u64::MAX, false)] {
            assert_eq!(ring.find(old.kid(), now).is_some(), is_trusted);
            assert!(ring.find(ring.active().kid(), now).is_some());
            assert!(ring.find("nope", now).is_none());
            let keys = ring.jwks(now)["keys"].as_array().unwrap().len();
            assert_eq!(keys, if is_trusted { 2 } else { 1 });
        }
    }

    #[test]
    fn a_key_can_be_held_elsewhere() {
        for alg in [Algorithm::EdDSA, Algorithm::ES256] {
            let real = SigningKey::generate(alg);
            let public = VerifyingKey::from_jwk(real.verifying_key().jwk()).unwrap();
            assert_eq!(public.jwk(), real.verifying_key().jwk());
            let key = SigningKey::held_elsewhere(public.clone());
            assert!(key.secret_bytes().is_none());
            assert_eq!((key.alg(), key.kid()), (alg, real.kid()));
            assert!(public.verify(b"message", &real.sign(b"message")));
            assert!(!public.verify(b"message", &key.sign(b"message")));
        }
    }

    #[test]
    fn unusable_jwks_are_refused() {
        let good = SigningKey::generate(Algorithm::ES256);
        let mut jwk = good.verifying_key().jwk().clone();
        // Not a point on the curve.
        jwk["y"] = jwk["x"].clone();
        assert_eq!(
            VerifyingKey::from_jwk(&jwk).unwrap_err(),
            KeyError::InvalidKey
        );
        for bad in [
            json!({}),
            json!({"kty": "RSA", "n": "AQ", "e": "AQAB"}),
            json!({"kty": "OKP", "crv": "Ed25519", "x": "AAAA"}),
            json!({"kty": "OKP", "crv": "Ed25519"}),
        ] {
            assert!(VerifyingKey::from_jwk(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn debug_never_prints_secret() {
        let key = rfc8037_key();
        let dbg = format!("{key:?}");
        assert!(!dbg.contains(RFC8037_D));
    }
}
