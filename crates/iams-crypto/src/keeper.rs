//! The identity of one key keeper. It is generated on its own machine,
//! independently of the master key that the whole installation shares.

pub mod vote;

use std::fmt;
use std::str::FromStr;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::issued::{self, Kind};
use crate::{Shielded, b64, random};

/// A keeper's signature cannot stand in for an operator approval or a token.
const PURPOSE: &[u8] = b"iams keeper identity v1\0";

/// The public identity that other keepers can recognise.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeeperKey([u8; 32]);

impl KeeperKey {
    /// How the public half begins as text.
    pub const PREFIX: &str = "iams_keeper_";

    /// Whether this keeper signed exactly this message.
    pub fn has_signed(&self, message: &[u8], signature: &[u8]) -> bool {
        let Ok(key) = VerifyingKey::from_bytes(&self.0) else {
            return false;
        };
        Signature::from_slice(signature)
            .is_ok_and(|s| key.verify_strict(&with_purpose(message), &s).is_ok())
    }
}

impl fmt::Display for KeeperKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", Self::PREFIX, b64::encode(self.0))
    }
}

impl FromStr for KeeperKey {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        if text.starts_with(Kind::KeeperKey.prefix()) {
            return Err("this is the secret half of a keeper key".into());
        }
        let bytes = text
            .strip_prefix(Self::PREFIX)
            .filter(|s| s.len() == 43)
            .and_then(b64::decode)
            .and_then(|b| <[u8; 32]>::try_from(b).ok());
        // One canonical spelling for each identity. Only accept points of prime order.
        let valid = |bytes: &[u8; 32]| {
            VerifyingKey::from_bytes(bytes).is_ok_and(|key| {
                let point = key.to_edwards();
                !key.is_weak() && point.compress().to_bytes() == *bytes && point.is_torsion_free()
            })
        };
        bytes.filter(valid).map(Self).ok_or_else(|| {
            format!(
                "expected the public half of a keeper key beginning with {}",
                Self::PREFIX
            )
        })
    }
}

/// A single keeper's signing key.
pub struct KeeperSecret {
    seed: Shielded,
    public: KeeperKey,
}

impl fmt::Debug for KeeperSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeeperSecret([redacted])")
    }
}

impl KeeperSecret {
    /// Make a new identity for this machine.
    pub fn generate() -> Self {
        Self::new(&random::bytes())
    }

    fn new(seed: &[u8; 32]) -> Self {
        let public = SigningKey::from_bytes(seed).verifying_key().to_bytes();
        Self {
            seed: Shielded::new(seed),
            public: KeeperKey(public),
        }
    }

    /// What other keepers need to verify our signatures.
    pub fn public(&self) -> KeeperKey {
        self.public.clone()
    }

    /// Checksummed text for private storage on this machine.
    pub fn to_text(&self) -> Zeroizing<String> {
        self.seed
            .with(|seed| Zeroizing::new(Kind::KeeperKey.carrying(seed)))
    }

    /// Read exactly what [`Self::to_text`] has written.
    pub fn from_text(text: &str) -> Option<Self> {
        let (Kind::KeeperKey, seed) = issued::carried(text)? else {
            return None;
        };
        Some(Self::new(&Zeroizing::new(seed)))
    }

    /// Sign a message for [`KeeperKey::has_signed`].
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.sign_all(&with_purpose(message)).to_vec()
    }

    /// Sign this, which says itself what it is for.
    fn sign_all(&self, message: &[u8]) -> [u8; 64] {
        let sign = |seed: &_| SigningKey::from_bytes(seed).sign(message);
        self.seed.with(sign).to_bytes()
    }
}

fn with_purpose(message: &[u8]) -> Vec<u8> {
    [PURPOSE, message].concat()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operator::{OperatorKey, OperatorSecret};

    #[test]
    fn a_signature_names_one_keeper_and_one_message() {
        let keeper = KeeperSecret::generate();
        let public: KeeperKey = keeper.public().to_string().parse().unwrap();
        let again = KeeperSecret::from_text(&keeper.to_text()).unwrap();
        assert_eq!(again.public(), public);
        let mut signature = again.sign(b"one");
        assert!(public.has_signed(b"one", &signature));
        assert!(!public.has_signed(b"two", &signature));
        assert!(
            !KeeperSecret::generate()
                .public()
                .has_signed(b"one", &signature)
        );
        assert!(!public.has_signed(b"one", &signature[1..]));
        signature[7] ^= 1;
        assert!(!public.has_signed(b"one", &signature));
    }

    #[test]
    fn even_the_same_seed_does_not_make_a_keeper_signature_an_approval() {
        let seed = random::bytes();
        let keeper = KeeperSecret::from_text(&Kind::KeeperKey.carrying(&seed)).unwrap();
        let operator = OperatorSecret::from_text(&Kind::OperatorKey.carrying(&seed)).unwrap();
        let message = b"the same request";
        assert!(!operator.public().has_signed(message, &keeper.sign(message)));
        assert!(!keeper.public().has_signed(message, &operator.sign(message)));
        assert!(KeeperSecret::from_text(&operator.to_text()).is_none());
        assert!(OperatorSecret::from_text(&keeper.to_text()).is_none());
        assert!(operator.public().to_string().parse::<KeeperKey>().is_err());
        assert!(keeper.public().to_string().parse::<OperatorKey>().is_err());
    }

    #[test]
    fn a_secret_stays_private_and_a_typo_is_noticed() {
        let keeper = KeeperSecret::generate();
        assert_eq!(format!("{keeper:?}"), "KeeperSecret([redacted])");
        let mut text = keeper.to_text();
        let err = text.parse::<KeeperKey>().unwrap_err();
        assert_eq!(err, "this is the secret half of a keeper key");
        assert!(KeeperSecret::from_text(&keeper.public().to_string()).is_none());
        let last = text.pop().unwrap();
        text.push(if last == 'a' { 'b' } else { 'a' });
        assert!(KeeperSecret::from_text(&text).is_none());
    }

    #[test]
    fn only_a_well_formed_public_key_is_an_identity() {
        for start in [0, 1] {
            let mut weak = [0; 32];
            weak[0] = start;
            let text = format!("{}{}", KeeperKey::PREFIX, b64::encode(weak));
            assert!(text.parse::<KeeperKey>().is_err());
        }
        let public = KeeperSecret::generate().public().to_string();
        for text in [
            "",
            "iams_keeper_",
            "iams_keeper_AAAA",
            &format!("{public}="),
            &public[..public.len() - 1],
        ] {
            assert!(text.parse::<KeeperKey>().is_err());
        }
    }
}
