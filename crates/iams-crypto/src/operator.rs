//! Keys of the people who may use the commands that give power away.
//!
//! IAMS only has the public halves. The secret half belongs on another computer: whoever
//! has everything on the machine that IAMS runs on can't sign with it.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use zeroize::Zeroizing;

use crate::issued::{self, Kind};
use crate::{Algorithm, SigningKey, b64, hash, random};

/// Comes before everything that is signed, so that no signature is good for anything else.
const PURPOSE: &[u8] = b"iams operator approval v1\0";

/// What IAMS knows of such a key.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorKey([u8; 32]);

impl OperatorKey {
    /// How it begins as text.
    pub const PREFIX: &str = "iams_operator_";

    /// Short enough to compare by eye.
    pub fn name(&self) -> String {
        let digest = hash::sha256(self.0);
        digest[..8].iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Whether the owner of this key has signed `message`.
    pub fn has_signed(&self, message: &[u8], signature: &[u8]) -> bool {
        let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&self.0) else {
            return false;
        };
        ed25519_dalek::Signature::from_slice(signature)
            .is_ok_and(|s| key.verify_strict(&with_purpose(message), &s).is_ok())
    }
}

impl fmt::Display for OperatorKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", Self::PREFIX, b64::encode(self.0))
    }
}

impl fmt::Debug for OperatorKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OperatorKey({})", self.name())
    }
}

impl FromStr for OperatorKey {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        if text.starts_with(Kind::OperatorKey.prefix()) {
            // Whoever reads this has it on the wrong machine.
            return Err(
                "this is the secret half of an operator key, which belongs somewhere else".into(),
            );
        }
        let bytes = text.strip_prefix(Self::PREFIX).and_then(b64::decode);
        let bytes = bytes.and_then(|b| <[u8; 32]>::try_from(b).ok());
        // With a weak key, one signature fits everything.
        let is_good = |b: &[u8; 32]| {
            ed25519_dalek::VerifyingKey::from_bytes(b).is_ok_and(|key| !key.is_weak())
        };
        bytes.filter(is_good).map(Self).ok_or_else(|| {
            let prefix = Self::PREFIX;
            format!("not the public half of an operator key, which begins with {prefix}")
        })
    }
}

/// Whose signature that is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signed<'a> {
    /// The owner of this key has made it.
    By(&'a OperatorKey),
    /// It names one of the keys, but it is wrong.
    Wrongly(String),
    /// It names another key.
    ByStranger(String),
}

/// Whose signature of `message` that is: the name of a key, a colon, and the rest.
pub fn signed_by<'a>(
    keys: &'a BTreeSet<OperatorKey>,
    message: &[u8],
    signature: &str,
) -> Signed<'a> {
    let (name, signature) = signature.split_once(':').unwrap_or((signature, ""));
    let signature = b64::decode(signature).unwrap_or_default();
    // Two may have the same name, but no two the same key.
    let mut named = keys.iter().filter(|key| key.name() == name);
    match named.find(|key| key.has_signed(message, &signature)) {
        Some(key) => Signed::By(key),
        None if keys.iter().any(|key| key.name() == name) => Signed::Wrongly(name.into()),
        None => Signed::ByStranger(name.into()),
    }
}

/// The secret half.
pub struct OperatorSecret {
    seed: Zeroizing<[u8; 32]>,
    key: SigningKey,
}

impl fmt::Debug for OperatorSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OperatorSecret({})", self.public().name())
    }
}

impl OperatorSecret {
    /// A new one.
    pub fn generate() -> Self {
        Self::from_seed(Zeroizing::new(*random::bytes::<32>()))
    }

    fn from_seed(seed: Zeroizing<[u8; 32]>) -> Self {
        let key = SigningKey::from_secret_bytes(Algorithm::EdDSA, &*seed);
        Self {
            key: key.expect("any 32 bytes are such a key"),
            seed,
        }
    }

    /// To be kept. It has a checksum, so a mistake in typing it is noticed.
    pub fn to_text(&self) -> Zeroizing<String> {
        Zeroizing::new(Kind::OperatorKey.carrying(&self.seed))
    }

    /// Read what [`Self::to_text`] has written.
    pub fn from_text(text: &str) -> Option<Self> {
        match issued::carried(text)? {
            (Kind::OperatorKey, seed) => Some(Self::from_seed(Zeroizing::new(seed))),
            _ => None,
        }
    }

    /// What the machine that IAMS runs on gets.
    pub fn public(&self) -> OperatorKey {
        let key = ed25519_dalek::SigningKey::from_bytes(&self.seed);
        OperatorKey(key.verifying_key().to_bytes())
    }

    /// Sign `message`, for [`OperatorKey::has_signed`].
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.key.sign(&with_purpose(message))
    }

    /// The same with the name of the key, for [`signed_by`].
    pub fn sign_by_name(&self, message: &[u8]) -> String {
        format!(
            "{}:{}",
            self.public().name(),
            b64::encode(self.sign(message))
        )
    }
}

fn with_purpose(message: &[u8]) -> Vec<u8> {
    [PURPOSE, message].concat()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::locked::RecoveryKey;

    #[test]
    fn only_the_owner_of_the_key_can_sign() {
        let (mine, other) = (OperatorSecret::generate(), OperatorSecret::generate());
        let signature = mine.sign(b"let ada in");
        assert!(mine.public().has_signed(b"let ada in", &signature));
        assert!(!mine.public().has_signed(b"let eve in", &signature));
        assert!(!other.public().has_signed(b"let ada in", &signature));
        assert!(!mine.public().has_signed(b"let ada in", &signature[1..]));
        assert!(!mine.public().has_signed(b"let ada in", b""));
        let mut wrong = signature;
        wrong[7] ^= 1;
        assert!(!mine.public().has_signed(b"let ada in", &wrong));
    }

    /// The same key could sign tokens somewhere, or somebody could have it sign what
    /// looks like something else.
    #[test]
    fn a_signature_for_something_else_is_none() {
        let mine = OperatorSecret::generate();
        let bare = mine.key.sign(b"let ada in");
        assert!(!mine.public().has_signed(b"let ada in", &bare));
        let ours = mine.sign(b"let ada in");
        assert!(!mine.key.verifying_key().verify(b"let ada in", &ours));
    }

    #[test]
    fn both_halves_can_be_written_down_and_read() {
        let mine = OperatorSecret::generate();
        let again = OperatorSecret::from_text(&mine.to_text()).unwrap();
        assert_eq!(again.public(), mine.public());
        let public: OperatorKey = mine.public().to_string().parse().unwrap();
        assert_eq!(public, mine.public());
        assert_eq!(public.name().len(), 16);

        let mut typo = mine.to_text().to_string();
        let last = typo.pop().unwrap();
        typo.push(if last == 'A' { 'B' } else { 'A' });
        assert!(OperatorSecret::from_text(&typo).is_none());
        assert!(!format!("{mine:?}").contains(&mine.to_text()[8..20]));
    }

    #[test]
    fn halves_and_kinds_of_keys_are_not_mixed_up() {
        let mine = OperatorSecret::generate();
        let secret = mine.to_text().parse::<OperatorKey>().unwrap_err();
        assert!(secret.contains("secret half"), "{secret}");
        assert!(!secret.contains(&**mine.to_text()), "{secret}");
        assert!(OperatorSecret::from_text(&mine.public().to_string()).is_none());
        let recovery = RecoveryKey::generate();
        assert!(OperatorSecret::from_text(&recovery.to_text()).is_none());
        assert!(RecoveryKey::from_text(&mine.to_text()).is_none());
        let public = recovery.public().to_string();
        assert!(public.parse::<OperatorKey>().is_err());
    }

    #[test]
    fn a_signature_says_whose_it_is() {
        let all: Vec<_> = (0..3).map(|_| OperatorSecret::generate()).collect();
        let keys: BTreeSet<_> = all[..2].iter().map(OperatorSecret::public).collect();
        let (first, second, stranger) = (&all[0], &all[1], &all[2]);
        let by = |signature: &str| signed_by(&keys, b"let ada in", signature);
        let name = |of: &OperatorSecret| of.public().name();
        let good = first.sign_by_name(b"let ada in");
        assert_eq!(by(&good), Signed::By(&first.public()));
        let other = first.sign_by_name(b"let eve in");
        assert_eq!(by(&other), Signed::Wrongly(name(first)));
        // The signature of one with the name of another.
        let borrowed = good.replace(&name(first), &name(second));
        assert_eq!(by(&borrowed), Signed::Wrongly(name(second)));
        let foreign = stranger.sign_by_name(b"let ada in");
        assert_eq!(by(&foreign), Signed::ByStranger(name(stranger)));
        for rubbish in ["", ":", "x", &good[17..]] {
            assert!(matches!(by(rubbish), Signed::ByStranger(_)), "{rubbish}");
        }
        for wrong in [name(first), format!("{}:", name(first)), format!("{good}A")] {
            assert_eq!(by(&wrong), Signed::Wrongly(name(first)), "{wrong}");
        }
    }

    /// One signature would fit everything, whoever has made it.
    #[test]
    fn a_weak_key_is_no_key() {
        for start in [0_u8, 1] {
            let mut weak = [0; 32];
            weak[0] = start;
            let text = format!("{}{}", OperatorKey::PREFIX, b64::encode(weak));
            assert!(text.parse::<OperatorKey>().is_err(), "{text}");
        }
        for text in ["", "iams_operator_", "iams_operator_AAAA"] {
            assert!(text.parse::<OperatorKey>().is_err(), "{text}");
        }
    }
}
