//! Hybrid public key encryption (RFC 9180): what a browser encrypts for the key
//! keeper, and the key keeper for whoever reads the audit log elsewhere, so that
//! nobody in between can read it, and what a backup is locked with (see
//! [`crate::locked`]).
//!
//! One suite only, of parts that browsers have had for years: DHKEM(P-256,
//! HKDF-SHA256), HKDF-SHA256 and AES-256-GCM, in base mode, for one message per
//! key. A message is the sender's public key, followed by the ciphertext.

use hkdf::{Hkdf, HkdfExtract};
use p256::elliptic_curve::point::AffineCoordinates;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey, SecretKey};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::Shielded;

const KEM: &[u8] = b"KEM\x00\x10";
const SUITE: &[u8] = b"HPKE\x00\x10\x00\x01\x00\x02";
const VERSION: &[u8] = b"HPKE-v1";
/// An uncompressed point.
const PUBLIC_LEN: usize = 65;
const TAG_LEN: usize = 16;

fn extract(suite: &[u8], salt: &[u8], label: &[u8], input: &[u8]) -> Hkdf<Sha256> {
    let mut extract = HkdfExtract::<Sha256>::new(Some(salt));
    for part in [VERSION, suite, label, input] {
        extract.input_ikm(part);
    }
    extract.finalize().1
}

/// `extract`, for when the result itself is needed.
fn extract_bytes(suite: &[u8], label: &[u8], input: &[u8]) -> [u8; 32] {
    let mut extract = HkdfExtract::<Sha256>::new(None);
    for part in [VERSION, suite, label, input] {
        extract.input_ikm(part);
    }
    extract.finalize().0.into()
}

fn expand<const N: usize>(
    suite: &[u8],
    from: &Hkdf<Sha256>,
    label: &[u8],
    info: &[&[u8]],
) -> Zeroizing<[u8; N]> {
    let len = u16::try_from(N).expect("keys are short").to_be_bytes();
    let mut parts = vec![&len[..], VERSION, suite, label];
    parts.extend(info);
    let mut out = Zeroizing::new([0; N]);
    from.expand_multi_info(&parts, &mut *out)
        .expect("keys are short");
    out
}

/// The secret that only the holders of these two keys can work out (ECDH). A
/// `PublicKey` is always a point on the curve, and never the one at infinity.
fn agree(ours: &SecretKey, theirs: &PublicKey) -> Zeroizing<[u8; 32]> {
    let point = theirs.to_projective() * *ours.to_nonzero_scalar();
    Zeroizing::new(point.to_affine().x().into())
}

/// Key and nonce for the one message between these two.
fn schedule(shared: &[u8], enc: &[u8], to: &[u8], info: &[u8]) -> (LessSafeKey, Nonce) {
    let shared = extract(KEM, b"", b"eae_prk", shared);
    let shared = expand::<32>(KEM, &shared, b"shared_secret", &[enc, to]);
    let context = [
        &[0][..],
        &extract_bytes(SUITE, b"psk_id_hash", b""),
        &extract_bytes(SUITE, b"info_hash", info),
    ];
    let secret = extract(SUITE, &*shared, b"secret", b"");
    let key = expand::<32>(SUITE, &secret, b"key", &context);
    let nonce = expand::<NONCE_LEN>(SUITE, &secret, b"base_nonce", &context);
    let key = UnboundKey::new(&AES_256_GCM, &*key).expect("the key has the right length");
    (LessSafeKey::new(key), Nonce::assume_unique_for_key(*nonce))
}

/// Opens what was encrypted for it.
pub struct PrivateKey {
    secret: Shielded,
    public: [u8; PUBLIC_LEN],
}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PrivateKey(..)")
    }
}

fn encode(key: &PublicKey) -> [u8; PUBLIC_LEN] {
    let point = key.to_sec1_point(false);
    point
        .as_bytes()
        .try_into()
        .expect("P-256 points have 65 bytes")
}

impl PrivateKey {
    /// Always the same key for the same `seed`, which must be secret and at
    /// least 32 random bytes (`DeriveKeyPair` in RFC 9180).
    pub fn derive(seed: &[u8]) -> Self {
        let from = extract(KEM, b"", b"dkp_prk", seed);
        let (secret, public) = (0..=u8::MAX)
            .find_map(|n| {
                let candidate = expand::<32>(KEM, &from, b"candidate", &[&[n]]);
                let key = SecretKey::from_slice(&*candidate).ok()?;
                Some((Shielded::new(&candidate), encode(&key.public_key())))
            })
            .expect("one in four billion candidates is no key");
        Self { secret, public }
    }

    fn agree(&self, theirs: &PublicKey) -> Option<Zeroizing<[u8; 32]>> {
        let ours = self.secret.with(|bytes| SecretKey::from_slice(bytes));
        Some(agree(&ours.ok()?, theirs))
    }

    /// The public key, as an uncompressed point.
    pub fn public(&self) -> &[u8] {
        &self.public
    }

    /// Decrypt a message that was encrypted for this key, `info` and `aad`.
    pub fn open(&self, info: &[u8], aad: &[u8], message: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let (enc, sealed) = message.split_at_checked(PUBLIC_LEN)?;
        let theirs = PublicKey::from_sec1_bytes(enc).ok()?;
        let shared = self.agree(&theirs)?;
        let (key, nonce) = schedule(&*shared, enc, &self.public, info);
        let mut text = Zeroizing::new(sealed.to_vec());
        key.open_in_place(nonce, Aad::from(aad), &mut text).ok()?;
        let len = text.len() - TAG_LEN;
        text.truncate(len);
        Some(text)
    }
}

/// Whether [`seal`] can encrypt something for this key.
pub fn is_public_key(key: &[u8]) -> bool {
    key.len() == PUBLIC_LEN && PublicKey::from_sec1_bytes(key).is_ok()
}

/// Encrypt `text` for the holder of the public key `to`, an uncompressed point.
/// Nothing if that isn't one. Nobody else can open it, not even whoever has
/// called this. It doesn't say who that was.
pub fn seal(to: &[u8], info: &[u8], aad: &[u8], text: &[u8]) -> Option<Vec<u8>> {
    seal_from(&crate::random::bytes::<32>()[..], to, info, aad, text)
}

/// `seed` is only good for one message.
fn seal_from(seed: &[u8], to: &[u8], info: &[u8], aad: &[u8], text: &[u8]) -> Option<Vec<u8>> {
    if !is_public_key(to) {
        return None;
    }
    let ours = PrivateKey::derive(seed);
    let shared = ours.agree(&PublicKey::from_sec1_bytes(to).ok()?)?;
    let (key, nonce) = schedule(&*shared, &ours.public, to, info);
    let mut text = Zeroizing::new(text.to_vec());
    let tag = key.seal_in_place_separate_tag(nonce, Aad::from(aad), &mut text);
    Some([&ours.public[..], &text, tag.ok()?.as_ref()].concat())
}

/// What the browser does, for tests.
#[cfg(any(test, feature = "test-util"))]
pub mod testing {
    /// Encrypt `text` for the holder of `to`.
    pub fn seal(to: &[u8], info: &[u8], aad: &[u8], text: &[u8]) -> Vec<u8> {
        super::seal(to, info, aad, text).expect("a public key")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let digit = |c: u8| (c as char).to_digit(16).unwrap() as u8;
        let pairs = text.as_bytes().chunks(2);
        pairs.map(|p| digit(p[0]) << 4 | digit(p[1])).collect()
    }

    /// From the test vectors of RFC 9180 for this suite.
    #[test]
    fn it_is_the_standard() {
        let key = PrivateKey::derive(&hex(
            "a0ce15d49e28bd47a18a97e147582d814b08cbe00109fed5ec27d1b4e9f6f5e3",
        ));
        let secret = hex("317f915db7bc629c48fe765587897e01e282d3e8445f79f27f65d031a88082b2");
        key.secret.with(|bytes| assert_eq!(bytes[..], *secret));
        assert_eq!(
            key.public(),
            hex(
                "04abc7e49a4c6b3566d77d0304addc6ed0e98512ffccf505e6a8e3eb25c685136f853148544876de76c0f2ef99cdc3a05ccf5ded7860c7c021238f9e2073d2356c"
            )
        );
        let (info, aad) = (b"Ode on a Grecian Urn", b"Count-0");
        let message = hex(
            "04c06b4f6bebc7bb495cb797ab753f911aff80aefb86fd8b6fcc35525f3ab5f03e0b21bd31a86c6048af3cb2d98e0d3bf01da5cc4c39ff5370d331a4f1f7d5a4e0\
             58c61a45059d0c5704560e9d88b564a8b63f1364b8d1fcb3c4c6ddc1d291742465e902cd216f8908da49f8f96f",
        );
        let text = key.open(info, aad, &message).unwrap();
        assert_eq!(*text, b"Beauty is truth, truth beauty");
        let from = hex("a90d3417c3da9cb6c6ae19b4b5dd6cc9529a4cc24efb7ae0ace1f31887a8cd6c");
        let sealed = seal_from(&from, key.public(), info, aad, &text);
        assert_eq!(sealed, Some(message));
    }

    #[test]
    fn nothing_else_can_be_opened() {
        let key = PrivateKey::derive(&[1; 32]);
        let message = testing::seal(key.public(), b"info", b"aad", b"text");
        assert_eq!(**key.open(b"info", b"aad", &message).unwrap(), *b"text");
        let other = PrivateKey::derive(&[2; 32]);
        assert!(other.open(b"info", b"aad", &message).is_none());
        assert!(key.open(b"other", b"aad", &message).is_none());
        assert!(key.open(b"info", b"other", &message).is_none());
        for i in 0..message.len() {
            let mut changed = message.clone();
            changed[i] ^= 1;
            assert!(key.open(b"info", b"aad", &changed).is_none(), "{i}");
            assert!(key.open(b"info", b"aad", &message[..i]).is_none(), "{i}");
        }
        assert!(!format!("{key:?}").contains(char::is_numeric));
        // Neither a point in another form, nor one that isn't on the curve.
        let mut beside = key.public().to_vec();
        beside[64] ^= 1;
        let short = [&[2 + (key.public()[64] & 1)], &key.public()[1..33]].concat();
        for no_key in [&b""[..], &beside, &short] {
            assert!(!is_public_key(no_key) && seal(no_key, b"", b"", b"text").is_none());
        }
    }
}
