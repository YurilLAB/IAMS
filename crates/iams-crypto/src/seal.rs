//! Authenticated encryption for secrets at rest (TOTP seeds, signing keys).
//!
//! XChaCha20-Poly1305 with a random 192-bit nonce per message. Every sealed
//! value is bound to a *context* (passed as associated data), e.g.
//! `totp:<user-id>`, so ciphertexts cannot be swapped between records.

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::{Shielded, b64, random};

const VERSION_PREFIX: &str = "v1.";
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

/// Errors opening a sealed value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SealError {
    /// Wrong format, wrong key, wrong context or tampered ciphertext.
    #[error("sealed value could not be opened")]
    Invalid,
}

/// A 256-bit data-encryption key.
pub struct SealKey(Shielded);

impl fmt::Debug for SealKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SealKey(..)")
    }
}

impl SealKey {
    /// Build from 32 key bytes.
    pub fn new(key: &[u8; 32]) -> Self {
        Self(Shielded::new(key))
    }

    fn with<T>(&self, work: impl FnOnce(XChaCha20Poly1305) -> T) -> T {
        self.0
            .with(|key| work(XChaCha20Poly1305::new(Key::from_slice(key))))
    }

    /// Encrypt `plaintext` bound to `context`. Output is printable ASCII.
    pub fn seal(&self, context: &[u8], plaintext: &[u8]) -> String {
        let sealed = self.seal_bytes(context, plaintext);
        format!("{VERSION_PREFIX}{}", b64::encode(sealed))
    }

    /// The same, but not printable, which would take a third more.
    pub(crate) fn seal_bytes(&self, context: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let nonce = random::bytes::<NONCE_LEN>();
        let payload = Payload {
            msg: plaintext,
            aad: context,
        };
        let ct = self
            .with(|key| key.encrypt(XNonce::from_slice(&*nonce), payload))
            .expect("in-memory XChaCha20-Poly1305 encryption cannot fail");
        let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
        out.extend_from_slice(&*nonce);
        out.extend_from_slice(&ct);
        out
    }

    /// Decrypt a value produced by [`SealKey::seal`] with the same context.
    pub fn open(&self, context: &[u8], sealed: &str) -> Result<Zeroizing<Vec<u8>>, SealError> {
        let raw = sealed
            .strip_prefix(VERSION_PREFIX)
            .and_then(b64::decode)
            .ok_or(SealError::Invalid)?;
        self.open_bytes(context, &raw)
    }

    /// Decrypt what [`SealKey::seal_bytes`] has made with the same context.
    pub(crate) fn open_bytes(
        &self,
        context: &[u8],
        raw: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, SealError> {
        if raw.len() < NONCE_LEN + TAG_LEN {
            return Err(SealError::Invalid);
        }
        let (nonce, ct) = raw.split_at(NONCE_LEN);
        let payload = Payload {
            msg: ct,
            aad: context,
        };
        self.with(|key| key.decrypt(XNonce::from_slice(nonce), payload))
            .map(Zeroizing::new)
            .map_err(|_| SealError::Invalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> SealKey {
        SealKey::new(&[b; 32])
    }

    #[test]
    fn round_trip() {
        let k = key(7);
        let sealed = k.seal(b"totp:alice", b"secret seed");
        assert!(sealed.starts_with("v1."));
        assert_eq!(&*k.open(b"totp:alice", &sealed).unwrap(), b"secret seed");
    }

    #[test]
    fn nonces_are_random() {
        let k = key(7);
        assert_ne!(k.seal(b"c", b"same"), k.seal(b"c", b"same"));
    }

    #[test]
    fn wrong_context_wrong_key_or_tampering_fails() {
        let k = key(7);
        let sealed = k.seal(b"totp:alice", b"secret seed");
        assert_eq!(k.open(b"totp:bob", &sealed), Err(SealError::Invalid));
        assert_eq!(key(8).open(b"totp:alice", &sealed), Err(SealError::Invalid));

        let mut raw = b64::decode(&sealed[3..]).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 1;
        let tampered = format!("v1.{}", b64::encode(raw));
        assert_eq!(k.open(b"totp:alice", &tampered), Err(SealError::Invalid));

        assert_eq!(k.open(b"totp:alice", "v1.AAAA"), Err(SealError::Invalid));
        assert_eq!(k.open(b"totp:alice", "nonsense"), Err(SealError::Invalid));
    }
}
