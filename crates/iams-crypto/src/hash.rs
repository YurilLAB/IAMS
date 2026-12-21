//! Hashing, MACs, key derivation and constant-time comparison.

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// SHA-256 digest.
pub fn sha256(data: impl AsRef<[u8]>) -> [u8; 32] {
    Sha256::digest(data.as_ref()).into()
}

/// Fingerprint of a high-entropy opaque secret (authorization codes, refresh
/// tokens, flow handles) for storage at rest.
///
/// Only use this for values with at least 128 bits of entropy. Human-chosen
/// secrets such as passwords must go through Argon2id instead.
pub fn fingerprint(secret: &str) -> String {
    crate::b64::encode(sha256(secret.as_bytes()))
}

/// HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Derive a 256-bit sub-key from a master secret with HKDF-SHA256.
///
/// `label` provides domain separation, e.g. `"iams/seal/v1"`.
pub fn derive_key(master: &[u8], label: &str) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(b"IAMS key derivation"), master);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(label.as_bytes(), &mut *out)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    out
}

/// Constant-time equality. Leaks only whether the lengths differ.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// PKCE `S256` transform (RFC 7636 §4.2): `BASE64URL(SHA256(verifier))`.
pub fn pkce_s256(verifier: &str) -> String {
    crate::b64::encode(sha256(verifier.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_matches_rfc7636_appendix_b() {
        assert_eq!(
            pkce_s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn hmac_matches_rfc4231_case_2() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        let hex: String = mac.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn derived_keys_are_domain_separated() {
        let a = derive_key(b"master", "iams/seal/v1");
        let b = derive_key(b"master", "iams/audit/v1");
        assert_ne!(*a, *b);
        assert_eq!(*a, *derive_key(b"master", "iams/seal/v1"));
    }

    #[test]
    fn ct_eq_behaves() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"abcd"));
    }
}
