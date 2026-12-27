//! Public keys of WebAuthn credentials (passkeys).
//!
//! As with JWTs, **the key decides the algorithm**: a key is parsed once into
//! exactly one variant, and nothing in a signed message can change how its
//! signature is checked.

use crate::keys::KeyError;

/// Largest RSA modulus accepted (8192 bits), bounding verification cost.
const MAX_RSA_MODULUS: usize = 1024;
/// Smallest RSA modulus accepted (2048 bits).
const MIN_RSA_MODULUS: usize = 256;

#[derive(Debug, Clone)]
enum Key {
    P256(p256::ecdsa::VerifyingKey),
    Ed25519(ed25519_dalek::VerifyingKey),
    Rsa { n: Vec<u8>, e: Vec<u8> },
}

/// A passkey's public key, validated on construction.
#[derive(Debug, Clone)]
pub struct CredentialKey(Key);

impl CredentialKey {
    /// ES256: ECDSA on P-256 with SHA-256, from affine coordinates. Points
    /// that are not on the curve are refused.
    pub fn es256(x: &[u8], y: &[u8]) -> Result<Self, KeyError> {
        if x.len() != 32 || y.len() != 32 {
            return Err(KeyError::InvalidKey);
        }
        let mut point = Vec::with_capacity(65);
        point.push(0x04);
        point.extend_from_slice(x);
        point.extend_from_slice(y);
        p256::ecdsa::VerifyingKey::from_sec1_bytes(&point)
            .map(|k| Self(Key::P256(k)))
            .map_err(|_| KeyError::InvalidKey)
    }

    /// EdDSA on Ed25519. Small-order keys, for which one signature can fit
    /// many messages, are refused.
    pub fn ed25519(x: &[u8]) -> Result<Self, KeyError> {
        let bytes: [u8; 32] = x.try_into().map_err(|_| KeyError::InvalidKey)?;
        ed25519_dalek::VerifyingKey::from_bytes(&bytes)
            .ok()
            .filter(|k| !k.is_weak())
            .map(|k| Self(Key::Ed25519(k)))
            .ok_or(KeyError::InvalidKey)
    }

    /// RS256: RSASSA-PKCS1-v1_5 with SHA-256, 2048 to 8192 bits. Still what
    /// many Windows Hello (TPM) authenticators produce.
    pub fn rs256(n: &[u8], e: &[u8]) -> Result<Self, KeyError> {
        rsa_parts(n, e).map(|(n, e)| Self(Key::Rsa { n, e }))
    }

    /// Verify a WebAuthn assertion signature over `msg`. ECDSA signatures are
    /// ASN.1 DER here, unlike in JWTs.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        match &self.0 {
            Key::P256(k) => p256::ecdsa::Signature::from_der(sig)
                .is_ok_and(|s| p256::ecdsa::signature::Verifier::verify(k, msg, &s).is_ok()),
            Key::Ed25519(k) => ed25519_dalek::Signature::from_slice(sig)
                .is_ok_and(|s| k.verify_strict(msg, &s).is_ok()),
            Key::Rsa { n, e } => ring::signature::RsaPublicKeyComponents { n, e }
                .verify(&ring::signature::RSA_PKCS1_2048_8192_SHA256, msg, sig)
                .is_ok(),
        }
    }
}

/// Modulus and exponent of an RSA key, if they make sense.
pub(crate) fn rsa_parts(n: &[u8], e: &[u8]) -> Result<(Vec<u8>, Vec<u8>), KeyError> {
    let n = strip_leading_zeros(n);
    let e = strip_leading_zeros(e);
    let odd = |v: &[u8]| v.last().is_some_and(|b| b & 1 == 1);
    let e_ok = matches!(e.len(), 1..=4) && odd(e) && e != [1];
    if !(MIN_RSA_MODULUS..=MAX_RSA_MODULUS).contains(&n.len()) || !odd(n) || !e_ok {
        return Err(KeyError::InvalidKey);
    }
    Ok((n.to_vec(), e.to_vec()))
}

fn strip_leading_zeros(v: &[u8]) -> &[u8] {
    let start = v.iter().position(|b| *b != 0).unwrap_or(v.len());
    &v[start..]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn es256_round_trip_and_rejections() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
        let point = sk.verifying_key().to_sec1_point(false);
        let (x, y) = (point.x().unwrap(), point.y().unwrap());
        let key = CredentialKey::es256(x, y).unwrap();
        let sig: p256::ecdsa::Signature = p256::ecdsa::signature::Signer::sign(&sk, b"msg");
        assert!(key.verify(b"msg", sig.to_der().as_bytes()));
        assert!(!key.verify(b"msG", sig.to_der().as_bytes()));
        // The raw r||s form used by JWS is a different encoding: refused.
        assert!(!key.verify(b"msg", &sig.to_bytes()));
        // Not on the curve, or the wrong size.
        let mut off_curve = y.to_vec();
        off_curve[31] ^= 1;
        assert!(CredentialKey::es256(x, &off_curve).is_err());
        assert!(CredentialKey::es256(&x[1..], y).is_err());
        assert!(CredentialKey::es256(&[0; 32], &[0; 32]).is_err());
    }

    #[test]
    fn ed25519_round_trip_and_rejections() {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let key = CredentialKey::ed25519(sk.verifying_key().as_bytes()).unwrap();
        let sig = ed25519_dalek::Signer::sign(&sk, b"msg").to_bytes();
        assert!(key.verify(b"msg", &sig));
        assert!(!key.verify(b"msG", &sig));
        // The identity point is a small-order key.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(CredentialKey::ed25519(&identity).is_err());
        assert!(CredentialKey::ed25519(&[1; 31]).is_err());
    }

    #[test]
    fn rsa_parameters_are_bounded() {
        let n = |len: usize| {
            let mut v = vec![0xff; len];
            v[0] = 0x80;
            v
        };
        let e = [1, 0, 1];
        assert!(CredentialKey::rs256(&n(256), &e).is_ok());
        assert!(
            CredentialKey::rs256(&n(255), &e).is_err(),
            "under 2048 bits"
        );
        assert!(
            CredentialKey::rs256(&n(1025), &e).is_err(),
            "over 8192 bits"
        );
        // Leading zeros must not smuggle a short modulus past the check.
        let mut padded = vec![0; 128];
        padded.extend(n(128));
        assert!(CredentialKey::rs256(&padded, &e).is_err());
        let mut even = n(256);
        even[255] = 0xfe;
        assert!(CredentialKey::rs256(&even, &e).is_err());
        for bad in [&[][..], &[0], &[1], &[2], &[1, 0, 0, 0, 1]] {
            assert!(CredentialKey::rs256(&n(256), bad).is_err(), "{bad:?}");
        }
    }
}
