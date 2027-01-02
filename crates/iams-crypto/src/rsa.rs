//! RSA keys with a certificate, for applications that take nothing else: SAML.
//!
//! A key follows from a secret and a purpose, so there is nothing to keep but the
//! secret, and every instance that has it gets the same one. That only works if the
//! way from one to the other never changes, whatever a library does: the candidates
//! come from here ([`Stream`]), and all that a library says is whether one of them is
//! a prime. A test compares two keys with what they have always been.
//!
//! `ring` signs, and checks the numbers when it takes the key.

use crypto_bigint::{Limb, NonZero, Odd, U1536, U3072};
use crypto_primes::{Flavor, is_prime};
use ring::rand::SystemRandom;
use ring::signature::{KeyPair, RSA_PKCS1_SHA256, RsaKeyPair};
use zeroize::Zeroizing;

use crate::{SealKey, hash, random};

/// Everybody's public exponent. It is a prime.
const E: u64 = 65537;
/// Length of a prime.
const HALF: usize = 192;
/// The two primes differ in the first so many bytes, or the key would be weak.
/// (The standard asks for less, and it never happens.)
const APART: usize = 8;

/// An RSA key of 3072 bits, for signatures with PKCS #1 v1.5 and SHA-256.
pub struct RsaKey {
    /// It lies in memory encrypted until somebody needs it, see [`crate::Shielded`].
    sealed: Vec<u8>,
    cover: SealKey,
    certificate: Vec<u8>,
}

/// What the sealed part is.
const CONTEXT: &[u8] = b"rsa";

impl std::fmt::Debug for RsaKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RsaKey")
    }
}

impl RsaKey {
    /// The key that follows from `secret` for `purpose`. Takes about as long as checking
    /// a password. `name` is for people who look at the certificate.
    pub fn derive(secret: &[u8; 32], purpose: &str, name: &str) -> Self {
        let mut stream = Stream::new(secret, purpose);
        let first = stream.prime();
        let mut second = stream.prime();
        while first.to_be_bytes().as_ref()[..APART] == second.to_be_bytes().as_ref()[..APART] {
            second = stream.prime();
        }
        let der = private_key(&first.max(second), &first.min(second));
        let pair = RsaKeyPair::from_der(&der).expect("two primes make a key");
        let cover = SealKey::new(&random::bytes());
        Self {
            sealed: cover.seal_bytes(CONTEXT, &der),
            cover,
            certificate: certificate(&pair, name),
        }
    }

    /// Sign `message`.
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let der = self.cover.open_bytes(CONTEXT, &self.sealed);
        let der = der.expect("it was sealed with this key");
        let pair = RsaKeyPair::from_der(&der).expect("it was good before");
        signed(&pair, message)
    }

    /// A certificate that the key has signed itself, in DER. For the same key and name,
    /// it is always the same: applications may know it by its fingerprint.
    pub fn certificate(&self) -> &[u8] {
        &self.certificate
    }
}

fn signed(pair: &RsaKeyPair, message: &[u8]) -> Vec<u8> {
    let mut signature = vec![0; pair.public().modulus_len()];
    // The random numbers are for hiding how long it takes.
    let random = SystemRandom::new();
    pair.sign(&RSA_PKCS1_SHA256, &random, message, &mut signature)
        .expect("the system has random numbers");
    signature
}

/// Numbers that follow from a secret.
struct Stream {
    key: Zeroizing<[u8; 32]>,
    used: u64,
}

impl Stream {
    fn new(secret: &[u8; 32], purpose: &str) -> Self {
        Self {
            key: hash::derive_key(secret, &format!("iams/rsa/v1 {purpose}")),
            used: 0,
        }
    }

    /// An odd number of 1536 bits, the first two of which are set. So the product of two
    /// has 3072.
    fn candidate(&mut self) -> U1536 {
        let mut bytes = Zeroizing::new([0; HALF]);
        for block in bytes.chunks_mut(32) {
            block.copy_from_slice(&hash::hmac_sha256(&*self.key, &self.used.to_be_bytes()));
            self.used += 1;
        }
        bytes[0] |= 0b1100_0000;
        bytes[HALF - 1] |= 1;
        U1536::from_be_slice(&*bytes)
    }

    /// The first prime that comes, and fits the exponent.
    fn prime(&mut self) -> U1536 {
        loop {
            let candidate = self.candidate();
            if remainder(&candidate.wrapping_sub(&U1536::ONE)) != 0
                && !has_small_factor(&candidate)
                && is_prime(Flavor::Any, &candidate)
            {
                return candidate;
            }
        }
    }
}

/// Most numbers have one, and this is quicker than finding out in earnest.
fn has_small_factor(n: &U1536) -> bool {
    (3..2000_u32).step_by(2).any(|small| {
        let small = NonZero::new(Limb::from(small)).expect("not zero");
        n.rem_limb(small) == Limb::ZERO
    })
}

/// Divided by the exponent.
fn remainder<const N: usize>(n: &crypto_bigint::Uint<N>) -> u64 {
    let e = NonZero::new(Limb::from(E as u32)).expect("not zero");
    // Limbs have 32 bits on some machines.
    #[allow(clippy::useless_conversion)]
    u64::from(n.rem_limb(e).0)
}

/// What multiplied with the exponent leaves 1 when divided by `n`: (1 + k * n) / e, for the
/// k with which that comes out even.
fn inverse<const N: usize>(n: &crypto_bigint::Uint<N>) -> crypto_bigint::Uint<N> {
    let rest = remainder(n);
    // To the power of e - 2: 1 / rest, as e is a prime.
    let (mut k, mut power, mut left) = (1, rest, E - 2);
    while left > 0 {
        if left & 1 == 1 {
            k = k * power % E;
        }
        power = power * power % E;
        left >>= 1;
    }
    let k = E - k;
    // n is a * e + rest.
    let e = NonZero::new(Limb::from(E as u32)).expect("not zero");
    let (a, _) = n.div_rem_limb(e);
    let small = |n: u64| crypto_bigint::Uint::<N>::from(n);
    a.wrapping_mul(&small(k))
        .wrapping_add(&small((1 + k * rest) / E))
}

/// PKCS #1.
fn private_key(p: &U1536, q: &U1536) -> Zeroizing<Vec<u8>> {
    let one = U1536::ONE;
    let (less_p, less_q) = (p.wrapping_sub(&one), q.wrapping_sub(&one));
    let n: U3072 = p.concatenating_mul(q);
    let phi: U3072 = less_p.concatenating_mul(&less_q);
    let odd = Odd::new(*p).expect("a large prime");
    let q_inverse = q.invert_odd_mod(&odd).expect("another prime");
    let half = |n: &U1536| der::integer(n.to_be_bytes().as_ref());
    let whole = |n: &U3072| der::integer(n.to_be_bytes().as_ref());
    let mut all = Zeroizing::new(Vec::with_capacity(2048));
    for part in [
        der::integer(&[0]),
        whole(&n),
        der::integer(&E.to_be_bytes()),
        whole(&inverse(&phi)),
        half(p),
        half(q),
        half(&inverse(&less_p)),
        half(&inverse(&less_q)),
        half(&q_inverse),
    ] {
        all.extend_from_slice(&Zeroizing::new(part));
    }
    Zeroizing::new(der::sequence(&[&all]))
}

/// X.509, signed by the key itself. Whoever uses it has got it from an administrator and
/// compares the key: nobody goes by the dates. If the key should be another one, it takes
/// another one, not a date.
fn certificate(pair: &RsaKeyPair, name: &str) -> Vec<u8> {
    // sha256WithRSAEncryption and rsaEncryption, with parameters that say nothing.
    let signed_with = der::algorithm(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11]);
    let kind = der::algorithm(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1]);
    let public = pair.public_key().as_ref();
    let mut serial = hash::sha256(public)[..16].to_vec();
    serial[0] = serial[0] & 0x7f | 0x40;
    // Common name.
    let name = der::sequence(&[&der::set(&[&der::sequence(&[
        &der::object(&[0x55, 4, 3]),
        &der::text(name),
    ])])]);
    let dates = der::sequence(&[&der::time("260101000000Z"), &der::time("491231235959Z")]);
    let extension = |id: u8, value: Vec<u8>| {
        let is_critical = [1, 1, 0xff];
        der::sequence(&[
            &der::object(&[0x55, 0x1d, id]),
            &is_critical,
            &der::octets(&value),
        ])
    };
    let extensions = der::sequence(&[
        // Not one that signs others. For signatures.
        &extension(19, der::sequence(&[])),
        &extension(15, vec![3, 2, 7, 0x80]),
    ]);
    let about = der::sequence(&[
        &der::tagged(0, &der::integer(&[2])),
        &der::integer(&serial),
        &signed_with,
        &name,
        &dates,
        &name,
        &der::sequence(&[&kind, &der::bits(public)]),
        &der::tagged(3, &extensions),
    ]);
    let signature = signed(pair, &about);
    der::sequence(&[&about, &signed_with, &der::bits(&signature)])
}

/// As much DER as that takes.
mod der {
    fn thing(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
        let length: usize = parts.iter().map(|p| p.len()).sum();
        let mut out = Vec::with_capacity(length + 6);
        out.push(tag);
        match length {
            0..0x80 => out.push(length as u8),
            0x80..0x100 => out.extend([0x81, length as u8]),
            _ => {
                assert!(length < 0x1_0000, "nothing here is that long");
                out.extend([0x82, (length >> 8) as u8, length as u8]);
            }
        }
        parts.iter().for_each(|part| out.extend_from_slice(part));
        out
    }

    /// A number that isn't negative, big end first.
    pub fn integer(n: &[u8]) -> Vec<u8> {
        let first = n.iter().position(|b| *b != 0).unwrap_or(n.len() - 1);
        let n = &n[first..];
        let sign: &[u8] = if n[0] >= 0x80 { &[0] } else { &[] };
        thing(2, &[sign, n])
    }

    pub fn sequence(parts: &[&[u8]]) -> Vec<u8> {
        thing(0x30, parts)
    }

    pub fn set(parts: &[&[u8]]) -> Vec<u8> {
        thing(0x31, parts)
    }

    pub fn object(id: &[u8]) -> Vec<u8> {
        thing(6, &[id])
    }

    pub fn algorithm(id: &[u8]) -> Vec<u8> {
        sequence(&[&object(id), &[5, 0]])
    }

    pub fn text(s: &str) -> Vec<u8> {
        thing(0x0c, &[s.as_bytes()])
    }

    pub fn time(s: &str) -> Vec<u8> {
        thing(0x17, &[s.as_bytes()])
    }

    pub fn octets(b: &[u8]) -> Vec<u8> {
        thing(4, &[b])
    }

    pub fn bits(b: &[u8]) -> Vec<u8> {
        thing(3, &[&[0], b])
    }

    pub fn tagged(n: u8, part: &[u8]) -> Vec<u8> {
        thing(0xa0 | n, &[part])
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use ring::signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn public(key: &RsaKey) -> Vec<u8> {
        let der = key.cover.open_bytes(CONTEXT, &key.sealed).unwrap();
        let pair = RsaKeyPair::from_der(&der).unwrap();
        pair.public_key().as_ref().to_vec()
    }

    /// After the heads of the sequence and of the number, and a zero.
    fn modulus(key: &RsaKey) -> Vec<u8> {
        public(key)[9..][..2 * HALF].to_vec()
    }

    /// If this fails, every application would have to get a new certificate after an
    /// update. The numbers come from a program in another language that was written from
    /// the description.
    #[test]
    fn the_keys_are_what_they_have_always_been() {
        let counting: [u8; 32] = std::array::from_fn(|n| n as u8);
        for (secret, purpose, expected) in [
            (
                [7; 32],
                "test",
                "5b9c7cc905f664359b85dec6da6a59ad456b2f89fe1525a274ebfa7c7a07ec05",
            ),
            (
                counting,
                "saml/acme/wiki/1",
                "86bef350a880888826d111f5fccf0064214bb55d6aeb3168b91527e791017728",
            ),
        ] {
            let key = RsaKey::derive(&secret, purpose, "IAMS wiki");
            let modulus = modulus(&key);
            assert_eq!(modulus.len(), 2 * HALF);
            assert_eq!(hex(&hash::sha256(&modulus)), expected, "{purpose}");
        }
    }

    /// An application may know its certificate by the fingerprint.
    #[test]
    fn the_certificate_stays_the_same() {
        let key = RsaKey::derive(&[7; 32], "test", "IAMS test");
        let fingerprint = hex(&hash::sha256(key.certificate()));
        // `openssl x509 -text` and `openssl verify` have had a look at this one.
        let expected = "9fd6044e245b49081906fc3a1603785d1ea2d2c793d64d11e752b01121af4b6b";
        assert_eq!(fingerprint, expected);
    }

    /// One prime in 65536 leaves 1 when divided by the exponent, and no key can be made
    /// with it. This is the first that comes for this purpose, after a long search.
    #[test]
    fn a_prime_that_does_not_go_with_the_exponent_is_left_out() {
        let purpose = "test 271193";
        let mut all = Stream::new(&[7; 32], purpose);
        let found = std::iter::repeat_with(|| all.candidate());
        let is_no_use = |n: &U1536| remainder(&n.wrapping_sub(&U1536::ONE)) == 0;
        let mut primes = found.filter(|n| !has_small_factor(n) && is_prime(Flavor::Any, n));
        let first = primes.next().unwrap();
        assert!(is_no_use(&first));
        let next = Stream::new(&[7; 32], purpose).prime();
        assert!(next != first && !is_no_use(&next));
        // It panics if there is anything wrong with the key.
        RsaKey::derive(&[7; 32], purpose, "IAMS test");
    }

    #[test]
    fn each_purpose_has_a_key_of_its_own() {
        let one = RsaKey::derive(&[7; 32], "a", "same");
        let others = [
            RsaKey::derive(&[7; 32], "b", "same"),
            RsaKey::derive(&[8; 32], "a", "same"),
        ];
        let signature = one.sign(b"hello");
        let is_from = |key: &RsaKey, message: &[u8]| {
            UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, public(key))
                .verify(message, &signature)
                .is_ok()
        };
        assert!(is_from(&one, b"hello") && !is_from(&one, b"hallo"));
        for other in &others {
            assert!(!is_from(other, b"hello"));
            assert_ne!(modulus(other), modulus(&one));
        }
        assert_eq!(format!("{one:?}"), "RsaKey");
    }

    /// The numbers of a key are in no part of it as they are.
    #[test]
    fn a_key_that_nobody_uses_is_covered() {
        let key = RsaKey::derive(&[7; 32], "test", "IAMS test");
        let der = key.cover.open_bytes(CONTEXT, &key.sealed).unwrap();
        // The modulus is no secret, and everything from there on is.
        let secret = &der[der.len() - 3 * HALF..];
        let shows = |part: &[u8]| {
            let mut all = secret.windows(8);
            all.any(|few| part.windows(8).any(|other| other == few))
        };
        assert!(shows(&der));
        assert!(!shows(&key.sealed) && !shows(key.certificate()));
    }

    #[test]
    fn lengths_and_signs_in_der() {
        assert_eq!(der::integer(&[0, 0]), [2, 1, 0]);
        assert_eq!(der::integer(&[0, 0x7f]), [2, 1, 0x7f]);
        assert_eq!(der::integer(&[0x80]), [2, 2, 0, 0x80]);
        for (length, head) in [
            (127, vec![4, 127]),
            (128, vec![4, 0x81, 128]),
            (255, vec![4, 0x81, 255]),
            (256, vec![4, 0x82, 1, 0]),
        ] {
            let all = der::octets(&vec![9; length]);
            assert_eq!(all[..head.len()], head);
            assert_eq!(all.len(), head.len() + length);
        }
    }
}
