//! Keys that wait until somebody needs them.
//!
//! The key keeper has its keys in memory for months, and uses each for some millionths of a
//! second. There are ways to read memory of another process on the same machine: through the
//! processor (Spectre, Meltdown and what came after them), or through the memory chips
//! (RAMBleed). They are slow, and they make mistakes. So a key lies there [`Shielded`]: combined
//! with the hash of 16 KiB of random bytes. Whoever wants it needs every single bit of them, and
//! before they are replaced. OpenSSH has kept its keys like that since version 8.1.
//!
//! This is no protection from somebody who can read all the memory at once and without mistakes,
//! as root can.

use std::fmt;
use std::sync::{PoisonError, RwLock};
use std::time::{Duration, Instant};

use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

/// How much there is to read for one key.
const VEIL: usize = 16 * 1024;
/// RAMBleed reads a few bits in a second. In this time, that is far less than the whole.
const RENEWED_AFTER: Duration = Duration::from_secs(10 * 60);

/// A secret of 32 bytes that nobody uses at the moment. It is wiped from memory when dropped.
pub struct Shielded(RwLock<Inner>);

struct Inner {
    veil: Zeroizing<Vec<u8>>,
    covered: [u8; 32],
    since: Instant,
}

impl fmt::Debug for Shielded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Shielded(..)")
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.covered.zeroize();
    }
}

impl Inner {
    fn new(secret: &[u8; 32]) -> Self {
        let mut veil = Zeroizing::new(vec![0; VEIL]);
        OsRng.fill_bytes(&mut veil);
        Self {
            covered: *turn(&veil, secret),
            veil,
            since: Instant::now(),
        }
    }

    fn secret(&self) -> Zeroizing<[u8; 32]> {
        turn(&self.veil, &self.covered)
    }
}

/// The copy that the caller hands over is wiped.
impl From<[u8; 32]> for Shielded {
    fn from(secret: [u8; 32]) -> Self {
        Zeroizing::new(secret).into()
    }
}

impl From<Zeroizing<[u8; 32]>> for Shielded {
    fn from(secret: Zeroizing<[u8; 32]>) -> Self {
        Self::new(&secret)
    }
}

/// Cover a secret with this veil, or uncover it.
fn turn(veil: &[u8], other: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0; 32]);
    Sha256::new_with_prefix(veil).finalize_into((&mut *out).into());
    for (out, other) in out.iter_mut().zip(other) {
        *out ^= other;
    }
    out
}

impl Shielded {
    /// Put it away. The caller still has to wipe what it has.
    pub fn new(secret: &[u8; 32]) -> Self {
        Self(RwLock::new(Inner::new(secret)))
    }

    /// Do something with the secret. It is wiped when that is over.
    pub fn with<T>(&self, work: impl FnOnce(&[u8; 32]) -> T) -> T {
        let (secret, is_old) = {
            let now = self.0.read().unwrap_or_else(PoisonError::into_inner);
            (now.secret(), now.since.elapsed() >= RENEWED_AFTER)
        };
        if is_old {
            self.renew(&secret);
        }
        work(&secret)
    }

    /// The same secret for somebody else.
    #[must_use]
    pub fn again(&self) -> Self {
        self.with(Self::new)
    }

    fn renew(&self, secret: &[u8; 32]) {
        let new = Inner::new(secret);
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = new;
    }
}

/// Whoever hands over a value leaves a copy of it on the stack, and so do the functions that make
/// keys. This overwrites what is there of functions that have returned. It takes half a megabyte,
/// so it is for the main thread, once it has all of its keys.
#[inline(never)]
pub fn clear_stack() {
    let mut unused = [0_u8; 512 * 1024];
    std::hint::black_box(&mut unused);
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8; 32] = b"correct horse battery staple 936";

    #[test]
    fn it_comes_back_as_it_was_and_isnt_there_meanwhile() {
        let key = Shielded::new(SECRET);
        assert_eq!(format!("{key:?}"), "Shielded(..)");
        for _ in 0..3 {
            key.with(|secret| assert_eq!(secret, SECRET));
            let inner = key.0.read().unwrap();
            assert_ne!(&inner.covered, SECRET);
            assert!(
                !inner
                    .veil
                    .windows(8)
                    .any(|w| SECRET.windows(8).any(|s| s == w))
            );
            drop(inner);
            key.renew(SECRET);
        }
        key.again().with(|secret| assert_eq!(secret, SECRET));
        Shielded::from(*SECRET).with(|secret| assert_eq!(secret, SECRET));
        // The same secret never looks the same twice.
        let [one, two] = [0; 2].map(|_| Inner::new(SECRET));
        assert_ne!(one.covered, two.covered);
        assert_ne!(*one.veil, *two.veil);
    }

    #[test]
    fn one_wrong_bit_anywhere_is_enough() {
        for at in [0, 1, VEIL / 2, VEIL - 1] {
            let mut inner = Inner::new(SECRET);
            assert!(inner.veil.len() >= 16 * 1024);
            inner.veil[at] ^= 4;
            let read = inner.secret();
            let same = read.iter().zip(SECRET).filter(|(a, b)| a == b).count();
            assert!(same < 8, "{same} bytes were right");
        }
    }

    #[test]
    fn it_gets_a_new_veil_after_a_while() {
        let key = Shielded::new(SECRET);
        let veil = || key.0.read().unwrap().veil.clone();
        let first = veil();
        key.with(|_| ());
        assert_eq!(*veil(), *first);
        let Some(earlier) = Instant::now().checked_sub(RENEWED_AFTER) else {
            return;
        };
        key.0.write().unwrap().since = earlier;
        key.with(|secret| assert_eq!(secret, SECRET));
        assert_ne!(*veil(), *first);
        key.with(|secret| assert_eq!(secret, SECRET));
    }

    /// Several can need it at once, also while it changes.
    #[test]
    fn it_can_be_used_by_many() {
        let key = Shielded::new(SECRET);
        std::thread::scope(|all| {
            for _ in 0..4 {
                all.spawn(|| {
                    for n in 0..50 {
                        key.with(|secret| assert_eq!(secret, SECRET));
                        if n % 10 == 0 {
                            key.renew(SECRET);
                        }
                    }
                });
            }
        });
    }
}
