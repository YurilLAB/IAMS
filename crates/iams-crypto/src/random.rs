//! Randomness from the operating system CSPRNG.

use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

/// `N` random bytes, wiped from memory when dropped.
pub fn bytes<const N: usize>() -> Zeroizing<[u8; N]> {
    let mut buf = Zeroizing::new([0u8; N]);
    OsRng.fill_bytes(&mut *buf);
    buf
}

/// A 256-bit random token encoded as unpadded base64url (43 characters).
///
/// Used for authorization codes, refresh tokens, login flow handles and
/// client secrets.
pub fn token() -> String {
    crate::b64::encode(*bytes::<32>())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn tokens_are_43_chars_and_unique() {
        let set: HashSet<String> = (0..1000).map(|_| token()).collect();
        assert_eq!(set.len(), 1000);
        assert!(set.iter().all(|t| t.len() == 43));
    }
}
