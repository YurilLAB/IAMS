//! A key that is different for every record, and gone after that.
//!
//! What is still only on this machine can be changed by whoever takes it over: they have
//! the key of the audit log. So each record gets a second MAC, with a key that is made
//! from the one before and replaces it (forward integrity, as described by Bellare and
//! Yee and by Schneier and Kelsey). Whoever comes later finds the key for what comes later.
//! The first one goes to the collector, encrypted for whoever reads the log there, and
//! from it, that person can work out all of them.
//!
//! That is worth something from the moment on in which the collector has the first key.
//! Whoever cuts off records can't go on with the same key, only begin with a new one, which
//! shows.

use iams_crypto::{hash::hmac_sha256, random};
use zeroize::Zeroizing;

use super::merkle::Hash;
use super::note::{from_hex, hex};

const TAG: &[u8] = b"iams-outside-tag-v1\n";
const NEXT: &[u8] = b"iams-outside-next-v1\n";

/// The key for the next record.
pub struct Evolving {
    key: Zeroizing<Hash>,
    next: u64,
}

impl std::fmt::Debug for Evolving {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Evolving({})", self.next)
    }
}

impl Evolving {
    /// A new one, for the record with this number and those after it.
    pub fn begin(next: u64) -> Self {
        Self {
            key: random::bytes(),
            next,
        }
    }

    /// The one that somebody has got the first key of.
    pub fn from_first(key: Hash, next: u64) -> Self {
        Self {
            key: Zeroizing::new(key),
            next,
        }
    }

    /// The key as it is, for whoever may work out all that follow.
    pub fn first_key(&self) -> &Hash {
        &self.key
    }

    /// Which record is next.
    pub fn next(&self) -> u64 {
        self.next
    }

    /// The MAC for the next record.
    pub fn tag(&mut self, digest: &Hash) -> Hash {
        let what = [TAG, &self.next.to_be_bytes(), digest].concat();
        let tag = hmac_sha256(&*self.key, &what);
        self.skip();
        tag
    }

    fn skip(&mut self) {
        self.key = Zeroizing::new(hmac_sha256(&*self.key, NEXT));
        self.next += 1;
    }

    /// Go on to the record with this number, if it is not one from before.
    pub fn go_on_to(&mut self, next: u64) -> bool {
        // Nobody writes so many without keeping the key once.
        if next < self.next || next - self.next > 1_000_000 {
            return false;
        }
        while self.next < next {
            self.skip();
        }
        true
    }

    /// For the file that it is in between two starts. Always as long, so that it takes the
    /// place of the one before.
    pub fn keep(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("{} {:020}\n", hex(&*self.key), self.next))
    }

    /// What [`Self::keep`] has written.
    pub fn kept(text: &str) -> Option<Self> {
        let (key, next) = text.strip_suffix('\n')?.split_once(' ')?;
        Some(Self {
            key: Zeroizing::new(from_hex(key)?),
            next: next.parse().ok()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEPT_LEN: usize = 86;

    #[test]
    fn whoever_has_the_first_key_can_check_all_and_whoever_comes_later_none() {
        let mut key = Evolving::begin(7);
        let first = *key.first_key();
        let digests = [[1; 32], [2; 32], [3; 32]];
        let tags = digests.map(|d| key.tag(&d));
        assert_eq!(key.next(), 10);
        let mut reader = Evolving::from_first(first, 7);
        assert_eq!(digests.map(|d| reader.tag(&d)), tags);
        // The same key never comes again, nor does a tag for the same thing.
        let mut same = Evolving::from_first(first, 7);
        let same = [[1; 32]; 3].map(|d| same.tag(&d));
        assert!(same[0] == tags[0] && same[1] != same[0] && same[2] != same[1]);
        // At another place it is another one.
        assert_ne!(Evolving::from_first(first, 8).tag(&digests[0]), tags[0]);
        // Whoever takes the machine over has this, and can't make one for the last record.
        let stolen = *key.first_key();
        for n in 7..10 {
            assert_ne!(Evolving::from_first(stolen, n).tag(&digests[2]), tags[2]);
        }
    }

    #[test]
    fn it_goes_on_after_a_restart() {
        let mut key = Evolving::begin(7);
        key.tag(&[1; 32]);
        let kept = key.keep();
        assert_eq!(kept.len(), KEPT_LEN);
        let mut again = Evolving::kept(&kept).unwrap();
        assert_eq!(again.next(), 8);
        assert_eq!(again.tag(&[2; 32]), key.tag(&[2; 32]));
        assert_eq!(again.keep().len(), KEPT_LEN);
        // The last ones weren't kept.
        let mut late = Evolving::kept(&kept).unwrap();
        assert!(late.go_on_to(9));
        assert_eq!(late.tag(&[3; 32]), key.tag(&[3; 32]));
        assert!(!late.go_on_to(9) && !late.go_on_to(u64::MAX));
        assert_eq!(late.next(), 10);
        for wrong in ["", "\n", "x 1\n", &kept[..KEPT_LEN - 1], &kept[1..]] {
            assert!(Evolving::kept(wrong).is_none(), "{wrong}");
        }
        assert!(!format!("{key:?}").contains(&hex(key.first_key())));
    }
}
