//! Remembers what may happen only once, for as long as it could happen again.

use std::collections::{HashMap, HashSet};

use parking_lot::Mutex;

/// Things remembered at most. Only holders of a genuine token get anything in
/// here, and most of it is forgotten after two minutes.
const MOST: usize = 100_000;

/// Fingerprints, what they were for, and when to forget them.
#[derive(Debug, Default)]
pub struct Seen(Mutex<HashMap<String, (String, u64)>>);

/// Nobody can tell whether it is new: there is no room for more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Full;

impl Seen {
    /// Whether this is new. If not, whether it was for the same purpose, which
    /// may take more than one attempt.
    pub fn first_time_for(
        &self,
        what: &str,
        purpose: &str,
        until: u64,
        now: u64,
    ) -> Result<bool, Full> {
        let mut seen = self.0.lock();
        if let Some((before, expires)) = seen.get(what)
            && now <= *expires
        {
            return Ok(before == purpose && !purpose.is_empty());
        }
        if seen.len() >= MOST {
            seen.retain(|_, (_, expires)| now <= *expires);
        }
        if seen.len() >= MOST {
            return Err(Full);
        }
        seen.insert(what.to_string(), (purpose.to_string(), until));
        Ok(true)
    }

    /// Whether this is new.
    pub fn first_time(&self, what: &str, until: u64, now: u64) -> Result<bool, Full> {
        self.first_time_for(what, "", until, now)
    }
}

/// So many are remembered at least, and twice as many at most.
const LATEST: usize = 50_000;

/// Remembers the latest of many things. For those that are good for weeks, so
/// that there may be more of them than fit: the oldest are forgotten, because
/// saying no to what is new would keep people out.
#[derive(Debug, Default)]
pub struct Latest(Mutex<[HashSet<String>; 2]>);

impl Latest {
    /// Whether this is new, as far as anybody remembers.
    pub fn is_new(&self, what: &str) -> bool {
        let [now, before] = &mut *self.0.lock();
        if before.contains(what) || now.contains(what) {
            return false;
        }
        if now.len() >= LATEST {
            *before = std::mem::take(now);
        }
        now.insert(what.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_latest_are_remembered_and_nothing_new_is_refused() {
        let latest = Latest::default();
        for i in 0..5 * LATEST / 2 {
            assert!(latest.is_new(&i.to_string()));
            assert!(!latest.is_new(&i.saturating_sub(LATEST / 2).to_string()));
        }
        assert!(latest.is_new("0"), "long ago");
        let kept: usize = latest.0.lock().iter().map(HashSet::len).sum();
        assert!(kept <= 2 * LATEST, "{kept}");
    }

    #[test]
    fn once_and_then_again_when_it_has_expired() {
        let seen = Seen::default();
        assert_eq!(seen.first_time("a", 10, 0), Ok(true));
        assert_eq!(seen.first_time("a", 10, 10), Ok(false));
        assert_eq!(seen.first_time("b", 10, 10), Ok(true));
        assert_eq!(seen.first_time("a", 20, 11), Ok(true));
    }

    #[test]
    fn the_same_purpose_may_try_again() {
        let seen = Seen::default();
        assert_eq!(seen.first_time_for("a", "alice", 10, 0), Ok(true));
        assert_eq!(seen.first_time_for("a", "alice", 10, 1), Ok(true));
        assert_eq!(seen.first_time_for("a", "bob", 10, 1), Ok(false));
        assert_eq!(seen.first_time("a", 10, 1), Ok(false));
    }

    #[test]
    fn when_full_it_says_no() {
        let seen = Seen::default();
        for i in 0..MOST {
            assert_eq!(seen.first_time(&i.to_string(), 10, 0), Ok(true));
        }
        assert_eq!(seen.first_time("one more", 10, 10), Err(Full));
        assert_eq!(seen.first_time("one more", 20, 11), Ok(true));
        assert_eq!(seen.0.lock().len(), 1);
    }
}
