//! Remembers what may happen only once, for as long as it could happen again.

use std::collections::HashMap;

use parking_lot::Mutex;

/// Things remembered at most. Only holders of a genuine token get anything in
/// here, and most of it is forgotten after two minutes.
const MOST: usize = 100_000;

/// Fingerprints, what they were for, and when to forget them.
#[derive(Debug, Default)]
pub struct Seen(Mutex<HashMap<String, (String, u64)>>);

impl Seen {
    /// Whether this is new. If not, whether it was for the same purpose, which
    /// may take more than one attempt. What doesn't fit in counts as old.
    pub fn first_time_for(&self, what: &str, purpose: &str, until: u64, now: u64) -> bool {
        let mut seen = self.0.lock();
        if let Some((before, expires)) = seen.get(what)
            && now <= *expires
        {
            return before == purpose && !purpose.is_empty();
        }
        if seen.len() >= MOST {
            seen.retain(|_, (_, expires)| now <= *expires);
        }
        if seen.len() >= MOST {
            return false;
        }
        seen.insert(what.to_string(), (purpose.to_string(), until));
        true
    }

    /// Whether this is new.
    pub fn first_time(&self, what: &str, until: u64, now: u64) -> bool {
        self.first_time_for(what, "", until, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn once_and_then_again_when_it_has_expired() {
        let seen = Seen::default();
        assert!(seen.first_time("a", 10, 0));
        assert!(!seen.first_time("a", 10, 10));
        assert!(seen.first_time("b", 10, 10));
        assert!(seen.first_time("a", 20, 11));
    }

    #[test]
    fn the_same_purpose_may_try_again() {
        let seen = Seen::default();
        assert!(seen.first_time_for("a", "alice", 10, 0));
        assert!(seen.first_time_for("a", "alice", 10, 1));
        assert!(!seen.first_time_for("a", "bob", 10, 1));
        assert!(!seen.first_time("a", 10, 1));
    }

    #[test]
    fn when_full_it_says_no() {
        let seen = Seen::default();
        for i in 0..MOST {
            assert!(seen.first_time(&i.to_string(), 10, 0));
        }
        assert!(!seen.first_time("one more", 10, 10));
        assert!(seen.first_time("one more", 20, 11));
        assert_eq!(seen.0.lock().len(), 1);
    }
}
