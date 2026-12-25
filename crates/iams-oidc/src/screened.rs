//! Remembers which current passwords have been looked up already.
//!
//! People sign in with the same password over and over, and the list of leaked
//! ones changes now and then. Looking the password up once per change is enough;
//! after that, a sign-in needs neither the disk nor the network for it.
//!
//! This stays in memory, and so does who has been told that their password has
//! leaked. Written next to the password hashes, it would tell whoever steals
//! them which ones are worth cracking.

use std::collections::HashMap;

use iams_core::UserId;
use iams_core::breached::Screening;
use iams_crypto::hash;
use parking_lot::Mutex;

/// Accounts remembered at most, in about 10 MB.
const MAX_ACCOUNTS: usize = 100_000;

/// What an answer is about: this password hash, looked up in this edition.
type Subject = [u8; 32];

fn subject(password_hash: &str, edition: &str) -> Subject {
    // Neither contains a line break.
    hash::sha256(format!("{edition}\n{password_hash}"))
}

/// A map that forgets something once it is full. That costs an account one more
/// lookup, or one more message.
struct Limited<T>(HashMap<UserId, T>);

impl<T> Limited<T> {
    fn put(&mut self, user: UserId, value: T) {
        if self.0.len() >= MAX_ACCOUNTS && !self.0.contains_key(&user) {
            let any = self.0.keys().next().copied();
            any.and_then(|u| self.0.remove(&u));
        }
        self.0.insert(user, value);
    }
}

impl<T> Default for Limited<T> {
    fn default() -> Self {
        Self(HashMap::new())
    }
}

/// Answers about the current password of each account.
#[derive(Default)]
pub struct Screened {
    answers: Mutex<Limited<(Subject, bool)>>,
    /// When to tell the owner of a leaked password again.
    remind_at: Mutex<Limited<u64>>,
}

impl std::fmt::Debug for Screened {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Screened")
            .field("accounts", &self.answers.lock().0.len())
            .finish_non_exhaustive()
    }
}

impl Screened {
    /// The answer for a password that has just been verified against
    /// `password_hash`, if it is known.
    pub(crate) fn get(
        &self,
        user: UserId,
        password_hash: &str,
        edition: &str,
    ) -> Option<Screening> {
        let (about, breached) = *self.answers.lock().0.get(&user)?;
        (about == subject(password_hash, edition)).then_some(if breached {
            Screening::Breached
        } else {
            Screening::NotFound
        })
    }

    pub(crate) fn put(&self, user: UserId, password_hash: &str, edition: &str, found: Screening) {
        let breached = match found {
            Screening::Breached => true,
            Screening::NotFound => false,
            // Not an answer.
            Screening::Unavailable => return,
        };
        self.answers
            .lock()
            .put(user, (subject(password_hash, edition), breached));
    }

    /// Whether to tell `user` about their leaked password now. If so, the next
    /// time is `again_at`.
    pub(crate) fn remind(&self, user: UserId, now: u64, again_at: u64) -> bool {
        let mut remind_at = self.remind_at.lock();
        let due = remind_at.0.get(&user).is_none_or(|at| now >= *at);
        if due {
            remind_at.put(user, again_at);
        }
        due
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_are_only_reused_for_the_same_question() {
        let (s, a, b) = (Screened::default(), UserId::generate(), UserId::generate());
        s.put(a, "hash 1", "monday", Screening::Breached);
        s.put(b, "hash 2", "monday", Screening::NotFound);
        assert_eq!(s.get(a, "hash 1", "monday"), Some(Screening::Breached));
        assert_eq!(s.get(b, "hash 2", "monday"), Some(Screening::NotFound));
        assert_eq!(s.get(b, "hash 1", "monday"), None, "another account");
        assert_eq!(s.get(a, "hash 2", "monday"), None, "another password");
        assert_eq!(s.get(a, "hash 1", "tuesday"), None, "another list");
        s.put(a, "hash 3", "monday", Screening::Unavailable);
        assert_eq!(s.get(a, "hash 3", "monday"), None, "no answer at all");
        assert!(!format!("{s:?}").contains(&a.to_string()));
    }

    #[test]
    fn memory_is_limited() {
        let s = Screened::default();
        for _ in 0..MAX_ACCOUNTS + 50 {
            s.put(UserId::generate(), "h", "e", Screening::NotFound);
        }
        let last = UserId::generate();
        s.put(last, "h", "e", Screening::NotFound);
        assert_eq!(s.answers.lock().0.len(), MAX_ACCOUNTS);
        assert!(s.get(last, "h", "e").is_some());
    }
}
