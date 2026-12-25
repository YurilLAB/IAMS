//! Remembers which current passwords have been looked up already.
//!
//! People sign in with the same password over and over. Looking it up once a day
//! is enough, and whenever the password or the list changes; in between, a
//! sign-in needs neither the disk nor the network for it.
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

/// An answer is good for a day. The online service has new leaks all the time,
/// and nothing should be believed for ever.
const GOOD_FOR_SECS: u64 = 24 * 60 * 60;

/// What an answer is about: this password hash, looked up in this edition.
type Subject = [u8; 32];

fn subject(password_hash: &str, edition: &str) -> Subject {
    // Neither contains a line break.
    hash::sha256(format!("{edition}\n{password_hash}"))
}

/// Something about each account, until some Unix time. Forgets one early when
/// it is full, which costs that account one more lookup, or one more message.
struct Limited<T>(HashMap<UserId, (u64, T)>);

impl<T: Copy> Limited<T> {
    fn get(&self, user: UserId, now: u64) -> Option<T> {
        let (until, value) = self.0.get(&user)?;
        (now < *until).then_some(*value)
    }

    fn put(&mut self, user: UserId, until: u64, value: T) {
        if self.0.len() >= MAX_ACCOUNTS && !self.0.contains_key(&user) {
            let any = self.0.keys().next().copied();
            any.and_then(|u| self.0.remove(&u));
        }
        self.0.insert(user, (until, value));
    }

    fn forget_expired(&mut self, now: u64) {
        self.0.retain(|_, (until, _)| now < *until);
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
    /// Owners of leaked passwords who have been told lately.
    told: Mutex<Limited<()>>,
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
        now: u64,
    ) -> Option<Screening> {
        let (about, breached) = self.answers.lock().get(user, now)?;
        (about == subject(password_hash, edition)).then_some(if breached {
            Screening::Breached
        } else {
            Screening::NotFound
        })
    }

    pub(crate) fn put(
        &self,
        user: UserId,
        password_hash: &str,
        edition: &str,
        found: Screening,
        now: u64,
    ) {
        let breached = match found {
            Screening::Breached => true,
            Screening::NotFound => false,
            // Not an answer.
            Screening::Unavailable => return,
        };
        let answer = (subject(password_hash, edition), breached);
        let until = now.saturating_add(GOOD_FOR_SECS);
        self.answers.lock().put(user, until, answer);
    }

    /// Whether to tell `user` about their leaked password now. If so, the next
    /// time is `again_at`.
    pub(crate) fn remind(&self, user: UserId, now: u64, again_at: u64) -> bool {
        let mut told = self.told.lock();
        let due = told.get(user, now).is_none();
        if due {
            told.put(user, again_at, ());
        }
        due
    }

    /// Drop what is out of date, rather than keep it until it is asked for.
    pub(crate) fn forget_expired(&self, now: u64) {
        self.answers.lock().forget_expired(now);
        self.told.lock().forget_expired(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_are_only_reused_for_the_same_question() {
        let (s, a, b) = (Screened::default(), UserId::generate(), UserId::generate());
        s.put(a, "hash 1", "monday", Screening::Breached, 0);
        s.put(b, "hash 2", "monday", Screening::NotFound, 0);
        assert_eq!(s.get(a, "hash 1", "monday", 0), Some(Screening::Breached));
        assert_eq!(s.get(b, "hash 2", "monday", 0), Some(Screening::NotFound));
        assert_eq!(s.get(b, "hash 1", "monday", 0), None, "another account");
        assert_eq!(s.get(a, "hash 2", "monday", 0), None, "another password");
        assert_eq!(s.get(a, "hash 1", "tuesday", 0), None, "another list");
        s.put(a, "hash 3", "monday", Screening::Unavailable, 0);
        assert_eq!(s.get(a, "hash 3", "monday", 0), None, "no answer at all");
        assert!(!format!("{s:?}").contains(&a.to_string()));
    }

    #[test]
    fn everything_is_forgotten_in_time() {
        let (s, a, b) = (Screened::default(), UserId::generate(), UserId::generate());
        s.put(a, "h", "e", Screening::Breached, 1000);
        s.put(b, "h", "e", Screening::Breached, 2000);
        assert!(s.remind(a, 1000, 5000));
        let end = 1000 + GOOD_FOR_SECS;
        assert!(s.get(a, "h", "e", end - 1).is_some());
        assert!(s.get(a, "h", "e", end).is_none());
        // Not only ignored, but gone.
        let held = || (s.answers.lock().0.len(), s.told.lock().0.len());
        s.forget_expired(4999);
        assert_eq!(held(), (2, 1));
        s.forget_expired(end);
        assert_eq!(held(), (1, 0));
        assert!(s.get(b, "h", "e", end).is_some());
    }

    #[test]
    fn memory_is_limited() {
        let s = Screened::default();
        for _ in 0..MAX_ACCOUNTS + 50 {
            s.put(UserId::generate(), "h", "e", Screening::NotFound, 0);
        }
        let last = UserId::generate();
        s.put(last, "h", "e", Screening::NotFound, 0);
        assert_eq!(s.answers.lock().0.len(), MAX_ACCOUNTS);
        assert!(s.get(last, "h", "e", 0).is_some());
    }
}
