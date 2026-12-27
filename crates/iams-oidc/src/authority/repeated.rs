//! Notices when the same wrong password is tried on one account after another.
//!
//! Whoever tries a password that many people might have chosen can take a new
//! address for each account, and as much time as they like. But it is the same
//! password each time, and people don't share their typing errors.
//!
//! Only the authority sees passwords. What it remembers of a wrong one is a
//! fingerprint, made with a key that exists nowhere but in its memory. None of
//! this is ever written down.

use std::collections::HashMap;

use iams_core::UserId;
use iams_crypto::hash::hmac_sha256;
use iams_crypto::random;
use zeroize::Zeroizing;

/// The same password on so many accounts is not a coincidence.
const ACCOUNTS: usize = 10;
/// Within so long.
const WITHIN_SECS: u64 = 24 * 60 * 60;
/// Passwords remembered at most, in about 4 MB.
const MOST_PASSWORDS: usize = 20_000;

/// Half of a fingerprint is enough to tell them apart.
type Print = [u8; 16];

#[derive(Debug)]
struct Tried {
    since: u64,
    accounts: Vec<UserId>,
}

/// Wrong passwords of the last day.
#[derive(Debug)]
pub(super) struct Repeated {
    key: Zeroizing<[u8; 32]>,
    tried: HashMap<Print, Tried>,
}

impl Default for Repeated {
    fn default() -> Self {
        Self {
            key: random::bytes(),
            tried: HashMap::new(),
        }
    }
}

impl Repeated {
    /// `password` was wrong for `user`. Whether it has been for so many others
    /// that somebody must be trying it on everybody.
    pub(super) fn is_everywhere(&mut self, password: &str, user: UserId, now: u64) -> bool {
        if password.trim().is_empty() {
            return false;
        }
        let mac = hmac_sha256(&*self.key, password.as_bytes());
        let print = mac[..16].try_into().expect("half of it");
        self.make_room(&print, now);
        let tried = self.tried.entry(print).or_insert(Tried {
            since: now,
            accounts: Vec::new(),
        });
        if is_over(tried, now) {
            tried.since = now;
            tried.accounts.clear();
        }
        if tried.accounts.len() < ACCOUNTS && !tried.accounts.contains(&user) {
            tried.accounts.push(user);
        }
        tried.accounts.len() >= ACCOUNTS
    }

    fn make_room(&mut self, print: &Print, now: u64) {
        if self.tried.len() < MOST_PASSWORDS || self.tried.contains_key(print) {
            return;
        }
        self.tried.retain(|_, t| !is_over(t, now));
        // Those that were tried on several accounts are worth more. A flood of
        // others must not push them out.
        for least in 2..=ACCOUNTS + 1 {
            if self.tried.len() < MOST_PASSWORDS {
                break;
            }
            self.tried.retain(|_, t| t.accounts.len() >= least);
        }
    }
}

fn is_over(tried: &Tried, now: u64) -> bool {
    now >= tried.since.saturating_add(WITHIN_SECS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tenth_account_with_the_same_password_gives_it_away() {
        let mut r = Repeated::default();
        let users: Vec<_> = (0..20).map(|_| UserId::generate()).collect();
        // Two hours between them.
        for (n, user) in users.iter().enumerate() {
            let now = 1000 + n as u64 * 7200;
            let noticed = r.is_everywhere("Winter-2026!", *user, now);
            assert_eq!(noticed, (9..12).contains(&n), "{n}");
            // Everybody has typing errors of their own.
            assert!(!r.is_everywhere(&format!("typo {n}"), *user, now));
        }
    }

    #[test]
    fn one_person_can_be_wrong_as_often_as_they_like() {
        let mut r = Repeated::default();
        let alice = UserId::generate();
        for n in 0..100 {
            assert!(!r.is_everywhere("my old password", alice, 1000 + n));
        }
        // An empty field is no password.
        for _ in 0..100 {
            assert!(!r.is_everywhere("", UserId::generate(), 2000));
            assert!(!r.is_everywhere(" ", UserId::generate(), 2000));
        }
    }

    #[test]
    fn memory_is_bounded_and_keeps_what_matters() {
        let mut r = Repeated::default();
        let user = UserId::generate();
        for _ in 0..ACCOUNTS - 1 {
            assert!(!r.is_everywhere("Winter-2026!", UserId::generate(), 1000));
        }
        for n in 0..3 * MOST_PASSWORDS {
            r.is_everywhere(&format!("flood {n}"), user, 1001);
            assert!(r.tried.len() <= MOST_PASSWORDS);
        }
        assert!(r.is_everywhere("Winter-2026!", UserId::generate(), 1002));
        // Even if every one of them is.
        for n in 0..=MOST_PASSWORDS {
            for _ in 0..2 {
                r.is_everywhere(&format!("more {n}"), UserId::generate(), 1003);
            }
        }
        assert!(r.tried.len() <= MOST_PASSWORDS);
    }

    #[test]
    fn nobody_else_can_make_the_same_fingerprints() {
        let (mut a, mut b) = (Repeated::default(), Repeated::default());
        let user = UserId::generate();
        a.is_everywhere("Winter-2026!", user, 1);
        b.is_everywhere("Winter-2026!", user, 1);
        assert_ne!(
            a.tried.keys().collect::<Vec<_>>(),
            b.tried.keys().collect::<Vec<_>>()
        );
    }
}
