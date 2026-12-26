//! Password and lockout policy.
//!
//! Password rules follow NIST SP 800-63B: a length floor, a generous ceiling,
//! a block-list, and *no* composition rules or forced rotation.

use serde::{Deserialize, Serialize};

/// Password acceptance rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordPolicy {
    /// Minimum length in characters.
    pub min_len: usize,
    /// Maximum length in characters (bounds hashing cost).
    pub max_len: usize,
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self {
            min_len: 12,
            max_len: 128,
        }
    }
}

/// Why a password was refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum PasswordProblem {
    /// Shorter than the minimum.
    #[error("password must be at least {0} characters")]
    TooShort(usize),
    /// Longer than the maximum.
    #[error("password must be at most {0} characters")]
    TooLong(usize),
    /// On the block-list or trivially guessable.
    #[error("password is too common or too predictable")]
    Common,
    /// Known to attackers.
    #[error("password has appeared in a data breach; choose one you have not used anywhere else")]
    Breached,
    /// It is the one that it should replace.
    #[error("choose a password you haven't been using")]
    Same,
    /// Contains the username.
    #[error("password must not contain the username")]
    ContainsUsername,
}

/// A small built-in block-list of common passwords that satisfy a 12+
/// character rule. Deployments should also configure
/// [`crate::breached::BreachedPasswords`].
const BLOCKLIST: &[&str] = &[
    "123456789012",
    "1234567890123",
    "12345678901234",
    "1q2w3e4r5t6y",
    "1qaz2wsx3edc",
    "administrator",
    "changeme1234",
    "iloveyou1234",
    "letmein12345",
    "password1234",
    "password12345",
    "password123!",
    "passwordpassword",
    "qwerty123456",
    "qwertyuiop12",
    "qwertyuiopasdf",
    "welcome12345",
    "welcome@1234",
];

impl PasswordPolicy {
    /// Check a candidate password.
    pub fn check(&self, password: &str, username: &str) -> Result<(), PasswordProblem> {
        let len = password.chars().count();
        if len < self.min_len {
            return Err(PasswordProblem::TooShort(self.min_len));
        }
        if len > self.max_len {
            return Err(PasswordProblem::TooLong(self.max_len));
        }
        let lower = password.to_lowercase();
        if BLOCKLIST.contains(&lower.as_str()) {
            return Err(PasswordProblem::Common);
        }
        let mut distinct: Vec<char> = lower.chars().collect();
        distinct.sort_unstable();
        distinct.dedup();
        if distinct.len() < 4 {
            return Err(PasswordProblem::Common);
        }
        if username.len() >= 3 && lower.contains(&username.to_lowercase()) {
            return Err(PasswordProblem::ContainsUsername);
        }
        Ok(())
    }
}

/// Account lockout after repeated failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockoutPolicy {
    /// Failures before locking.
    pub max_failures: u32,
    /// Lock duration in seconds.
    pub lock_secs: u64,
}

impl Default for LockoutPolicy {
    fn default() -> Self {
        Self {
            max_failures: 5,
            lock_secs: 15 * 60,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_rules() {
        let p = PasswordPolicy::default();
        assert_eq!(p.check("short", "bob"), Err(PasswordProblem::TooShort(12)));
        assert_eq!(
            p.check(&"x".repeat(129), "bob"),
            Err(PasswordProblem::TooLong(128))
        );
        assert_eq!(p.check("Password1234", "bob"), Err(PasswordProblem::Common));
        assert_eq!(
            p.check("aaaaaaaaaaaaaaa", "bob"),
            Err(PasswordProblem::Common)
        );
        assert_eq!(p.check("abababababab", "bob"), Err(PasswordProblem::Common));
        assert_eq!(
            p.check("my-name-is-Alice-ok", "alice"),
            Err(PasswordProblem::ContainsUsername)
        );
        assert!(p.check("correct horse battery staple", "alice").is_ok());
        // Length counts characters, not bytes.
        assert!(p.check("ÄÖÜäöüßéèêëç", "alice").is_ok());
    }
}
