//! Argon2id password and client-secret hashing.
//!
//! What ends up in the store is one step further: whoever keeps the keys
//! encrypts the result of Argon2id ([`Sealed`]), so that a stolen store is not
//! enough to start guessing. Checking a password then takes two: this module
//! does the hard work ([`PasswordHasher::derive`]), and the key keeper compares.

use argon2::password_hash::{PasswordHash, PasswordHasher as _, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use rand_core::OsRng;
use zeroize::Zeroizing;

/// Inputs longer than this are rejected before hashing to bound CPU cost.
pub const MAX_INPUT_BYTES: usize = 1024;

/// Hashes and verifies secrets with Argon2id.
#[derive(Clone)]
pub struct PasswordHasher {
    params: Params,
    dummy_hash: String,
}

impl std::fmt::Debug for PasswordHasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordHasher")
            .field("m_cost_kib", &self.params.m_cost())
            .field("t_cost", &self.params.t_cost())
            .field("p_cost", &self.params.p_cost())
            .finish()
    }
}

/// Hashing failed (bad parameters or oversized input).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("password hashing failed: {0}")]
pub struct HashError(String);

/// A stored hash of which only the recipe (parameters and salt) is readable:
/// `$iams$32$argon2id$v=19$m=19456,t=2,p=1$<salt>$<sealed result>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sealed<'a> {
    /// A PHC string without the result.
    pub recipe: &'a str,
    /// Length of the result in bytes.
    pub len: usize,
    /// The result, encrypted.
    pub sealed: &'a str,
}

const SEALED: &str = "$iams$";
/// Lengths of an Argon2 result that make sense.
const RESULT_LEN: std::ops::RangeInclusive<usize> = 16..=64;

impl<'a> Sealed<'a> {
    /// Read a stored hash. `None` if it is not a sealed one.
    pub fn parse(stored: &'a str) -> Option<Self> {
        let (len, rest) = stored.strip_prefix(SEALED)?.split_once('$')?;
        let len = len.parse().ok().filter(|n| RESULT_LEN.contains(n))?;
        let at = stored.len() - rest.len() - 1;
        let (recipe, sealed) = stored[at..].rsplit_once('$')?;
        Some(Self {
            recipe,
            len,
            sealed,
        })
    }

    /// Seal the result in an ordinary PHC string. `None` if that is not an
    /// Argon2id hash.
    pub fn from_phc(phc: &str, seal: impl FnOnce(&[u8]) -> String) -> Option<String> {
        let parsed = PasswordHash::new(phc).ok()?;
        let result = parsed.hash.as_ref()?.as_bytes();
        if parsed.algorithm != Algorithm::Argon2id.ident() || !RESULT_LEN.contains(&result.len()) {
            return None;
        }
        let (recipe, _) = phc.rsplit_once('$')?;
        let len = result.len();
        Some(format!("{SEALED}{len}{recipe}${}", seal(result)))
    }
}

impl PasswordHasher {
    /// Custom Argon2id cost parameters.
    pub fn new(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Result<Self, HashError> {
        let params =
            Params::new(m_cost_kib, t_cost, p_cost, None).map_err(|e| HashError(e.to_string()))?;
        let mut hasher = Self {
            params,
            dummy_hash: String::new(),
        };
        // Used to spend equal time when a username does not exist.
        hasher.dummy_hash = hasher.hash("iams-dummy-password-for-timing")?;
        Ok(hasher)
    }

    /// OWASP-recommended Argon2id parameters: 19 MiB, 2 iterations, 1 lane.
    pub fn recommended() -> Self {
        Self::new(19 * 1024, 2, 1).expect("recommended Argon2 parameters are valid")
    }

    /// Very cheap parameters so test suites run quickly. Never use in production.
    #[cfg(any(test, feature = "test-util"))]
    pub fn insecure_fast_for_tests() -> Self {
        Self::new(64, 1, 1).expect("test Argon2 parameters are valid")
    }

    fn argon(&self) -> Argon2<'static> {
        Argon2::new(Algorithm::Argon2id, Version::V0x13, self.params.clone())
    }

    /// Hash a secret into a PHC string.
    pub fn hash(&self, secret: &str) -> Result<String, HashError> {
        if secret.len() > MAX_INPUT_BYTES {
            return Err(HashError("input too long".into()));
        }
        let salt = SaltString::generate(&mut OsRng);
        self.argon()
            .hash_password(secret.as_bytes(), &salt)
            .map(|h| h.to_string())
            .map_err(|e| HashError(e.to_string()))
    }

    /// Verify a secret against a PHC string. Only Argon2id hashes are accepted.
    pub fn verify(&self, secret: &str, phc: &str) -> bool {
        if secret.len() > MAX_INPUT_BYTES {
            return false;
        }
        let Ok(parsed) = PasswordHash::new(phc) else {
            return false;
        };
        if parsed.algorithm != Algorithm::Argon2id.ident() {
            return false;
        }
        self.argon()
            .verify_password(secret.as_bytes(), &parsed)
            .is_ok()
    }

    /// The hard work of checking `secret` against a [`Sealed`] hash: the result
    /// that Argon2id gives for it. `None` for anything else.
    pub fn derive(&self, secret: &str, stored: &str) -> Option<Zeroizing<Vec<u8>>> {
        let sealed = Sealed::parse(stored).filter(|_| secret.len() <= MAX_INPUT_BYTES)?;
        let recipe = PasswordHash::new(sealed.recipe).ok()?;
        if recipe.algorithm != Algorithm::Argon2id.ident() {
            return None;
        }
        let version = Version::try_from(recipe.version?).ok()?;
        let params = Params::try_from(&recipe).ok()?;
        let mut salt = [0; 64];
        let salt = recipe.salt?.decode_b64(&mut salt).ok()?;
        let mut result = Zeroizing::new(vec![0; sealed.len]);
        Argon2::new(Algorithm::Argon2id, version, params)
            .hash_password_into(secret.as_bytes(), salt, &mut result)
            .ok()?;
        Some(result)
    }

    /// Whether a stored hash uses different parameters (or algorithm/version)
    /// than this hasher, so it should be upgraded at the next sign-in.
    pub fn needs_rehash(&self, phc: &str) -> bool {
        let recipe = Sealed::parse(phc).map_or(phc, |s| s.recipe);
        let Ok(parsed) = PasswordHash::new(recipe) else {
            return true;
        };
        let Ok(params) = Params::try_from(&parsed) else {
            return true;
        };
        parsed.algorithm != Algorithm::Argon2id.ident()
            || parsed.version != Some(Version::V0x13.into())
            || params.m_cost() != self.params.m_cost()
            || params.t_cost() != self.params.t_cost()
            || params.p_cost() != self.params.p_cost()
    }

    /// Burn the same work as a real verification and return `false`. Call this
    /// when the account does not exist, is disabled or locked, so response
    /// timing does not reveal which.
    pub fn verify_dummy(&self, secret: &str) -> bool {
        let _ = self.verify(secret, &self.dummy_hash);
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_verify() {
        let h = PasswordHasher::insecure_fast_for_tests();
        let phc = h.hash("correct horse battery staple").unwrap();
        assert!(phc.starts_with("$argon2id$v=19$"));
        assert!(h.verify("correct horse battery staple", &phc));
        assert!(!h.verify("correct horse battery stapl", &phc));
        assert!(!h.verify("x", "not a hash"));
        assert!(!h.verify_dummy("anything"));
    }

    #[test]
    fn salts_are_unique() {
        let h = PasswordHasher::insecure_fast_for_tests();
        assert_ne!(h.hash("same").unwrap(), h.hash("same").unwrap());
    }

    #[test]
    fn hashes_verify_across_cost_settings() {
        let fast = PasswordHasher::insecure_fast_for_tests();
        let other = PasswordHasher::new(128, 2, 1).unwrap();
        let phc = other.hash("secret value here").unwrap();
        assert!(fast.verify("secret value here", &phc));
    }

    #[test]
    fn rejects_non_argon2id_and_oversized_input() {
        let h = PasswordHasher::insecure_fast_for_tests();
        let argon2i = Argon2::new(
            Algorithm::Argon2i,
            Version::V0x13,
            Params::new(64, 1, 1, None).unwrap(),
        )
        .hash_password(b"pw", &SaltString::generate(&mut OsRng))
        .unwrap()
        .to_string();
        assert!(!h.verify("pw", &argon2i));
        assert!(h.hash(&"x".repeat(MAX_INPUT_BYTES + 1)).is_err());
    }

    #[test]
    fn detects_outdated_hashes() {
        let current = PasswordHasher::insecure_fast_for_tests();
        let old = PasswordHasher::new(128, 2, 1).unwrap();
        assert!(!current.needs_rehash(&current.hash("pw").unwrap()));
        assert!(current.needs_rehash(&old.hash("pw").unwrap()));
        assert!(current.needs_rehash("garbage"));
    }

    #[test]
    fn sealed_hashes_keep_the_recipe_and_hide_the_result() {
        let h = PasswordHasher::insecure_fast_for_tests();
        let old = PasswordHasher::new(128, 2, 1).unwrap();
        for hasher in [&h, &old] {
            let phc = hasher.hash("secret value here").unwrap();
            let mut result = Vec::new();
            let sealed = Sealed::from_phc(&phc, |r| {
                result = r.to_vec();
                "v1.sealed-by_somebody".into()
            })
            .unwrap();
            assert!(sealed.starts_with("$iams$32$argon2id$v=19$m="), "{sealed}");
            assert!(sealed.ends_with("$v1.sealed-by_somebody"));
            assert!(!sealed.contains(phc.rsplit_once('$').unwrap().1));
            // Whatever the current settings are, the recipe counts.
            assert_eq!(*h.derive("secret value here", &sealed).unwrap(), result);
            assert_ne!(*h.derive("secret value herf", &sealed).unwrap(), result);
            assert_eq!(h.needs_rehash(&sealed), h.needs_rehash(&phc));
            // Without the key there is nothing to check a guess against.
            assert!(!h.verify("secret value here", &sealed));
        }
    }

    #[test]
    fn sealed_hashes_are_read_strictly() {
        let h = PasswordHasher::insecure_fast_for_tests();
        let good = "$iams$32$argon2id$v=19$m=64,t=1,p=1$c2FsdHNhbHQ$v1.x";
        assert!(h.derive("pw", good).is_some());
        assert!(h.derive(&"x".repeat(MAX_INPUT_BYTES + 1), good).is_none());
        for bad in [
            "",
            "$iams$",
            "$iams$32",
            "$iams$32$",
            "$iams$32$v1.x",
            "$iams$4$argon2id$v=19$m=64,t=1,p=1$c2FsdHNhbHQ$v1.x",
            "$iams$99999999$argon2id$v=19$m=64,t=1,p=1$c2FsdHNhbHQ$v1.x",
            "$iams$32$argon2i$v=19$m=64,t=1,p=1$c2FsdHNhbHQ$v1.x",
            "$iams$32$argon2id$m=64,t=1,p=1$c2FsdHNhbHQ$v1.x",
            "$argon2id$v=19$m=64,t=1,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAAAAAAAA",
        ] {
            assert!(h.derive("pw", bad).is_none(), "{bad}");
        }
        let seal = |_: &[u8]| String::new();
        assert!(Sealed::from_phc(good, seal).is_none(), "not twice");
        assert!(Sealed::from_phc("garbage", seal).is_none());
    }

    #[test]
    fn recommended_params() {
        let h = PasswordHasher::recommended();
        assert!(format!("{h:?}").contains("m_cost_kib: 19456"));
    }
}
