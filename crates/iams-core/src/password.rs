//! Argon2id password and client-secret hashing.
//!
//! What ends up in the store is one step further: whoever keeps the keys
//! encrypts the result of Argon2id ([`Sealed`]), so that a stolen store is not
//! enough to start guessing. Checking a password then takes two: this module
//! does the hard work ([`PasswordHasher::derive`]), and the key keeper compares.

use argon2::password_hash::{self, Output, ParamsString, PasswordHash, Salt, SaltString};
use argon2::{Algorithm, Argon2, Block, MIN_SALT_LEN, Params, Version};
use parking_lot::{Condvar, Mutex};
use rand_core::OsRng;
use std::num::NonZeroUsize;
use std::sync::Arc;
use zeroize::Zeroizing;

/// Inputs longer than this are rejected before hashing to bound CPU cost.
pub const MAX_INPUT_BYTES: usize = 1024;

/// Argon2id settings of equal strength, by OWASP's Password Storage Cheat Sheet:
/// memory in KiB and iterations, with one lane. Less memory takes more time.
pub const EQUIVALENT: [(u32, u32); 5] = [
    (46 * 1024, 1),
    (19 * 1024, 2),
    (12 * 1024, 3),
    (9 * 1024, 4),
    (7 * 1024, 5),
];

/// Whether these settings are at least as strong as one of [`EQUIVALENT`].
pub fn is_strong_enough(memory_kib: u32, iterations: u32) -> bool {
    let mut enough = EQUIVALENT.iter();
    enough.any(|(m, t)| memory_kib >= *m && iterations >= *t)
}

/// Whether a hash was made with settings that are weaker than that. Whoever gets
/// hold of it can try passwords faster.
pub fn is_weak(phc: &str) -> bool {
    let params = PasswordHash::new(phc).and_then(|hash| Params::try_from(&hash));
    !params.is_ok_and(|p| is_strong_enough(p.m_cost(), p.t_cost()))
}

/// Whether secrets can be checked against this PHC string, once it is [`Sealed`]. Somebody may
/// have pasted only a part of it, or something else with it, and would wonder why their
/// password is wrong.
pub fn is_usable(phc: &str) -> bool {
    let Ok(hash) = PasswordHash::new(phc) else {
        return false;
    };
    let (Some(version), Some(salt), Some(result)) = (hash.version, hash.salt, hash.hash) else {
        return false;
    };
    let mut buf = [0; Salt::MAX_LENGTH];
    let salt = salt.decode_b64(&mut buf);
    hash.algorithm == Algorithm::Argon2id.ident()
        && Version::try_from(version).is_ok()
        && Params::try_from(&hash).is_ok()
        && salt.is_ok_and(|salt| salt.len() >= MIN_SALT_LEN)
        // Nobody makes others, so the end of this one is missing.
        && result.len().is_multiple_of(8)
}

/// Lets so many threads hash at a time, while the others wait: each hash takes
/// a lot of memory, and anybody may send passwords.
///
/// The memory is wiped and kept for the next hash. C libraries hold on to what
/// they are given back, separately for many threads, which adds up to far more.
struct Turns {
    state: Mutex<State>,
    one_is_over: Condvar,
}

struct State {
    free: usize,
    memory: Vec<Vec<Block>>,
}

impl Turns {
    fn new(at_once: NonZeroUsize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                free: at_once.get(),
                memory: Vec::new(),
            }),
            one_is_over: Condvar::new(),
        })
    }

    fn take(&self, blocks: usize) -> Turn<'_> {
        let mut state = self.state.lock();
        self.one_is_over.wait_while(&mut state, |s| s.free == 0);
        state.free -= 1;
        let mut memory = state.memory.pop().unwrap_or_default();
        drop(state);
        if memory.len() < blocks {
            memory = Vec::new();
            memory.resize(blocks, Block::new());
        }
        Turn {
            turns: self,
            blocks,
            memory,
        }
    }
}

/// Ends when dropped.
struct Turn<'a> {
    turns: &'a Turns,
    blocks: usize,
    memory: Vec<Block>,
}

impl Turn<'_> {
    fn memory(&mut self) -> &mut [Block] {
        &mut self.memory[..self.blocks]
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        // From this, the password could be guessed much faster than from the
        // hash.
        self.memory().fill(Block::new());
        let mut state = self.turns.state.lock();
        state.free += 1;
        state.memory.push(std::mem::take(&mut self.memory));
        self.turns.one_is_over.notify_one();
    }
}

/// Hashes and verifies secrets with Argon2id.
#[derive(Clone)]
pub struct PasswordHasher {
    params: Params,
    dummy_hash: String,
    turns: Arc<Turns>,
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

    /// The same hash with the result sealed for somebody else.
    pub fn sealed_again(&self, sealed: &str) -> String {
        format!("{SEALED}{}{}${sealed}", self.len, self.recipe)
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
    /// Custom Argon2id cost parameters. Hashes no more at a time than there
    /// are processor cores.
    pub fn new(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Result<Self, HashError> {
        let params =
            Params::new(m_cost_kib, t_cost, p_cost, None).map_err(|e| HashError(e.to_string()))?;
        let cores = std::thread::available_parallelism();
        let mut hasher = Self {
            params,
            dummy_hash: String::new(),
            turns: Turns::new(cores.unwrap_or(NonZeroUsize::MIN)),
        };
        // Used to spend equal time when a username does not exist.
        hasher.dummy_hash = hasher.hash("iams-dummy-password-for-timing")?;
        Ok(hasher)
    }

    /// Hash so many at a time, for a machine with little memory. Clones share
    /// this limit.
    #[must_use]
    pub fn at_once(mut self, at_once: NonZeroUsize) -> Self {
        self.turns = Turns::new(at_once);
        self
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

    /// Argon2id itself.
    fn run(
        &self,
        params: Params,
        version: Version,
        secret: &str,
        salt: Salt<'_>,
        out: &mut [u8],
    ) -> Result<(), HashError> {
        let mut buf = [0; Salt::MAX_LENGTH];
        let salt = salt.decode_b64(&mut buf);
        let salt = salt.map_err(|e| HashError(e.to_string()))?;
        let mut turn = self.turns.take(params.block_count());
        Argon2::new(Algorithm::Argon2id, version, params)
            .hash_password_into_with_memory(secret.as_bytes(), salt, out, turn.memory())
            .map_err(|e| HashError(e.to_string()))
    }

    /// Hash a secret into a PHC string.
    pub fn hash(&self, secret: &str) -> Result<String, HashError> {
        if secret.len() > MAX_INPUT_BYTES {
            return Err(HashError("input too long".into()));
        }
        let failed = |e: password_hash::Error| HashError(e.to_string());
        let salt = SaltString::generate(&mut OsRng);
        let mut out = [0; Params::DEFAULT_OUTPUT_LEN];
        let (params, version) = (self.params.clone(), Version::V0x13);
        self.run(params, version, secret, salt.as_salt(), &mut out)?;
        let phc = PasswordHash {
            algorithm: Algorithm::Argon2id.ident(),
            version: Some(version.into()),
            params: ParamsString::try_from(&self.params).map_err(failed)?,
            salt: Some(salt.as_salt()),
            hash: Some(Output::new(&out).map_err(failed)?),
        };
        Ok(phc.to_string())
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
        let (Some(salt), Some(expected)) = (parsed.salt, parsed.hash) else {
            return false;
        };
        let version = parsed.version.map_or(Ok(Version::V0x13), Version::try_from);
        let (Ok(params), Ok(version)) = (Params::try_from(&parsed), version) else {
            return false;
        };
        let mut out = [0; Output::MAX_LENGTH];
        let out = &mut out[..expected.len()];
        // Comparing these takes the same time wherever they differ.
        self.run(params, version, secret, salt, out).is_ok()
            && Output::new(out).is_ok_and(|out| out == expected)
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
        let mut result = Zeroizing::new(vec![0; sealed.len]);
        self.run(params, version, secret, recipe.salt?, &mut result)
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
    use argon2::password_hash::{PasswordHasher as _, PasswordVerifier};

    #[test]
    fn hashes_are_ordinary_ones() {
        let h = PasswordHasher::insecure_fast_for_tests();
        let theirs = Argon2::default();
        let ours = h.hash("a secret").unwrap();
        let parsed = PasswordHash::new(&ours).unwrap();
        theirs.verify_password(b"a secret", &parsed).unwrap();
        theirs.verify_password(b"another", &parsed).unwrap_err();
        // Other settings, an older version, and a longer result.
        for version in [Version::V0x10, Version::V0x13] {
            let params = Params::new(256, 3, 2, Some(48)).unwrap();
            let salt = SaltString::generate(&mut OsRng);
            let theirs = Argon2::new(Algorithm::Argon2id, version, params);
            let phc = theirs
                .hash_password(b"a secret", &salt)
                .unwrap()
                .to_string();
            assert!(h.verify("a secret", &phc));
            assert!(!h.verify("another", &phc));
        }
        // The example in the reference implementation.
        let known = "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$\
                     CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc";
        assert!(h.verify("password", known));
        for cut in [
            "$argon2id$v=19$m=64,t=1,p=1",
            "$argon2id$v=19$m=64,t=1,p=1$c29tZXNhbHQ",
        ] {
            assert!(!h.verify("", cut));
        }
    }

    #[test]
    fn memory_is_wiped_and_used_again() {
        let two = NonZeroUsize::new(2).unwrap();
        let h = PasswordHasher::insecure_fast_for_tests().at_once(two);
        let more = PasswordHasher::new(256, 1, 1).unwrap().hash("x").unwrap();
        for _ in 0..3 {
            h.hash("a secret").unwrap();
            assert!(h.verify("x", &more));
        }
        let state = h.turns.state.lock();
        assert_eq!((state.free, state.memory.len()), (2, 1));
        assert_eq!(state.memory[0].len(), 256);
        let words = state.memory[0].iter().flat_map(|b| b.as_ref());
        assert!(words.copied().all(|w| w == 0));
    }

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
    fn a_hash_that_was_pasted_wrongly_is_of_no_use() {
        let good = PasswordHasher::insecure_fast_for_tests().hash("pw");
        let good = good.unwrap();
        assert!(is_usable(&good));
        // Up to ten missing characters. With more, it could be a shorter one.
        for missing in 1..=10 {
            assert!(!is_usable(&good[..good.len() - missing]), "{missing}");
        }
        let (recipe, _) = good.rsplit_once('$').unwrap();
        let (_, end) = good.split_once("$argon2id$").unwrap();
        for bad in [
            "",
            "hunter2",
            recipe,
            &format!("{good}  # from hash-password"),
            &format!("{good}\n"),
            &format!(" {good}"),
            &format!("{good}{good}"),
            &format!("$argon2i${end}"),
            &good.replace("$v=19", ""),
            &good.replace("$v=19", "$v=20"),
            &good.replace("m=64", "m=4"),
            "$argon2id$v=19$m=64,t=1,p=1$c2FsdA$AAAAAAAAAAAAAAAAAAAAAA",
            "$argon2id$v=19$m=64,t=1,p=1$c2FsdHNhbHQ$AAAAAAAAAAA",
        ] {
            assert!(!is_usable(bad), "{bad}");
        }
        assert!(is_usable(
            "$argon2id$v=19$m=64,t=1,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAAAAAAAA"
        ));
    }

    #[test]
    fn recommended_params() {
        let h = PasswordHasher::recommended();
        assert!(format!("{h:?}").contains("m_cost_kib: 19456"));
        assert!(EQUIVALENT.contains(&(h.params.m_cost(), h.params.t_cost())));
    }

    #[test]
    fn nothing_weaker_than_recommended_is_strong_enough() {
        for (m, t) in EQUIVALENT {
            assert!(is_strong_enough(m, t) && is_strong_enough(m + 1, t + 1));
            assert!(!is_strong_enough(m - 1, t), "{m} {t}");
            assert!(!is_strong_enough(m, t - 1), "{m} {t}");
        }
    }
}
