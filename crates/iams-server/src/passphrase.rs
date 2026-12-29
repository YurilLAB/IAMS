//! Keys in files that take a passphrase as well.
//!
//! The key of an operator is on somebody's everyday computer, and a recovery key on paper
//! or a memory stick. Whoever gets a copy of the file would have all that the key is good
//! for. With a passphrase, they have to guess that first, and each guess costs them a
//! second and 256 MiB of memory.

use iams_core::password::{PasswordHasher, Sealed};
use iams_core::policy::PasswordPolicy;
use iams_crypto::{SealKey, b64};
use zeroize::Zeroizing;

/// How such a key begins as text.
pub const PREFIX: &str = "iams_locked_";
/// Nothing else that is sealed can take its place.
const CONTEXT: &[u8] = b"iams/key-with-passphrase/v1";
/// For Argon2id. These are opened a few times a year, not at every sign-in.
const MEMORY_KIB: u32 = 256 * 1024;
const ITERATIONS: u32 = 4;

/// Whether it is any good.
pub fn check(passphrase: &str) -> Result<(), String> {
    let checked = PasswordPolicy::default().check(passphrase, "");
    checked
        .map_err(|e| format!("{e}. Three or four words that nobody would guess are easy to keep"))
}

/// The text of a key, so that it takes `passphrase` to read it.
pub fn lock(key: &str, passphrase: &str) -> Result<String, String> {
    check(passphrase)?;
    let hasher = PasswordHasher::new(MEMORY_KIB, ITERATIONS, 1).map_err(|e| e.to_string())?;
    let hash = Zeroizing::new(hasher.hash(passphrase).map_err(|e| e.to_string())?);
    let sealed = Sealed::from_phc(&hash, |hash| {
        let hash = hash.try_into().expect("Argon2id gives 32 bytes here");
        SealKey::new(hash).seal(CONTEXT, key.as_bytes())
    });
    let sealed = sealed.ok_or("this can't be locked")?;
    Ok(format!("{PREFIX}{}", b64::encode(sealed)))
}

/// The key in the text of such a file: the first line that isn't a comment. `ask` for the
/// passphrase only if it takes one.
pub fn read(
    text: &str,
    ask: impl FnOnce() -> Result<Zeroizing<String>, String>,
) -> Result<Zeroizing<String>, String> {
    let mut lines = text.lines().map(str::trim);
    let line = lines.find(|l| !l.is_empty() && !l.starts_with('#'));
    let line = line.unwrap_or_default();
    let Some(locked) = line.strip_prefix(PREFIX) else {
        return Ok(Zeroizing::new(line.into()));
    };
    let stored = b64::decode(locked).and_then(|stored| String::from_utf8(stored).ok());
    let stored = stored.ok_or("there is a mistake in this key, or it isn't all of it")?;
    let passphrase = ask()?;
    let hash = PasswordHasher::recommended().derive(&passphrase, &stored);
    let key = hash.zip(Sealed::parse(&stored)).and_then(|(hash, sealed)| {
        let hash = hash.as_slice().try_into().ok()?;
        SealKey::new(hash).open(CONTEXT, sealed.sealed).ok()
    });
    key.and_then(|key| {
        std::str::from_utf8(&key)
            .ok()
            .map(|key| key.to_string().into())
    })
    .ok_or_else(|| "the passphrase is wrong, or there is a mistake in the key".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "correct horse battery staple";

    fn say(passphrase: &str) -> impl FnOnce() -> Result<Zeroizing<String>, String> {
        let passphrase = Zeroizing::new(passphrase.into());
        move || Ok(passphrase)
    }

    fn nobody() -> Result<Zeroizing<String>, String> {
        panic!("asked for nothing")
    }

    #[test]
    fn only_the_passphrase_opens_it() {
        let locked = lock("the key", GOOD).unwrap();
        assert!(locked.starts_with(PREFIX) && !locked.contains(char::is_whitespace));
        let stored = String::from_utf8(b64::decode(&locked[PREFIX.len()..]).unwrap()).unwrap();
        assert!(stored.contains("m=262144,t=4,p=1"), "{stored}");
        assert!(!stored.contains("the key"));
        let file = format!("# A comment\n#\n\n  {locked} \r\nmore\n");
        assert_eq!(*read(&file, say(GOOD)).unwrap(), "the key");

        for wrong in [
            "",
            "correct horse battery stapl",
            "Correct horse battery staple",
        ] {
            let refused = read(&file, say(wrong)).unwrap_err();
            assert!(refused.contains("passphrase is wrong"), "{refused}");
        }
        assert_eq!(read(&file, || Err("no".into())).unwrap_err(), "no");
        // The same key and passphrase never look the same.
        assert_ne!(lock("the key", GOOD).unwrap(), locked);
    }

    #[test]
    fn nobody_can_change_what_is_in_it() {
        let locked = lock("the key", GOOD).unwrap();
        let stored = String::from_utf8(b64::decode(&locked[PREFIX.len()..]).unwrap()).unwrap();
        let again = |stored: &str| read(&format!("{PREFIX}{}", b64::encode(stored)), say(GOOD));
        assert_eq!(*again(&stored).unwrap(), "the key");
        // Something else that was sealed with the same.
        let phc = PasswordHasher::insecure_fast_for_tests()
            .hash(GOOD)
            .unwrap();
        let other = Sealed::from_phc(&phc, |hash| {
            SealKey::new(hash.try_into().unwrap()).seal(b"iams/other", b"the key")
        });
        for changed in [
            stored.replace("t=4", "t=3"),
            stored.replace("$32$", "$16$"),
            stored[..stored.len() - 1].to_string(),
            stored.replace("$iams", "$"),
            String::new(),
            other.unwrap(),
        ] {
            assert!(again(&changed).is_err(), "{changed}");
        }
        assert!(read(&locked[..PREFIX.len() + 9], nobody).is_err());
    }

    #[test]
    fn a_key_without_one_is_read_as_it_is() {
        assert_eq!(*read("# Name: x\n iams_x \n", nobody).unwrap(), "iams_x");
        assert_eq!(*read("# nothing\n", nobody).unwrap(), "");
    }

    #[test]
    fn a_weak_one_is_refused() {
        for weak in ["", "short", "aaaaaaaaaaaaaaaaaaaaaaaa"] {
            assert!(lock("the key", weak).is_err(), "{weak}");
        }
    }
}
