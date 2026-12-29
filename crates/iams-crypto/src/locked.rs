//! Something large that only the holder of a recovery key can open: a backup.
//!
//! Whoever locks it needs only the public halves, so the machine that makes backups
//! can't read them, and nor can somebody who takes it over later. Each of several
//! recovery keys opens it alone, so that losing one of them is no loss.
//!
//! ```text
//! IAMS locked 1
//! {"purpose":"backup","keys":[{"of":"3f9c...","key":"..."}]}
//! <nonce, ciphertext>
//! ```
//!
//! The contents are encrypted with a new random key (XChaCha20-Poly1305, see
//! [`crate::seal`]), which is encrypted for each recovery key ([`crate::hpke`]). The
//! first two lines are authenticated as well. So it opens as it was made, or not at
//! all. Who has made it is another question: anybody can who knows a public key.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::hpke::{self, PrivateKey};
use crate::issued::{self, Kind};
use crate::{SealKey, b64, hash, random};

const FIRST_LINE: &str = "IAMS locked 1";
/// For the key in the header, not for what it opens.
const KEY_INFO: &[u8] = b"iams/locked-key/v1";
/// The header is read before anything in it is certain.
const LONGEST_HEADER: usize = 64 * 1024;
/// More would only be a mistake.
pub const MOST_KEYS: usize = 20;

/// The public half of a [`RecoveryKey`].
#[derive(Clone, PartialEq, Eq)]
pub struct PublicHalf(Vec<u8>);

impl PublicHalf {
    /// How it begins as text.
    pub const PREFIX: &str = "iams_backup_to_";

    /// Short enough to compare by eye.
    pub fn name(&self) -> String {
        self.digest()[..12].into()
    }

    /// Nobody can make another key with the same one. Begins with the name.
    pub fn digest(&self) -> String {
        let digest = hash::sha256(&self.0);
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }
}

impl fmt::Display for PublicHalf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", Self::PREFIX, b64::encode(&self.0))
    }
}

impl fmt::Debug for PublicHalf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicHalf({})", self.name())
    }
}

impl FromStr for PublicHalf {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        if text.starts_with(Kind::RecoveryKey.prefix()) {
            // Whoever reads this has it on the wrong machine.
            return Err(
                "this is the secret half of a recovery key, which belongs somewhere else".into(),
            );
        }
        text.strip_prefix(Self::PREFIX)
            .and_then(b64::decode)
            .filter(|key| hpke::is_public_key(key))
            .map(Self)
            .ok_or_else(|| {
                let prefix = Self::PREFIX;
                format!("not the public half of a recovery key, which begins with {prefix}")
            })
    }
}

/// Opens what was locked for it.
pub struct RecoveryKey {
    seed: Zeroizing<[u8; 32]>,
    key: PrivateKey,
}

impl fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RecoveryKey({})", self.public().name())
    }
}

impl RecoveryKey {
    /// A new one.
    pub fn generate() -> Self {
        Self::from_seed(Zeroizing::new(*random::bytes::<32>()))
    }

    fn from_seed(seed: Zeroizing<[u8; 32]>) -> Self {
        Self {
            key: PrivateKey::derive(&*seed),
            seed,
        }
    }

    /// To be kept, on paper for example. It has a checksum, so a mistake in typing it
    /// is noticed.
    pub fn to_text(&self) -> Zeroizing<String> {
        Zeroizing::new(Kind::RecoveryKey.carrying(&self.seed))
    }

    /// Read what [`Self::to_text`] has written.
    pub fn from_text(text: &str) -> Option<Self> {
        match issued::carried(text)? {
            (Kind::RecoveryKey, seed) => Some(Self::from_seed(Zeroizing::new(seed))),
            _ => None,
        }
    }

    /// What others can lock something with.
    pub fn public(&self) -> PublicHalf {
        PublicHalf(self.key.public().to_vec())
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    purpose: String,
    keys: Vec<KeyFor>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFor {
    /// [`PublicHalf::name`]
    of: String,
    /// Encrypted for that one.
    key: String,
}

/// Why something couldn't be opened.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UnlockError {
    /// Another kind of file.
    #[error("this is not a {0}")]
    SomethingElse(String),
    /// It was locked for these.
    #[error("it was locked for another recovery key: {}", .0.join(", "))]
    AnotherKey(Vec<String>),
    /// Changed, cut short or put together from several.
    #[error("it is damaged, or somebody has changed it")]
    Altered,
}

/// Lock `contents` for each of these keys. `purpose` is one word that says what it is.
/// Nothing if there are no keys, or too many.
pub fn lock(purpose: &str, to: &[PublicHalf], contents: &[u8]) -> Option<Vec<u8>> {
    if to.is_empty() || to.len() > MOST_KEYS {
        return None;
    }
    let key = random::bytes::<32>();
    let info = [KEY_INFO, purpose.as_bytes()].concat();
    let keys = to.iter().map(|to| {
        let sealed = hpke::seal(&to.0, &info, b"", &*key)?;
        Some(KeyFor {
            of: to.name(),
            key: b64::encode(sealed),
        })
    });
    let header = Header {
        purpose: purpose.into(),
        keys: keys.collect::<Option<_>>()?,
    };
    let header = serde_json::to_string(&header).ok()?;
    let mut locked = format!("{FIRST_LINE}\n{header}\n").into_bytes();
    let sealed = SealKey::new(&key).seal_bytes(&locked, contents);
    locked.extend_from_slice(&sealed);
    Some(locked)
}

/// The names of the keys that it was locked for. Whoever can change the file can change
/// that as well, but then nobody can open it any more.
pub fn made_for(locked: &[u8]) -> Vec<String> {
    let start = &locked[..locked.len().min(LONGEST_HEADER)];
    let header = start.split(|b| *b == b'\n').nth(1).unwrap_or_default();
    let header = serde_json::from_slice::<Header>(header);
    header.map_or_else(
        |_| Vec::new(),
        |h| h.keys.into_iter().map(|k| k.of).collect(),
    )
}

/// Open what [`lock`] has made for the same purpose.
pub fn unlock(
    purpose: &str,
    key: &RecoveryKey,
    locked: &[u8],
) -> Result<Zeroizing<Vec<u8>>, UnlockError> {
    let something_else = || UnlockError::SomethingElse(purpose.into());
    let start = &locked[..locked.len().min(LONGEST_HEADER)];
    let mut ends = start.iter().enumerate().filter(|(_, b)| **b == b'\n');
    let (Some((first, _)), Some((second, _))) = (ends.next(), ends.next()) else {
        return Err(something_else());
    };
    if &locked[..first] != FIRST_LINE.as_bytes() {
        return Err(something_else());
    }
    let header: Header =
        serde_json::from_slice(&locked[first + 1..second]).map_err(|_| UnlockError::Altered)?;
    if header.purpose != purpose {
        return Err(something_else());
    }
    let name = key.public().name();
    let Some(ours) = header.keys.iter().find(|k| k.of == name) else {
        let names = header.keys.into_iter().map(|k| k.of);
        return Err(UnlockError::AnotherKey(names.collect()));
    };
    let info = [KEY_INFO, purpose.as_bytes()].concat();
    let sealed = b64::decode(&ours.key).ok_or(UnlockError::Altered)?;
    let inner = key.key.open(&info, b"", &sealed);
    let inner = inner.ok_or(UnlockError::Altered)?;
    let inner: Zeroizing<[u8; 32]> =
        Zeroizing::new(inner[..].try_into().map_err(|_| UnlockError::Altered)?);
    let (head, body) = locked.split_at(second + 1);
    let opened = SealKey::new(&inner).open_bytes(head, body);
    opened.map_err(|_| UnlockError::Altered)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn halves(keys: &[&RecoveryKey]) -> Vec<PublicHalf> {
        keys.iter().map(|k| k.public()).collect()
    }

    #[test]
    fn it_says_for_whom_it_was_locked() {
        let (one, two) = (RecoveryKey::generate(), RecoveryKey::generate());
        let locked = lock("backup", &halves(&[&one, &two]), b"all").unwrap();
        assert_eq!(made_for(&locked), [&one, &two].map(|k| k.public().name()));
        for nonsense in [&b""[..], b"\n", b"x\ny\nz", &locked[..40]] {
            assert!(made_for(nonsense).is_empty());
        }
    }

    #[test]
    fn each_of_the_keys_opens_it_and_no_other() {
        let [one, two, three] = [0; 3].map(|_| RecoveryKey::generate());
        let locked = lock("backup", &halves(&[&one, &two]), b"everything").unwrap();
        assert!(locked.starts_with(b"IAMS locked 1\n{\"purpose\":\"backup\","));
        for key in [&one, &two] {
            assert_eq!(**unlock("backup", key, &locked).unwrap(), *b"everything");
        }
        let names = vec![one.public().name(), two.public().name()];
        assert_eq!(
            unlock("backup", &three, &locked).unwrap_err(),
            UnlockError::AnotherKey(names)
        );
        let e = unlock("message", &one, &locked).unwrap_err();
        assert_eq!(e.to_string(), "this is not a message");
        assert!(lock("backup", &[], b"everything").is_none());
        let many = vec![one.public(); MOST_KEYS + 1];
        assert!(lock("backup", &many, b"everything").is_none());
    }

    /// Nobody can change it, cut it short, or put two of them together.
    #[test]
    fn it_opens_as_it_was_made_or_not_at_all() {
        let key = RecoveryKey::generate();
        let to = halves(&[&key]);
        let locked = lock("backup", &to, b"everything").unwrap();
        for i in 0..locked.len() {
            let mut changed = locked.clone();
            changed[i] ^= 1;
            assert!(unlock("backup", &key, &changed).is_err(), "{i}");
            assert!(unlock("backup", &key, &locked[..i]).is_err(), "{i}");
        }
        let mut longer = locked.clone();
        longer.push(0);
        assert!(unlock("backup", &key, &longer).is_err());
        // The same length and the same keys.
        let other = lock("backup", &to, b"everybody!").unwrap();
        let header = |l: &[u8]| {
            let mut ends = l.iter().enumerate().filter(|(_, b)| **b == b'\n');
            ends.nth(1).unwrap().0 + 1
        };
        let mixed = [&locked[..header(&locked)], &other[header(&other)..]].concat();
        assert_eq!(
            unlock("backup", &key, &mixed).unwrap_err(),
            UnlockError::Altered
        );
        for no_backup in [&b""[..], b"IAMS locked 2\n{}\n", b"PK\x03\x04", b"\n\n\n"] {
            let e = unlock("backup", &key, no_backup).unwrap_err();
            assert_eq!(e, UnlockError::SomethingElse("backup".into()));
        }
    }

    /// Whoever holds one of several keys can't have it say that a file was locked for
    /// others.
    #[test]
    fn the_list_of_keys_is_part_of_it() {
        let [one, two] = [0; 2].map(|_| RecoveryKey::generate());
        let locked = lock("backup", &halves(&[&one, &two]), b"everything").unwrap();
        let text = String::from_utf8_lossy(&locked).into_owned();
        let header = text.lines().nth(1).unwrap();
        let mut fewer: Header = serde_json::from_str(header).unwrap();
        fewer.keys.pop();
        let fewer = serde_json::to_string(&fewer).unwrap();
        let start = format!("{FIRST_LINE}\n");
        let rest = &locked[start.len() + header.len()..];
        let changed = [start.as_bytes(), fewer.as_bytes(), rest].concat();
        assert_eq!(
            unlock("backup", &one, &changed).unwrap_err(),
            UnlockError::Altered
        );
    }

    #[test]
    fn keys_can_be_written_down() {
        let key = RecoveryKey::generate();
        let text = key.to_text();
        assert!(text.starts_with("iams_rk_"));
        let again = RecoveryKey::from_text(&text).unwrap();
        assert_eq!(again.public(), key.public());
        for i in 0..text.len() {
            let mut typed = text.to_string();
            let other = if typed.as_bytes()[i] == b'a' {
                "b"
            } else {
                "a"
            };
            typed.replace_range(i..=i, other);
            assert!(RecoveryKey::from_text(&typed).is_none(), "{i}");
        }
        assert!(RecoveryKey::from_text(&Kind::ClientSecret.generate()).is_none());

        let public = key.public().to_string();
        assert_eq!(public.parse(), Ok(key.public()));
        let e = text.parse::<PublicHalf>().unwrap_err();
        assert!(e.contains("secret half"), "{e}");
        assert!("iams_backup_to_AAAA".parse::<PublicHalf>().is_err());
        assert!(!format!("{key:?}").contains(&text[8..]));
        assert!(!format!("{key:?}").contains("iams_rk_"));
    }
}
