//! How a new instance gets the keys that all of them share: `master.key` and the folder
//! `signing`.
//!
//! Somebody can copy them by hand. But then the one file that nobody else may ever see goes
//! from machine to machine, and after a break-in, when every machine needs a new one, that is
//! much work at the worst moment. So a new instance can ask for them. It makes a pair of keys
//! for that, signs the public half with its identity, and leaves it in the store. Once the
//! operators have approved that identity, `iams instance add` leaves the keys there, locked
//! for that half (see [`iams_crypto::locked`]).
//!
//! Whoever reads along in the store can't open them, and whoever writes to it can't pass for
//! the new instance: its identity is what the operators compare with what that machine shows.
//! Nor can they give it a master key of their own. What it gets has to be the one that an order
//! of the operators is about, and that order has to name this instance.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use iams_crypto::b64;
use iams_crypto::keeper::{KeeperKey, KeeperSecret};
use iams_crypto::locked::{self, PublicHalf, RecoveryKey};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::backup::{self, SIGNING};
use crate::keystore::{self, MasterKeyFrom, Secrets};

/// Read from the store at once.
pub const MOST_LETTERS: u32 = 200;
/// Longer than any of them.
const LONGEST: usize = 256 * 1024;
const ASKS: &str = "iams_asks_";
const SENDS: &str = "iams_sends_";
const CONTEXT: &[u8] = b"iams: a new instance asks for the keys\0";
const PURPOSE: &str = "keys-of-an-instance";
/// A clock that is wrong by more than this is no excuse.
const LEEWAY_SECS: u64 = 60 * 60;

fn text(e: &dyn std::fmt::Display) -> String {
    e.to_string()
}

/// What a new instance says.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Asked {
    issuer: String,
    /// Who it is.
    keeper: String,
    /// What the keys are to be locked for.
    half: String,
    at: u64,
}

impl Asked {
    /// Nothing if it isn't from whom it says.
    fn read(letter: &str) -> Option<(KeeperKey, Self)> {
        let (json, signature) = letter.strip_prefix(ASKS)?.split_once('.')?;
        let (json, signature) = (b64::decode(json)?, b64::decode(signature)?);
        let asked: Self = serde_json::from_slice(&json).ok()?;
        let key: KeeperKey = asked.keeper.parse().ok()?;
        key.has_signed(&[CONTEXT, &json].concat(), &signature)
            .then_some((key, asked))
    }
}

/// A new instance that waits for an answer.
#[derive(Debug)]
pub struct Asking {
    key: RecoveryKey,
    path: PathBuf,
}

impl Asking {
    /// Go on with what there is in the data folder, if IAMS was started again in the meantime.
    pub fn new(data: &Path) -> Result<Self, String> {
        let path = data.join("asking.key");
        if path.try_exists().map_err(|e| text(&e))? {
            let (_, there) = keystore::read_key_file(&path, 1024).map_err(|e| text(&e))?;
            let there = std::str::from_utf8(&there).unwrap_or_default();
            if let Some(key) = RecoveryKey::from_text(there.trim()) {
                return Ok(Self { key, path });
            }
            // The machine has stopped while it was written. Nobody has seen it yet.
            keystore::remove_private(&path).map_err(|e| text(&e))?;
        }
        let key = RecoveryKey::generate();
        keystore::write_private(&path, key.to_text().as_bytes()).map_err(|e| text(&e))?;
        Ok(Self { key, path })
    }

    /// What to leave in the store, unless that is there already.
    pub fn letter(
        &self,
        letters: &[String],
        issuer: &str,
        me: &KeeperSecret,
        now: u64,
    ) -> Option<String> {
        let (half, name) = (self.key.public().to_string(), me.public());
        let mut there = letters.iter().filter_map(|letter| Asked::read(letter));
        if there.any(|(key, asked)| key == name && asked.half == half) {
            return None;
        }
        let asked = Asked {
            issuer: issuer.into(),
            keeper: name.to_string(),
            half,
            at: now,
        };
        let json = serde_json::to_vec(&asked).expect("nothing in it can fail");
        let signature = me.sign(&[CONTEXT, &json].concat());
        Some(format!(
            "{ASKS}{}.{}",
            b64::encode(json),
            b64::encode(signature)
        ))
    }

    /// All answers, the newest first. Whether one of them is good is for the operators to
    /// say.
    pub fn answers(&self, letters: &[String]) -> Vec<Keys> {
        let short = letters.iter().filter(|letter| letter.len() <= LONGEST);
        let sent = short.filter_map(|letter| b64::decode(letter.strip_prefix(SENDS)?));
        let opened = sent.filter_map(|sent| locked::unlock(PURPOSE, &self.key, &sent).ok());
        opened.filter_map(|keys| Keys::unpack(&keys)).collect()
    }

    /// Nobody has to open an answer any more.
    pub fn is_done(self) -> Result<(), String> {
        keystore::remove_private(&self.path).map_err(|e| text(&e))
    }
}

/// What the instances have in common.
#[derive(Debug)]
pub struct Keys {
    master: Zeroizing<Vec<u8>>,
    /// By the name of the file.
    signing: BTreeMap<String, Zeroizing<Vec<u8>>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Packed {
    master_key: String,
    signing: BTreeMap<String, String>,
}

impl Drop for Packed {
    fn drop(&mut self) {
        self.master_key.zeroize();
        self.signing.values_mut().for_each(Zeroize::zeroize);
    }
}

impl Keys {
    /// Those of this instance.
    pub fn read(data: &Path, from: &MasterKeyFrom) -> Result<Self, String> {
        let master = keystore::existing_master_key(data, from).map_err(|e| text(&e))?;
        let signing = backup::signing_keys(data)?;
        let signing = signing.into_iter();
        Ok(Self {
            master,
            signing: signing.map(|(n, b)| (n, Zeroizing::new(b))).collect(),
        })
    }

    fn unpack(packed: &[u8]) -> Option<Self> {
        let packed: Packed = serde_json::from_slice(packed).ok()?;
        let signing = packed.signing.iter().map(|(name, key)| {
            let is_one = backup::is_part(name) && name.starts_with(SIGNING);
            let key = b64::decode(key).filter(|_| is_one)?;
            Some((name.clone(), Zeroizing::new(key)))
        });
        Some(Self {
            master: keystore::parse_master_key(&packed.master_key)?,
            signing: signing.collect::<Option<_>>()?,
        })
    }

    fn pack(&self) -> Zeroizing<Vec<u8>> {
        let signing = self.signing.iter();
        let signing = signing.map(|(name, key)| (name.clone(), b64::encode(key)));
        let packed = Packed {
            master_key: keystore::print_master_key(&self.master).to_string(),
            signing: signing.collect(),
        };
        Zeroizing::new(serde_json::to_vec(&packed).expect("nothing in it can fail"))
    }

    /// The answer to what this instance has asked last, if it has.
    pub fn answer(
        &self,
        letters: &[String],
        issuer: &str,
        to: &KeeperKey,
        now: u64,
    ) -> Option<String> {
        let asked = letters.iter().filter_map(|letter| Asked::read(letter));
        let asked = asked.filter(|(key, asked)| {
            key == to && asked.issuer == issuer && asked.at <= now.saturating_add(LEEWAY_SECS)
        });
        let (_, last) = asked.max_by_key(|(_, asked)| asked.at)?;
        let half: PublicHalf = last.half.parse().ok()?;
        let locked = locked::lock(PURPOSE, &[half], &self.pack())?;
        Some(format!("{SENDS}{}", b64::encode(locked)))
    }

    /// What is derived from the master key.
    pub fn secrets(&self) -> Result<Secrets, String> {
        Secrets::derive(&self.master).map_err(|e| text(&e))
    }

    /// Put them where the first start would have made them. If the master key comes from
    /// somewhere else, it has to be there already.
    pub fn keep(&self, data: &Path, from: &MasterKeyFrom) -> Result<(), String> {
        let there = from.get().map_err(|e| text(&e))?;
        if there.as_ref().is_some_and(|there| *there != self.master) {
            return Err(format!(
                "here, the master key comes from {from}, and it is not the one that the other \
                 instances have. Put that one there, and start IAMS again"
            ));
        }
        keystore::ensure_private_dir(&data.join("signing")).map_err(|e| text(&e))?;
        // The master key goes last: as long as it isn't there, the next start asks again.
        let mut files: Vec<_> = self.signing.iter().map(|(n, b)| (&**n, &b[..])).collect();
        let master = keystore::print_master_key(&self.master);
        if there.is_none() {
            files.push((backup::MASTER_KEY, master.as_bytes()));
        }
        for (name, bytes) in files {
            let path = data.join(name);
            if fs::read(&path).is_ok_and(|there| there == bytes) {
                continue;
            }
            keystore::remove_private(&path).map_err(|e| text(&e))?;
            keystore::write_private(&path, bytes).map_err(|e| text(&e))?;
        }
        backup::sync_folder(&data.join("signing"))?;
        backup::sync_folder(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ISSUER: &str = "https://id.example";

    fn keys(master: u8) -> Keys {
        Keys {
            master: Zeroizing::new(vec![master; 32]),
            signing: BTreeMap::from([(
                "signing/one.json".into(),
                Zeroizing::new(b"sealed".to_vec()),
            )]),
        }
    }

    #[test]
    fn only_whoever_has_asked_can_open_the_answer() {
        let (here, there) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (me, other) = (KeeperSecret::generate(), KeeperSecret::generate());
        let asking = Asking::new(here.path()).unwrap();
        let letter = asking.letter(&[], ISSUER, &me, 100).unwrap();
        let mut letters = vec!["something else".to_string(), letter.clone()];
        // Once is enough, also after another start.
        let again = Asking::new(here.path()).unwrap();
        assert_eq!(again.letter(&letters, ISSUER, &me, 200), None);
        assert!(again.letter(&letters, ISSUER, &other, 200).is_some());

        let keys = keys(7);
        let answer = |letters: &[String], to: &KeeperSecret, issuer| {
            keys.answer(letters, issuer, &to.public(), 200)
        };
        assert_eq!(answer(&letters, &other, ISSUER), None);
        assert_eq!(answer(&letters, &me, "https://other.example"), None);
        let sent = answer(&letters, &me, ISSUER).unwrap();
        assert!(!sent.contains(&*keystore::print_master_key(&keys.master)));
        letters.insert(0, sent.clone());
        let found = again.answers(&letters);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].master, keys.master);
        assert_eq!(found[0].signing, keys.signing);
        let stranger = Asking::new(there.path()).unwrap();
        assert!(stranger.answers(&letters).is_empty());

        // It goes with the key that could have opened it.
        again.is_done().unwrap();
        let later = Asking::new(here.path()).unwrap();
        assert!(later.answers(&letters).is_empty());
    }

    #[test]
    fn nobody_can_ask_in_the_name_of_another_one() {
        let (here, there) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (me, thief) = (KeeperSecret::generate(), KeeperSecret::generate());
        let real = Asking::new(here.path()).unwrap();
        let false_one = Asking::new(there.path()).unwrap();
        let letter = real.letter(&[], ISSUER, &me, 100).unwrap();
        let theirs = false_one.letter(&[], ISSUER, &thief, 150).unwrap();
        // The name of the one, and the key of the other.
        let (json, signature) = theirs.strip_prefix(ASKS).unwrap().split_once('.').unwrap();
        let json = String::from_utf8(b64::decode(json).unwrap()).unwrap();
        let (name, its) = (thief.public().to_string(), me.public().to_string());
        let json = b64::encode(json.replace(&name, &its));
        let forged = format!("{ASKS}{json}.{signature}");
        let letters = [forged, theirs, letter];
        let answer = keys(7).answer(&letters, ISSUER, &me.public(), 200).unwrap();
        assert_eq!(real.answers(std::slice::from_ref(&answer)).len(), 1);
        assert!(false_one.answers(&[answer]).is_empty());
    }

    #[test]
    fn the_newest_question_counts_but_none_from_the_future() {
        let folders: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
        let me = KeeperSecret::generate();
        let all: Vec<_> = folders
            .iter()
            .map(|f| Asking::new(f.path()).unwrap())
            .collect();
        let at = [300, 200, 300 + 2 * LEEWAY_SECS];
        let letters = all.iter().zip(at);
        let letters = letters.map(|(one, at)| one.letter(&[], ISSUER, &me, at).unwrap());
        let letters: Vec<_> = letters.collect();
        let answer = keys(7).answer(&letters, ISSUER, &me.public(), 300).unwrap();
        let opened = all
            .iter()
            .map(|one| one.answers(std::slice::from_ref(&answer)));
        let opened: Vec<_> = opened.map(|keys| keys.len()).collect();
        assert_eq!(opened, [1, 0, 0]);
    }

    #[test]
    fn they_go_where_they_belong_and_nowhere_else() {
        let data = tempfile::tempdir().unwrap();
        let keys = keys(7);
        keys.keep(data.path(), &MasterKeyFrom::Folder).unwrap();
        // The same again, after an interruption.
        fs::write(data.path().join("signing/one.json"), "half").unwrap();
        keys.keep(data.path(), &MasterKeyFrom::Folder).unwrap();
        assert_eq!(
            fs::read(data.path().join("signing/one.json")).unwrap(),
            b"sealed"
        );
        let master = keystore::existing_master_key(data.path(), &MasterKeyFrom::Folder).unwrap();
        assert_eq!(master, keys.master);

        // A name that leads somewhere else.
        let elsewhere = Keys {
            signing: BTreeMap::from([("signing/../../x".into(), Zeroizing::new(vec![1]))]),
            ..self::keys(7)
        };
        assert!(Keys::unpack(&elsewhere.pack()).is_none());
        assert!(Keys::unpack(&keys.pack()).is_some());
    }

    #[test]
    fn a_master_key_from_elsewhere_has_to_be_the_right_one() {
        let (data, kms) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let path = kms.path().join("key");
        let from = MasterKeyFrom::File(path.clone());
        let keys = keys(7);
        keystore::write_private(&path, keystore::print_master_key(&[8; 32]).as_bytes()).unwrap();
        let refused = keys.keep(data.path(), &from).unwrap_err();
        assert!(refused.contains("not the one"), "{refused}");
        assert_eq!(fs::read_dir(data.path()).unwrap().count(), 0);
        keystore::remove_private(&path).unwrap();
        keystore::write_private(&path, keystore::print_master_key(&[7; 32]).as_bytes()).unwrap();
        keys.keep(data.path(), &from).unwrap();
        // No copy of it stays here.
        assert!(!data.path().join("master.key").exists());
        assert!(data.path().join("signing/one.json").exists());
    }
}
