//! What an instance sends to the collector, and what it gets back.

use iams_crypto::{SigningKey, VerifyingKey, b64, hash::sha256, hpke};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::merkle::Hash;
use super::note::hex;

/// What the signature is for.
const SIGNED: &str = "iams-outside-parcel-v1\n";
/// What the contents are encrypted for.
const SEALED: &[u8] = b"iams-outside-contents-v1";
/// The same for the first key of a run.
const KEY: &[u8] = b"iams-outside-key-v1";

/// Records in one parcel, at most.
pub(super) const MOST_RECORDS: usize = 500;
/// No more records if the lines of those before are as long as this together.
pub(super) const MOST_BYTES: usize = 192 * 1024;
/// Of a line that is longer, only the beginning is sent. Or whoever has taken over the
/// server could record something so long that no collector takes it, nor anything that
/// comes after it.
const MOST_OF_A_LINE: usize = 64 * 1024;
/// The longest parcel that a collector takes.
pub const LONGEST: usize = 900 * 1024;

/// What stands for a record: the hash of its line in the audit log. The MAC in there can't
/// be guessed, so nobody can try out what the line says.
pub fn digest(line: &str) -> Hash {
    sha256(line)
}

/// Some records of an audit log, or just a sign of life.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Parcel {
    /// The collector that it is for.
    pub to: String,
    /// From whom.
    pub instance: String,
    /// Larger than that of every parcel before.
    pub number: u64,
    /// The size of the last checkpoint that the instance has seen.
    pub since: u64,
    /// Which audit log, see [`crate::End`]. Empty as long as there is nothing in it.
    pub log: String,
    /// The number of the first record in here, or of the next one that there will be.
    pub first: u64,
    /// What stands for the record before that, if the instance knows.
    pub after: String,
    /// What stands for each record in here.
    pub digests: Vec<String>,
    /// The records themselves, for the reader only. See [`Contents`].
    pub sealed: Option<String>,
    /// The instance doesn't have those any more that the collector is waiting for.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub lost: bool,
    /// The instance is being stopped, as somebody has asked it to.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub goodbye: bool,
    /// One of the records is an alarm. The collector can't read them, but may be the last one
    /// who can still tell somebody.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub alarm: bool,
}

/// Why a parcel is not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NoParcel {
    /// It looks different.
    #[error("that isn't a parcel")]
    NotOne,
    /// Nobody has such a name here.
    #[error("nobody of that name sends anything here")]
    Stranger,
    /// Signed with another key.
    #[error("the signature is wrong")]
    NotSigned,
    /// It is for another collector.
    #[error("that is for another collector")]
    NotForUs,
    /// A later version may have sent it.
    #[error("the collector doesn't understand that: update IAMS on its machine first")]
    TooNew,
}

impl Parcel {
    /// Sign it.
    pub fn pack(&self, key: &SigningKey) -> String {
        let json = serde_json::to_string(self).expect("plain structs serialize");
        let signature = b64::encode(key.sign(format!("{SIGNED}{json}").as_bytes()));
        format!("{signature}\n{json}")
    }

    /// Take one for the collector `me`. `key_of` knows the keys of the instances.
    pub fn open<'a>(
        packed: &str,
        me: &str,
        key_of: impl FnOnce(&str) -> Option<&'a VerifyingKey>,
    ) -> Result<Self, NoParcel> {
        /// In every version.
        #[derive(Deserialize)]
        struct From {
            instance: String,
        }
        let (signature, json) = packed.split_once('\n').ok_or(NoParcel::NotOne)?;
        let from: From = serde_json::from_str(json).map_err(|_| NoParcel::NotOne)?;
        let key = key_of(&from.instance).ok_or(NoParcel::Stranger)?;
        let signature = b64::decode(signature).unwrap_or_default();
        if !key.verify(format!("{SIGNED}{json}").as_bytes(), &signature) {
            return Err(NoParcel::NotSigned);
        }
        let parcel: Self = serde_json::from_str(json).map_err(|_| NoParcel::TooNew)?;
        if parcel.to != me {
            return Err(NoParcel::NotForUs);
        }
        let is_hash = |d: &String| super::note::from_hex(d).is_some();
        let is_whole = parcel.digests.len() <= MOST_RECORDS
            && parcel.digests.iter().all(is_hash)
            && (parcel.after.is_empty() || is_hash(&parcel.after))
            && parcel.digests.is_empty() == parcel.sealed.is_none()
            && (parcel.log.is_empty() || is_log(&parcel.log))
            && (!parcel.log.is_empty() || parcel.digests.is_empty())
            && parcel.first < 1 << 60;
        is_whole.then_some(parcel).ok_or(NoParcel::NotOne)
    }

    /// The number of the record after the last one in here.
    pub fn next(&self) -> u64 {
        self.first + self.digests.len() as u64
    }
}

/// Whether that can be the name of an audit log, see [`crate::End`].
fn is_log(name: &str) -> bool {
    name.len() == 16 && name.bytes().all(|b| b.is_ascii_hexdigit())
}

/// What is in a parcel, for whoever has the reader's key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contents {
    /// Lines of the audit log, as they are there.
    pub lines: Vec<String>,
    /// The second MAC of each, see [`super::evolving`]. Empty if there is none.
    pub tags: Vec<String>,
    /// From which record on there is a new key, and the key, encrypted once more.
    pub keys: Vec<(u64, String)>,
    /// Lines of which this is only the beginning: which ones, and how long they are.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cut: Vec<(usize, usize)>,
}

/// Cut those that are too long.
fn shorten(lines: &mut [String]) -> Vec<(usize, usize)> {
    let long = lines.iter_mut().enumerate();
    let long = long.filter(|(_, line)| line.len() > MOST_OF_A_LINE);
    long.map(|(n, line)| {
        let whole = line.len();
        let mut ends = (0..=MOST_OF_A_LINE).rev();
        let end = ends.find(|n| line.is_char_boundary(*n));
        line.truncate(end.unwrap_or_default());
        (n, whole)
    })
    .collect()
}

fn place(instance: &str, log: &str, first: u64) -> Vec<u8> {
    format!("{instance}\n{log}\n{first}").into_bytes()
}

impl Contents {
    /// Of these lines.
    pub fn new(mut lines: Vec<String>, tags: Vec<String>, keys: Vec<(u64, String)>) -> Self {
        let cut = shorten(&mut lines);
        Self {
            lines,
            tags,
            keys,
            cut,
        }
    }

    /// Whoever has taken over the instance sends what they like: more than was announced, or
    /// line breaks and commands for a terminal.
    pub(super) fn keep_what_can_be_shown(&mut self, announced: usize) {
        self.lines.truncate(announced);
        for line in self.lines.iter_mut().filter(|line| !is_one_line(line)) {
            line.clear();
        }
    }

    /// Encrypt it for the reader. Fails if `reader` is not a public key.
    pub fn seal(&self, reader: &[u8], instance: &str, log: &str, first: u64) -> Option<String> {
        let json = serde_json::to_vec(self).expect("plain structs serialize");
        let sealed = hpke::seal(reader, SEALED, &place(instance, log, first), &json)?;
        Some(b64::encode(sealed))
    }

    /// Read it, as the reader.
    pub fn open(
        sealed: &str,
        reader: &hpke::PrivateKey,
        instance: &str,
        log: &str,
        first: u64,
    ) -> Option<Self> {
        let sealed = b64::decode(sealed)?;
        let json = reader.open(SEALED, &place(instance, log, first), &sealed)?;
        serde_json::from_slice(&json).ok()
    }
}

/// Whether it can be a line of an audit log, where JSON writes a line break as `\n`.
pub(super) fn is_one_line(line: &str) -> bool {
    !line.contains(|c: char| c < ' ')
}

/// Encrypt the first key of a run for the reader. It is for the records from `first` on.
pub fn seal_key(reader: &[u8], key: &Hash, first: u64) -> Option<String> {
    let sealed = hpke::seal(reader, KEY, &first.to_be_bytes(), key)?;
    Some(b64::encode(sealed))
}

/// Read it, as the reader.
pub fn open_key(sealed: &str, reader: &hpke::PrivateKey, first: u64) -> Option<Zeroizing<Hash>> {
    let key = reader.open(KEY, &first.to_be_bytes(), &b64::decode(sealed)?)?;
    Some(Zeroizing::new(key.as_slice().try_into().ok()?))
}

/// What the collector writes down, one line for each. The lines are what its Merkle tree
/// is made of.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// Unix time, by the clock of the collector.
    pub at: u64,
    /// About which instance.
    pub instance: String,
    /// What there is.
    pub what: What,
}

/// What the collector has to say about an instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum What {
    /// Records of its audit log.
    Records(Records),
    /// It has begun an audit log, or gone back to one from before.
    Log {
        /// Which one.
        log: String,
        /// The one that it had until then.
        before: Option<String>,
    },
    /// It has sent other records than those that are here already, or not those that come
    /// next. What it sends from now on is a branch of its own.
    Forked {
        /// Of which log.
        log: String,
        /// The first record of the branch.
        first: u64,
        /// How many records the log had here.
        had: u64,
    },
    /// Records that it doesn't have any more, and that are not here.
    Missing {
        /// Of which log.
        log: String,
        /// The first one.
        first: u64,
        /// The first one that is there again.
        until: u64,
    },
    /// Nobody hears anything of it any more.
    Silent {
        /// When it was heard of for the last time.
        since: u64,
        /// It has said that it was going to stop.
        goodbye: bool,
    },
    /// It is heard of again.
    Back {
        /// Since when it was silent.
        since: u64,
    },
    /// It has sent more than it may in a day, and nothing more is taken.
    TooMuch,
    /// It has said that there is an alarm among the records that come next.
    Alarm,
    /// About no instance: there was no collector for a while.
    Away {
        /// Nobody knows of anything after that.
        since: u64,
    },
}

/// Some records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Records {
    /// Of which log.
    pub log: String,
    /// The number of the first one.
    pub first: u64,
    /// What stands for each.
    pub digests: Vec<String>,
    /// SHA-256 of what is in the other file: the records themselves, encrypted.
    pub sealed: String,
}

impl Records {
    /// The number of the record after the last one in here.
    pub fn next(&self) -> u64 {
        self.first + self.digests.len() as u64
    }

    /// What stands for the encrypted records.
    pub fn sealed(sealed: &str) -> String {
        hex(&sha256(sealed))
    }
}

/// What the collector answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Answer {
    /// What it has.
    Receipt(Box<Receipt>),
    /// Another number was larger. This is the smallest that will do.
    Number(u64),
    /// It has got enough of this instance for today.
    TooMuch,
}

/// What the collector has of an instance, and what shows that.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    /// Which record of the log it is waiting for.
    pub next: u64,
    /// The last entry with records of this log, and its place in the list.
    pub entry: Option<(u64, String)>,
    /// The state of the list, signed.
    pub checkpoint: String,
    /// What shows that the entry is in it.
    pub inclusion: Vec<String>,
    /// What shows that the list begins with the one that the instance knows.
    pub consistency: Vec<String>,
}

/// Hashes as they are sent.
pub(super) fn encoded(path: &[Hash]) -> Vec<String> {
    path.iter().map(b64::encode).collect()
}

/// The other way round.
pub(super) fn decoded(path: &[String]) -> Option<Vec<Hash>> {
    let hashes = path.iter().map(|h| b64::decode(h)?.try_into().ok());
    hashes.collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use iams_crypto::Algorithm;

    fn key(n: u8) -> SigningKey {
        SigningKey::from_secret_bytes(Algorithm::EdDSA, &[n; 32]).unwrap()
    }

    fn parcel() -> Parcel {
        Parcel {
            to: "log".into(),
            instance: "one".into(),
            number: 7,
            log: "0123456789abcdef".into(),
            first: 3,
            after: hex(&[1; 32]),
            digests: vec![hex(&[2; 32]), hex(&[3; 32])],
            sealed: Some("x".into()),
            ..Parcel::default()
        }
    }

    fn open(packed: &str, key: &SigningKey) -> Result<Parcel, NoParcel> {
        let key = key.verifying_key();
        Parcel::open(packed, "log", |name| (name == "one").then_some(key))
    }

    #[test]
    fn a_parcel_is_from_whoever_has_signed_it() {
        let packed = parcel().pack(&key(1));
        assert_eq!(open(&packed, &key(1)), Ok(parcel()));
        assert_eq!(parcel().next(), 5);
        assert_eq!(open(&packed, &key(2)), Err(NoParcel::NotSigned));
        let changed = packed.replace("\"first\":3", "\"first\":4");
        assert_eq!(open(&changed, &key(1)), Err(NoParcel::NotSigned));
        let as_other = packed.replace("\"one\"", "\"two\"");
        assert_eq!(open(&as_other, &key(1)), Err(NoParcel::Stranger));
        let elsewhere = Parcel::open(&packed, "other", |_| {
            Some(key(1).verifying_key())
                .cloned()
                .map(|k| &*Box::leak(Box::new(k)))
        });
        assert_eq!(elsewhere, Err(NoParcel::NotForUs));
        for wrong in ["", "\n", "x\n{}", "x"] {
            assert_eq!(open(wrong, &key(1)), Err(NoParcel::NotOne), "{wrong}");
        }
        // A later version has something else to say. It gets to hear what to do, and only it.
        let json = packed.split_once('\n').unwrap().1;
        let newer = json.replacen('{', "{\"mood\":\"good\",", 1);
        let signed = key(1).sign(format!("{SIGNED}{newer}").as_bytes());
        let newer = format!("{}\n{newer}", b64::encode(signed));
        assert_eq!(open(&newer, &key(1)), Err(NoParcel::TooNew));
        assert!(NoParcel::TooNew.to_string().contains("update"));
        assert_eq!(open(&newer, &key(2)), Err(NoParcel::NotSigned));
    }

    #[test]
    fn what_makes_no_sense_is_not_taken() {
        let wrong: [&dyn Fn(&mut Parcel); 9] = [
            &|p| p.sealed = None,
            &|p| p.digests.clear(),
            &|p| p.digests[0] = "x".into(),
            &|p| p.digests[1].make_ascii_uppercase(),
            &|p| p.after = "x".into(),
            &|p| p.log = "../../x".into(),
            &|p| p.log.clear(),
            &|p| p.first = u64::MAX,
            &|p| p.digests = vec![hex(&[2; 32]); MOST_RECORDS + 1],
        ];
        for (n, change) in wrong.iter().enumerate() {
            let mut parcel = parcel();
            parcel.digests[1] = hex(&[0xab; 32]);
            assert!(open(&parcel.pack(&key(1)), &key(1)).is_ok());
            change(&mut parcel);
            let opened = open(&parcel.pack(&key(1)), &key(1));
            assert_eq!(opened, Err(NoParcel::NotOne), "{n}");
        }
    }

    #[test]
    fn only_the_reader_reads_it() {
        let reader = hpke::PrivateKey::derive(&[1; 32]);
        let lines = vec!["a line about alice".into()];
        let contents = Contents::new(lines, vec![String::new()], Vec::new());
        let sealed = contents.seal(reader.public(), "one", "log", 3).unwrap();
        assert!(!sealed.contains("alice"));
        let open = |sealed: &str, reader, instance, first| {
            Contents::open(sealed, reader, instance, "log", first)
        };
        assert_eq!(open(&sealed, &reader, "one", 3), Some(contents.clone()));
        assert_eq!(open(&sealed, &reader, "two", 3), None);
        assert_eq!(open(&sealed, &reader, "one", 4), None);
        let other = hpke::PrivateKey::derive(&[2; 32]);
        assert_eq!(open(&sealed, &other, "one", 3), None);
        assert_ne!(
            contents.seal(reader.public(), "one", "log", 3),
            Some(sealed)
        );
        assert_eq!(contents.seal(b"no key", "one", "log", 3), None);

        let key = seal_key(reader.public(), &[5; 32], 9).unwrap();
        assert_eq!(*open_key(&key, &reader, 9).unwrap(), [5; 32]);
        assert!(open_key(&key, &reader, 8).is_none() && open_key(&key, &other, 9).is_none());
    }
}
