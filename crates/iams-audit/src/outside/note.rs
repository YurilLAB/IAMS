//! What a collector signs: how many entries it has, and the hash that stands for all of
//! them.
//!
//! This is a checkpoint as transparency logs publish it (C2SP `tlog-checkpoint`, a
//! `signed-note` with Ed25519), so tools and witnesses that were made for those can read
//! it.

use iams_crypto::{Algorithm, SigningKey, VerifyingKey, b64, hash::sha256};

use super::merkle::{Hash, MOST};

/// The kind of signature.
const ED25519: u8 = 1;
/// What a line with a signature begins with.
const DASH: &str = "\u{2014} ";
/// Witnesses may sign as well, but not any number of them.
const MOST_SIGNATURES: usize = 100;

/// The state of a collector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    /// Which collector.
    pub origin: String,
    /// How many entries it has.
    pub size: u64,
    /// What stands for all of them.
    pub root: Hash,
}

/// Something that isn't a checkpoint of the collector one asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotGenuine {
    /// It looks different.
    #[error("that isn't a checkpoint")]
    NotOne,
    /// Another key, or no signature.
    #[error("the collector's key has not signed that")]
    NotSigned,
}

/// Whether a collector can be called that. It is part of what is signed, and in one line
/// with other things.
pub fn is_name(name: &str) -> bool {
    let is_fine = |c: char| c.is_ascii_graphic() && c != '+';
    (1..=100).contains(&name.len()) && name.chars().all(is_fine)
}

fn key_id(name: &str, public: &[u8]) -> [u8; 4] {
    let id = sha256([name.as_bytes(), b"\n", &[ED25519], public].concat());
    [id[0], id[1], id[2], id[3]]
}

impl Checkpoint {
    fn text(&self) -> String {
        let root = b64::encode_padded(self.root);
        format!("{}\n{}\n{root}\n", self.origin, self.size)
    }

    /// Signed by the collector, whose key is an Ed25519 key.
    pub fn sign(&self, key: &SigningKey) -> String {
        let text = self.text();
        let public = key.verifying_key().to_bytes();
        let signed = [
            &key_id(&self.origin, &public)[..],
            &key.sign(text.as_bytes()),
        ]
        .concat();
        let signature = b64::encode_padded(signed);
        format!("{text}\n{DASH}{} {signature}\n", self.origin)
    }
}

/// The published key of a collector, with its name.
#[derive(Debug, Clone)]
pub struct CollectorKey {
    name: String,
    key: VerifyingKey,
}

impl CollectorKey {
    /// The key that goes with this one.
    pub fn of(name: &str, key: &SigningKey) -> Self {
        Self {
            name: name.into(),
            key: key.verifying_key().clone(),
        }
    }

    /// What the collector is called.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Read one that was published, `name+id+key`.
    pub fn parse(text: &str) -> Option<Self> {
        let mut parts = text.trim().splitn(3, '+');
        let (name, id, key) = (parts.next()?, parts.next()?, parts.next()?);
        let key = b64::decode_padded(key)?;
        let (kind, public) = key.split_first()?;
        let is_it = is_name(name) && *kind == ED25519 && hex(&key_id(name, public)) == id;
        let key = is_it.then(|| VerifyingKey::from_bytes(Algorithm::EdDSA, public).ok())??;
        Some(Self {
            name: name.into(),
            key,
        })
    }

    /// Read a checkpoint. Others may have signed it as well.
    pub fn open(&self, note: &str) -> Result<Checkpoint, NotGenuine> {
        let (text, signatures) = note.split_once("\n\n").ok_or(NotGenuine::NotOne)?;
        let mut lines = text.split('\n');
        let [origin, size, root] = [(); 3].map(|()| lines.next().unwrap_or_default());
        // Nothing else is known to be in there, so it would be overlooked.
        if lines.next().is_some() {
            return Err(NotGenuine::NotOne);
        }
        let root = b64::decode_padded(root).and_then(|r| r.try_into().ok());
        let checkpoint = Checkpoint {
            origin: origin.into(),
            size: size.parse().map_err(|_| NotGenuine::NotOne)?,
            root: root.ok_or(NotGenuine::NotOne)?,
        };
        let text = format!("{text}\n");
        if checkpoint.text() != text || checkpoint.size > MOST {
            return Err(NotGenuine::NotOne);
        }
        let id = key_id(&self.name, &self.key.to_bytes());
        let is_ours = |line: &str| {
            let rest = line.strip_prefix(DASH)?.strip_prefix(&*self.name)?;
            let signed = b64::decode_padded(rest.strip_prefix(' ')?)?;
            let signature = signed.strip_prefix(&id)?;
            Some(self.key.verify(text.as_bytes(), signature))
        };
        if signatures.lines().count() > MOST_SIGNATURES {
            return Err(NotGenuine::NotOne);
        }
        // Whoever else has signed it doesn't matter. But a wrong signature of the collector
        // doesn't get any better by a right one next to it.
        let ours: Vec<_> = signatures.lines().filter_map(is_ours).collect();
        let is_signed = !ours.is_empty() && ours.iter().all(|is_right| *is_right);
        if origin != self.name || !is_signed {
            return Err(NotGenuine::NotSigned);
        }
        Ok(checkpoint)
    }
}

impl std::fmt::Display for CollectorKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let public = self.key.to_bytes();
        let id = hex(&key_id(&self.name, &public));
        let key = b64::encode_padded([&[ED25519][..], &public].concat());
        write!(f, "{}+{id}+{key}", self.name)
    }
}

/// Lower-case hexadecimal.
pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The other way round, for a hash.
pub(super) fn from_hex(text: &str) -> Option<Hash> {
    let text: &[u8; 64] = text.as_bytes().try_into().ok()?;
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut hash = [0; 32];
    for (byte, [high, low]) in hash.iter_mut().zip(text.as_chunks().0) {
        *byte = digit(*high)? << 4 | digit(*low)?;
    }
    Some(hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SigningKey {
        SigningKey::from_secret_bytes(Algorithm::EdDSA, &[7; 32]).unwrap()
    }

    fn state() -> Checkpoint {
        Checkpoint {
            origin: "log.example.org/acme".into(),
            size: 42,
            root: [9; 32],
        }
    }

    /// An example of the format from the documentation of Go's `note` package, which
    /// others have implemented as well.
    #[test]
    fn the_key_is_what_other_tools_read() {
        let published = "PeterNeumann+c74f20a3+ARpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TW";
        let key = CollectorKey::parse(published).unwrap();
        assert_eq!(key.name(), "PeterNeumann");
        assert_eq!(key.to_string(), published);
        let text = "If you think cryptography is the answer to your problem,\n\
                    then you don't know what your problem is.\n";
        let signature = "x08go/ZJkuBS9UG/SffcvIAQxVBtiFupLLr8pAcElZInNIuGUgYN1FFYC2pZSNXgKvqfqdngotpRZb6KE6RyyBwJnAM=";
        let signature = b64::decode_padded(signature).unwrap();
        let (id, signature) = signature.split_at(4);
        assert_eq!(hex(id), "c74f20a3");
        assert!(key.key.verify(text.as_bytes(), signature));
    }

    #[test]
    fn only_the_collector_makes_checkpoints() {
        let (note, public) = (
            state().sign(&key()),
            CollectorKey::of(&state().origin, &key()),
        );
        assert_eq!(public.open(&note), Ok(state()), "{note}");
        let parsed = CollectorKey::parse(&public.to_string()).unwrap();
        assert_eq!(parsed.open(&note), Ok(state()));
        // Others have signed it as well, before and after the collector. That is as good.
        let (text, ours) = note.split_once("\n\n").unwrap();
        let stranger = SigningKey::from_secret_bytes(Algorithm::EdDSA, &[9; 32]).unwrap();
        let same_name = state().sign(&stranger);
        let same_name = same_name.split_once("\n\n").unwrap().1;
        let as_id = ours.replacen(&state().origin, "witness", 1);
        let witness = |n| format!("{DASH}witness.example.net/{n} AAAAAAAAAAA=\n");
        let sixteen: String = (0..16).map(witness).collect();
        for (before, after) in [
            ("", &*sixteen),
            (&*sixteen, ""),
            (same_name, ""),
            ("", same_name),
            (&*as_id, ""),
            ("", "what is that\n"),
        ] {
            let witnessed = format!("{text}\n\n{before}{ours}{after}");
            assert_eq!(public.open(&witnessed), Ok(state()), "{witnessed}");
        }
        let crowd: String = (0..MOST_SIGNATURES).map(witness).collect();
        let crowd = format!("{note}{crowd}");
        assert_eq!(public.open(&crowd), Err(NotGenuine::NotOne));
        // One of its own that is wrong is never fine.
        let changed = text.replacen("42", "43", 1);
        let wrong = state().sign(&key()).replacen(text, &changed, 1);
        assert_eq!(public.open(&wrong), Err(NotGenuine::NotSigned));
        let of_another = Checkpoint {
            size: 43,
            ..state()
        }
        .sign(&key());
        let of_another = of_another.split_once("\n\n").unwrap().1;
        for both in [format!("{ours}{of_another}"), format!("{of_another}{ours}")] {
            let both = format!("{text}\n\n{both}");
            assert_eq!(public.open(&both), Err(NotGenuine::NotSigned));
        }

        let other = SigningKey::from_secret_bytes(Algorithm::EdDSA, &[8; 32]).unwrap();
        let forged = state().sign(&other);
        assert_eq!(public.open(&forged), Err(NotGenuine::NotSigned));
        let renamed = Checkpoint {
            origin: "other".into(),
            ..state()
        };
        let renamed = renamed.sign(&key());
        assert_eq!(public.open(&renamed), Err(NotGenuine::NotSigned));
        let changed = note.replacen("42", "43", 1);
        assert_eq!(public.open(&changed), Err(NotGenuine::NotSigned));
        let more = note.replacen("\n\n", "\nmore\n\n", 1);
        for wrong in [
            "",
            "x",
            "a\n1\nb\n",
            "\n\n",
            &more,
            &note.replacen("42", "+42", 1),
        ] {
            assert_eq!(public.open(wrong), Err(NotGenuine::NotOne), "{wrong}");
        }
        let unsigned = note.split_once("\n\n").unwrap().0;
        let unsigned = format!("{unsigned}\n\n");
        assert_eq!(public.open(&unsigned), Err(NotGenuine::NotSigned));
    }

    #[test]
    fn a_key_that_was_changed_is_none() {
        let public = CollectorKey::of("log", &key()).to_string();
        assert!(CollectorKey::parse(&public).is_some());
        let renamed = public.replacen("log", "lob", 1);
        for wrong in [
            "",
            "log",
            "log+00000000",
            &renamed,
            &public[..public.len() - 4],
        ] {
            assert!(CollectorKey::parse(wrong).is_none(), "{wrong}");
        }
        for (name, is_one) in [
            ("audit.example.org", true),
            ("", false),
            ("a b", false),
            ("a+b", false),
            ("a\nb", false),
        ] {
            assert_eq!(is_name(name), is_one, "{name:?}");
        }
    }
}
