//! Keys that somebody else has, and signs with: an HSM, a chip, or a program that
//! does nothing else. IAMS asks in the language of SSH agents (RFC 9987), because
//! nearly everything that keeps keys can speak it, by itself or through OpenSSH and
//! PKCS#11. A copy of the machine is no use then, and whoever takes it over can sign
//! only for as long as they are in there.
//!
//! What an agent signs is what a token has in front of its signature. That begins
//! with `eyJ`, so it is never taken for a sign-in to an SSH server.

use std::fmt;
use std::io::{self, Read, Write};

use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;

use crate::hash;
use crate::keys::{Algorithm, VerifyingKey};

const FAILURE: u8 = 5;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;

const ED25519: &[u8] = b"ssh-ed25519";
const P256: &[u8] = b"ecdsa-sha2-nistp256";
const P256_CURVE: &[u8] = b"nistp256";

/// OpenSSH doesn't send more, either.
const LONGEST: usize = 256 * 1024;

/// Why there is no signature.
#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    /// Nobody can tell any more what comes next, or whether anything does.
    #[error("the connection to the signing agent is broken: {0}")]
    Lost(#[from] io::Error),
    /// It said no.
    #[error("the signing agent refuses to do that; it may be locked, or have lost its key")]
    Refused,
    /// It said something that makes no sense.
    #[error("the signing agent answers something else than it was asked")]
    Nonsense,
}

impl AgentError {
    /// Whether another try with the same connection is no use.
    pub fn is_lost(&self) -> bool {
        !matches!(self, Self::Refused)
    }
}

/// A key that an agent has.
#[derive(Clone)]
pub struct Identity {
    key: VerifyingKey,
    /// As the agent has written it, which is how it wants to be asked for it.
    blob: Vec<u8>,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Identity")
            .field(&self.fingerprint())
            .finish()
    }
}

impl Identity {
    /// Its public half.
    pub fn key(&self) -> &VerifyingKey {
        &self.key
    }

    /// `SHA256:...`, as `ssh-keygen -l` shows it.
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.blob)
    }
}

fn fingerprint(blob: &[u8]) -> String {
    format!("SHA256:{}", STANDARD_NO_PAD.encode(hash::sha256(blob)))
}

/// Whether that is what [`Identity::fingerprint`] looks like.
pub fn is_fingerprint(text: &str) -> bool {
    let hash = text.strip_prefix("SHA256:");
    let hash = hash.and_then(|h| STANDARD_NO_PAD.decode(h).ok());
    hash.is_some_and(|h| h.len() == 32)
}

/// All keys of an agent.
#[derive(Debug, Default)]
pub struct Keys {
    /// Those that can sign tokens.
    pub usable: Vec<Identity>,
    /// Fingerprint and kind of the others.
    pub others: Vec<(String, String)>,
}

/// A connection to an agent.
#[derive(Debug)]
pub struct Agent<S>(S);

impl<S: Read + Write> Agent<S> {
    /// Over `stream`, which nobody else uses. It should not wait for ever.
    pub fn new(stream: S) -> Self {
        Self(stream)
    }

    /// Which keys it has.
    pub fn keys(&mut self) -> Result<Keys, AgentError> {
        let answer = self.ask(&[REQUEST_IDENTITIES])?;
        let mut rest = Reader(expect(&answer, IDENTITIES_ANSWER)?);
        let count = rest.number()?;
        let mut keys = Keys::default();
        for _ in 0..count {
            let blob = rest.string()?.to_vec();
            let _comment = rest.string()?;
            match public_key(&blob) {
                Some(key) => keys.usable.push(Identity { key, blob }),
                None => {
                    let kind = Reader(&blob).string().unwrap_or_default();
                    let kind = String::from_utf8_lossy(kind).escape_debug().to_string();
                    keys.others.push((fingerprint(&blob), kind));
                }
            }
        }
        rest.end()?;
        Ok(keys)
    }

    /// Have it sign `message`, in the form that tokens need. Whether the signature is
    /// right is for the caller to check.
    pub fn sign(&mut self, with: &Identity, message: &[u8]) -> Result<Vec<u8>, AgentError> {
        let mut request = vec![SIGN_REQUEST];
        put(&mut request, &with.blob);
        put(&mut request, message);
        // Flags, which are for RSA.
        request.extend([0; 4]);
        let answer = self.ask(&request)?;
        let mut rest = Reader(expect(&answer, SIGN_RESPONSE)?);
        let mut signature = Reader(rest.string()?);
        rest.end()?;
        let kind = signature.string()?;
        let value = signature.string()?;
        signature.end()?;
        match with.key.alg() {
            Algorithm::EdDSA if kind == ED25519 && value.len() == 64 => Ok(value.to_vec()),
            Algorithm::ES256 if kind == P256 => {
                let mut value = Reader(value);
                let (r, s) = (value.scalar()?, value.scalar()?);
                value.end()?;
                Ok([r, s].concat())
            }
            _ => Err(AgentError::Nonsense),
        }
    }

    fn ask(&mut self, request: &[u8]) -> Result<Vec<u8>, AgentError> {
        let mut message = Vec::with_capacity(request.len() + 4);
        put(&mut message, request);
        self.0.write_all(&message)?;
        self.0.flush()?;
        let mut length = [0; 4];
        self.0.read_exact(&mut length)?;
        let length = u32::from_be_bytes(length) as usize;
        if length > LONGEST {
            return Err(AgentError::Nonsense);
        }
        let mut answer = vec![0; length];
        self.0.read_exact(&mut answer)?;
        Ok(answer)
    }
}

/// What follows if the answer is of this kind.
fn expect(answer: &[u8], kind: u8) -> Result<&[u8], AgentError> {
    match answer.split_first() {
        Some((found, rest)) if *found == kind => Ok(rest),
        // Whatever it is that it has to say about that.
        Some((&FAILURE, _)) => Err(AgentError::Refused),
        _ => Err(AgentError::Nonsense),
    }
}

/// A key that IAMS can use (RFC 8709, RFC 5656).
fn public_key(blob: &[u8]) -> Option<VerifyingKey> {
    let mut rest = Reader(blob);
    let kind = rest.string().ok()?;
    let curve = match kind {
        ED25519 => None,
        P256 => Some(rest.string().ok()?),
        _ => return None,
    };
    let point = rest.string().ok()?;
    rest.end().ok()?;
    match curve {
        None => VerifyingKey::from_bytes(Algorithm::EdDSA, point).ok(),
        Some(P256_CURVE) => VerifyingKey::from_bytes(Algorithm::ES256, point).ok(),
        Some(_) => None,
    }
}

fn put(to: &mut Vec<u8>, string: &[u8]) {
    // Nothing here comes near four gigabytes.
    let length = u32::try_from(string.len()).unwrap_or(u32::MAX);
    to.extend(length.to_be_bytes());
    to.extend(string);
}

/// The types of RFC 4251, section 5.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn number(&mut self) -> Result<u32, AgentError> {
        let (number, rest) = self.0.split_first_chunk().ok_or(AgentError::Nonsense)?;
        self.0 = rest;
        Ok(u32::from_be_bytes(*number))
    }

    fn string(&mut self) -> Result<&'a [u8], AgentError> {
        let length = self.number()? as usize;
        let (string, rest) = self
            .0
            .split_at_checked(length)
            .ok_or(AgentError::Nonsense)?;
        self.0 = rest;
        Ok(string)
    }

    /// A positive number of up to 256 bits, filled up in front.
    fn scalar(&mut self) -> Result<[u8; 32], AgentError> {
        let number = self.string()?;
        // Zeros in front keep it from being negative.
        let start = number.iter().position(|b| *b != 0);
        let number = &number[start.unwrap_or(number.len())..];
        let mut out = [0; 32];
        let from = out.len().checked_sub(number.len());
        out[from.ok_or(AgentError::Nonsense)?..].copy_from_slice(number);
        Ok(out)
    }

    fn end(&self) -> Result<(), AgentError> {
        match self.0 {
            [] => Ok(()),
            _ => Err(AgentError::Nonsense),
        }
    }
}

/// For tests: an agent that has some keys.
#[cfg(any(test, feature = "test-util"))]
pub mod testing {
    use super::*;
    use crate::SigningKey;

    /// How `key` is written for an agent.
    pub fn blob(key: &VerifyingKey) -> Vec<u8> {
        let mut blob = Vec::new();
        if key.alg() == Algorithm::ES256 {
            put(&mut blob, P256);
            put(&mut blob, P256_CURVE);
        } else {
            put(&mut blob, ED25519);
        }
        put(&mut blob, &key.to_bytes());
        blob
    }

    /// Its fingerprint.
    pub fn fingerprint_of(key: &VerifyingKey) -> String {
        fingerprint(&blob(key))
    }

    fn mpint(number: &[u8]) -> Vec<u8> {
        let start = number.iter().position(|b| *b != 0).unwrap_or(number.len());
        let mut out = number[start..].to_vec();
        if out.first().is_some_and(|b| *b > 127) {
            out.insert(0, 0);
        }
        out
    }

    /// What an agent that has `keys` answers to `request`.
    pub fn answer(keys: &[SigningKey], request: &[u8]) -> Vec<u8> {
        let refused = vec![FAILURE];
        match request.split_first() {
            Some((&REQUEST_IDENTITIES, [])) => {
                let count = u32::try_from(keys.len()).unwrap_or_default();
                let mut answer = vec![IDENTITIES_ANSWER];
                answer.extend(count.to_be_bytes());
                for key in keys {
                    put(&mut answer, &blob(key.verifying_key()));
                    put(&mut answer, b"in a test");
                }
                answer
            }
            Some((&SIGN_REQUEST, rest)) => {
                let mut rest = Reader(rest);
                let (Ok(wanted), Ok(message)) = (rest.string(), rest.string()) else {
                    return refused;
                };
                let mut keys = keys.iter();
                let Some(key) = keys.find(|k| blob(k.verifying_key()) == wanted) else {
                    return refused;
                };
                let raw = key.sign(message);
                let mut signature = Vec::new();
                if key.alg() == Algorithm::ES256 {
                    let mut both = Vec::new();
                    put(&mut both, &mpint(&raw[..32]));
                    put(&mut both, &mpint(&raw[32..]));
                    put(&mut signature, P256);
                    put(&mut signature, &both);
                } else {
                    put(&mut signature, ED25519);
                    put(&mut signature, &raw);
                }
                let mut answer = vec![SIGN_RESPONSE];
                put(&mut answer, &signature);
                answer
            }
            _ => refused,
        }
    }

    /// Be an agent for whoever is at the other end of `stream`, until they leave.
    pub fn serve(keys: &[SigningKey], mut stream: impl Read + Write) -> io::Result<()> {
        loop {
            let mut length = [0; 4];
            stream.read_exact(&mut length)?;
            let mut request = vec![0; u32::from_be_bytes(length) as usize];
            stream.read_exact(&mut request)?;
            let mut message = Vec::new();
            put(&mut message, &answer(keys, &request));
            stream.write_all(&message)?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{answer, blob, fingerprint_of};
    use super::*;
    use crate::SigningKey;
    use proptest::prelude::*;

    /// Answers with whatever it was given beforehand.
    struct Script {
        answers: io::Cursor<Vec<u8>>,
        asked: Vec<u8>,
    }

    impl Read for Script {
        fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
            self.answers.read(to)
        }
    }

    impl Write for Script {
        fn write(&mut self, from: &[u8]) -> io::Result<usize> {
            self.asked.write(from)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn saying(answer: &[u8]) -> Agent<Script> {
        let mut answers = Vec::new();
        put(&mut answers, answer);
        Agent::new(Script {
            answers: io::Cursor::new(answers),
            asked: Vec::new(),
        })
    }

    fn identity(key: &SigningKey) -> Identity {
        Identity {
            key: key.verifying_key().clone(),
            blob: blob(key.verifying_key()),
        }
    }

    /// From OpenSSH: `ssh-keygen -t ed25519` and `-t ecdsa`, with what `-l` shows.
    #[test]
    fn keys_and_fingerprints_are_those_of_openssh() {
        for (alg, line, shown) in [
            (
                Algorithm::EdDSA,
                "AAAAC3NzaC1lZDI1NTE5AAAAIIpTHSdDDzM150cW28mDWP+oEfjfCIyfgSm4UGXB3i3G",
                "SHA256:eXyYgcLyEbf9IBJzJ27qsJgiBJwcgKHgD5Y6z/Pvm4Y",
            ),
            (
                Algorithm::ES256,
                "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBM5+R6hpxWp1R0vJQrnWhucRm3S+TX1sI622UBXARUuhPkP41HE2fzU8cJWqPY3rztsGXBCYws9K6BX3aTFCIQA=",
                "SHA256:04TCe4SoFmwV1sUilf3mfUcLPA2eR7DZrULc5uPbQGg",
            ),
        ] {
            let bytes = base64::engine::general_purpose::STANDARD.decode(line);
            let bytes = bytes.unwrap();
            let key = public_key(&bytes).unwrap();
            assert_eq!(key.alg(), alg);
            assert_eq!(blob(&key), bytes);
            assert_eq!(fingerprint(&bytes), shown);
            assert!(is_fingerprint(shown));
        }
        for odd in ["", "SHA256:", "SHA256:abc", "MD5:00:11"] {
            assert!(!is_fingerprint(odd), "{odd}");
        }
    }

    #[test]
    fn it_signs_with_the_key_that_was_asked_for() {
        let keys = [
            SigningKey::generate(Algorithm::EdDSA),
            SigningKey::generate(Algorithm::ES256),
        ];
        let found = saying(&answer(&keys, &[REQUEST_IDENTITIES]))
            .keys()
            .unwrap();
        assert!(found.others.is_empty());
        for (key, found) in keys.iter().zip(&found.usable) {
            assert_eq!(found.key().kid(), key.kid());
            assert_eq!(found.fingerprint(), fingerprint_of(key.verifying_key()));
            // Often enough for numbers with zeros in front, and with the highest bit.
            for n in 0..600_u32 {
                let message = n.to_be_bytes();
                let mut request = vec![SIGN_REQUEST];
                put(&mut request, &found.blob);
                put(&mut request, &message);
                request.extend([0; 4]);
                let mut agent = saying(&answer(&keys, &request));
                let signature = agent.sign(found, &message).unwrap();
                assert!(key.verifying_key().verify(&message, &signature), "{n}");
                assert_eq!(agent.0.asked[4..], request);
            }
        }
    }

    #[test]
    fn keys_of_other_kinds_are_named_but_not_used() {
        let mut rsa = Vec::new();
        put(&mut rsa, b"ssh-rsa\x1b[31m");
        put(&mut rsa, b"\x01\x00\x01");
        let mut p384 = Vec::new();
        put(&mut p384, P256);
        put(&mut p384, b"nistp384");
        put(&mut p384, &[4; 65]);
        let mut said = vec![IDENTITIES_ANSWER, 0, 0, 0, 2];
        for blob in [&rsa, &p384] {
            put(&mut said, blob);
            put(&mut said, b"");
        }
        let found = saying(&said).keys().unwrap();
        assert!(found.usable.is_empty());
        let kinds: Vec<_> = found.others.iter().map(|(_, kind)| kind.as_str()).collect();
        assert_eq!(kinds, ["ssh-rsa\\u{1b}[31m", "ecdsa-sha2-nistp256"]);
    }

    #[test]
    fn whatever_makes_no_sense_is_an_error() {
        let ed = identity(&SigningKey::generate(Algorithm::EdDSA));
        let ec = identity(&SigningKey::generate(Algorithm::ES256));
        let signed = |parts: &[&[u8]]| {
            let mut signature = Vec::new();
            for part in parts {
                put(&mut signature, part);
            }
            let mut said = vec![SIGN_RESPONSE];
            put(&mut said, &signature);
            said
        };
        let mut long = Vec::new();
        put(&mut long, &[1; 33]);
        put(&mut long, &[1; 32]);
        let mut three = Vec::new();
        [[1; 32]; 3].iter().for_each(|n| put(&mut three, n));
        let mut two = Vec::new();
        [[1; 32]; 2].iter().for_each(|n| put(&mut two, n));
        assert!(saying(&signed(&[P256, &two])).sign(&ec, b"x").is_ok());
        let more = [signed(&[ED25519, &[1; 64]]), vec![0]].concat();
        for (with, said) in [
            (&ed, vec![SIGN_RESPONSE]),
            (&ed, vec![SIGN_RESPONSE, 0, 0, 0, 9, 1]),
            (&ed, vec![SIGN_RESPONSE, 255, 255, 255, 255]),
            (&ed, vec![IDENTITIES_ANSWER, 0, 0, 0, 0]),
            (&ed, vec![99]),
            (&ed, signed(&[ED25519, &[1; 63]])),
            (&ed, signed(&[P256, &[1; 64]])),
            (&ed, signed(&[ED25519, &[1; 64], b"more"])),
            (&ec, signed(&[ED25519, &[1; 64]])),
            (&ec, signed(&[P256, &[1; 64]])),
            (&ec, signed(&[P256, &long])),
            (&ec, signed(&[P256, &three])),
            (&ec, signed(&[b"ecdsa-sha2-nistp384", &two])),
            (&ed, more),
        ] {
            let e = saying(&said).sign(with, b"x").unwrap_err();
            assert!(matches!(e, AgentError::Nonsense), "{said:?}: {e}");
            assert!(e.is_lost());
        }
        let refused = saying(&[FAILURE]).sign(&ed, b"x").unwrap_err();
        assert!(matches!(refused, AgentError::Refused) && !refused.is_lost());
        let mut gone = Agent::new(Script {
            answers: io::Cursor::new(vec![0, 0]),
            asked: Vec::new(),
        });
        assert!(gone.sign(&ed, b"x").unwrap_err().is_lost());
        // Nobody reserves memory because an agent says so.
        for length in [0_u32, 300 * 1024, u32::MAX] {
            let mut large = Agent::new(Script {
                answers: io::Cursor::new(length.to_be_bytes().to_vec()),
                asked: Vec::new(),
            });
            assert!(matches!(large.keys(), Err(AgentError::Nonsense)));
        }
        let list = answer(
            &[SigningKey::generate(Algorithm::EdDSA)],
            &[REQUEST_IDENTITIES],
        );
        assert!(saying(&list).keys().is_ok());
        let more = [list, vec![0]].concat();
        assert!(matches!(saying(&more).keys(), Err(AgentError::Nonsense)));
        // Nor are keys that say something else than they are.
        let point = ec.key.to_bytes();
        for (parts, usable) in [
            (vec![P256, P256_CURVE, &point], true),
            (vec![P256, b"nistp384", &point], false),
            (vec![P256, P256_CURVE, &point, b"more"], false),
        ] {
            let mut blob = Vec::new();
            parts.into_iter().for_each(|part| put(&mut blob, part));
            assert_eq!(public_key(&blob).is_some(), usable);
        }
        let mut many = vec![IDENTITIES_ANSWER, 255, 255, 255, 255];
        put(&mut many, b"x");
        assert!(saying(&many).keys().is_err());
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        /// What an agent says is checked like anything else that comes from outside.
        #[test]
        fn an_agent_can_say_anything(
            es256 in any::<bool>(),
            random in prop::collection::vec(any::<u8>(), 0..300),
            changes in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..4),
            cut in any::<prop::sample::Index>(),
        ) {
            let alg = match es256 { true => Algorithm::ES256, false => Algorithm::EdDSA };
            let keys = [SigningKey::generate(alg)];
            let list = answer(&keys, &[REQUEST_IDENTITIES]);
            let key = saying(&list).keys().unwrap().usable.remove(0);
            prop_assert_eq!(key.key().kid(), keys[0].kid());

            let mut request = vec![SIGN_REQUEST];
            put(&mut request, &key.blob);
            put(&mut request, b"a token");
            request.extend([0; 4]);
            let signed = answer(&keys, &request);
            for good in [list, signed] {
                let mut bad = good.clone();
                for (at, byte) in &changes {
                    let at = at.index(bad.len());
                    bad[at] = *byte;
                }
                let short = good[..cut.index(good.len())].to_vec();
                for said in [&good, &bad, &short, &random] {
                    let _ = saying(said).keys();
                    match saying(said).sign(&key, b"a token") {
                        // Whoever asked for it checks it.
                        Ok(signature) => prop_assert_eq!(signature.len(), 64),
                        Err(AgentError::Lost(e)) => prop_assert!(false, "it was all there: {}", e),
                        Err(_) => {}
                    }
                }
            }
            // Without a length that is right, either.
            let answers = io::Cursor::new(random);
            let _ = Agent::new(Script { answers, asked: Vec::new() }).keys();
        }
    }
}
