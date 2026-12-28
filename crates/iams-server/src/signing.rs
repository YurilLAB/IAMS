//! Tokens that are signed with a key that never gets here: an HSM, a chip or another
//! program has it, and IAMS asks it for each signature (see [`iams_crypto::agent`]).
//!
//! The key keeper connects before it is locked in, and never again: it can't open any
//! connection afterwards. If this one breaks, IAMS ends, and whatever looks after it
//! starts it anew. The other two processes know nothing of the agent and can't reach
//! it.

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use iams_crypto::agent::{Agent, AgentError, Identity};
use iams_crypto::{Signer, SigningKey, random};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::keystore::KeystoreError;

/// An HSM on the network takes some milliseconds. One that takes this long waits for
/// somebody to touch it, or is gone.
const WITHIN: Duration = Duration::from_secs(10);

/// Both may just have been started.
const APPEARS_WITHIN: Duration = Duration::from_secs(10);

/// Which key of which agent, as configured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningAgent {
    /// Its socket file.
    pub socket: PathBuf,
    /// Fingerprint of the key, as `ssh-add -l` shows it.
    pub key: String,
}

#[cfg(unix)]
type Line = std::os::unix::net::UnixStream;
/// There are none.
#[cfg(not(unix))]
type Line = std::fs::File;

type Lost = Box<dyn Fn(&str) + Send + Sync>;

/// A key that an agent has.
pub struct Held {
    agent: Mutex<Agent<Line>>,
    key: Identity,
    lost: OnceLock<Lost>,
}

impl std::fmt::Debug for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Held").field(&self.key).finish()
    }
}

impl Held {
    /// Do this if the agent is gone. It hears why.
    pub fn when_lost(&self, then: impl Fn(&str) + Send + Sync + 'static) {
        // Only once, by whoever has opened the keys.
        let _ = self.lost.set(Box::new(then));
    }
}

impl Signer for Held {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        // Whoever comes next waits until the end, if this one finds that it is lost.
        let mut agent = self.agent.lock();
        agent.sign(&self.key, message).map_err(|e| {
            let why = e.to_string();
            // The next answer could be the one to this question.
            if let (true, Some(then)) = (e.is_lost(), self.lost.get()) {
                then(&why);
            }
            why
        })
    }
}

/// Connect to the agent, and see whether it signs.
pub fn connect(at: &SigningAgent) -> Result<(SigningKey, Arc<Held>), KeystoreError> {
    let shown = at.socket.display();
    let wrong = |e: &dyn std::fmt::Display| {
        KeystoreError::Invalid(format!("server.signing_agent ({shown}): {e}"))
    };
    let line = line(at).map_err(|e| wrong(&e))?;
    let mut agent = Agent::new(line);
    let keys = agent.keys().map_err(|e| wrong(&e))?;
    let mut usable = keys.usable.iter();
    let Some(key) = usable.find(|k| k.fingerprint() == at.key).cloned() else {
        if let Some((_, kind)) = keys.others.iter().find(|(print, _)| *print == at.key) {
            let e = format!(
                "{} is a {kind} key; it takes ssh-ed25519 or ecdsa-sha2-nistp256",
                at.key
            );
            return Err(wrong(&e));
        }
        let there: Vec<_> = keys.usable.iter().map(Identity::fingerprint).collect();
        let there = match there.is_empty() {
            true => "none that tokens can be signed with".into(),
            false => there.join(", "),
        };
        return Err(wrong(&format!(
            "it doesn't have the key {}. It has: {there}",
            at.key
        )));
    };
    let public = key.key().clone();
    let held = Arc::new(Held {
        agent: Mutex::new(agent),
        key,
        lost: OnceLock::new(),
    });
    let signing_key = SigningKey::held_by(held.clone(), public);
    // Better now than at the first sign-in. It can't be taken for a token.
    let trial = [&b"iams/trial/v1"[..], &*random::bytes::<32>()].concat();
    signing_key.try_sign(&trial).map_err(|e| wrong(&e))?;
    Ok((signing_key, held))
}

#[cfg(unix)]
fn line(at: &SigningAgent) -> Result<Line, AgentError> {
    let started = std::time::Instant::now();
    let line = loop {
        match Line::connect(&at.socket) {
            Err(_) if started.elapsed() < APPEARS_WITHIN => {
                std::thread::sleep(Duration::from_millis(100));
            }
            line => break line?,
        }
    };
    line.set_read_timeout(Some(WITHIN))?;
    line.set_write_timeout(Some(WITHIN))?;
    Ok(line)
}

#[cfg(not(unix))]
fn line(_: &SigningAgent) -> Result<Line, AgentError> {
    let _ = (WITHIN, APPEARS_WITHIN);
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported).into())
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use iams_crypto::Algorithm;
    use iams_crypto::agent::testing::{answer, fingerprint_of, serve};

    use super::*;

    fn agent(dir: &tempfile::TempDir, keys: Vec<SigningKey>) -> PathBuf {
        let socket = dir.path().join(format!("{}.sock", keys.len()));
        let listener = UnixListener::bind(&socket).unwrap();
        let keys = Arc::new(keys);
        std::thread::spawn(move || {
            for line in listener.incoming() {
                let keys = keys.clone();
                std::thread::spawn(move || serve(&keys, line.unwrap()));
            }
        });
        socket
    }

    #[test]
    fn a_key_in_an_agent_signs() {
        let dir = tempfile::tempdir().unwrap();
        for alg in [Algorithm::EdDSA, Algorithm::ES256] {
            let key = SigningKey::generate(alg);
            let public = key.verifying_key().clone();
            let folder = tempfile::tempdir_in(&dir).unwrap();
            let socket = agent(&folder, vec![SigningKey::generate(alg), key]);
            let at = |key: String| SigningAgent {
                socket: socket.clone(),
                key,
            };
            let (held, _) = connect(&at(fingerprint_of(&public))).unwrap();
            assert_eq!(held.kid(), public.kid());
            assert!(held.secret_bytes().is_none());
            let signature = held.try_sign(b"x").unwrap();
            assert!(public.verify(b"x", &signature));

            let other = SigningKey::generate(alg);
            let unknown = connect(&at(fingerprint_of(other.verifying_key())));
            let unknown = unknown.unwrap_err().to_string();
            assert!(unknown.contains("doesn't have the key"), "{unknown}");
            assert!(unknown.contains(&fingerprint_of(&public)), "{unknown}");
        }
        let empty = connect(&SigningAgent {
            socket: agent(&dir, Vec::new()),
            key: "SHA256:x".into(),
        });
        let empty = empty.unwrap_err().to_string();
        assert!(
            empty.contains("none that tokens can be signed with"),
            "{empty}"
        );
    }

    /// An agent with this key that signs nothing any more after some signatures.
    fn tired(dir: &tempfile::TempDir, key: SigningKey, signatures: usize) -> SigningAgent {
        let socket = dir.path().join(format!("{signatures}.sock"));
        let at = SigningAgent {
            socket: socket.clone(),
            key: fingerprint_of(key.verifying_key()),
        };
        std::thread::spawn(move || {
            // It is a little late, too.
            std::thread::sleep(Duration::from_millis(300));
            let (mut line, _) = UnixListener::bind(&socket).unwrap().accept().unwrap();
            let mut left = signatures;
            loop {
                let mut length = [0; 4];
                line.read_exact(&mut length).unwrap();
                let mut request = vec![0; u32::from_be_bytes(length) as usize];
                line.read_exact(&mut request).unwrap();
                let lists = request.len() == 1;
                let has = match lists || left > 0 {
                    true => std::slice::from_ref(&key),
                    false => &[],
                };
                left -= usize::from(!lists && left > 0);
                let said = answer(has, &request);
                let length = u32::try_from(said.len()).unwrap().to_be_bytes();
                line.write_all(&[&length[..], &said].concat()).unwrap();
            }
        });
        at
    }

    /// It says that it has the key, but that is locked, or needs somebody to touch it.
    #[test]
    fn a_key_that_does_not_sign_is_noticed_at_the_start() {
        let dir = tempfile::tempdir().unwrap();
        let at = tired(&dir, SigningKey::generate(Algorithm::EdDSA), 0);
        let e = connect(&at).unwrap_err().to_string();
        assert!(e.contains("refuses to do that"), "{e}");
    }

    #[test]
    fn no_is_an_answer() {
        let dir = tempfile::tempdir().unwrap();
        let at = tired(&dir, SigningKey::generate(Algorithm::ES256), 2);
        let (key, held) = connect(&at).unwrap();
        held.when_lost(|why| panic!("{why}"));
        key.try_sign(b"x").unwrap();
        let e = key.try_sign(b"x").unwrap_err().to_string();
        assert!(e.contains("refuses to do that"), "{e}");
    }

    #[test]
    fn nobody_waits_for_an_answer_for_ever() {
        let dir = tempfile::tempdir().unwrap();
        let socket = agent(&dir, Vec::new());
        let line = line(&SigningAgent {
            socket,
            key: String::new(),
        });
        let line = line.unwrap();
        assert_eq!(line.read_timeout().unwrap(), Some(WITHIN));
        assert_eq!(line.write_timeout().unwrap(), Some(WITHIN));
    }

    /// Without this, an answer that comes too late would be taken for the next one.
    #[test]
    fn whoever_opened_the_keys_hears_that_the_agent_is_gone() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let key = SigningKey::generate(Algorithm::EdDSA);
        let at = SigningAgent {
            socket,
            key: fingerprint_of(key.verifying_key()),
        };
        let agent = std::thread::spawn(move || {
            let (line, _) = listener.accept().unwrap();
            let for_agent = line.try_clone().unwrap();
            let agent = std::thread::spawn(move || serve(&[key], for_agent));
            (line, agent)
        });
        let (key, held) = connect(&at).unwrap();
        let lost = Arc::new(AtomicUsize::new(0));
        let count = lost.clone();
        held.when_lost(move |why| {
            assert!(why.contains("broken"), "{why}");
            // Nobody else gets here while this one is putting an end to it.
            let before = count.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(200));
            assert_eq!(count.load(Ordering::SeqCst), before + 1);
        });
        key.try_sign(b"x").unwrap();
        assert_eq!(lost.load(Ordering::SeqCst), 0);
        let (line, agent) = agent.join().unwrap();
        line.shutdown(std::net::Shutdown::Both).unwrap();
        let _ = agent.join();
        std::thread::scope(|s| {
            let both = [(); 2].map(|()| s.spawn(|| key.try_sign(b"x")));
            for one in both {
                assert!(one.join().unwrap().is_err());
            }
        });
        assert_eq!(lost.load(Ordering::SeqCst), 2);
    }
}
