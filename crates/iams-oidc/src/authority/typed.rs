//! Passwords, as they arrive. The sign-in page encrypts them for the authority,
//! so that nothing on the way there can read them: no proxy that ends TLS, no
//! log, and not the server itself.
//!
//! Each page has a challenge, which counts once. It is part of what is
//! encrypted, so that a copy of a sign-in is worth nothing. Its end also says
//! which key to use: there is a new one every day, the same for every instance
//! with the same master key.

use std::sync::Arc;

use iams_crypto::hpke::PrivateKey;
use iams_crypto::{Secret, b64, hash};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize, Serializer};
use zeroize::Zeroizing;

/// What pages encrypt passwords for. `password.js` has the same.
pub const TYPED_PASSWORD: &[u8] = b"iams/typed-password/v1";

const DAY_SECS: u64 = 24 * 60 * 60;

/// A password, as it arrived.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Typed {
    /// From a browser without JavaScript, or through the API.
    Readable(#[serde(serialize_with = "as_text")] Secret),
    /// Only the authority can read it.
    Encrypted {
        /// The challenge of the page it was typed into.
        challenge: String,
        /// JSON, encrypted with HPKE (base64url).
        message: String,
    },
}

/// Only for the authority to read.
fn as_text<S: Serializer>(secret: &Secret, to: S) -> Result<S::Ok, S::Error> {
    to.serialize_str(secret)
}

impl From<&str> for Typed {
    fn from(password: &str) -> Self {
        Self::Readable(password.into())
    }
}

/// What a page needs to encrypt a password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Typing {
    /// Public key (base64url).
    pub key: String,
    /// To go with it.
    pub challenge: String,
}

#[derive(Deserialize)]
struct Fields {
    password: Secret,
}

/// The keys for this, all from one secret.
pub(super) struct TypingKeys {
    seed: Zeroizing<[u8; 32]>,
    /// The one used last, and its day.
    last: Mutex<Option<(u64, Arc<PrivateKey>)>>,
}

impl std::fmt::Debug for TypingKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TypingKeys(..)")
    }
}

impl TypingKeys {
    pub(super) fn new(seed: Zeroizing<[u8; 32]>) -> Self {
        Self {
            seed,
            last: Mutex::default(),
        }
    }

    /// The key for pages whose challenge ends at this time.
    fn until(&self, end: u64) -> Arc<PrivateKey> {
        let day = end / DAY_SECS;
        let mut last = self.last.lock();
        if let Some((of, key)) = &*last
            && *of == day
        {
            return key.clone();
        }
        let seed = hash::derive_key(&*self.seed, &format!("day {day}"));
        let key = Arc::new(PrivateKey::derive(&*seed));
        *last = Some((day, key.clone()));
        key
    }

    pub(super) fn public(&self, end: u64) -> String {
        b64::encode(self.until(end).public())
    }

    /// Read what was typed into the page with this challenge.
    pub(super) fn open(&self, challenge: &str, end: u64, message: &str) -> Option<Secret> {
        let message = b64::decode(message)?;
        let key = self.until(end);
        let text = key.open(TYPED_PASSWORD, challenge.as_bytes(), &message)?;
        let fields: Fields = serde_json::from_slice(&text).ok()?;
        Some(fields.password)
    }
}
