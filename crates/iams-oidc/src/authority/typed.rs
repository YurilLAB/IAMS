//! Passwords, as they arrive. The sign-in page encrypts them for the authority,
//! so that nothing on the way there can read them: no proxy that ends TLS, no
//! log, and not the server itself.
//!
//! Each page has a challenge, which counts once. It is part of what is
//! encrypted, so that a copy of a sign-in is worth nothing. Its end also says
//! which key to use: there is a new one every day, the same for every instance
//! with the same master key.
//!
//! The same secret hides what must not be read later: names that nobody has,
//! because people type passwords there, and where somebody signs in from.

use std::sync::Arc;

use iams_core::model::User;
use iams_crypto::hpke::PrivateKey;
use iams_crypto::{Secret, Shielded, b64, hash};
use parking_lot::Mutex;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize, Serializer};
use zeroize::Zeroizing;

/// What pages encrypt passwords for. `password.js` has the same.
pub const TYPED_PASSWORD: &[u8] = b"iams/typed-password/v1";

const DAY_SECS: u64 = 24 * 60 * 60;

/// What is in the password fields of a page.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Passwords {
    /// The one that the account has. If it is missing, that is not the same as an
    /// empty one.
    #[serde(serialize_with = "as_text")]
    pub password: Secret,
    /// The one that is to replace it.
    #[serde(default, serialize_with = "maybe_as_text")]
    pub new_password: Option<Secret>,
}

/// What is on the page for the first password of an account.
#[derive(Debug, Deserialize)]
pub(super) struct FirstPassword {
    pub(super) new_password: Secret,
}

/// Passwords, as they arrived.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Typed {
    /// From a browser without JavaScript, or through the API.
    Readable(Passwords),
    /// Only the authority can read it.
    Encrypted {
        /// The challenge of the page it was typed into.
        challenge: String,
        /// JSON, encrypted with HPKE (base64url).
        message: String,
    },
}

/// Only for the authority to read, and for the server what it is to send.
pub(crate) fn as_text<S: Serializer>(secret: &Secret, to: S) -> Result<S::Ok, S::Error> {
    to.serialize_str(secret)
}

fn maybe_as_text<S: Serializer>(secret: &Option<Secret>, to: S) -> Result<S::Ok, S::Error> {
    secret.as_deref().serialize(to)
}

impl From<Secret> for Typed {
    fn from(password: Secret) -> Self {
        Self::Readable(Passwords {
            password,
            new_password: None,
        })
    }
}

impl From<&str> for Typed {
    fn from(password: &str) -> Self {
        Secret::from(password).into()
    }
}

impl Typed {
    /// From a form or a call: `sealed` if the browser has encrypted it for this
    /// `challenge`, otherwise `readable`.
    pub fn new(sealed: String, challenge: String, readable: Passwords) -> Self {
        if sealed.is_empty() {
            return Self::Readable(readable);
        }
        Self::Encrypted {
            challenge,
            message: sealed,
        }
    }

    /// How it was sent, for the log.
    pub fn sent(&self) -> &'static str {
        match self {
            Self::Readable(_) => "readable",
            Self::Encrypted { .. } => "encrypted",
        }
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

/// The keys for this, all from one secret.
pub(super) struct TypingKeys {
    seed: Shielded,
    /// The one used last, and its day.
    last: Mutex<Option<(u64, Arc<PrivateKey>)>>,
}

impl std::fmt::Debug for TypingKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TypingKeys(..)")
    }
}

impl TypingKeys {
    pub(super) fn new(seed: impl Into<Shielded>) -> Self {
        Self {
            seed: seed.into(),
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
        let seed = self.derive(&format!("day {day}"));
        let key = Arc::new(PrivateKey::derive(&*seed));
        *last = Some((day, key.clone()));
        key
    }

    pub(super) fn public(&self, end: u64) -> String {
        b64::encode(self.until(end).public())
    }

    fn mac(&self, purpose: &str, data: &[u8]) -> [u8; 32] {
        hash::hmac_sha256(&*self.derive(purpose), data)
    }

    fn derive(&self, label: &str) -> Zeroizing<[u8; 32]> {
        self.seed.with(|seed| hash::derive_key(seed, label))
    }

    /// What to call somebody in the log whom nobody knows. The same name gets
    /// the same, so one can still see who goes on trying it.
    pub(super) fn stranger(&self, typed: &str) -> String {
        let name: String = typed.trim().chars().take(64).collect();
        let name = name.to_lowercase();
        let start: String = name
            .chars()
            .take(2)
            .filter(|c| c.is_alphanumeric())
            .collect();
        let print = &self.mac("unknown names", name.as_bytes())[..8];
        let print: String = print.iter().map(|b| format!("{b:02x}")).collect();
        format!("{start}\u{2026} ({print})")
    }

    /// Something to recognise a network by, for one account, until its owner has
    /// it forgotten.
    pub(super) fn network(&self, user: &User, network: &str) -> String {
        let this = format!("{} {} {network}", user.id, user.browsers_since);
        b64::encode(self.mac("networks", this.as_bytes()))
    }

    /// Read what was typed into the page with this challenge.
    pub(super) fn open<T: DeserializeOwned>(
        &self,
        challenge: &str,
        end: u64,
        message: &str,
    ) -> Option<T> {
        let message = b64::decode(message)?;
        let key = self.until(end);
        let text = key.open(TYPED_PASSWORD, challenge.as_bytes(), &message)?;
        serde_json::from_slice(&text).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iams_core::TenantId;

    fn keys(seed: u8) -> TypingKeys {
        TypingKeys::new([seed; 32])
    }

    #[test]
    fn unknown_names_are_recognised_but_not_readable() {
        let ours = keys(1);
        let shown = ours.stranger("Correct horse battery staple");
        assert!(shown.starts_with("co\u{2026} ("), "{shown}");
        assert_eq!(shown.chars().count(), 2 + 1 + 1 + 18, "{shown}");
        assert_eq!(shown, ours.stranger("  correct horse battery staple\n"));
        assert_ne!(shown, ours.stranger("Correct horse battery stapler"));
        // Without the key, nobody can find out by trying.
        assert_ne!(shown, keys(2).stranger("Correct horse battery staple"));
        for odd in ["", " ", "\r\n", "\u{202e}x", "\"\u{1b}[31m", "\u{130}"] {
            let shown = ours.stranger(odd);
            let harmless = |c: char| c.is_alphanumeric() || "\u{2026} ()".contains(c);
            assert!(shown.chars().all(harmless), "{odd:?}: {shown:?}");
        }
        let long = "x".repeat(100_000);
        assert_eq!(ours.stranger(&long), ours.stranger(&long[..64]));
    }

    #[test]
    fn networks_mean_nothing_to_anybody_else() {
        let user = || User::new(TenantId::generate(), "alice".into(), 1);
        let (ours, mut alice) = (keys(1), user());
        let here = ours.network(&alice, "203.0.113.0/24");
        assert_eq!(here, ours.network(&alice, "203.0.113.0/24"));
        assert_ne!(here, ours.network(&alice, "203.0.114.0/24"));
        assert_ne!(here, ours.network(&user(), "203.0.113.0/24"));
        assert_ne!(here, keys(2).network(&alice, "203.0.113.0/24"));
        // Whoever has a copy from the store can't put it back.
        alice.browsers_since += 1;
        assert_ne!(here, ours.network(&alice, "203.0.113.0/24"));
    }
}
