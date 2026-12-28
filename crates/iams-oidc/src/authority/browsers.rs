//! Which browsers an account knows.
//!
//! In a browser that somebody has signed in with before, the password is
//! enough, and strangers can't use up its tries. So the store must not be the one
//! to say which these are: the authority signs each of them, for one account,
//! when somebody has signed in with it completely.
//!
//! The owner can have them forgotten. Whoever has copied them from the store
//! before that could put them back, so each signature is also for a number that
//! the account has at the time, and gets another one for then.
//!
//! It also says since when: what somebody adds to the account in a browser that
//! came along a moment ago has to wait.
//!
//! The console for administrators has a key in the browser, and signs with it. The
//! authority can't see whose browser a key is in, and a server that somebody else has
//! taken over could show its own. So the owner of the account can be asked to confirm
//! it, see [`answer_with`]. What is confirmed is signed in the same way.

use iams_core::UserId;
use iams_core::model::{KnownDevice, User};
use iams_crypto::{SigningKey, VerifyingKey, b64, hash};

/// Signed along with the browser, so that it can't pass for anything else.
const PURPOSE: &str = "iams/known-browser/v1";

/// The same for a key.
const CONFIRMED: &str = "iams/confirmed-key/v1";

/// What the store has instead of the cookie. It is another one for each account,
/// so that it doesn't say who shares a browser.
pub fn fingerprint(user: UserId, cookie: &str) -> String {
    hash::fingerprint(&format!("iams-device:{user}:{cookie}"))
}

/// The same for the key of a browser.
fn key_fingerprint(user: UserId, key: &str) -> String {
    hash::fingerprint(&format!("iams-key:{user}:{key}"))
}

/// `user` has confirmed that this key is in a browser of theirs.
pub(super) fn confirm(by: &SigningKey, user: &User, key: &str, now: u64) -> KnownDevice {
    let fingerprint = key_fingerprint(user.id, key);
    KnownDevice {
        signature: b64::encode(by.sign(&message(CONFIRMED, user, &fingerprint, now))),
        fingerprint,
        last_seen: now,
        since: now,
    }
}

/// Whether they have, and haven't had their browsers forgotten since.
pub(super) fn is_confirmed(by: &VerifyingKey, user: &User, key: &str) -> bool {
    let this = key_fingerprint(user.id, key);
    let mut all = user.confirmed_keys.iter();
    all.any(|k| k.fingerprint == this && is_signed_for(CONFIRMED, by, user, k))
}

/// What a browser with this key says to confirm it, after its user has opened the link
/// with this code in it. The code itself never goes anywhere: whoever passes this on
/// can't make anything of it, least of all the answer of another key.
pub(super) fn answer_with(code: &str, key: &str) -> String {
    let text = format!("{CONFIRMED}.{key}");
    b64::encode(hash::hmac_sha256(code.as_bytes(), text.as_bytes()))
}

fn message(purpose: &str, user: &User, fingerprint: &str, since: u64) -> Vec<u8> {
    let facts = (purpose, user.id, user.browsers_since, fingerprint);
    // The first ones that were signed didn't say since when. Nobody can leave it
    // out of one that does, because then the signature is for something else.
    if since == 0 {
        return serde_json::to_vec(&facts).expect("texts serialize");
    }
    let (purpose, user, number, fingerprint) = facts;
    let facts = (purpose, user, number, fingerprint, since);
    serde_json::to_vec(&facts).expect("texts serialize")
}

/// `user` has known it since then.
pub(super) fn sign(key: &SigningKey, user: &User, fingerprint: &str, since: u64) -> String {
    b64::encode(key.sign(&message(PURPOSE, user, fingerprint, since)))
}

/// Whether `user` knows the browser, whoever has it.
pub(super) fn is_signed(key: &VerifyingKey, user: &User, browser: &KnownDevice) -> bool {
    is_signed_for(PURPOSE, key, user, browser)
}

fn is_signed_for(purpose: &str, key: &VerifyingKey, user: &User, browser: &KnownDevice) -> bool {
    let message = message(purpose, user, &browser.fingerprint, browser.since);
    b64::decode(&browser.signature).is_some_and(|signature| key.verify(&message, &signature))
}

/// Since when `user` knows the browser with this cookie, if at all. The store
/// doesn't have that, so nobody can make it up.
pub(super) fn known_since(key: &VerifyingKey, user: &User, cookie: &str) -> Option<u64> {
    let this = fingerprint(user.id, cookie);
    let mut browsers = user.known_devices.iter();
    let known = browsers.find(|b| b.fingerprint == this && is_signed(key, user, b));
    known.map(|b| b.since)
}

#[cfg(test)]
mod tests {
    use super::*;
    use iams_core::TenantId;
    use iams_crypto::Algorithm;

    fn browser(cookie: &str, user: &User, signature: String) -> KnownDevice {
        KnownDevice {
            fingerprint: fingerprint(user.id, cookie),
            last_seen: 1,
            since: 1,
            signature,
        }
    }

    #[test]
    fn a_signature_is_for_one_account_and_one_browser() {
        let key = SigningKey::generate(Algorithm::EdDSA);
        let user = |name: &str| User::new(TenantId::generate(), name.into(), 1);
        let (mut alice, mut bob) = (user("alice"), user("bob"));
        let signature = sign(&key, &alice, &fingerprint(alice.id, "laptop"), 1);
        let known_since = |user: &User, cookie| known_since(key.verifying_key(), user, cookie);
        let is_known = |user: &User, cookie| known_since(user, cookie).is_some();
        alice.known_devices = vec![browser("laptop", &alice, signature.clone())];
        bob.known_devices = vec![browser("laptop", &bob, signature.clone())];
        assert!(is_known(&alice, "laptop"));
        assert!(!is_known(&alice, "phone"));
        assert!(!is_known(&bob, "laptop"));
        // It says nothing about the last time, so that nobody has to sign it
        // every day, but a lot about the first.
        alice.known_devices[0].last_seen = 2;
        assert_eq!(known_since(&alice, "laptop"), Some(1));
        alice.known_devices[0].since = 0;
        assert!(!is_known(&alice, "laptop"));
        for signature in ["", "b2xk", &signature] {
            alice.known_devices = vec![browser("phone", &alice, signature.into())];
            assert!(!is_known(&alice, "phone"));
        }
    }

    /// Accounts would otherwise forget them all when IAMS is updated.
    #[test]
    fn those_signed_without_a_date_stay_known() {
        let key = SigningKey::generate(Algorithm::EdDSA);
        let mut alice = User::new(TenantId::generate(), "alice".into(), 1);
        let this = fingerprint(alice.id, "laptop");
        let facts = ("iams/known-browser/v1", alice.id, 0, &this);
        let signature = b64::encode(key.sign(&serde_json::to_vec(&facts).unwrap()));
        let mut laptop = browser("laptop", &alice, signature);
        for (since, expected) in [(0, Some(0)), (1, None)] {
            laptop.since = since;
            alice.known_devices = vec![laptop.clone()];
            assert_eq!(known_since(key.verifying_key(), &alice, "laptop"), expected);
        }
    }

    #[test]
    fn a_browser_that_was_forgotten_stays_so() {
        let key = SigningKey::generate(Algorithm::EdDSA);
        let mut alice = User::new(TenantId::generate(), "alice".into(), 1);
        let signature = sign(&key, &alice, &fingerprint(alice.id, "laptop"), 1);
        let known_since = |user: &User| known_since(key.verifying_key(), user, "laptop");
        let laptop = browser("laptop", &alice, signature);
        alice.known_devices.push(laptop.clone());
        assert_eq!(known_since(&alice), Some(1));
        alice.forget_places_but(None);
        assert_eq!(alice.known_devices, []);
        // Somebody puts it back into the store.
        alice.known_devices.push(laptop);
        assert_eq!(known_since(&alice), None);
    }
}
