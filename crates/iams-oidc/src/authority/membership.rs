//! Optional operator-approved identities for the messages in the shared store.
//! Check the signature over the entire sealed message before processing any of
//! its contents, including sequence numbers, alarms, and run announcements.
//! Each channel has its own associated data for sealing and its own signature context.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use iams_crypto::b64;
use iams_crypto::keeper::{KeeperKey, KeeperSecret};

#[derive(Debug)]
struct Identity {
    key: KeeperSecret,
    name: String,
    allowed: BTreeMap<String, KeeperKey>,
}

/// Absent on deployments that haven't enrolled keepers.
#[derive(Clone, Debug, Default)]
pub(super) struct Membership(Option<Arc<Identity>>);

impl Membership {
    pub(super) fn new(key: KeeperSecret, keys: &BTreeSet<KeeperKey>) -> Result<Self, String> {
        let public = key.public();
        if !keys.contains(&public) {
            return Err(
                "this server.keeper_key is not on the approved operators.keepers list".into(),
            );
        }
        let allowed = keys.iter().map(|k| (k.to_string(), k.clone())).collect();
        Ok(Self(Some(Arc::new(Identity {
            key,
            name: public.to_string(),
            allowed,
        }))))
    }

    pub(super) fn name(&self) -> Option<&str> {
        self.0.as_ref().map(|me| me.name.as_str())
    }

    pub(super) fn admits(&self, name: Option<&str>) -> bool {
        self.0
            .as_ref()
            .is_none_or(|me| name.is_some_and(|n| me.allowed.contains_key(n)))
    }

    pub(super) fn sign(&self, channel: &[u8], sealed: String) -> String {
        let Some(me) = &self.0 else { return sealed };
        let signed = [channel, b"\0", sealed.as_bytes()].concat();
        let signature = b64::encode(me.key.sign(&signed));
        format!("{}.{}.{}", me.name, signature, sealed)
    }

    /// The name comes only from a verified envelope, never the enclosed JSON.
    pub(super) fn verify<'a>(
        &self,
        channel: &[u8],
        input: &'a str,
    ) -> Option<(Option<&'a str>, &'a str)> {
        let Some(me) = &self.0 else {
            return Some((None, input));
        };
        let (name, rest) = input.split_once('.')?;
        let key = me.allowed.get(name)?;
        let (signature, sealed) = rest.split_once('.')?;
        if signature.len() != 86 {
            return None;
        }
        let signed = [channel, b"\0", sealed.as_bytes()].concat();
        key.has_signed(&signed, &b64::decode(signature)?)
            .then_some((Some(name), sealed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_approved_sender_and_channel_count() {
        let key = KeeperSecret::generate();
        let other = KeeperSecret::generate();
        let keys = BTreeSet::from([key.public(), other.public()]);
        let a = Membership::new(key, &keys).unwrap();
        let b = Membership::new(other, &keys).unwrap();
        assert!(Membership::new(KeeperSecret::generate(), &keys).is_err());
        let signed = a.sign(b"one", "body".into());
        assert_eq!(b.verify(b"one", &signed), Some((a.name(), "body")));
        assert!(b.verify(b"two", &signed).is_none());
        let changed = signed.replace(a.name().unwrap(), b.name().unwrap());
        assert!(b.verify(b"one", &changed).is_none());
        assert!(b.verify(b"one", &(signed + "!")).is_none());
        assert!(b.verify(b"one", "body").is_none());
    }
}
