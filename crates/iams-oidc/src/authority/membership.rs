//! Optional operator-approved identities for the messages in the shared store.
//! Check the signature over the entire sealed message before processing any of
//! its contents, including sequence numbers, alarms, and run announcements.
//! Each channel has its own associated data for sealing and its own signature context.
//!
//! The list can change while IAMS runs: the operators tell every instance (see
//! [`super::orders`]).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use iams_crypto::b64;
use iams_crypto::keeper::{KeeperKey, KeeperSecret};
use iams_fault::RwLock;

#[derive(Debug)]
struct Identity {
    key: KeeperSecret,
    name: String,
    allowed: RwLock<BTreeMap<String, KeeperKey>>,
}

fn by_name(keys: &BTreeSet<KeeperKey>) -> BTreeMap<String, KeeperKey> {
    keys.iter().map(|k| (k.to_string(), k.clone())).collect()
}

/// A list, for whoever is none of these themselves: a command.
#[derive(Debug)]
pub(super) struct Listed(BTreeMap<String, KeeperKey>);

impl Listed {
    pub(super) fn of(keys: &BTreeSet<KeeperKey>) -> Self {
        Self(by_name(keys))
    }

    /// Who has sent this, and what is sealed.
    pub(super) fn verify<'a>(
        &self,
        channel: &[u8],
        input: &'a str,
    ) -> Option<(&KeeperKey, &'a str)> {
        let (name, rest) = input.split_once('.')?;
        let key = self.0.get(name)?;
        Some((key, signed_by(key, channel, rest)?))
    }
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
        Ok(Self(Some(Arc::new(Identity {
            key,
            name: public.to_string(),
            allowed: RwLock::new(by_name(keys)),
        }))))
    }

    /// From now on, these count, here and wherever a copy of this is. Whether there is a
    /// list at all doesn't change.
    pub(super) fn allow(&self, keys: &BTreeSet<KeeperKey>) {
        if let Some(me) = &self.0 {
            *me.allowed.write() = by_name(keys);
        }
    }

    pub(super) fn name(&self) -> Option<&str> {
        self.0.as_ref().map(|me| me.name.as_str())
    }

    pub(super) fn admits(&self, name: Option<&str>) -> bool {
        self.0
            .as_ref()
            .is_none_or(|me| name.is_some_and(|n| me.allowed.read().contains_key(n)))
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
        let sealed = {
            let allowed = me.allowed.read();
            signed_by(allowed.get(name)?, channel, rest)?
        };
        Some((Some(name), sealed))
    }

    /// Whose this is that [`Self::verify`] has refused, if anybody has signed it, and what
    /// is sealed. Only for a list: without one, everybody counts who has the master key.
    pub(super) fn stranger<'a>(
        &self,
        channel: &[u8],
        input: &'a str,
    ) -> Option<(Option<KeeperKey>, &'a str)> {
        self.0.as_ref()?;
        let Some(key) = input
            .split_once('.')
            .and_then(|(name, _)| name.parse().ok())
        else {
            return Some((None, input));
        };
        let (_, rest) = input.split_once('.')?;
        match signed_by(&key, channel, rest) {
            Some(sealed) => Some((Some(key), sealed)),
            // Somebody would like to pass for this one.
            None => Some((None, rest.split_once('.')?.1)),
        }
    }
}

/// What is sealed, if this keeper has signed it.
fn signed_by<'a>(key: &KeeperKey, channel: &[u8], rest: &'a str) -> Option<&'a str> {
    let (signature, sealed) = rest.split_once('.')?;
    if signature.len() != 86 {
        return None;
    }
    let signed = [channel, b"\0", sealed.as_bytes()].concat();
    key.has_signed(&signed, &b64::decode(signature)?)
        .then_some(sealed)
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

    #[test]
    fn a_new_list_goes_for_every_copy_and_says_who_the_others_are() {
        let [key, other, third] = [(); 3].map(|()| KeeperSecret::generate());
        let (own, its, new) = (key.public(), other.public(), third.public());
        let a = Membership::new(key, &BTreeSet::from([own.clone(), its.clone()])).unwrap();
        let copy = a.clone();
        let b = Membership::new(other, &BTreeSet::from([its.clone()])).unwrap();
        let c = Membership::new(third, &BTreeSet::from([new.clone()])).unwrap();
        let (from_b, from_c) = (b.sign(b"one", "b".into()), c.sign(b"one", "c".into()));
        assert!(copy.verify(b"one", &from_b).is_some() && copy.verify(b"one", &from_c).is_none());
        assert_eq!(
            copy.stranger(b"one", &from_c),
            Some((Some(new.clone()), "c"))
        );
        a.allow(&BTreeSet::from([own, new.clone()]));
        assert!(copy.verify(b"one", &from_b).is_none() && copy.verify(b"one", &from_c).is_some());
        assert!(copy.admits(Some(&new.to_string())) && !copy.admits(Some(&its.to_string())));
        assert_eq!(
            copy.stranger(b"one", &from_b),
            Some((Some(its.clone()), "b"))
        );
        // Nobody can put it down to somebody else.
        let in_its_name = from_c.replace(&new.to_string(), &its.to_string());
        assert_eq!(copy.stranger(b"one", &in_its_name), Some((None, "c")));
        assert_eq!(
            copy.stranger(b"one", "v1.sealed"),
            Some((None, "v1.sealed"))
        );
        // Without a list, there are no strangers.
        let none = Membership::default();
        none.allow(&BTreeSet::from([its]));
        assert!(none.admits(None) && none.stranger(b"one", &from_b).is_none());
    }
}
