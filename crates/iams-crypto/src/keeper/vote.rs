//! Domain-separated, individually verifiable keeper decisions.
//! This is an endorsement primitive. Ordering and current-state checks are
//! responsibilities of the consumer.
use super::{KeeperKey, KeeperSecret, Signature, Signer, VerifyingKey};
use crate::hash::sha256;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// The inputs shared by all five voters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ballot {
    pub digest: [u8; 32],
    pub epoch: u64,
    pub expires: u64,
}

impl Ballot {
    fn message(&self, signer: &KeeperKey, yes: bool) -> Vec<u8> {
        [
            b"iams keeper decision v1\0".as_slice(),
            &signer.0,
            &[u8::from(yes)],
            &self.digest,
            &self.epoch.to_be_bytes(),
            &self.expires.to_be_bytes(),
        ]
        .concat()
    }

    /// The caller must durably record this before sending it.
    pub fn sign(self, key: &KeeperSecret, yes: bool) -> Vote {
        let public = key.public();
        Vote {
            signer: public.to_string(),
            yes,
            ballot: self,
            signature: key.0.sign(&self.message(&public, yes)).to_bytes().to_vec(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Vote {
    pub signer: String,
    pub ballot: Ballot,
    pub yes: bool,
    pub signature: Vec<u8>,
}
impl Vote {
    pub fn authentic(&self, key: &KeeperKey) -> bool {
        self.signer == key.to_string()
            && VerifyingKey::from_bytes(&key.0).is_ok_and(|vk| {
                Signature::from_slice(&self.signature).is_ok_and(|s| {
                    vk.verify_strict(&self.ballot.message(key, self.yes), &s)
                        .is_ok()
                })
            })
    }
}

/// Supplied from independently pinned state, never taken from the bundle.
#[derive(Clone, Debug)]
pub struct Roster(BTreeSet<KeeperKey>);
impl Roster {
    pub fn new(keys: [KeeperKey; 5]) -> Option<Self> {
        let keys = BTreeSet::from(keys);
        (keys.len() == 5).then_some(Self(keys))
    }
    pub fn contains(&self, key: &KeeperKey) -> bool {
        self.0.contains(key)
    }
    pub fn digest(&self) -> [u8; 32] {
        let mut data = b"iams five keepers v1\0".to_vec();
        for key in &self.0 {
            data.extend_from_slice(&key.0)
        }
        sha256(data)
    }
    /// Bound both signature work and bundle size. An invalid entry cannot
    /// suppress a later valid vote from the same identity within this bound.
    pub fn approves(&self, ballot: Ballot, votes: &[Vote], now: u64) -> bool {
        if ballot.epoch == 0 || now >= ballot.expires || votes.len() > 5 {
            return false;
        }
        self.0
            .iter()
            .filter(|key| {
                votes
                    .iter()
                    .any(|v| v.yes && v.ballot == ballot && v.authentic(key))
            })
            .take(3)
            .count()
            == 3
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    #[test]
    fn all_subsets_and_domain_separation() {
        let keys: [_; 5] = std::array::from_fn(|_| KeeperSecret::generate());
        let public = keys.each_ref().map(KeeperSecret::public);
        let roster = Roster::new(public.clone()).unwrap();
        let mut reversed = public.clone();
        reversed.reverse();
        assert_eq!(roster.digest(), Roster::new(reversed).unwrap().digest());
        let mut repeated = public.clone();
        repeated[1] = public[0].clone();
        assert!(Roster::new(repeated).is_none());
        let ballot = Ballot {
            digest: [1; 32],
            epoch: 9,
            expires: 20,
        };
        let yes = keys.each_ref().map(|key| ballot.sign(key, true));
        let no = keys.each_ref().map(|key| ballot.sign(key, false));
        for mask in 0..32_u32 {
            let present = |i: usize| mask & (1_u32 << i) != 0;
            let responses: Vec<_> = (0..5)
                .filter(|&i| present(i))
                .map(|i| yes[i].clone())
                .collect();
            let all: Vec<_> = (0..5)
                .map(|i| {
                    if present(i) {
                        yes[i].clone()
                    } else {
                        no[i].clone()
                    }
                })
                .collect();
            for votes in [responses, all] {
                assert_eq!(roster.approves(ballot, &votes, 19), mask.count_ones() >= 3)
            }
        }
        let check = |v: Vote| roster.approves(ballot, &[yes[0].clone(), yes[1].clone(), v], 19);
        assert!(!check(yes[0].clone()));
        assert!(!check(ballot.sign(&KeeperSecret::generate(), true)));
        let mut forged = no[2].clone();
        forged.yes = true;
        assert!(!check(forged));
        let message = ballot.message(&public[2], true);
        assert!(!public[2].has_signed(&message, &yes[2].signature));
        let mut wrong = yes[2].clone();
        wrong.signature = keys[2].sign(&message);
        assert!(!check(wrong));
        assert!(!roster.approves(ballot, &yes, 20));
        for changed in [
            Ballot {
                digest: [2; 32],
                ..ballot
            },
            Ballot {
                epoch: 10,
                ..ballot
            },
            Ballot {
                expires: 21,
                ..ballot
            },
        ] {
            assert!(!roster.approves(changed, &yes, 19))
        }
    }
}
