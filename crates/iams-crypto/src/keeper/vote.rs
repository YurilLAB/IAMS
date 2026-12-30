//! Domain-separated, individually verifiable keeper decisions.
//! This is an endorsement primitive. Ordering and current-state checks are
//! responsibilities of the consumer.
mod presence;
pub use presence::Presence;

use super::{KeeperKey, KeeperSecret, Signature, VerifyingKey};
use crate::hash::sha256;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// The deployment context pinned separately by every voter and executor.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Domain {
    pub cluster: [u8; 16],
    pub epoch: u64,
    pub roster: [u8; 32],
    pub policy: [u8; 32],
    pub executor: [u8; 32],
    /// The independently pinned orderer’s Ed25519 verification key.
    pub ordering: [u8; 32],
}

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
            signature: key.sign_all(&self.message(&public, yes)).to_vec(),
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

/// Proof of possession after a supervisor-pinned startup. The commitment
/// covers the entire provision, including membership and journal head.
/// This cannot be counted as a vote, a lease or a decision checkpoint.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ready {
    pub at: u64,
    pub signature: Vec<u8>,
}
impl Ready {
    fn message(key: &KeeperKey, pin: [u8; 32], challenge: [u8; 32], at: u64) -> Vec<u8> {
        [
            b"iams voter readiness v1\0".as_slice(),
            &key.0,
            &pin,
            &challenge,
            &at.to_be_bytes(),
        ]
        .concat()
    }
    pub fn confirm(
        key: &KeeperSecret,
        pin: [u8; 32],
        challenge: [u8; 32],
        at: u64,
    ) -> Option<Self> {
        if challenge == [0; 32] || pin == [0; 32] {
            return None;
        }
        let signature = key
            .sign_all(&Self::message(&key.public(), pin, challenge, at))
            .to_vec();
        Some(Self { at, signature })
    }
    pub fn verifies(
        &self,
        key: &KeeperKey,
        pin: [u8; 32],
        challenge: [u8; 32],
        sent: u64,
        now: u64,
    ) -> bool {
        challenge != [0; 32]
            && pin != [0; 32]
            && (sent..=now).contains(&self.at)
            && now - sent <= 10
            && VerifyingKey::from_bytes(&key.0).is_ok_and(|pk| {
                Signature::from_slice(&self.signature).is_ok_and(|s| {
                    pk.verify_strict(&Self::message(key, pin, challenge, self.at), &s)
                        .is_ok()
                })
            })
    }
}

/// Signed, hash-linked head of one keeper's decision journal. Keep a copy
/// independently. A completely intact old prefix cannot reveal its own age.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub count: u64,
    pub at: u64,
    pub digest: [u8; 32],
    pub signature: Vec<u8>,
}

impl Checkpoint {
    fn message(&self) -> Vec<u8> {
        [
            b"iams keeper journal v1\0".as_slice(),
            &self.count.to_be_bytes(),
            &self.at.to_be_bytes(),
            &self.digest,
        ]
        .concat()
    }

    fn entry(previous: Option<&Self>, vote: &Vote, at: u64) -> Option<Self> {
        if previous.is_some_and(|p| at < p.at) || at >= vote.ballot.expires {
            return None;
        }
        let count = previous.map_or(0, |p| p.count).checked_add(1)?;
        let prior = previous.map_or([0; 32], |p| sha256(&p.signature));
        Some(Self {
            count,
            at,
            digest: sha256([prior.as_slice(), &vote.signature].concat()),
            signature: Vec::new(),
        })
    }

    pub fn next(key: &KeeperSecret, previous: Option<&Self>, vote: &Vote, at: u64) -> Option<Self> {
        let mut entry = Self::entry(previous, vote, at)?;
        if !vote.authentic(&key.public()) {
            return None;
        }
        entry.signature = key.sign_all(&entry.message()).to_vec();
        Some(entry)
    }

    /// A journal that begins anew with what is still needed of the one before it.
    fn shorter(previous: Option<&Self>, kept: &[u8; 32], at: u64) -> Option<Self> {
        if previous.is_some_and(|p| at < p.at) {
            return None;
        }
        let prior = previous.map_or([0; 32], |p| sha256(&p.signature));
        let purpose = b"iams keeper journal shortened v1\0".as_slice();
        Some(Self {
            count: previous.map_or(0, |p| p.count).checked_add(1)?,
            at,
            digest: sha256([purpose, &prior, kept].concat()),
            signature: Vec::new(),
        })
    }

    /// The first head of a shortened journal, whose content has this digest.
    pub fn shorten(
        key: &KeeperSecret,
        previous: Option<&Self>,
        kept: &[u8; 32],
        at: u64,
    ) -> Option<Self> {
        let mut head = Self::shorter(previous, kept, at)?;
        head.signature = key.sign_all(&head.message()).to_vec();
        Some(head)
    }

    pub fn shortens(&self, key: &KeeperKey, previous: Option<&Self>, kept: &[u8; 32]) -> bool {
        Self::shorter(previous, kept, self.at).is_some_and(|head| {
            head.count == self.count && head.digest == self.digest && self.authentic(key)
        }) && previous.is_none_or(|p| p.authentic(key))
    }

    pub fn authentic(&self, key: &KeeperKey) -> bool {
        VerifyingKey::from_bytes(&key.0).is_ok_and(|pk| {
            Signature::from_slice(&self.signature)
                .is_ok_and(|sig| pk.verify_strict(&self.message(), &sig).is_ok())
        })
    }

    pub fn follows(&self, key: &KeeperKey, previous: Option<&Self>, vote: &Vote) -> bool {
        Self::entry(previous, vote, self.at).is_some_and(|e| {
            e.count == self.count
                && e.digest == self.digest
                && vote.authentic(key)
                && self.authentic(key)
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
    /// Bootstrap requires a possession proof from every enrolled process.
    /// No subset, duplicate or proof from a previous launch qualifies.
    pub fn all_ready(
        &self,
        pin: [u8; 32],
        challenge: [u8; 32],
        sent: u64,
        now: u64,
        replies: &[Ready],
    ) -> bool {
        replies.len() == 5
            && self.0.iter().all(|key| {
                replies
                    .iter()
                    .any(|r| r.verifies(key, pin, challenge, sent, now))
            })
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
    fn readiness_requires_the_fresh_supervisor_challenge_and_is_never_a_vote() {
        let key = KeeperSecret::generate();
        let other = KeeperSecret::generate();
        let r = Ready::confirm(&key, [1; 32], [2; 32], 10).unwrap();
        assert!(r.verifies(&key.public(), [1; 32], [2; 32], 9, 11));
        assert!(!r.verifies(&other.public(), [1; 32], [2; 32], 9, 11));
        assert!(!r.verifies(&key.public(), [1; 32], [3; 32], 9, 11));
        assert!(!r.verifies(&key.public(), [3; 32], [2; 32], 9, 11));
        assert!(!r.verifies(&key.public(), [1; 32], [2; 32], 11, 12));
        assert!(!r.verifies(&key.public(), [1; 32], [2; 32], 10, 21));
        let mut v = Ballot {
            digest: [1; 32],
            epoch: 2,
            expires: 15,
        }
        .sign(&key, true);
        v.signature = r.signature;
        assert!(!v.authentic(&key.public()));
    }
    #[test]
    fn only_five_distinct_startups_on_the_same_provision() {
        let keys: [_; 5] = std::array::from_fn(|_| KeeperSecret::generate());
        let roster = Roster::new(keys.each_ref().map(KeeperSecret::public)).unwrap();
        let replies = keys
            .each_ref()
            .map(|k| Ready::confirm(k, [1; 32], [2; 32], 10).unwrap());
        let all = |proofs: &[Ready]| roster.all_ready([1; 32], [2; 32], 9, 11, proofs);
        for mask in 0..32 {
            let subset: Vec<_> = (0..5)
                .filter(|i| mask & (1 << i) != 0)
                .map(|i| replies[i].clone())
                .collect();
            assert_eq!(all(&subset), mask == 31);
        }
        let mut wrong = replies.clone();
        wrong[1] = wrong[2].clone();
        assert!(!all(&wrong));
        wrong[1] = Ready::confirm(&keys[1], [1; 32], [3; 32], 10).unwrap();
        assert!(!all(&wrong));
        assert!(!roster.all_ready([1; 32], [2; 32], 9, 20, &replies));
    }

    #[test]
    fn every_checkpoint_binds_one_vote_and_its_predecessor() {
        let key = KeeperSecret::generate();
        let public = key.public();
        let b = Ballot {
            digest: [1; 32],
            epoch: 1,
            expires: 30,
        };
        let yes = b.sign(&key, true);
        let no = b.sign(&key, false);
        let a = Checkpoint::next(&key, None, &yes, 10).unwrap();
        let b = Checkpoint::next(&key, Some(&a), &no, 11).unwrap();
        assert!(a.follows(&public, None, &yes));
        assert!(b.follows(&public, Some(&a), &no));
        assert!(!b.follows(&public, None, &no));
        assert!(!b.follows(&public, Some(&a), &yes));
        assert!(!a.authentic(&KeeperSecret::generate().public()));
        assert!(Checkpoint::next(&key, Some(&a), &no, 9).is_none());
        assert!(Checkpoint::next(&key, Some(&a), &no, 30).is_none());
        let mut changed = b.clone();
        changed.at += 1;
        assert!(!changed.authentic(&public));
        assert!(!public.has_signed(&b.message(), &b.signature));

        let short = Checkpoint::shorten(&key, Some(&b), &[7; 32], 11).unwrap();
        assert_eq!(short.count, 3);
        assert!(short.shortens(&public, Some(&b), &[7; 32]));
        assert!(!short.shortens(&public, Some(&a), &[7; 32]));
        assert!(!short.shortens(&public, None, &[7; 32]));
        // The same number of votes, but others.
        let other = Checkpoint::next(&key, Some(&a), &yes, 11).unwrap();
        assert_eq!((other.count, other.at), (b.count, b.at));
        assert!(!short.shortens(&public, Some(&other), &[7; 32]));
        assert!(!short.shortens(&public, Some(&b), &[8; 32]));
        assert!(!short.shortens(&KeeperSecret::generate().public(), Some(&b), &[7; 32]));
        assert!(!short.follows(&public, Some(&b), &no) && !b.shortens(&public, Some(&a), &[7; 32]));
        assert!(!short.shortens(&public, Some(&changed), &[7; 32]));
        assert!(Checkpoint::shorten(&key, Some(&b), &[7; 32], 10).is_none());
        let next = Checkpoint::next(&key, Some(&short), &yes, 12).unwrap();
        assert!(next.follows(&public, Some(&short), &yes));
    }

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
