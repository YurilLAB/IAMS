//! Verification only. A certificate cannot by itself advance the trusted
//! database fence or replace local operator admission.
pub mod lease;
use super::{Domain, Operators, TTL, approved};
use iams_crypto::{
    hash::sha256,
    keeper::vote::{Ballot, Roster, Vote},
};
use serde::{Deserialize, Serialize};

pub(super) fn roster(ops: &Operators) -> Option<Roster> {
    Roster::new(
        ops.keepers()
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .try_into()
            .ok()?,
    )
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transition {
    pub from: Option<Domain>,
    pub to: Domain,
    pub id: [u8; 16],
    pub issued: u64,
    pub expires: u64,
}
impl Transition {
    pub fn bytes(&self) -> Vec<u8> {
        let mut bytes = b"iams keeper transition v1\0".to_vec();
        bytes.extend(self.id);
        bytes.extend(self.issued.to_be_bytes());
        bytes.extend(self.expires.to_be_bytes());
        bytes.push(u8::from(self.from.is_some()));
        for d in self.from.iter().chain([&self.to]) {
            bytes.extend(d.cluster);
            bytes.extend(d.epoch.to_be_bytes());
            bytes.extend(d.roster);
            bytes.extend(d.policy);
            bytes.extend(d.executor);
            bytes.extend(d.ordering);
        }
        bytes
    }
    pub fn ballot(&self) -> Ballot {
        Ballot {
            digest: sha256(self.bytes()),
            epoch: self.to.epoch,
            expires: self.expires,
        }
    }
}

/// The old set and the proposed set sign identical bytes, including both
/// digests. An overlapping member can appear once on each side.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Certificate {
    pub transition: Transition,
    pub operators: Vec<Vec<u8>>,
    pub old: Vec<Vote>,
    pub new: Vec<Vote>,
}
impl Certificate {
    /// All parameters except the certificate are local trusted inputs.
    /// An empty current epoch is only permissible during offline bootstrap.
    pub fn verifies(
        &self,
        current: Option<&Domain>,
        recorded: &Operators,
        candidate: &Operators,
        now: u64,
    ) -> bool {
        let t = &self.transition;
        if t.from.as_ref() != current
            || t.id == [0; 16]
            || t.issued > now
            || now >= t.expires
            || t.expires - t.issued > TTL
            || recorded.keys != candidate.keys
            || recorded.needed != candidate.needed
            || recorded.recovery != candidate.recovery
            || !approved(recorded, &t.bytes(), &self.operators)
        {
            return false;
        }
        let Some(next) = roster(candidate) else {
            return false;
        };
        if t.to.roster != next.digest() {
            return false;
        }
        let ballot = t.ballot();
        match current {
            None => {
                t.to.epoch == 1
                    && self.old.is_empty()
                    && self.new.len() == 5
                    && candidate.keepers().iter().all(|k| {
                        self.new
                            .iter()
                            .any(|v| v.yes && v.ballot == ballot && v.authentic(k))
                    })
            }
            Some(old) => {
                old.epoch != 0
                    && old.epoch.checked_add(1) == Some(t.to.epoch)
                    && old.cluster == t.to.cluster
                    && old.policy == t.to.policy
                    && old.executor == t.to.executor
                    && old.ordering == t.to.ordering
                    && old.roster != t.to.roster
                    && roster(recorded).is_some_and(|before| {
                        before.digest() == old.roster && before.approves(ballot, &self.old, now)
                    })
                    && next.approves(ballot, &self.new, now)
            }
        }
    }
}

/// Terminal retirement is a separate, explicitly named operation. The
/// tombstone remains authoritative. It never means "use the legacy writer".
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Retirement {
    pub current: Domain,
    pub id: [u8; 16],
    pub issued: u64,
    pub expires: u64,
    pub operators: Vec<Vec<u8>>,
    pub votes: Vec<Vote>,
}

impl Retirement {
    pub fn bytes(&self) -> Vec<u8> {
        let mut bytes = b"iams retire quorum deployment v1\0".to_vec();
        bytes.extend(self.id);
        bytes.extend(self.issued.to_be_bytes());
        bytes.extend(self.expires.to_be_bytes());
        let d = &self.current;
        bytes.extend(d.cluster);
        bytes.extend(d.epoch.to_be_bytes());
        bytes.extend(d.roster);
        bytes.extend(d.policy);
        bytes.extend(d.executor);
        bytes.extend(d.ordering);
        bytes
    }
    pub fn ballot(&self) -> Ballot {
        Ballot {
            digest: sha256(self.bytes()),
            epoch: self.current.epoch,
            expires: self.expires,
        }
    }
    pub fn verifies(&self, current: &Domain, recorded: &Operators, now: u64) -> bool {
        self.id != [0; 16]
            && self.current == *current
            && (self.issued..self.expires).contains(&now)
            && self.expires - self.issued <= TTL
            && approved(recorded, &self.bytes(), &self.operators)
            && roster(recorded).is_some_and(|r| {
                r.digest() == current.roster && r.approves(self.ballot(), &self.votes, now)
            })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use iams_crypto::{keeper::KeeperSecret, operator::OperatorSecret};
    #[test]
    fn bootstrap_and_joint_replacement() {
        let people = [OperatorSecret::generate(), OperatorSecret::generate()];
        let ops = Operators::new(people.iter().map(OperatorSecret::public).collect(), 2).unwrap();
        let make = || {
            let keys: [_; 5] = std::array::from_fn(|_| KeeperSecret::generate());
            let mut all = ops.clone();
            all.keepers = keys.iter().map(KeeperSecret::public).collect();
            (keys, all)
        };
        let (a, old) = make();
        let (b, new) = make();
        let one = Domain {
            cluster: [1; 16],
            epoch: 1,
            roster: roster(&old).unwrap().digest(),
            policy: [2; 32],
            executor: [3; 32],
            ordering: [4; 32],
        };
        let two = Domain {
            epoch: 2,
            roster: roster(&new).unwrap().digest(),
            ..one.clone()
        };
        let cert = |from, to, before: &[KeeperSecret], after: &[KeeperSecret]| {
            let transition = Transition {
                from,
                to,
                id: [4; 16],
                issued: 10,
                expires: 30,
            };
            let sign = |key: &KeeperSecret| transition.ballot().sign(key, true);
            Certificate {
                operators: people.iter().map(|p| p.sign(&transition.bytes())).collect(),
                old: before.iter().map(sign).collect(),
                new: after.iter().map(sign).collect(),
                transition,
            }
        };
        let mut initial = cert(None, one.clone(), &[], &a);
        assert!(initial.verifies(None, &ops, &old, 10));
        initial.new[4] = initial.new[3].clone();
        assert!(!initial.verifies(None, &ops, &old, 10));
        let mut retirement = Retirement {
            current: one.clone(),
            id: [5; 16],
            issued: 10,
            expires: 20,
            operators: Vec::new(),
            votes: Vec::new(),
        };
        retirement.operators = people.iter().map(|p| p.sign(&retirement.bytes())).collect();
        retirement.votes = a[2..]
            .iter()
            .map(|k| retirement.ballot().sign(k, true))
            .collect();
        assert!(retirement.verifies(&one, &old, 12));
        assert!(!retirement.verifies(&two, &new, 12));
        assert!(!retirement.verifies(&one, &old, 20));
        retirement.operators.pop();
        assert!(!retirement.verifies(&one, &old, 12));
        let check = |c: &Certificate| c.verifies(Some(&one), &old, &new, 12);
        let mut change = cert(Some(one.clone()), two.clone(), &a[2..], &b[2..]);
        assert!(check(&change));
        assert!(!change.verifies(Some(&two), &old, &new, 12));
        assert!(!change.verifies(Some(&one), &old, &new, 30));
        change.operators[1] = change.operators[0].clone();
        assert!(!check(&change));
        assert!(!check(&cert(Some(one.clone()), two.clone(), &a[..2], &b)));
        assert!(!check(&cert(Some(one.clone()), two.clone(), &a, &b[..2])));
        assert!(!check(&cert(
            Some(one.clone()),
            Domain { epoch: 3, ..two },
            &a,
            &b
        )));
    }
}
