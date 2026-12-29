//! A short-lived, challenged observation of the grant orderer and signer.
//! It grants no rights. The two signatures use different purposes from
//! each other, from approvals, and from records and reservation receipts.

use super::{Digest, Domain, Request, fingerprint, membership::lease::Lease};
use iams_crypto::{Algorithm, SigningKey, VerifyingKey, hash::sha256};
use serde::{Deserialize, Serialize};

const LIFE: u64 = 5;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Observation {
    pub(crate) challenge: Digest,
    root: Digest,
    domain: Domain,
    pub(crate) action: Digest,
    checked: u64,
    until: u64,
}

impl Observation {
    pub(crate) fn new(
        request: &Request,
        root: Digest,
        challenge: Digest,
        now: u64,
        until: u64,
    ) -> Option<Self> {
        let p = &request.proposal;
        let observation = Self {
            challenge,
            root,
            domain: p.domain.clone(),
            action: p.ballot().digest,
            checked: now,
            until: until.min(p.expires).min(now.checked_add(LIFE)?),
        };
        observation.fresh(now).then_some(observation)
    }

    fn fresh(&self, now: u64) -> bool {
        self.challenge != [0; 32]
            && self.root != [0; 32]
            && self.domain.epoch != 0
            && (self.checked..self.until).contains(&now)
            && self.until - self.checked <= LIFE
    }
    fn signer_message(&self) -> Option<Vec<u8>> {
        Some(
            [
                b"iams record signer health v1\0".as_slice(),
                &fingerprint(self)?,
            ]
            .concat(),
        )
    }

    pub(crate) fn sign(
        &self,
        key: &SigningKey,
        request: &Request,
        root: Digest,
        window: &std::ops::Range<u64>,
        now: u64,
    ) -> Option<Vec<u8>> {
        if self.root != root
            || !self.fresh(now)
            || self.domain != request.proposal.domain
            || self.action != request.proposal.ballot().digest
            || self.until > request.proposal.expires
            || !window.contains(&now)
            || self.until > window.end
            || sha256(key.verifying_key().to_bytes()) != self.domain.executor
        {
            return None;
        }
        key.try_sign(&self.signer_message()?).ok()
    }
}

/// Retain only on the trusted management channel. The status CLI never
/// displays public keys, challenge values, or the stable action digest.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    observation: Observation,
    startup: Digest,
    executor: Vec<u8>,
    signer_signature: Vec<u8>,
    order_signature: Vec<u8>,
}
impl std::fmt::Debug for Proof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Proof").finish_non_exhaustive()
    }
}

impl Proof {
    fn order_message(&self) -> Option<Vec<u8>> {
        Some(
            [
                b"iams grant orderer health v1\0".as_slice(),
                &fingerprint(&(
                    &self.observation,
                    self.startup,
                    &self.executor,
                    &self.signer_signature,
                ))?,
            ]
            .concat(),
        )
    }
    fn signed_by_executor(&self) -> bool {
        let Some(message) = self.observation.signer_message() else {
            return false;
        };
        self.signer_signature.len() == 64
            && sha256(&self.executor) == self.observation.domain.executor
            && VerifyingKey::from_bytes(Algorithm::EdDSA, &self.executor)
                .is_ok_and(|key| key.verify(&message, &self.signer_signature))
    }
    pub(crate) fn complete(
        observation: Observation,
        startup: Digest,
        executor: Vec<u8>,
        signer_signature: Vec<u8>,
        key: &SigningKey,
        now: u64,
    ) -> Option<Self> {
        let mut proof = Self {
            observation,
            startup,
            executor,
            signer_signature,
            order_signature: Vec::new(),
        };
        if !proof.observation.fresh(now)
            || proof.observation.domain.ordering.as_slice() != key.verifying_key().to_bytes()
            || startup == [0; 32]
            || !proof.signed_by_executor()
        {
            return None;
        }
        proof.order_signature = key.try_sign(&proof.order_message()?).ok()?;
        Some(proof)
    }

    pub fn verify(
        &self,
        root: Digest,
        domain: Digest,
        startup: Digest,
        challenge: Digest,
        now: u64,
    ) -> Option<(u64, u64)> {
        let a = &self.observation;
        if a.root != root
            || self.startup != startup
            || startup == [0; 32]
            || Lease::domain_pin(&a.domain)? != domain
            || a.challenge != challenge
            || !a.fresh(now)
            || !self.signed_by_executor()
            || self.order_signature.len() != 64
        {
            return None;
        }
        VerifyingKey::from_bytes(Algorithm::EdDSA, &a.domain.ordering)
            .ok()?
            .verify(&self.order_message()?, &self.order_signature)
            .then_some((a.domain.epoch, a.until))
    }
    pub(crate) fn covers(&self, request: &Request) -> bool {
        self.observation.domain == request.proposal.domain
            && self.observation.action == request.proposal.ballot().digest
            && self.observation.until <= request.proposal.expires
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn health_requires_both_keys_a_fresh_nonce_and_independent_checkpoints() {
        let key = SigningKey::generate(Algorithm::EdDSA);
        let order = SigningKey::generate(Algorithm::EdDSA);
        let executor = key.verifying_key().to_bytes();
        let domain = Domain {
            cluster: [3; 16],
            epoch: 7,
            policy: [4; 32],
            roster: [5; 32],
            ordering: order.verifying_key().to_bytes().try_into().unwrap(),
            executor: sha256(&executor),
        };
        let pin = Lease::domain_pin(&domain).unwrap();
        let obs = Observation {
            domain,
            checked: 100,
            until: 105,
            root: [6; 32],
            challenge: [7; 32],
            action: [8; 32],
        };
        let signature = key.try_sign(&obs.signer_message().unwrap()).unwrap();
        assert!(
            Proof::complete(
                obs.clone(),
                [9; 32],
                executor.clone(),
                signature.clone(),
                &key,
                100
            )
            .is_none()
        );
        let proof = Proof::complete(obs, [9; 32], executor, signature, &order, 100).unwrap();
        let check = |value: &Proof, now| value.verify([6; 32], pin, [9; 32], [7; 32], now);
        assert_eq!(check(&proof, 100), Some((7, 105)));
        assert_eq!(check(&proof, 104), Some((7, 105)));
        assert!(check(&proof, 99).is_none() && check(&proof, 105).is_none());
        assert!(proof.verify([0; 32], pin, [9; 32], [7; 32], 100).is_none());
        assert!(
            proof
                .verify([6; 32], [0; 32], [9; 32], [7; 32], 100)
                .is_none()
        );
        assert!(proof.verify([6; 32], pin, [0; 32], [7; 32], 100).is_none());
        assert!(proof.verify([6; 32], pin, [9; 32], [1; 32], 100).is_none());
        for change in 0..7 {
            let mut altered = proof.clone();
            match change {
                0 => altered.signer_signature[0] ^= 1,
                1 => altered.order_signature[0] ^= 1,
                2 => altered.observation.action[0] ^= 1,
                3 => altered.observation.until += 1,
                4 => altered.executor[0] ^= 1,
                5 => altered.observation.domain.epoch += 1,
                _ => std::mem::swap(&mut altered.signer_signature, &mut altered.order_signature),
            }
            assert!(check(&altered, 100).is_none());
        }
    }
}
