//! The supervisor independently retains the bootstrap fingerprint and
//! latest domain, and supplies an unpredictable challenge on each renewal.
//! Only the trusted decision register can attest that an installation is
//! still current. A historical certificate alone cannot restart a voter.
use super::{Certificate, Domain, Operators};
use crate::operators::quorum::{Digest, fingerprint};
use iams_crypto::{Algorithm, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// The launch channel has a 16-bit length. Check both this structural
/// limit and the actual encoded length. No truncation or history reset.
pub(crate) const MAX_STEPS: usize = 8;
const MAX_SECONDS: u64 = 60;
/// Maximum relative error between the trusted clock and a voter. The
/// orderer cannot switch the fence until this margin has elapsed.
pub const CLOCK_MARGIN: u64 = 2;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Installed {
    pub recorded: Operators,
    pub certificate: Certificate,
    pub at: u64,
}
impl Installed {
    /// Independently verify and retain at bootstrap. The pin excludes the
    /// database timestamp, so it can be prepared before publication.
    pub fn pin(&self) -> Option<Digest> {
        fingerprint(&(
            "iams initial membership v1",
            &self.recorded,
            &self.certificate,
        ))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lease {
    pub history: Vec<Installed>,
    pub challenge: Digest,
    pub issued: u64,
    pub until: u64,
    pub signature: Vec<u8>,
}
impl Lease {
    fn message(&self) -> Option<Vec<u8>> {
        Some(
            [
                b"iams current enrollment v1\0".as_slice(),
                &fingerprint(&self.history)?,
                &self.challenge,
                &self.issued.to_be_bytes(),
                &self.until.to_be_bytes(),
            ]
            .concat(),
        )
    }
    fn chain(&self, root: Digest, expected: &Domain, ops: &Operators) -> bool {
        if self.history.is_empty()
            || self.history.len() > MAX_STEPS
            || self.history[0].pin() != Some(root)
            || expected.cluster == [0; 16]
            || expected.executor == [0; 32]
            || expected.policy == [0; 32]
            || self.challenge == [0; 32]
            || self.issued >= self.until
            || self.until - self.issued > MAX_SECONDS
        {
            return false;
        }
        let mut ids = BTreeSet::new();
        let mut prior = None;
        let mut previous = &self.history[0].recorded;
        let mut last = 0;
        for row in &self.history {
            let c = &row.certificate;
            if row.at < last
                || row.at > self.issued
                || !ids.insert(c.transition.id)
                || !c.verifies(prior, previous, &row.recorded, row.at)
            {
                return false;
            }
            last = row.at;
            prior = Some(&c.transition.to);
            previous = &row.recorded;
        }
        prior == Some(expected) && previous == ops
    }
    /// Only for a trusted initial installation. Store the end of the lease
    /// (including the clock margin) at the fence before publishing it.
    pub fn bootstrap(
        initial: Installed,
        key: &SigningKey,
        challenge: Digest,
        until: u64,
    ) -> Option<Self> {
        let domain = initial.certificate.transition.to.clone();
        let ops = initial.recorded.clone();
        let root = initial.pin()?;
        let issued = initial.at;
        Self::sign(
            vec![initial],
            key,
            challenge,
            issued,
            until,
            (root, &domain, &ops),
        )
    }
    pub(crate) fn sign(
        history: Vec<Installed>,
        key: &SigningKey,
        challenge: Digest,
        issued: u64,
        until: u64,
        trust: (Digest, &Domain, &Operators),
    ) -> Option<Self> {
        let (root, domain, ops) = trust;
        let mut proof = Self {
            history,
            challenge,
            issued,
            until,
            signature: Vec::new(),
        };
        if key.alg() != Algorithm::EdDSA
            || key.verifying_key().to_bytes() != domain.ordering
            || !proof.chain(root, domain, ops)
        {
            return None;
        }
        proof.signature = key.try_sign(&proof.message()?).ok()?;
        Some(proof)
    }
    pub fn active(
        &self,
        root: Digest,
        expected: &Domain,
        ops: &Operators,
        challenge: Digest,
        now: u64,
    ) -> bool {
        if self.challenge != challenge
            || !(self.issued..self.until).contains(&now)
            || self.signature.len() != 64
            || !self.chain(root, expected, ops)
        {
            return false;
        }
        let Some(message) = self.message() else {
            return false;
        };
        VerifyingKey::from_bytes(Algorithm::EdDSA, &expected.ordering)
            .is_ok_and(|key| key.verify(&message, &self.signature))
    }
    /// A supervisor must keep this authenticated pin independently of
    /// the returned lease. It binds the epoch as well as the roster.
    pub fn domain_pin(domain: &Domain) -> Option<Digest> {
        fingerprint(&("iams domain pin v1", domain))
    }

    /// Verify bounded canonical public input offline. This confirms the
    /// register's attestation only. A valid enrollment does not prove
    /// voter liveness, journal custody or enforcement at any service.
    pub fn inspect(
        input: impl std::io::Read,
        root: Digest,
        domain_pin: Digest,
        challenge: Digest,
        clock: &impl iams_core::Clock,
    ) -> Option<(u64, u64)> {
        use std::io::Read;
        let mut bytes = Vec::new();
        input
            .take(u64::from(u16::MAX) + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() > usize::from(u16::MAX) {
            return None;
        }
        let bytes = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
        let proof: Self = serde_json::from_slice(bytes).ok()?;
        let current = proof.history.last()?;
        let domain = &current.certificate.transition.to;
        if serde_json::to_vec(&proof).ok()? != bytes
            || Self::domain_pin(domain)? != domain_pin
            || !proof.active(root, domain, &current.recorded, challenge, clock.now())
            || !(proof.issued..proof.until).contains(&clock.now())
        {
            return None;
        }
        Some((domain.epoch, proof.until))
    }

    pub fn fence_until(&self) -> Option<u64> {
        self.until.checked_add(CLOCK_MARGIN)
    }
}
