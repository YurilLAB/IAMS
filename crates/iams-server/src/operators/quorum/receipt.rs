//! A reservation is signed by the trusted orderer only after its transaction
//! has committed. A signer independently checks this, the complete request,
//! the vote bundle and its own current state. A completion receipt is evidence
//! of persistence and can never be used as a reservation.
use super::{Digest, Domain, Proposal, fingerprint};
use iams_core::model::{Card, User};
use iams_crypto::{Algorithm, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub digest: Digest,
    pub at: u64,
    pub challenge: Digest,
    pub card: Option<Digest>,
    pub outcome: Option<Digest>,
    pub signature: Vec<u8>,
}

impl Receipt {
    fn bytes(&self) -> Vec<u8> {
        let mut b = b"iams ordered role grant v2\0".to_vec();
        b.extend(self.digest);
        b.extend(self.at.to_be_bytes());
        b.extend(self.challenge);
        b.push(u8::from(self.card.is_some()));
        if let Some(card) = self.card {
            b.extend(card);
        }
        b.push(u8::from(self.outcome.is_some()));
        if let Some(outcome) = self.outcome {
            b.extend(outcome);
        }
        b
    }

    /// For a separately controlled orderer. A completion must be stored
    /// atomically with the mutation and only exposed after commit.
    pub fn reserve(key: &SigningKey, p: &Proposal, at: u64, challenge: Digest) -> Option<Self> {
        if challenge == [0; 32] {
            return None;
        }
        Self::attest(key, p, at, challenge, None)
    }

    pub fn complete(key: &SigningKey, p: &Proposal, at: u64, user: &User) -> Option<Self> {
        Self::attest(key, p, at, [0; 32], Some(user))
    }

    fn attest(
        key: &SigningKey,
        p: &Proposal,
        at: u64,
        challenge: Digest,
        result: Option<&User>,
    ) -> Option<Self> {
        if key.verifying_key().to_bytes() != p.domain.ordering
            || !(p.issued..p.expires).contains(&at)
        {
            return None;
        }
        let mut receipt = Self {
            digest: p.ballot().digest,
            at,
            challenge,
            card: match result {
                Some(user) => Some(fingerprint(&user.card)?),
                None => None,
            },
            outcome: match result {
                Some(user) => Some(fingerprint(user)?),
                None => None,
            },
            signature: Vec::new(),
        };
        receipt.signature = key.try_sign(&receipt.bytes()).ok()?;
        Some(receipt)
    }

    /// Signature verification for the audit history. This does not, by
    /// itself, attest that an action may still be released.
    pub fn authentic(&self, trusted: &Domain, p: &Proposal) -> bool {
        &p.domain == trusted
            && self.card.is_some() == self.outcome.is_some()
            && self.outcome.is_some() == (self.challenge == [0; 32])
            && (p.issued..p.expires).contains(&self.at)
            && self.digest == p.ballot().digest
            && VerifyingKey::from_bytes(Algorithm::EdDSA, &trusted.ordering)
                .is_ok_and(|key| key.verify(&self.bytes(), &self.signature))
    }

    pub fn reserved(&self, trusted: &Domain, p: &Proposal, now: u64, challenge: &Digest) -> bool {
        self.challenge == *challenge
            && self.challenge != [0; 32]
            && self.at <= now
            && now < p.expires
            && self.card.is_none()
            && self.authentic(trusted, p)
    }

    /// A completion cannot be returned as a current success for a
    /// replaced account, even when the visible grant happens to match.
    pub fn matches_record(&self, trusted: &Domain, p: &Proposal, user: &User) -> bool {
        self.completed(trusted, p, &user.card)
            && user.id == p.grant.target
            && user.tenant_id == p.grant.tenant
            && p.grant.revision.checked_add(1) == Some(user.version)
            && self.outcome == fingerprint(user)
    }
    pub fn completed(&self, trusted: &Domain, p: &Proposal, card: &Card) -> bool {
        self.challenge == [0; 32]
            && self.card.is_some()
            && self.card == fingerprint(card)
            && self.authentic(trusted, p)
    }
}
