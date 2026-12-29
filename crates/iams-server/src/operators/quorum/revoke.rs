//! End one administrative session in the trusted authorization projection.
//! Local refusal is immediate and independent. Only the replicated change
//! requires authorized operators, keeper votes and a conditional commit.
use super::{
    Ballot, Digest, Domain, TTL, TenantId, UserId, View, Vote, approved, holds::Session, sha256,
};
use iams_crypto::{Algorithm, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revocation {
    pub domain: Domain,
    pub id: [u8; 16],
    pub tenant: TenantId,
    pub actor: UserId,
    pub revision: u64,
    pub session: Session,
    pub issued: u64,
    pub expires: u64,
}
impl Revocation {
    pub fn new(view: &View, id: [u8; 16], issued: u64) -> Option<Self> {
        let r = Self {
            domain: view.domain.clone(),
            id,
            tenant: view.access.tenant,
            actor: view.access.actor,
            revision: view.access.actor_revision,
            session: Session::of(view),
            issued,
            expires: issued.checked_add(TTL)?.min(view.until),
        };
        r.matches(view, issued).then_some(r)
    }
    pub fn bytes(&self) -> Vec<u8> {
        let d = &self.domain;
        [
            b"iams revoke admin session v1\0".as_slice(),
            &d.cluster,
            &d.epoch.to_be_bytes(),
            &d.roster,
            &d.policy,
            &d.executor,
            &d.ordering,
            &self.id,
            self.tenant.as_bytes(),
            self.actor.as_bytes(),
            &self.revision.to_be_bytes(),
            &self.session.0,
            &self.issued.to_be_bytes(),
            &self.expires.to_be_bytes(),
        ]
        .concat()
    }
    pub fn ballot(&self) -> Ballot {
        Ballot {
            digest: sha256(self.bytes()),
            epoch: self.domain.epoch,
            expires: self.expires,
        }
    }
    fn matches(&self, view: &View, now: u64) -> bool {
        self.domain == view.domain
            && self.id != [0; 16]
            && self.tenant == view.access.tenant
            && self.actor == view.access.actor
            && self.revision == view.access.actor_revision
            && self.session == Session::of(view)
            && view.since <= self.issued
            && (self.issued..self.expires).contains(&now)
            && self.expires - self.issued <= TTL
            && self.expires <= view.until
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndSession {
    pub change: Revocation,
    pub approvals: Vec<Vec<u8>>,
}
impl EndSession {
    pub(super) fn accepts(&self, view: &View, now: u64) -> bool {
        self.change.matches(view, now)
            && approved(&view.operators, &self.change.bytes(), &self.approvals)
    }
    pub fn permits(&self, view: &View, votes: &[Vote], now: u64) -> bool {
        self.accepts(view, now) && view.roster.approves(self.change.ballot(), votes, now)
    }
}

/// Evidence of a committed refusal. Not usable to sign or to reopen a session.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revoked {
    pub digest: Digest,
    pub at: u64,
    pub signature: Vec<u8>,
}
impl Revoked {
    fn bytes(&self) -> Vec<u8> {
        [
            b"iams admin session revoked v1\0".as_slice(),
            &self.digest,
            &self.at.to_be_bytes(),
        ]
        .concat()
    }
    pub(super) fn complete(key: &SigningKey, change: &Revocation, at: u64) -> Option<Self> {
        if key.verifying_key().to_bytes() != change.domain.ordering
            || !(change.issued..change.expires).contains(&at)
        {
            return None;
        }
        let mut result = Self {
            digest: change.ballot().digest,
            at,
            signature: Vec::new(),
        };
        result.signature = key.try_sign(&result.bytes()).ok()?;
        Some(result)
    }
    pub fn authentic(&self, view: &View, r: &EndSession, votes: &[Vote]) -> bool {
        self.digest == r.change.ballot().digest
            && r.permits(view, votes, self.at)
            && VerifyingKey::from_bytes(Algorithm::EdDSA, &view.domain.ordering)
                .is_ok_and(|k| k.verify(&self.bytes(), &self.signature))
    }
}
