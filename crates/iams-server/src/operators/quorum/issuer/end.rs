//! Operator-directed end of one credential family. The old decision proves
//! which login created the family. It never counts towards ending it.
use super::{Digest, Domain, Issuance, SigningKey, Vote, sha256};
use crate::operators::quorum::{
    Ballot, TTL, TenantId, UserId, approved, fingerprint, order::tokens::Proof,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum CodeState {
    Prepared,
    Inserted,
    Used,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Generation {
    pub series: Digest,
    pub number: u64,
    pub last: Digest,
    pub consumed: bool,
    pub valid_until: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Before {
    pub code: CodeState,
    pub refresh: Option<Generation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub domain: Domain,
    pub id: [u8; 16],
    pub tenant: TenantId,
    pub subject: UserId,
    pub client: Digest,
    pub family: Digest,
    pub login: Digest,
    pub before: Before,
    pub issued: u64,
    pub expires: u64,
}

impl Change {
    /// One operation. Block the code, close this series and invalidate
    /// its existing refresh credentials. No account change or key use.
    pub fn bytes(&self) -> Vec<u8> {
        let mut bytes = b"iams end oidc family v1\0".to_vec();
        bytes.extend(serde_json::to_vec(self).expect("bounded fields"));
        bytes
    }
    pub fn ballot(&self) -> Ballot {
        Ballot {
            digest: sha256(self.bytes()),
            epoch: self.domain.epoch,
            expires: self.expires,
        }
    }
    fn attestation(&self) -> Vec<u8> {
        [
            b"iams live oidc family v1\0".as_slice(),
            &self.ballot().digest,
        ]
        .concat()
    }
    fn matches(&self, view: &Issuance, login: &Proof, now: u64) -> bool {
        let p = login.statement();
        self.domain == view.domain
            && self.id != [0; 16]
            && self.id != p.id
            && (self.issued..self.expires).contains(&now)
            && self.expires - self.issued <= TTL
            && self.tenant == p.tenant
            && self.subject == p.subject
            && self.client == p.client
            && self.family == p.output
            && fingerprint(login) == Some(self.login)
            && login.authenticated_login(view, self.issued)
            && self.before.refresh.as_ref().is_none_or(|g| {
                self.before.code == CodeState::Used
                    && g.series != [0; 32]
                    && g.number > 0
                    && g.last != [0; 32]
                    && g.valid_until >= p.authenticated
            })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Draft {
    pub change: Change,
    pub login: Proof,
    pub state: Vec<u8>,
}

impl Draft {
    pub(in crate::operators::quorum) fn issue(
        view: &Issuance,
        key: &SigningKey,
        login: Proof,
        before: Before,
        id: [u8; 16],
        now: u64,
        deadline: u64,
    ) -> Option<Self> {
        let p = login.statement();
        let change = Change {
            domain: view.domain.clone(),
            id,
            tenant: p.tenant,
            subject: p.subject,
            client: p.client,
            family: p.output,
            login: fingerprint(&login)?,
            before,
            issued: now,
            expires: now.checked_add(TTL)?.min(deadline),
        };
        if !change.matches(view, &login, now)
            || key.verifying_key().to_bytes() != view.domain.ordering
        {
            return None;
        }
        let state = key.try_sign(&change.attestation()).ok()?;
        Some(Self {
            change,
            login,
            state,
        })
    }
    pub fn verified(&self, view: &Issuance, now: u64) -> bool {
        self.change.matches(view, &self.login, now)
            && view
                .ordering
                .verify(&self.change.attestation(), &self.state)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub draft: Draft,
    pub approvals: Vec<Vec<u8>>,
}
impl Request {
    pub fn accepts(&self, view: &Issuance, now: u64) -> bool {
        self.draft.verified(view, now)
            && approved(&view.operators, &self.draft.change.bytes(), &self.approvals)
    }
    pub fn permits(&self, view: &Issuance, votes: &[Vote], now: u64) -> bool {
        self.accepts(view, now) && view.roster.approves(self.draft.change.ballot(), votes, now)
    }
}

/// Persist this complete proof in the same transaction as the change.
/// A receiver checks the evidence and votes at the signed commit time.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub request: Request,
    pub votes: Vec<Vote>,
    pub at: u64,
    pub signature: Vec<u8>,
}

impl Receipt {
    fn bytes(&self) -> Option<Vec<u8>> {
        Some(
            [
                b"iams ended oidc family v1\0".as_slice(),
                &fingerprint(&(&self.request, &self.votes))?,
                &self.at.to_be_bytes(),
            ]
            .concat(),
        )
    }
    pub(in crate::operators::quorum) fn complete(
        key: &SigningKey,
        view: &Issuance,
        request: &Request,
        votes: &[Vote],
        at: u64,
    ) -> Option<Self> {
        if key.verifying_key().to_bytes() != view.domain.ordering
            || !request.permits(view, votes, at)
        {
            return None;
        }
        let mut r = Self {
            request: request.clone(),
            votes: votes.to_vec(),
            at,
            signature: Vec::new(),
        };
        r.signature = key.try_sign(&r.bytes()?).ok()?;
        Some(r)
    }

    pub fn authentic(&self, view: &Issuance, now: u64) -> bool {
        self.at <= now
            && self.request.permits(view, &self.votes, self.at)
            && self
                .bytes()
                .is_some_and(|m| view.ordering.verify(&m, &self.signature))
    }
}
