//! Experimental external authorization of login grants and token pairs.
//! The credential verifier vouches for completed factor, PKCE, proof and
//! client checks. Only fingerprints go to voters. The external signer has
//! a separate channel for the exact JWT bodies, including the IAMS run mark.
//! No server setting activates this protocol.
use super::Refusal;
use iams_core::{TenantId, UserId};
use iams_crypto::{
    Algorithm, SigningKey, VerifyingKey,
    hash::sha256,
    jwt,
    keeper::vote::{Ballot, Domain, Roster, Vote},
};
use serde::{Deserialize, Serialize};
use std::fmt;

pub type Digest = [u8; 32];
pub const LIFETIME: u64 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Flow {
    /// Sealed login grant and one redirect. No browser session.
    Login {
        redirect: Digest,
        pkce: Digest,
        nonce: Option<Digest>,
    },
    /// Redeem a code and produce an access token, ID token and refresh token.
    Redeem(Pair),
    /// Exchange exactly one refresh token for a new set.
    Refresh(Pair),
}

/// The intended relying party, proof and exact marked and unmarked bodies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pair {
    /// Code fingerprint and independent identifier of the refresh series.
    pub family: Digest,
    pub series: Digest,
    pub nonce: Option<Digest>,
    pub device: Digest,
    pub access: Digest,
    pub identity: Digest,
    pub access_until: u64,
    pub identity_until: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Statement {
    pub domain: Domain,
    pub id: [u8; 16],
    pub tenant: TenantId,
    pub subject: UserId,
    pub revision: u64,
    pub card: Digest,
    pub issuer: Digest,
    pub client: Digest,
    pub scopes: Vec<String>,
    pub methods: Vec<String>,
    pub authenticated: u64,
    pub issued: u64,
    pub expires: u64,
    /// Consumed ticket, code or refresh token, always a fingerprint.
    pub input: Digest,
    /// Fingerprint of the next code or refresh token and its sealed grant.
    pub output: Digest,
    pub sealed: Digest,
    pub valid_until: u64,
    pub flow: Flow,
}
impl Statement {
    /// Canonical v1 JSON with an explicit schema, ordered structs, no maps or
    /// floats. Compare bytes at every IPC boundary, including nested fields.
    pub fn bytes(&self) -> Vec<u8> {
        let mut bytes = b"iams oidc release v1\0".to_vec();
        bytes.extend(serde_json::to_vec(self).expect("fixed-width integers and strings"));
        bytes
    }
    pub fn ballot(&self) -> Ballot {
        Ballot {
            digest: sha256(self.bytes()),
            epoch: self.domain.epoch,
            expires: self.expires,
        }
    }
    pub fn current(&self, now: u64) -> bool {
        self.id != [0; 16]
            && self.domain.epoch != 0
            && self.tenant.as_bytes() != &[0; 16]
            && self.subject.as_bytes() != &[0; 16]
            && self.methods == ["pwd", "otp", "mfa"]
            && (self.scopes == ["openid", "offline_access"]
                || self.scopes == ["offline_access", "openid"])
            && self.card != [0; 32]
            && self.sealed != [0; 32]
            && self.input != [0; 32]
            && self.output != [0; 32]
            && self.input != self.output
            && self.authenticated <= self.issued
            && (self.issued..self.expires).contains(&now)
            && self.expires - self.issued <= LIFETIME
            && self.expires <= self.valid_until
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attestation {
    pub statement: Statement,
    pub signature: Vec<u8>,
}
impl Attestation {
    fn message(p: &Statement) -> Vec<u8> {
        [
            b"iams credential verifier v1\0".as_slice(),
            &p.ballot().digest,
        ]
        .concat()
    }
    pub fn authentic(&self, key: &VerifyingKey) -> bool {
        key.alg() == Algorithm::EdDSA
            && key.verify(&Self::message(&self.statement), &self.signature)
    }
}

/// Only the credential verifier and the final signing service see these
/// bytes. No password, refresh token or grant is in this structure.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bodies {
    pub access: Vec<u8>,
    pub identity: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    pub access: String,
    pub identity: String,
}

macro_rules! opaque {
    ($ty:ident) => {
        impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($ty)).finish_non_exhaustive()
            }
        }
    };
}
opaque!(Bodies);
opaque!(Signed);

impl Bodies {
    /// Preserve the original IAMS mark and require canonical claims, with
    /// no additional fields that the verifier would otherwise ignore.
    pub fn read(
        &self,
        run: &VerifyingKey,
    ) -> Option<(crate::claims::AccessClaims, crate::claims::IdClaims)> {
        if self.access.len() > jwt::MAX_TOKEN_LEN || self.identity.len() > jwt::MAX_TOKEN_LEN {
            return None;
        }
        let access = serde_json::from_slice(&self.access).ok()?;
        let id = serde_json::from_slice(&self.identity).ok()?;
        let mark = super::Marked::read(&self.access)?;
        (mark.covers(run, &serde_json::to_vec(&access).ok()?)
            && serde_json::to_vec(&id).ok()? == self.identity)
            .then_some((access, id))
    }
}

impl Signed {
    pub fn matches(&self, key: &SigningKey, claims: &Bodies) -> bool {
        jwt::matches_issued(key, jwt::TYP_ACCESS_TOKEN, &claims.access, &self.access)
            && jwt::matches_issued(key, jwt::TYP_ID_TOKEN, &claims.identity, &self.identity)
    }
    fn digest(&self) -> Digest {
        sha256(
            [
                sha256(self.access.as_bytes()),
                sha256(self.identity.as_bytes()),
            ]
            .concat(),
        )
    }
}

/// Evidence of ordering, independent of the vote bundle. Before signing,
/// the signer requires a fresh answer to its own unpredictable challenge.
/// At release the credential verifier requires the committed output digest.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ordered {
    pub proposal: Digest,
    pub at: u64,
    pub challenge: Digest,
    pub result: Option<Digest>,
    pub signature: Vec<u8>,
}
impl Ordered {
    fn bytes(&self) -> Vec<u8> {
        [
            b"iams oidc order v1\0".as_slice(),
            &self.proposal,
            &self.at.to_be_bytes(),
            &self.challenge,
            &[u8::from(self.result.is_some())],
            &self.result.unwrap_or_default(),
        ]
        .concat()
    }
    fn certify(
        key: &SigningKey,
        p: &Statement,
        at: u64,
        challenge: Digest,
        result: Option<Digest>,
    ) -> Option<Self> {
        if key.verifying_key().to_bytes() != p.domain.ordering || !p.current(at) {
            return None;
        }
        let mut o = Self {
            proposal: p.ballot().digest,
            at,
            challenge,
            result,
            signature: vec![],
        };
        o.signature = key.try_sign(&o.bytes()).ok()?;
        Some(o)
    }
    pub fn reserve(key: &SigningKey, p: &Statement, at: u64, challenge: Digest) -> Option<Self> {
        if challenge == [0; 32] || matches!(p.flow, Flow::Login { .. }) {
            return None;
        }
        Self::certify(key, p, at, challenge, None)
    }
    pub fn complete(
        key: &SigningKey,
        p: &Statement,
        at: u64,
        result: Option<&Signed>,
    ) -> Option<Self> {
        if result.is_none() != matches!(p.flow, Flow::Login { .. }) {
            return None;
        }
        Self::certify(
            key,
            p,
            at,
            [0; 32],
            Some(result.map_or(p.sealed, Signed::digest)),
        )
    }
    pub fn authentic(&self, domain: &Domain, p: &Statement) -> bool {
        *domain == p.domain
            && p.current(self.at)
            && self.proposal == p.ballot().digest
            && VerifyingKey::from_bytes(Algorithm::EdDSA, &domain.ordering)
                .is_ok_and(|k| k.verify(&self.bytes(), &self.signature))
    }
    pub fn reserved(&self, domain: &Domain, p: &Statement, now: u64, challenge: Digest) -> bool {
        self.challenge == challenge
            && challenge != [0; 32]
            && self.result.is_none()
            && self.at <= now
            && p.current(now)
            && self.authentic(domain, p)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authorized {
    pub votes: Vec<Vote>,
    pub completion: Ordered,
    pub tokens: Option<Signed>,
}
impl Authorized {
    pub fn permits(&self, domain: &Domain, roster: &Roster, p: &Statement, now: u64) -> bool {
        p.current(now)
            && domain.roster == roster.digest()
            && self.completion.at <= now
            && self.completion.challenge == [0; 32]
            && self.tokens.is_none() == matches!(p.flow, Flow::Login { .. })
            && self.completion.result == Some(self.tokens.as_ref().map_or(p.sealed, Signed::digest))
            && self.completion.authentic(domain, p)
            && roster.approves(p.ballot(), &self.votes, now)
    }
}

/// Bounded call to an independent orderer and signer. Transport failure
/// yields no response. The issuer independently verifies every response.
pub trait Service: fmt::Debug + Send + Sync {
    fn authorize(&self, evidence: &Attestation, contents: Option<&Bodies>) -> Option<Authorized>;
}

#[derive(Debug)]
pub(super) struct Boundary {
    pub domain: Domain,
    pub roster: Roster,
    pub key: SigningKey,
    pub service: Box<dyn Service>,
}

pub(super) fn denied() -> Refusal {
    Refusal::Failed("no current authorization for this release".into())
}

impl Boundary {
    pub fn authorize(
        &self,
        statement: Statement,
        bodies: Option<&Bodies>,
        authority: &super::LocalAuthority,
    ) -> Result<Option<Signed>, Refusal> {
        if self.domain != statement.domain || !statement.current(authority.now()) {
            return Err(denied());
        }
        let signature = self
            .key
            .try_sign(&Attestation::message(&statement))
            .map_err(|_| denied())?;
        let evidence = Attestation {
            statement,
            signature,
        };
        let approved = self
            .service
            .authorize(&evidence, bodies)
            .ok_or_else(denied)?;
        if !approved.permits(
            &self.domain,
            &self.roster,
            &evidence.statement,
            authority.now(),
        ) {
            return Err(denied());
        }
        match (&approved.tokens, bodies) {
            (None, None) => Ok(None),
            (Some(signed), Some(bodies))
                if signed.matches(authority.tokens_for_release(), bodies) =>
            {
                Ok(approved.tokens)
            }
            _ => Err(denied()),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use iams_crypto::{b64, keeper::KeeperSecret};
    fn statement() -> Statement {
        Statement {
            domain: Domain {
                cluster: [1; 16],
                epoch: 2,
                roster: [3; 32],
                policy: [4; 32],
                executor: [5; 32],
                ordering: [6; 32],
            },
            id: [7; 16],
            tenant: TenantId::from_slice(&[8; 16]).unwrap(),
            subject: UserId::from_slice(&[9; 16]).unwrap(),
            revision: 10,
            card: [11; 32],
            issuer: [12; 32],
            client: [13; 32],
            scopes: vec!["openid".into(), "offline_access".into()],
            methods: vec!["pwd".into(), "otp".into(), "mfa".into()],
            authenticated: 14,
            issued: 15,
            expires: 45,
            input: [16; 32],
            output: [17; 32],
            sealed: [18; 32],
            valid_until: 600,
            flow: Flow::Redeem(Pair {
                family: [16; 32],
                series: [22; 32],
                nonce: Some([23; 32]),
                device: [19; 32],
                access: [20; 32],
                identity: [21; 32],
                access_until: 315,
                identity_until: 316,
            }),
        }
    }
    #[test]
    fn canonical_token_statement_and_restricted_scope() {
        let mut s = statement();
        // SHA-256 of the v1 prefix and struct JSON independently encoded by
        // Python json.dumps(...,separators=(',',':')) with lowercase UUIDs.
        assert_eq!(
            b64::encode(s.ballot().digest),
            "LEn_UHHHGtNZXb5Ah9eJoIu3DHkgX38X7H5qInyHPYI"
        );
        assert!(!s.current(14) && s.current(15) && s.current(44) && !s.current(45));
        s.methods.pop();
        assert!(!s.current(16));
        let mut s = statement();
        s.scopes.push("iams:admin:roles".into());
        assert!(!s.current(16));
    }
    #[test]
    fn release_requires_real_votes_and_a_completion_over_the_actual_output() {
        let mut p = statement();
        let keys: [_; 5] = std::array::from_fn(|_| KeeperSecret::generate());
        let roster = Roster::new(keys.each_ref().map(KeeperSecret::public)).unwrap();
        let order = SigningKey::generate(Algorithm::EdDSA);
        p.domain.roster = roster.digest();
        p.domain.ordering = order.verifying_key().to_bytes().try_into().unwrap();
        let votes = keys[2..].iter().map(|k| p.ballot().sign(k, true)).collect();
        let pair = Signed {
            access: "example access".into(),
            identity: "example identity".into(),
        };
        let mut result = Authorized {
            votes,
            completion: Ordered::complete(&order, &p, 16, Some(&pair)).unwrap(),
            tokens: Some(pair),
        };
        let allowed = |r: &Authorized| r.permits(&p.domain, &roster, &p, 17);
        assert!(allowed(&result));
        assert!(!result.permits(&p.domain, &roster, &p, 45));
        let mut short = result.clone();
        short.votes.pop();
        assert!(!allowed(&short));
        let mut forged = result.clone();
        forged.tokens.as_mut().unwrap().identity.push('x');
        assert!(!allowed(&forged));
        for change in [
            (|s: &mut Statement| s.client[0] ^= 1) as fn(&mut Statement),
            |s| s.issuer[0] ^= 1,
            |s| s.input[0] ^= 1,
            |s| s.output[0] ^= 1,
            |s| s.sealed[0] ^= 1,
            |s| s.id[0] ^= 1,
            |s| s.subject = UserId::generate(),
            |s| s.tenant = TenantId::generate(),
            |s| s.revision += 1,
            |s| s.domain.policy[0] ^= 1,
            |s| s.domain.epoch += 1,
            |s| s.domain.executor[0] ^= 1,
            |s| s.valid_until += 1,
            |s| s.expires -= 1,
            |s| {
                if let Flow::Redeem(f) = s.flow {
                    s.flow = Flow::Refresh(f)
                }
            },
            |s| {
                if let Flow::Redeem(f) = &mut s.flow {
                    f.family[0] ^= 1
                }
            },
            |s| {
                if let Flow::Redeem(f) = &mut s.flow {
                    f.series[0] ^= 1
                }
            },
            |s| {
                if let Flow::Redeem(f) = &mut s.flow {
                    f.nonce = None
                }
            },
            |s| {
                if let Flow::Redeem(f) = &mut s.flow {
                    f.device[0] ^= 1
                }
            },
            |s| {
                if let Flow::Redeem(f) = &mut s.flow {
                    f.access[0] ^= 1
                }
            },
            |s| {
                if let Flow::Redeem(f) = &mut s.flow {
                    f.identity[0] ^= 1
                }
            },
        ] {
            let mut changed = p.clone();
            change(&mut changed);
            assert!(!result.permits(&p.domain, &roster, &changed, 17))
        }
        result.completion = Ordered::reserve(&order, &p, 16, [1; 32]).unwrap();
        assert!(result.completion.reserved(&p.domain, &p, 17, [1; 32]));
        assert!(!result.completion.reserved(&p.domain, &p, 17, [2; 32]));
        assert!(!allowed(&result));
        assert!(!format!("{result:?}").contains("example access"));
    }
}
