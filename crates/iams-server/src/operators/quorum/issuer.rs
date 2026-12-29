//! An independently pinned OIDC policy. The factor verifier signs actual
//! authority results. The state service independently looks up the account,
//! client and preceding grant and attests to the same bytes. Neither alone
//! authorizes release. No claims, sealed grants or credentials go to voters.
pub mod end;
#[cfg(target_os = "linux")]
pub mod entry;
#[cfg(target_os = "linux")]
pub mod gate;
#[cfg(test)]
mod tests;
pub(crate) fn family(statement: &Statement) -> Digest {
    match statement.flow {
        Flow::Login { .. } => statement.output,
        Flow::Redeem(pair) | Flow::Refresh(pair) => pair.family,
    }
}
use super::{
    Digest, Domain, Operators, Roster, TenantId, Vote, fingerprint, grant_policy, membership,
};
use iams_core::{
    UserId,
    model::{ClientKind, OAuthClient, User},
};
use iams_crypto::{Algorithm, SigningKey, VerifyingKey, hash::sha256, jwt, random};
use iams_oidc::authority::records::is_genuine;
use iams_oidc::authority::release::{Attestation, Bodies, Flow, Ordered, Signed, Statement};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub tenant: TenantId,
    /// This isolated realm admits one pre-enrolled account. Each voter
    /// checks its identity against the independently approved policy.
    pub subject: UserId,
    pub issuer: String,
    pub client: String,
    /// Full, signed client record in the trusted store.
    pub client_digest: Digest,
    pub redirect: Digest,
    /// The factor verifier, the record authority and the run-mark key.
    pub verifier: Digest,
    pub records: Digest,
    pub run: Digest,
}

impl Policy {
    pub fn digest(&self, ops: &Operators) -> Option<Digest> {
        Some(sha256(
            [
                b"iams personal oidc policy v2\0".as_slice(),
                &grant_policy(ops)?,
                &fingerprint(self)?,
            ]
            .concat(),
        ))
    }
}

#[cfg(target_os = "linux")]
impl Policy {
    // The authority and the evidence Porter interpret the request
    // independently. Accept only canonical S256 and flow fingerprints.
    pub(super) fn token(value: &str) -> bool {
        value.len() == 43 && iams_crypto::b64::decode(value).is_some_and(|b| b.len() == 32)
    }

    pub(super) fn scopes(requested: &[String]) -> bool {
        requested == ["openid", "offline_access"] || requested == ["offline_access", "openid"]
    }

    pub(super) fn request(
        &self,
        redirect: &str,
        scopes: &[String],
        challenge: &str,
        flow: &str,
    ) -> bool {
        sha256(redirect.as_bytes()) == self.redirect
            && Self::scopes(scopes)
            && Self::token(challenge)
            && Self::token(flow)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub factors: Attestation,
    /// The state service checked these facts against the live database
    /// at this time. Recheck again at reservation and before signing.
    pub checked: u64,
    pub state: Vec<u8>,
}
impl Evidence {
    fn message(factors: &Attestation, at: u64) -> Vec<u8> {
        [
            b"iams current oidc state v1\0".as_slice(),
            &factors.statement.ballot().digest,
            &at.to_be_bytes(),
        ]
        .concat()
    }
    pub(super) fn certify(factors: Attestation, checked: u64, key: &SigningKey) -> Option<Self> {
        let state = key.try_sign(&Self::message(&factors, checked)).ok()?;
        Some(Self {
            factors,
            checked,
            state,
        })
    }
    pub fn statement(&self) -> &Statement {
        &self.factors.statement
    }
}

#[derive(Clone, Debug)]
pub struct Issuance {
    pub(super) domain: Domain,
    pub(super) operators: Operators,
    pub(super) policy: Policy,
    pub(super) roster: Roster,
    verifier: VerifyingKey,
    run: VerifyingKey,
    pub(super) records: VerifyingKey,
    ordering: VerifyingKey,
}

impl Issuance {
    /// All three inputs come from an independently authenticated installation.
    pub fn new(domain: Domain, operators: Operators, policy: Policy) -> Option<Self> {
        let roster = membership::roster(&operators)?;
        let key = |pk: &Digest| VerifyingKey::from_bytes(Algorithm::EdDSA, pk).ok();
        let verifier = key(&policy.verifier)?;
        let run = key(&policy.run)?;
        let records = key(&policy.records)?;
        let ordering = key(&domain.ordering)?;
        let distinct = std::collections::BTreeSet::from([
            policy.verifier,
            policy.run,
            policy.records,
            domain.ordering,
        ]);
        let issuer = url::Url::parse(&policy.issuer).ok()?;
        if distinct.len() != 4
            || distinct.iter().any(|pk| sha256(pk) == domain.executor)
            || domain.epoch == 0
            || domain.cluster == [0; 16]
            || domain.roster != roster.digest()
            || domain.policy != policy.digest(&operators)?
            || policy.tenant.as_bytes() == &[0; 16]
            || policy.subject.as_bytes() == &[0; 16]
            || policy.redirect == [0; 32]
            || policy.client_digest == [0; 32]
            || policy.client.is_empty()
            || policy.client.len() > 256
            || !(issuer.scheme() == "https"
                || iams_core::validate::is_on_this_computer(&policy.issuer))
            || !issuer.username().is_empty()
            || issuer.password().is_some()
            || issuer.fragment().is_some()
            || issuer.query().is_some()
            || policy.issuer.len() > 1024
        {
            return None;
        }
        Some(Self {
            domain,
            operators,
            policy,
            roster,
            verifier,
            run,
            ordering,
            records,
        })
    }

    pub(super) fn account(&self, user: &User) -> bool {
        user.id == self.policy.subject
            && user.tenant_id == self.policy.tenant
            && user.is_active()
            && !user.for_emergencies
            && user.roles.is_empty()
            && user.mfa.totp.is_some()
            && user.mfa.passkeys.is_empty()
            && is_genuine(&self.records, user)
    }

    pub(super) fn client(&self, client: &OAuthClient) -> bool {
        let policy = &self.policy;
        client.tenant_id == policy.tenant
            && client.client_id == policy.client
            && matches!(client.kind, ClientKind::Confidential { .. })
            && matches!(client.redirect_uris.as_slice(), [uri] if sha256(uri.as_bytes()) == policy.redirect)
            && ["openid", "offline_access"]
                .iter()
                .all(|s| client.allowed_scopes.contains(*s))
            && fingerprint(client) == Some(policy.client_digest)
            && is_genuine(&self.records, client)
    }

    pub(super) fn verified(&self, e: &Attestation, now: u64) -> bool {
        let p = &e.statement;
        let rules = &self.policy;
        if p.domain != self.domain
            || p.tenant != rules.tenant
            || p.subject != rules.subject
            || !p.current(now)
            || p.issuer != sha256(rules.issuer.as_bytes())
            || p.client != sha256(rules.client.as_bytes())
            || !e.authentic(&self.verifier)
        {
            return false;
        }
        match p.flow {
            Flow::Login { redirect, pkce, .. } => {
                redirect == rules.redirect
                    && pkce != [0; 32]
                    && now - p.authenticated <= 300
                    && p.valid_until - p.issued <= 60
            }
            Flow::Redeem(pair) | Flow::Refresh(pair) => {
                pair.family != [0; 32]
                    && pair.series != [0; 32]
                    && match p.flow {
                        Flow::Redeem(_) => pair.family == p.input,
                        Flow::Refresh(_) => pair.nonce.is_none(),
                        Flow::Login { .. } => false,
                    }
                    && pair.device != [0; 32]
                    && pair.access != [0; 32]
                    && pair.identity != [0; 32]
                    && p.expires <= pair.access_until
                    && p.expires <= pair.identity_until
                    && pair.access_until <= p.issued.saturating_add(600)
                    && pair.identity_until <= p.issued.saturating_add(600)
                    && p.valid_until <= p.authenticated.saturating_add(30 * 86400 + 300)
            }
        }
    }
    pub(super) fn accepts(&self, e: &Evidence, now: u64) -> bool {
        let p = e.statement();
        (p.issued..=now).contains(&e.checked)
            && self.verified(&e.factors, now)
            && self
                .ordering
                .verify(&Evidence::message(&e.factors, e.checked), &e.state)
    }
    pub fn permits(&self, e: &Evidence, votes: &[Vote], now: u64) -> bool {
        self.accepts(e, now) && self.roster.approves(e.statement().ballot(), votes, now)
    }
    /// Check the actual claims separately at each executor. The credential
    /// verifier binds every byte of the run mark, nonce and token IDs.
    pub fn exact(&self, p: &Statement, bodies: Option<&Bodies>) -> bool {
        let pair = match p.flow {
            Flow::Login { .. } => return bodies.is_none(),
            Flow::Redeem(v) | Flow::Refresh(v) => v,
        };
        let Some(b) = bodies else { return false };
        if pair.access != sha256(&b.access) || pair.identity != sha256(&b.identity) {
            return false;
        }
        let Some((a, i)) = b.read(&self.run) else {
            return false;
        };
        a.iss == self.policy.issuer
            && a.aud == a.iss
            && i.iss == a.iss
            && a.client_id == self.policy.client
            && i.aud == a.client_id
            && i.azp == i.aud
            && a.sub == p.subject
            && i.sub == a.sub
            && a.tid == p.tenant
            && i.tid == a.tid
            && a.iat == p.issued
            && i.iat == a.iat
            && a.auth_time == p.authenticated
            && i.auth_time == a.auth_time
            && a.amr == p.methods
            && i.amr == a.amr
            && a.scope == p.scopes.join(" ")
            && a.exp == pair.access_until
            && i.exp == pair.identity_until
            && a.cnf
                .is_some_and(|k| sha256(k.jkt.as_bytes()) == pair.device)
            && !a.jti.is_empty()
            && a.net.is_none()
            && !a.settled
            && i.sid.is_none()
            && i.name.is_none()
            && i.preferred_username.is_none()
            && i.email.is_none()
            && i.nonce.as_ref().map(|n| sha256(n.as_bytes())) == pair.nonce
            && (!matches!(p.flow, Flow::Refresh(_)) || i.nonce.is_none())
    }
}

/// An exclusive JWT key. No general signing entry point or secret getter.
/// The holder requires a matching, freshly challenged durable reservation.
#[derive(Debug)]
pub struct Issuer {
    key: SigningKey,
    view: Issuance,
}
impl Issuer {
    pub fn new(key: SigningKey, view: Issuance) -> Option<Self> {
        (key.alg() == Algorithm::EdDSA
            && sha256(key.verifying_key().to_bytes()) == view.domain.executor)
            .then_some(Self { key, view })
    }
    #[cfg(target_os = "linux")]
    pub(super) fn observe(
        &self,
        observation: &super::readiness::Observation,
        root: Digest,
        window: &std::ops::Range<u64>,
        now: u64,
    ) -> Option<Vec<u8>> {
        observation.sign_issuer(&self.key, &self.view.domain, root, window, now)
    }

    pub fn sign(
        &self,
        e: &Evidence,
        votes: &[Vote],
        b: &Bodies,
        window: &std::ops::Range<u64>,
        reserve: impl FnOnce(Digest) -> Option<Ordered>,
    ) -> Option<(Signed, Ordered)> {
        use iams_core::{Clock, SystemClock};
        let p = e.statement();
        let start = SystemClock.now();
        if !window.contains(&start)
            || !self.view.permits(e, votes, start)
            || !self.view.exact(p, Some(b))
        {
            return None;
        }
        let challenge = *random::bytes();
        let receipt = reserve(challenge)?;
        let now = SystemClock.now();
        if now < start
            || !window.contains(&now)
            || !receipt.reserved(&self.view.domain, p, now, challenge)
            || !self.view.permits(e, votes, now)
        {
            return None;
        }
        let live = || {
            let time = SystemClock.now();
            (time >= now && window.contains(&time) && p.current(time)).then_some(())
        };
        live()?;
        let access = jwt::issue_json(&self.key, jwt::TYP_ACCESS_TOKEN, &b.access).ok()?;
        live()?;
        let identity = jwt::issue_json(&self.key, jwt::TYP_ID_TOKEN, &b.identity).ok()?;
        live()?;
        Some((Signed { access, identity }, receipt))
    }
}
