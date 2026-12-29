//! Narrow experiment. No privilege-bearing scopes, browser sessions,
//! enrollment or factor recovery. The normal authority still checks the
//! login ticket, PKCE, signed client, policies, DPoP, MFA and run history.
use super::*;
use crate::authority::release::{
    self, Bodies, Boundary, Digest, Flow, Pair, Service, Signed, Statement, denied,
};
use iams_crypto::{
    Algorithm,
    hash::sha256,
    keeper::vote::{Domain, Roster},
};

impl LocalAuthority {
    /// Pin separately at the external issuer. A different run must be
    /// authenticated before that issuer will accept its marks.
    pub fn release_mark_key(&self) -> VerifyingKey {
        self.runs.lock().mark_key()
    }

    /// Pin an external release service before the authority is started.
    /// Supplying a local token key or an unrestricted signing handle fails.
    /// This experimental interface is independent of production startup.
    pub fn with_external_release(
        mut self,
        domain: Domain,
        roster: Roster,
        evidence_key: SigningKey,
        service: Box<dyn Service>,
    ) -> Result<Self, Refusal> {
        if self.release.is_some()
            || !self.tokens.active().verification_only()
            || domain.executor != sha256(self.tokens.active().verifying_key().to_bytes())
            || domain.roster != roster.digest()
            || domain.epoch == 0
            || domain.cluster == [0; 16]
            || evidence_key.alg() != Algorithm::EdDSA
            || evidence_key.verifying_key().to_bytes() == domain.ordering
            || evidence_key.kid() == self.tokens.active().kid()
            || self.rules.read().session_max != 0
        {
            return Err(denied());
        }
        self.release = Some(Boundary {
            domain,
            roster,
            key: evidence_key,
            service,
        });
        Ok(self)
    }

    pub(in crate::authority) fn tokens_for_release(&self) -> &SigningKey {
        self.tokens.active()
    }

    pub(super) fn check_code(
        &self,
        gate: &Boundary,
        ticket: &Ticket,
        user: &User,
        grant: &Grant,
        done: &Finished,
    ) -> Result<(), Refusal> {
        let source = grant.code.as_ref().ok_or_else(denied)?;
        if done.session.is_some()
            || grant.sid.is_some()
            || ticket.id.is_empty()
            || source.code_challenge.len() != 43
            || source.redirect_uri != done.redirect_uri
        {
            return Err(denied());
        }
        let flow = Flow::Login {
            redirect: sha256(done.redirect_uri.as_bytes()),
            pkce: sha256(source.code_challenge.as_bytes()),
            nonce: source.nonce.as_ref().map(|n| sha256(n.as_bytes())),
        };
        let statement = Statement {
            domain: gate.domain.clone(),
            id: *random::bytes(),
            tenant: user.tenant_id,
            subject: user.id,
            revision: user.version,
            card: card(user)?,
            issuer: sha256(self.rules.read().issuer.as_bytes()),
            client: sha256(grant.client.as_bytes()),
            scopes: grant.scopes.clone(),
            methods: grant.amr.clone(),
            authenticated: grant.auth_time,
            issued: source.at,
            expires: deadline(source.at, grant.exp)?,
            input: sha256(ticket.id.as_bytes()),
            output: credential(&grant.secret)?,
            sealed: sha256(done.grant.as_bytes()),
            valid_until: grant.exp,
            flow,
        };
        gate.authorize(statement, None, self)?;
        Ok(())
    }

    pub(super) fn check_tokens(
        &self,
        gate: &Boundary,
        user: &User,
        source: (Digest, Digest, bool),
        access: &AccessClaims,
        id: Option<&IdClaims>,
        next: Option<&FreshRefreshToken>,
    ) -> Result<Signed, Refusal> {
        let (input, family, refresh) = source;
        let id = id.ok_or_else(denied)?;
        let next = next.ok_or_else(denied)?;
        let key = access.cnf.as_ref().ok_or_else(denied)?;
        if id.sid.is_some()
            || id.name.is_some()
            || id.preferred_username.is_some()
            || id.email.is_some()
        {
            return Err(denied());
        }
        let bodies = Bodies {
            access: self.marked(access)?,
            identity: serde_json::to_vec(id).map_err(|_| denied())?,
        };
        let pair = Pair {
            family,
            series: credential(&iams_crypto::issued::series_of(&next.token).ok_or_else(denied)?)?,
            nonce: id.nonce.as_ref().map(|n| sha256(n.as_bytes())),
            device: sha256(key.jkt.as_bytes()),
            access: sha256(&bodies.access),
            identity: sha256(&bodies.identity),
            access_until: access.exp,
            identity_until: id.exp,
        };
        let statement = Statement {
            domain: gate.domain.clone(),
            id: *random::bytes(),
            tenant: user.tenant_id,
            subject: user.id,
            revision: user.version,
            card: card(user)?,
            issuer: sha256(access.iss.as_bytes()),
            client: sha256(access.client_id.as_bytes()),
            scopes: access.scope.split(' ').map(String::from).collect(),
            methods: access.amr.clone(),
            authenticated: access.auth_time,
            issued: access.iat,
            expires: deadline(access.iat, access.exp.min(id.exp).min(next.expires_at))?,
            input,
            output: sha256(next.token.as_bytes()),
            sealed: sha256(next.grant.as_bytes()),
            valid_until: next.expires_at,
            flow: if refresh {
                Flow::Refresh(pair)
            } else {
                Flow::Redeem(pair)
            },
        };
        gate.authorize(statement, Some(&bodies), self)?
            .ok_or_else(denied)
    }
}

fn deadline(now: u64, until: u64) -> Result<u64, Refusal> {
    Ok(now
        .checked_add(release::LIFETIME)
        .ok_or_else(denied)?
        .min(until))
}
fn card(user: &User) -> Result<Digest, Refusal> {
    if user.for_emergencies || !user.is_active() || !user.roles.is_empty() {
        return Err(denied());
    }
    let bytes = serde_json::to_vec(&user.card).map_err(|_| denied())?;
    Ok(sha256(bytes))
}

/// Preserve the database's SHA-256 fingerprint so that the independent
/// orderer can check the exact redeemed row without learning the secret.
pub(super) fn credential(encoded: &str) -> Result<Digest, Refusal> {
    b64::decode(encoded)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(denied)
}
