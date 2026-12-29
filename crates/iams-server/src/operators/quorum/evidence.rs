//! Minimal, separately provisioned authorization facts for the grant fixture.
//! No bearer credential, factor secret or complete user record goes to a voter.
use super::{Digest, Grant, Proposal, fingerprint};
use iams_core::{Permission, TenantId, UserId, model::Role, permission::builtin, rbac};
use iams_crypto::{b64, dpop, hash};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// The provisioner is trusted for MFA, live session and delegation state.
/// The permissions here must hold for the full term of the granted role.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Access {
    pub tenant: TenantId,
    pub actor: UserId,
    pub actor_revision: u64,
    pub session: Digest,
    pub verified_mfa_at: u64,
    pub scope: String,
    pub permissions: BTreeSet<Permission>,
    pub device: String,
    pub origin: String,
    pub username: String,
    pub role: Role,
}

impl std::fmt::Debug for Access {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Access").finish_non_exhaustive()
    }
}

impl Access {
    pub fn digest(&self) -> Option<Digest> {
        fingerprint(self)
    }

    pub(super) fn covers(&self, g: &Grant) -> bool {
        let covers = |p: &Permission| self.permissions.iter().any(|held| held.covers(p));
        self.actor_revision != 0
            && self.session != [0; 32]
            && !self.username.is_empty()
            && self.origin.starts_with("https://")
            && self.device.len() == 43
            && self.actor == g.actor
            && g.actor != g.target
            && self.tenant == g.tenant
            && self.scope == "iams:admin:roles"
            && self.role.id == g.role
            && self.role.tenant_id == g.tenant
            && !rbac::is_for_admins(&self.role)
            && fingerprint(&self.role) == Some(g.role_digest)
            && self.digest() == Some(g.evidence)
            && Permission::parse(builtin::ROLES_ASSIGN).is_ok_and(|p| covers(&p))
            && self.role.permissions.iter().all(covers)
    }

    pub fn url(&self, g: &Grant) -> String {
        format!("{}/admin/v1/users/{}/roles", self.origin, g.target)
    }

    /// A separate proof of the displayed change. The registered device
    /// uses the proposal digest as jti so that no field can be substituted.
    pub(super) fn confirms(&self, p: &Proposal, intent: &str, now: u64) -> bool {
        if self.verified_mfa_at > p.issued
            || now.saturating_sub(self.verified_mfa_at) > 300
            || now.checked_add(dpop::MAX_AGE).is_none()
        {
            return false;
        }
        let url = self.url(&p.grant);
        let request = dpop::Request {
            method: "POST",
            url: &url,
            access_token: None,
            now,
        };
        let Ok(proof) = dpop::verify(intent, &request) else {
            return false;
        };
        let jti = b64::encode(p.ballot().digest);
        proof.key == self.device
            && proof.id == hash::fingerprint(&format!("{} {jti}", self.device))
            && proof.made == p.issued
            && proof.expires >= p.expires
            && proof.change == Some(serde_json::json!({"user":self.username,"role":self.role.name}))
    }
}

/// Signed by the separately trusted state service. It is responsible for
/// obtaining current MFA, role, device and user records. Neither the relay
/// nor the backend that proposes the grant may hold this signing key.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub access: Access,
    pub grant: Grant,
    pub issued: u64,
    pub until: u64,
    pub signature: Vec<u8>,
}

impl Snapshot {
    fn bytes(&self, domain: &super::Domain) -> Vec<u8> {
        let facts = Proposal {
            domain: domain.clone(),
            grant: self.grant.clone(),
            // This ID can never be used for an executable proposal.
            id: [0; 16],
            issued: self.issued,
            expires: self.until,
        };
        [b"iams grant evidence v1\0".as_slice(), &facts.bytes()].concat()
    }

    pub fn attest(
        key: &iams_crypto::SigningKey,
        domain: &super::Domain,
        before: &iams_core::model::User,
        access: Access,
        now: u64,
    ) -> Option<Self> {
        if domain.ordering.as_slice() != key.verifying_key().to_bytes()
            || access.username != before.username
            || access.verified_mfa_at > now
        {
            return None;
        }
        let (grant, _) = Grant::derive(access.actor, before, &access.role, access.digest()?)?;
        if !access.covers(&grant) {
            return None;
        }
        let mut snapshot = Self {
            access,
            grant,
            issued: now,
            until: now.checked_add(60)?,
            signature: Vec::new(),
        };
        snapshot.signature = key.try_sign(&snapshot.bytes(domain)).ok()?;
        Some(snapshot)
    }

    /// The independent launch pin covers the exact challenge and root.
    /// Keep the lease window separate from the proposal validity window.
    /// A renewal may start after an otherwise valid action was proposed.
    #[cfg(target_os = "linux")]
    pub(crate) fn leased(
        &self,
        request: &super::Request,
        lease: &super::membership::lease::Lease,
        root: Digest,
        now: u64,
    ) -> Option<super::View> {
        let recorded = &lease.history.last()?.recorded;
        let domain = &request.proposal.domain;
        if !lease.active(root, domain, recorded, lease.challenge, now) {
            return None;
        }
        let mut view = self.verify(domain, recorded, now)?;
        view.live = lease.issued..lease.until;
        view.accepts(request, now).then_some(view)
    }

    /// The trust inputs must be independently pinned before this call.
    pub fn verify(
        &self,
        domain: &super::Domain,
        recorded: &super::Operators,
        now: u64,
    ) -> Option<super::View> {
        use iams_crypto::{Algorithm, VerifyingKey};
        if !(self.issued..self.until).contains(&now)
            || self.until - self.issued > 60
            || self.access.verified_mfa_at > self.issued
            || !VerifyingKey::from_bytes(Algorithm::EdDSA, &domain.ordering)
                .ok()?
                .verify(&self.bytes(domain), &self.signature)
        {
            return None;
        }
        let mut view = super::View::new(
            domain.clone(),
            self.grant.clone(),
            recorded.clone(),
            self.access.clone(),
            self.until,
        )?;
        view.since = self.issued;
        Some(view)
    }
}

#[cfg(target_os = "linux")]
impl super::View {
    /// Verify the normal, token-bound DPoP proof and the signed exact intent.
    /// Neither bearer material nor MFA secrets leave the HTTP authenticator.
    pub(crate) fn matches_admin(
        &self,
        provider: &iams_oidc::Provider,
        auth: &iams_oidc::bearer::Authenticated,
        roles: &[Role],
        r: &super::Request,
    ) -> bool {
        use iams_core::{Clock, SystemClock};
        let a = &self.access;
        let claims = &auth.claims;
        let config = &provider.config;
        let Some(proof) = auth.possession.as_ref().and_then(|proof| {
            proof
                .verify(
                    &config.issuer,
                    config.admin_url.as_deref(),
                    Some(&auth.token),
                    provider.now(),
                )
                .ok()
        }) else {
            return false;
        };
        auth.used_mfa()
            && auth.user.id == a.actor
            && auth.user.tenant_id == a.tenant
            && auth.user.version == a.actor_revision
            && a.verified_mfa_at == claims.auth_time
            && claims.exp >= r.proposal.expires
            && claims.has_scope(iams_oidc::SCOPE_ADMIN_ROLES)
            && hash::sha256(claims.jti.as_bytes()) == a.session
            && claims.cnf.as_ref().is_some_and(|cnf| cnf.jkt == a.device)
            && config.admin_url.as_deref().unwrap_or(&config.issuer) == a.origin
            && proof.key == a.device
            && proof.change == Some(serde_json::json!({"user":a.username,"role":a.role.name}))
            && roles.contains(&a.role)
            && self.accepts(r, SystemClock.now())
    }
}
