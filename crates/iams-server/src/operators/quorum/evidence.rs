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
        self.actor == g.actor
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
