//! HTTP handlers.

pub mod account;
pub mod admin;
mod approvals;
pub mod decoys;
pub mod invitation;
pub mod oidc;
pub mod saml;
pub mod scim;
pub mod security;
pub mod session;

use std::collections::BTreeMap;

use iams_core::model::{Browser, Role, User, UserStatus};
use iams_core::rbac;
use serde::Serialize;

/// Public view of a user: no hashes, no MFA secrets.
#[derive(Debug, Serialize)]
pub struct UserView {
    /// ID.
    pub id: String,
    /// Username.
    pub username: String,
    /// E-mail.
    pub email: Option<String>,
    /// Display name.
    pub display_name: Option<String>,
    /// `active`, `disabled`, or `unused`: switched off because nobody used it.
    pub status: UserStatus,
    /// Role IDs.
    pub roles: Vec<String>,
    /// What they are called, by ID, for administrators.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub role_names: BTreeMap<String, String>,
    /// Whether one of them opens something in IAMS itself, for administrators.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub administrator: bool,
    /// When some of them end (Unix time), by ID.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub role_ends: BTreeMap<String, u64>,
    /// A password alone is not enough to sign in.
    pub mfa_enabled: bool,
    /// Registered passkeys.
    pub passkeys: usize,
    /// Unused recovery codes left.
    pub recovery_codes_remaining: usize,
    /// Currently locked out, at least with browsers that are new to the account.
    pub locked: bool,
    /// Somebody else had the password during an attack (Unix time). Until its
    /// owner signs in with a browser that is known, or an administrator unlocks
    /// it, the password is no good in new ones.
    pub held_back_at: Option<u64>,
    /// Kept for emergencies: it stays on however long nobody uses it.
    pub for_emergencies: bool,
    /// Another system says whether this person is still there.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provisioned_by: Option<ProvisionedView>,
    /// Unix time, to the day. Nothing if that was before IAMS kept track of it.
    pub last_used_at: Option<u64>,
    /// Unix time.
    pub created_at: u64,
}

/// What another system has to do with an account.
#[derive(Debug, Serialize)]
pub struct ProvisionedView {
    /// Which one, as in the configuration file.
    pub source: String,
    /// What it calls the account.
    pub external_id: Option<String>,
    /// It says that this person is not there any more.
    pub has_left: bool,
    /// It has deleted the account, as far as it can tell.
    pub removed: bool,
}

impl UserView {
    /// Build the view.
    pub fn new(u: &User, now: u64) -> Self {
        Self {
            id: u.id.to_string(),
            username: u.username.clone(),
            email: u.email.clone(),
            display_name: u.display_name.clone(),
            status: u.status,
            roles: u.roles_at(now).map(ToString::to_string).collect(),
            role_names: BTreeMap::new(),
            administrator: false,
            role_ends: u
                .roles_at(now)
                .filter_map(|r| Some((r.to_string(), *u.role_ends.get(r)?)))
                .collect(),
            mfa_enabled: u.mfa.enabled(now),
            passkeys: u.mfa.passkeys.len(),
            recovery_codes_remaining: u.mfa.recovery_hashes.len(),
            locked: [Browser::Known, Browser::New]
                .iter()
                .any(|b| u.is_locked(*b, now)),
            held_back_at: u.held_back,
            for_emergencies: u.for_emergencies,
            provisioned_by: u.provisioned.as_ref().map(|p| ProvisionedView {
                source: p.source.clone(),
                external_id: p.external_id.clone(),
                has_left: p.has_left,
                removed: p.removed,
            }),
            last_used_at: u.last_use.as_ref().map(|l| l.at),
            created_at: u.created_at,
        }
    }

    /// The same for an administrator, who may read which `roles` there are.
    pub fn for_admin(u: &User, roles: &[Role], now: u64) -> Self {
        let held = |r: &&Role| u.has_role(r.id, now);
        let name = |r: &Role| (r.id.to_string(), r.name.clone());
        Self {
            role_names: roles.iter().filter(held).map(name).collect(),
            administrator: roles.iter().filter(held).any(rbac::is_for_admins),
            ..Self::new(u, now)
        }
    }
}
