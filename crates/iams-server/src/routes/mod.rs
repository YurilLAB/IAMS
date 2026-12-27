//! HTTP handlers.

pub mod account;
pub mod admin;
mod approvals;
pub mod decoys;
pub mod oidc;
pub mod security;

use iams_core::model::{Browser, User, UserStatus};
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
    /// A password alone is not enough to sign in.
    pub mfa_enabled: bool,
    /// Registered passkeys.
    pub passkeys: usize,
    /// Unused recovery codes left.
    pub recovery_codes_remaining: usize,
    /// Currently locked out, at least with browsers that are new to the account.
    pub locked: bool,
    /// Kept for emergencies: it stays on however long nobody uses it.
    pub for_emergencies: bool,
    /// Unix time, to the day. Nothing if that was before IAMS kept track of it.
    pub last_used_at: Option<u64>,
    /// Unix time.
    pub created_at: u64,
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
            roles: u.roles.iter().map(ToString::to_string).collect(),
            mfa_enabled: u.mfa.enabled(),
            passkeys: u.mfa.passkeys.len(),
            recovery_codes_remaining: u.mfa.recovery_hashes.len(),
            locked: [Browser::Known, Browser::New]
                .iter()
                .any(|b| u.is_locked(*b, now)),
            for_emergencies: u.for_emergencies,
            last_used_at: u.last_use.as_ref().map(|l| l.at),
            created_at: u.created_at,
        }
    }
}
