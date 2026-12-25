//! Token claim sets.

use iams_core::{TenantId, UserId};
use serde::{Deserialize, Serialize};

/// JWT access token claims (RFC 9068 profile).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessClaims {
    /// Issuer.
    pub iss: String,
    /// User ID.
    pub sub: UserId,
    /// Audience: the IAMS issuer itself (its UserInfo, admin and account APIs).
    pub aud: String,
    /// Expiry.
    pub exp: u64,
    /// Issued at.
    pub iat: u64,
    /// Unique token ID.
    pub jti: String,
    /// Client the token was issued to.
    pub client_id: String,
    /// Space-delimited granted scopes.
    pub scope: String,
    /// Tenant.
    pub tid: TenantId,
    /// When the user authenticated.
    pub auth_time: u64,
    /// Authentication methods used (RFC 8176).
    #[serde(default)]
    pub amr: Vec<String>,
}

impl AccessClaims {
    /// Whether `scope` was granted.
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scope.split(' ').any(|s| s == scope)
    }
}

/// OpenID Connect ID token claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdClaims {
    /// Issuer.
    pub iss: String,
    /// User ID.
    pub sub: UserId,
    /// Client ID.
    pub aud: String,
    /// Authorized party (the client).
    pub azp: String,
    /// Expiry.
    pub exp: u64,
    /// Issued at.
    pub iat: u64,
    /// When the user authenticated.
    pub auth_time: u64,
    /// Request nonce, echoed back.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    /// Authentication methods used (RFC 8176), e.g. `["pwd","otp","mfa"]`.
    pub amr: Vec<String>,
    /// Tenant.
    pub tid: TenantId,
    /// Username (with `profile` scope).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_username: Option<String>,
    /// Display name (with `profile` scope).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// E-mail (with `email` scope).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
}
