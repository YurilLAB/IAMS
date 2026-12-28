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
    /// The key of the application, if it has one (RFC 9449). The token is no
    /// good without it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cnf: Option<Confirmation>,
    /// For administrators: the network that the token was issued to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net: Option<String>,
    /// For the account API: the sign-in was with a passkey, or in a browser
    /// that the account has known for a while. What is added with it counts at
    /// once.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub settled: bool,
}

/// Which key goes with a token (RFC 7800).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Confirmation {
    /// Its fingerprint (RFC 7638).
    pub jkt: String,
}

impl AccessClaims {
    /// Whether `scope` was granted.
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scope.split(' ').any(|s| s == scope)
    }

    /// Whether the sign-in included a second factor (a passkey counts).
    pub fn used_mfa(&self) -> bool {
        self.used("mfa")
    }

    /// Whether it was with a passkey, the one factor that can't be given to a
    /// fake sign-in page.
    pub fn used_passkey(&self) -> bool {
        self.used("hwk") || self.used("swk")
    }

    fn used(&self, method: &str) -> bool {
        self.amr.iter().any(|m| m == method)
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
    /// What that is worth ([`crate::ACR_PASSKEY`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    /// The session, by which an application knows later which one was ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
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
