//! Bearer token authentication for IAMS's own APIs, and UserInfo.

use iams_core::model::{Role, User};
use iams_crypto::Secret;
use iams_crypto::jwt::{self, JwtError, Validation};
use serde_json::{Value, json};

use crate::authority::{Caller, Proof};
use crate::claims::AccessClaims;
use crate::{Provider, ProviderError, SCOPE_EMAIL, SCOPE_OPENID, SCOPE_PROFILE};

/// Why a bearer token was refused (RFC 6750 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BearerError {
    /// No `Authorization: Bearer` header.
    Missing,
    /// Bad, expired or foreign token.
    InvalidToken(JwtError),
    /// The user no longer exists or is disabled.
    InactiveUser,
    /// The token was issued before the user's sessions were revoked.
    Revoked,
    /// Valid token without the required scope.
    InsufficientScope(&'static str),
}

impl BearerError {
    /// HTTP status.
    pub fn status(&self) -> u16 {
        match self {
            Self::InsufficientScope(_) => 403,
            _ => 401,
        }
    }

    /// `WWW-Authenticate` header value.
    pub fn challenge(&self) -> String {
        match self {
            Self::Missing => r#"Bearer realm="iams""#.to_string(),
            Self::InvalidToken(_) | Self::InactiveUser | Self::Revoked => {
                r#"Bearer realm="iams", error="invalid_token""#.to_string()
            }
            Self::InsufficientScope(scope) => {
                format!(r#"Bearer realm="iams", error="insufficient_scope", scope="{scope}""#)
            }
        }
    }
}

/// A verified caller.
#[derive(Debug, Clone)]
pub struct Authenticated {
    /// Token claims.
    pub claims: AccessClaims,
    /// The user, freshly loaded from storage.
    pub user: User,
    /// The token itself.
    pub token: Secret,
}

impl Authenticated {
    /// Whether the user signed in (with every factor) within `max_age` seconds.
    pub fn signed_in_recently(&self, now: u64, max_age: u64) -> bool {
        now.saturating_sub(self.claims.auth_time) <= max_age
    }

    /// For the authority, which wants to see for itself who is calling.
    /// `roles` are those that matter here, `ticket` is for a password or code
    /// that came with the call.
    pub fn proof(&self, roles: Vec<Role>, ticket: Option<String>) -> Proof {
        Proof::Token(Box::new(Caller {
            token: self.token.to_string(),
            user: self.user.clone(),
            roles,
            ticket,
        }))
    }

    /// Whether the sign-in included a second factor (a passkey counts).
    pub fn used_mfa(&self) -> bool {
        self.claims.amr.iter().any(|m| m == "mfa")
    }
}

/// Extract the token from an `Authorization` header value.
pub fn bearer_token(header: Option<&str>) -> Option<&str> {
    let (scheme, token) = header?.trim().split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| token.trim())
        .filter(|t| !t.is_empty())
}

impl Provider {
    /// Verify an access token's signature and claims.
    pub fn verify_access_token(&self, token: &str) -> Result<AccessClaims, JwtError> {
        jwt::decode(
            &self.keys,
            token,
            &Validation {
                issuer: &self.config.issuer,
                audience: &self.config.issuer,
                typ: jwt::TYP_ACCESS_TOKEN,
                now: self.now(),
                leeway: self.config.leeway,
            },
        )
    }

    /// Authenticate a request to an IAMS API: valid token, required scope,
    /// and a user who still exists, is active and belongs to the token's tenant.
    pub async fn authenticate_bearer(
        &self,
        authorization: Option<&str>,
        required_scope: &'static str,
    ) -> Result<Result<Authenticated, BearerError>, ProviderError> {
        let Some(token) = bearer_token(authorization) else {
            return Ok(Err(BearerError::Missing));
        };
        let claims = match self.verify_access_token(token) {
            Ok(c) => c,
            Err(e) => return Ok(Err(BearerError::InvalidToken(e))),
        };
        let user = self
            .store
            .user(claims.sub)
            .await?
            .filter(|u| u.is_active() && u.tenant_id == claims.tid);
        let Some(user) = user else {
            return Ok(Err(BearerError::InactiveUser));
        };
        if !user.accepts_token_issued_at(claims.iat) {
            return Ok(Err(BearerError::Revoked));
        }
        if !claims.has_scope(required_scope) {
            return Ok(Err(BearerError::InsufficientScope(required_scope)));
        }
        Ok(Ok(Authenticated {
            claims,
            user,
            token: token.into(),
        }))
    }

    /// OIDC UserInfo response for the caller.
    pub async fn userinfo(
        &self,
        authorization: Option<&str>,
    ) -> Result<Result<Value, BearerError>, ProviderError> {
        let auth = match self
            .authenticate_bearer(authorization, SCOPE_OPENID)
            .await?
        {
            Ok(a) => a,
            Err(e) => return Ok(Err(e)),
        };
        let (c, u) = (&auth.claims, &auth.user);
        let mut out = json!({ "sub": u.id, "tid": u.tenant_id });
        if c.has_scope(SCOPE_PROFILE) {
            out["preferred_username"] = json!(u.username);
            if let Some(name) = &u.display_name {
                out["name"] = json!(name);
            }
        }
        if c.has_scope(SCOPE_EMAIL)
            && let Some(email) = &u.email
        {
            out["email"] = json!(email);
        }
        Ok(Ok(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_parsing() {
        assert_eq!(bearer_token(Some("Bearer abc")), Some("abc"));
        assert_eq!(bearer_token(Some("bearer   abc ")), Some("abc"));
        assert_eq!(bearer_token(Some("Basic abc")), None);
        assert_eq!(bearer_token(Some("Bearer ")), None);
        assert_eq!(bearer_token(None), None);
    }

    #[test]
    fn challenges() {
        assert_eq!(BearerError::Missing.status(), 401);
        assert_eq!(
            BearerError::InsufficientScope("iams:admin:users").status(),
            403
        );
        assert!(
            BearerError::InsufficientScope("iams:admin:users")
                .challenge()
                .contains(r#"scope="iams:admin:users""#)
        );
    }
}
