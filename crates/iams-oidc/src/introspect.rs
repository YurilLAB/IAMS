//! Token introspection (RFC 7662) for resource servers.
//!
//! * Only **confidential** clients may introspect (resource servers register
//!   as confidential clients).
//! * Tokens from another tenant are reported inactive, as are tokens of
//!   disabled users and access tokens issued before the user's sessions were
//!   revoked, so introspecting resource servers see revocation immediately.
//! * Refresh tokens are only described to the client they were issued to.

use iams_crypto::{Secret, hash};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::Provider;
use crate::token::{BasicCredentials, ClientAuth, OAuthError, TokenError};

/// Form body of an introspection request.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct IntrospectRequest {
    /// Token to describe.
    pub token: Option<Secret>,
    /// Ignored hint.
    pub token_type_hint: Option<String>,
    /// Client ID (`client_secret_post`).
    pub client_id: Option<String>,
    /// Client secret (`client_secret_post`).
    pub client_secret: Option<Secret>,
    /// What `client_assertion` is (`private_key_jwt`).
    pub client_assertion_type: Option<String>,
    /// What the application has signed to say who it is.
    pub client_assertion: Option<Secret>,
}

fn inactive() -> Value {
    json!({ "active": false })
}

impl Provider {
    /// Introspection endpoint.
    pub async fn introspect(
        &self,
        req: IntrospectRequest,
        basic: Option<BasicCredentials>,
        from: Option<&str>,
    ) -> Result<Value, TokenError> {
        let client = self
            .authenticate_client(
                ClientAuth {
                    id: req.client_id.as_deref(),
                    secret: req.client_secret.as_deref(),
                    assertion_type: req.client_assertion_type.as_deref(),
                    assertion: req.client_assertion.as_deref(),
                    basic,
                },
                &from.map(String::from).into(),
            )
            .await?;
        if client.is_public() {
            return Err(OAuthError::invalid_client_public().into());
        }
        let Some(token) = req.token.as_deref() else {
            return Err(OAuthError::invalid_request("token is required").into());
        };

        if let Ok(c) = self.verify_access_token(token) {
            if c.tid != client.tenant_id || !self.is_from_a_keeper(token).await? {
                return Ok(inactive());
            }
            let found = self.user_as_it_is(c.sub).await?.filter(|(_, u)| {
                (u.id, u.tenant_id) == (c.sub, c.tid)
                    && u.is_active()
                    && self.still_counts(u, c.iat)
            });
            let Some((user, _)) = found else {
                return Ok(inactive());
            };
            let mut about = json!({
                "active": true,
                "token_type": if c.cnf.is_some() { "DPoP" } else { "Bearer" },
                "scope": c.scope,
                "client_id": c.client_id,
                "username": user.username,
                "sub": c.sub,
                "aud": c.aud,
                "iss": c.iss,
                "exp": c.exp,
                "iat": c.iat,
                "jti": c.jti,
                "tid": c.tid,
                "auth_time": c.auth_time,
            });
            if let Some(cnf) = &c.cnf {
                about["cnf"] = json!(cnf);
            }
            return Ok(about);
        }

        if let Some(rt) = self.store.refresh(&hash::fingerprint(token)).await? {
            let usable = rt.client_id == client.client_id
                && !rt.consumed
                && !rt.revoked
                && self.now() < rt.expires_at;
            let user = self.user_as_it_is(rt.user_id).await?;
            let user_ok = user.is_some_and(|(_, u)| {
                (u.id, u.tenant_id) == (rt.user_id, rt.tenant_id)
                    && u.is_active()
                    && self.still_counts(&u, rt.auth_time)
            });
            if usable && user_ok {
                return Ok(json!({
                    "active": true,
                    "token_type": "refresh_token",
                    "scope": rt.scopes.join(" "),
                    "client_id": rt.client_id,
                    "sub": rt.user_id,
                    "exp": rt.expires_at,
                    "iat": rt.issued_at,
                    "tid": rt.tenant_id,
                }));
            }
        }
        Ok(inactive())
    }
}
