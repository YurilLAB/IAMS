//! `POST /token` and `POST /revoke`.

use base64::Engine;
use iams_audit::{Event, Outcome};
use iams_core::Redemption;
use iams_core::model::{ClientKind, OAuthClient, RefreshToken, User};
use iams_crypto::{Secret, hash, jwt, random};
use serde::{Deserialize, Serialize};

use crate::claims::{AccessClaims, IdClaims};
use crate::{
    Provider, ProviderError, SCOPE_EMAIL, SCOPE_OFFLINE_ACCESS, SCOPE_OPENID, SCOPE_PROFILE,
    parse_scopes,
};

/// Form body of a token request.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct TokenRequest {
    /// `authorization_code` or `refresh_token`.
    pub grant_type: Option<String>,
    /// Authorization code.
    pub code: Option<Secret>,
    /// Redirect URI used in the authorization request.
    pub redirect_uri: Option<String>,
    /// PKCE verifier.
    pub code_verifier: Option<Secret>,
    /// Refresh token.
    pub refresh_token: Option<Secret>,
    /// Optional narrower scope on refresh.
    pub scope: Option<String>,
    /// Client ID (public clients, or `client_secret_post`).
    pub client_id: Option<String>,
    /// Client secret (`client_secret_post`).
    pub client_secret: Option<Secret>,
}

/// Form body of a revocation request (RFC 7009).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RevokeRequest {
    /// Token to revoke.
    pub token: Option<Secret>,
    /// Ignored hint.
    pub token_type_hint: Option<String>,
    /// Client ID.
    pub client_id: Option<String>,
    /// Client secret.
    pub client_secret: Option<Secret>,
}

/// Successful token response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenResponse {
    /// JWT access token.
    pub access_token: String,
    /// Always `Bearer`.
    pub token_type: String,
    /// Access token lifetime in seconds.
    pub expires_in: u64,
    /// Granted scopes.
    pub scope: String,
    /// ID token, when `openid` was granted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    /// Rotating refresh token, when `offline_access` was granted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
}

/// An OAuth error response (RFC 6749 §5.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthError {
    /// Error code.
    pub error: &'static str,
    /// Human-readable description.
    pub description: &'static str,
    /// HTTP status.
    pub status: u16,
    /// Send `WWW-Authenticate: Basic` (client tried Basic auth).
    pub basic_challenge: bool,
}

impl OAuthError {
    fn new(error: &'static str, description: &'static str) -> Self {
        Self {
            error,
            description,
            status: 400,
            basic_challenge: false,
        }
    }

    fn invalid_client(basic: bool) -> Self {
        Self {
            error: "invalid_client",
            description: "client authentication failed",
            status: 401,
            basic_challenge: basic,
        }
    }

    fn invalid_grant(description: &'static str) -> Self {
        Self::new("invalid_grant", description)
    }

    /// `invalid_request` with a description.
    pub fn invalid_request(description: &'static str) -> Self {
        Self::new("invalid_request", description)
    }

    /// A public client called an endpoint reserved for confidential clients.
    pub fn invalid_client_public() -> Self {
        Self {
            error: "invalid_client",
            description: "this endpoint requires a confidential client",
            status: 401,
            basic_challenge: false,
        }
    }
}

/// Token endpoint failure.
#[derive(Debug)]
pub enum TokenError {
    /// Send this OAuth error to the client.
    OAuth(OAuthError),
    /// Internal failure: respond `500 server_error` and log.
    Internal(ProviderError),
}

impl From<OAuthError> for TokenError {
    fn from(e: OAuthError) -> Self {
        Self::OAuth(e)
    }
}

impl From<ProviderError> for TokenError {
    fn from(e: ProviderError) -> Self {
        Self::Internal(e)
    }
}

impl From<iams_core::StoreError> for TokenError {
    fn from(e: iams_core::StoreError) -> Self {
        Self::Internal(e.into())
    }
}

/// Credentials from an `Authorization: Basic` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BasicCredentials {
    /// Client ID.
    pub client_id: String,
    /// Client secret.
    pub client_secret: Secret,
}

/// Parse `Authorization: Basic ...` per RFC 6749 §2.3.1 (both halves are
/// form-urlencoded before base64).
pub fn parse_basic(header: &str) -> Option<BasicCredentials> {
    let (scheme, value) = header.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(value.trim())
        .ok()?;
    let decoded = String::from_utf8(decoded).ok()?;
    let (id, secret) = decoded.split_once(':')?;
    Some(BasicCredentials {
        client_id: form_decode(id)?,
        client_secret: form_decode(secret)?.into(),
    })
}

fn form_decode(s: &str) -> Option<String> {
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = s.get(i + 1..i + 3)?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 2;
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

fn valid_verifier(v: &str) -> bool {
    (43..=128).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// Whether a sign-in made at `auth_time` can still be turned into tokens.
///
/// Signing a user out revokes the refresh tokens that exist at that moment.
/// A code not yet redeemed, or a refresh racing with the sign-out, would slip
/// through, so the time of the sign-in itself is checked as well.
fn still_valid(user: &User, client: &OAuthClient, auth_time: u64) -> bool {
    user.is_active()
        && user.tenant_id == client.tenant_id
        && user.accepts_token_issued_at(auth_time)
}

/// Everything needed to mint a token set.
struct Grant<'a> {
    client: &'a OAuthClient,
    user: &'a User,
    scopes: Vec<String>,
    refresh_scopes: Vec<String>,
    auth_time: u64,
    amr: Vec<String>,
    nonce: Option<String>,
    family_id: String,
    refresh_expires_at: Option<u64>,
}

impl Provider {
    /// Authenticate the calling client.
    pub async fn authenticate_client(
        &self,
        client_id: Option<&str>,
        client_secret: Option<&str>,
        basic: Option<BasicCredentials>,
    ) -> Result<OAuthClient, TokenError> {
        let via_basic = basic.is_some();
        let (id, secret) = match (basic, client_secret) {
            (Some(_), Some(_)) => {
                return Err(OAuthError::new(
                    "invalid_request",
                    "use exactly one client authentication method",
                )
                .into());
            }
            (Some(b), None) => {
                if client_id.is_some_and(|id| id != b.client_id) {
                    return Err(OAuthError::new("invalid_request", "client_id mismatch").into());
                }
                (b.client_id, Some(b.client_secret))
            }
            (None, secret) => {
                let id = client_id.ok_or(OAuthError::invalid_client(false))?;
                (id.to_string(), secret.map(Secret::from))
            }
        };
        let fail = |reason: &str| -> Result<OAuthClient, TokenError> {
            self.record(
                Event::new(
                    id.chars().take(128).collect::<String>(),
                    "oauth.client_auth",
                    Outcome::Failure,
                )
                .detail("reason", reason),
            )?;
            Err(OAuthError::invalid_client(via_basic).into())
        };
        let Some(client) = self.store.client(&id).await? else {
            return fail("unknown_client");
        };
        match (&client.kind, secret) {
            (ClientKind::Public, None) => Ok(client),
            (ClientKind::Public, Some(_)) => fail("secret_sent_by_public_client"),
            (ClientKind::Confidential { .. }, None) => fail("missing_secret"),
            (ClientKind::Confidential { secret_hash }, Some(s)) => {
                if self.verify_secret(&s, Some(secret_hash)).await {
                    Ok(client)
                } else {
                    fail("bad_secret")
                }
            }
        }
    }

    /// Token endpoint.
    pub async fn token(
        &self,
        req: TokenRequest,
        basic: Option<BasicCredentials>,
        ip: Option<String>,
    ) -> Result<TokenResponse, TokenError> {
        let client = self
            .authenticate_client(
                req.client_id.as_deref(),
                req.client_secret.as_deref(),
                basic,
            )
            .await?;
        match req.grant_type.as_deref() {
            Some("authorization_code") => self.grant_code(&client, &req, ip).await,
            Some("refresh_token") => self.grant_refresh(&client, &req, ip).await,
            Some(_) => Err(OAuthError::new(
                "unsupported_grant_type",
                "only authorization_code and refresh_token are supported",
            )
            .into()),
            None => Err(OAuthError::new("invalid_request", "grant_type is required").into()),
        }
    }

    async fn grant_code(
        &self,
        client: &OAuthClient,
        req: &TokenRequest,
        ip: Option<String>,
    ) -> Result<TokenResponse, TokenError> {
        let (Some(code), Some(redirect_uri), Some(verifier)) = (
            req.code.as_deref(),
            req.redirect_uri.as_deref(),
            req.code_verifier.as_deref(),
        ) else {
            return Err(OAuthError::new(
                "invalid_request",
                "code, redirect_uri and code_verifier are required",
            )
            .into());
        };
        if !valid_verifier(verifier) {
            return Err(OAuthError::new("invalid_request", "code_verifier is malformed").into());
        }
        let code_hash = hash::fingerprint(code);
        let issued = match self.store.redeem_code(&code_hash).await? {
            Redemption::Fresh(c) => c,
            Redemption::Missing => return Err(OAuthError::invalid_grant("unknown code").into()),
            Redemption::Replayed(c) => {
                // RFC 6749 §4.1.2: revoke everything issued from this code.
                let revoked = self.store.revoke_family(&c.code_hash).await?;
                self.record(
                    Event::new(&client.client_id, "oauth.code_replay", Outcome::Denied)
                        .tenant(c.tenant_id)
                        .target(c.user_id)
                        .ip(ip)
                        .detail("revoked_refresh_tokens", revoked),
                )?;
                return Err(OAuthError::invalid_grant("code already used").into());
            }
        };
        let now = self.now();
        let checks = [
            (
                issued.client_id == client.client_id,
                "code was issued to another client",
            ),
            (now <= issued.expires_at, "code expired"),
            (issued.redirect_uri == redirect_uri, "redirect_uri mismatch"),
            (
                hash::ct_eq(
                    hash::pkce_s256(verifier).as_bytes(),
                    issued.code_challenge.as_bytes(),
                ),
                "PKCE verification failed",
            ),
        ];
        if let Some((_, why)) = checks.iter().find(|(ok, _)| !ok) {
            self.record(
                Event::new(&client.client_id, "oauth.token", Outcome::Failure)
                    .tenant(issued.tenant_id)
                    .target(issued.user_id)
                    .ip(ip)
                    .detail("grant_type", "authorization_code")
                    .detail("reason", why),
            )?;
            return Err(OAuthError::invalid_grant(why).into());
        }
        let user = self
            .store
            .user(issued.user_id)
            .await?
            .filter(|u| still_valid(u, client, issued.auth_time))
            .ok_or(OAuthError::invalid_grant("sign-in is no longer valid"))?;

        let response = self
            .issue(Grant {
                client,
                user: &user,
                refresh_scopes: issued.scopes.clone(),
                scopes: issued.scopes,
                auth_time: issued.auth_time,
                amr: issued.amr,
                nonce: issued.nonce,
                family_id: issued.code_hash,
                refresh_expires_at: None,
            })
            .await?;
        self.record(
            Event::new(&client.client_id, "oauth.token", Outcome::Success)
                .tenant(user.tenant_id)
                .target(user.id)
                .ip(ip)
                .detail("grant_type", "authorization_code"),
        )?;
        Ok(response)
    }

    async fn grant_refresh(
        &self,
        client: &OAuthClient,
        req: &TokenRequest,
        ip: Option<String>,
    ) -> Result<TokenResponse, TokenError> {
        let Some(presented) = req.refresh_token.as_deref() else {
            return Err(OAuthError::new("invalid_request", "refresh_token is required").into());
        };
        let rt = match self
            .store
            .consume_refresh(&hash::fingerprint(presented))
            .await?
        {
            Redemption::Fresh(t) => t,
            Redemption::Missing => {
                return Err(OAuthError::invalid_grant("unknown refresh token").into());
            }
            Redemption::Replayed(t) => {
                let revoked = self.store.revoke_family(&t.family_id).await?;
                self.record(
                    Event::new(&client.client_id, "oauth.refresh_reuse", Outcome::Denied)
                        .tenant(t.tenant_id)
                        .target(t.user_id)
                        .ip(ip)
                        .detail("revoked_refresh_tokens", revoked),
                )?;
                return Err(OAuthError::invalid_grant("refresh token already used").into());
            }
        };
        if rt.client_id != client.client_id {
            // A stolen token presented by another client: kill the family.
            self.store.revoke_family(&rt.family_id).await?;
            self.record(
                Event::new(
                    &client.client_id,
                    "oauth.refresh_wrong_client",
                    Outcome::Denied,
                )
                .tenant(rt.tenant_id)
                .target(rt.user_id)
                .ip(ip),
            )?;
            return Err(
                OAuthError::invalid_grant("refresh token was issued to another client").into(),
            );
        }
        // Checked here as well, for tokens issued before a setting changed.
        let password_due = self.password_due_at(rt.auth_time, &rt.amr);
        if self.now() >= rt.expires_at.min(password_due) {
            return Err(OAuthError::invalid_grant("refresh token expired").into());
        }
        let scopes = match req.scope.as_deref() {
            Some(s) => {
                let wanted = parse_scopes(s);
                if wanted.is_empty() || wanted.iter().any(|w| !rt.scopes.contains(w)) {
                    return Err(OAuthError::new(
                        "invalid_scope",
                        "requested scope exceeds the original grant",
                    )
                    .into());
                }
                wanted
            }
            None => rt.scopes.clone(),
        };
        let user = self
            .store
            .user(rt.user_id)
            .await?
            .filter(|u| still_valid(u, client, rt.auth_time))
            .ok_or(OAuthError::invalid_grant("sign-in is no longer valid"))?;

        let response = self
            .issue(Grant {
                client,
                user: &user,
                scopes,
                refresh_scopes: rt.scopes,
                auth_time: rt.auth_time,
                amr: rt.amr,
                nonce: None,
                family_id: rt.family_id,
                refresh_expires_at: Some(rt.expires_at),
            })
            .await?;
        self.record(
            Event::new(&client.client_id, "oauth.token", Outcome::Success)
                .tenant(user.tenant_id)
                .target(user.id)
                .ip(ip)
                .detail("grant_type", "refresh_token"),
        )?;
        Ok(response)
    }

    /// When someone who signed in with a password has to do so again. It can
    /// only be compared with newly leaked ones while it is being typed: what
    /// is stored is a hash made to be useless for that.
    fn password_due_at(&self, auth_time: u64, amr: &[String]) -> u64 {
        if self.breached.is_some() && amr.iter().any(|m| m == "pwd") {
            auth_time.saturating_add(self.config.password_recheck)
        } else {
            u64::MAX
        }
    }

    async fn issue(&self, g: Grant<'_>) -> Result<TokenResponse, ProviderError> {
        let now = self.now();
        let iss = self.config.issuer.clone();
        let has = |s: &str| g.scopes.iter().any(|x| x == s);
        let scope = g.scopes.join(" ");

        let access_token = jwt::encode(
            self.keys.active(),
            jwt::TYP_ACCESS_TOKEN,
            &AccessClaims {
                iss: iss.clone(),
                sub: g.user.id,
                aud: iss.clone(),
                exp: now + self.config.access_token_ttl,
                iat: now,
                jti: random::token(),
                client_id: g.client.client_id.clone(),
                scope: scope.clone(),
                tid: g.user.tenant_id,
                auth_time: g.auth_time,
                amr: g.amr.clone(),
            },
        );

        let id_token = has(SCOPE_OPENID).then(|| {
            jwt::encode(
                self.keys.active(),
                jwt::TYP_ID_TOKEN,
                &IdClaims {
                    iss: iss.clone(),
                    sub: g.user.id,
                    aud: g.client.client_id.clone(),
                    azp: g.client.client_id.clone(),
                    exp: now + self.config.id_token_ttl,
                    iat: now,
                    auth_time: g.auth_time,
                    nonce: g.nonce.clone(),
                    amr: g.amr.clone(),
                    tid: g.user.tenant_id,
                    preferred_username: has(SCOPE_PROFILE).then(|| g.user.username.clone()),
                    name: if has(SCOPE_PROFILE) {
                        g.user.display_name.clone()
                    } else {
                        None
                    },
                    email: if has(SCOPE_EMAIL) {
                        g.user.email.clone()
                    } else {
                        None
                    },
                },
            )
        });

        let refresh_token = if g.refresh_scopes.iter().any(|s| s == SCOPE_OFFLINE_ACCESS) {
            let token = random::token();
            self.store
                .put_refresh(RefreshToken {
                    token_hash: hash::fingerprint(&token),
                    family_id: g.family_id,
                    client_id: g.client.client_id.clone(),
                    tenant_id: g.user.tenant_id,
                    user_id: g.user.id,
                    scopes: g.refresh_scopes,
                    auth_time: g.auth_time,
                    issued_at: now,
                    expires_at: g
                        .refresh_expires_at
                        .unwrap_or(now + self.config.refresh_token_ttl)
                        .min(self.password_due_at(g.auth_time, &g.amr)),
                    amr: g.amr,
                    consumed: false,
                    revoked: false,
                })
                .await?;
            Some(token)
        } else {
            None
        };

        Ok(TokenResponse {
            access_token,
            token_type: "Bearer".into(),
            expires_in: self.config.access_token_ttl,
            scope,
            id_token,
            refresh_token,
        })
    }

    /// Revocation endpoint (RFC 7009). Revoking a refresh token revokes its
    /// whole family. Unknown tokens and tokens of other clients are ignored
    /// without telling the caller.
    pub async fn revoke(
        &self,
        req: RevokeRequest,
        basic: Option<BasicCredentials>,
        ip: Option<String>,
    ) -> Result<(), TokenError> {
        let client = self
            .authenticate_client(
                req.client_id.as_deref(),
                req.client_secret.as_deref(),
                basic,
            )
            .await?;
        let Some(token) = req.token.as_deref() else {
            return Err(OAuthError::new("invalid_request", "token is required").into());
        };
        if let Some(rt) = self.store.refresh(&hash::fingerprint(token)).await? {
            if rt.client_id == client.client_id {
                let n = self.store.revoke_family(&rt.family_id).await?;
                self.record(
                    Event::new(&client.client_id, "oauth.revoke", Outcome::Success)
                        .tenant(rt.tenant_id)
                        .target(rt.user_id)
                        .ip(ip)
                        .detail("revoked_refresh_tokens", n),
                )?;
            } else {
                self.record(
                    Event::new(&client.client_id, "oauth.revoke", Outcome::Denied)
                        .tenant(rt.tenant_id)
                        .ip(ip)
                        .detail("reason", "token belongs to another client"),
                )?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_header_parsing() {
        let header = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("my%20app:s3cr%3At")
        );
        assert_eq!(
            parse_basic(&header),
            Some(BasicCredentials {
                client_id: "my app".into(),
                client_secret: "s3cr:t".into(),
            })
        );
        assert_eq!(parse_basic("Bearer abc"), None);
        assert_eq!(parse_basic("Basic !!!"), None);
        assert_eq!(
            parse_basic(&format!(
                "basic {}",
                base64::engine::general_purpose::STANDARD.encode("nocolon")
            )),
            None
        );
        assert_eq!(
            parse_basic(&format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode("a:%zz")
            )),
            None
        );
    }

    #[test]
    fn verifier_rules() {
        assert!(valid_verifier(&"a".repeat(43)));
        assert!(valid_verifier(&"a-._~".repeat(20)));
        assert!(!valid_verifier(&"a".repeat(42)));
        assert!(!valid_verifier(&"a".repeat(129)));
        assert!(!valid_verifier(&format!("{}+", "a".repeat(43))));
    }
}
