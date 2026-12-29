//! Bearer token authentication for IAMS's own APIs, and UserInfo.

use std::collections::HashMap;
use std::time::Duration;

use iams_audit::{Event, Outcome};
use iams_core::model::{Role, User};
use iams_crypto::dpop::{self, DpopError};
use iams_crypto::jwt::{self, JwtError, Validation};
use iams_crypto::{Algorithm, Secret, VerifyingKey, b64};
use parking_lot::RwLock;
use serde_json::{Value, json};

use crate::authority::{
    Caller, Marked, Possession, Proof, Refusal, Sender, TokenOrigin, network_of,
};
use crate::claims::AccessClaims;
use crate::{
    ADMIN_SCOPES, Provider, ProviderError, SCOPE_EMAIL, SCOPE_OPENID, SCOPE_PROFILE, SameNetwork,
    alert,
};

/// Public keys, by what a mark says whose it is.
pub type KeyKeepers = RwLock<HashMap<String, VerifyingKey>>;

/// Of those, at most. If there are more, the rest is asked for again.
const MOST_KEEPERS: usize = 1_000;
/// Key keepers hear of each other every five seconds.
const ASKED_AGAIN: usize = 12;
const ASKED_AFTER: Duration = Duration::from_secs(1);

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
    /// The token goes with a key, and the caller hasn't shown to have it.
    Possession(DpopError),
    /// An administrator's token, used from another network.
    Elsewhere,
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
            Self::InvalidToken(_) | Self::InactiveUser | Self::Revoked | Self::Elsewhere => {
                r#"Bearer realm="iams", error="invalid_token""#.to_string()
            }
            Self::InsufficientScope(scope) => {
                format!(r#"Bearer realm="iams", error="insufficient_scope", scope="{scope}""#)
            }
            Self::Possession(_) => format!(
                r#"DPoP realm="iams", error="invalid_dpop_proof", algs="{}""#,
                dpop::ALGORITHMS.join(" ")
            ),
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
    /// What came with it to show that the caller has its key.
    pub possession: Option<Possession>,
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
            possession: self.possession.clone(),
        }))
    }

    /// Whether the sign-in included a second factor (a passkey counts).
    pub fn used_mfa(&self) -> bool {
        self.claims.used_mfa()
    }
}

/// What a request brings along to show who is calling.
#[derive(Debug, Clone, Default)]
pub struct Presented<'a> {
    /// The `Authorization` header.
    pub authorization: Option<&'a str>,
    /// Where it came from.
    pub sender: Sender,
}

impl<'a> From<Option<&'a str>> for Presented<'a> {
    fn from(authorization: Option<&'a str>) -> Self {
        Self {
            authorization,
            sender: Sender::default(),
        }
    }
}

/// The token in an `Authorization` header value, and whether it says that the
/// token goes with a key (RFC 9449, section 7.1).
pub fn access_token(header: Option<&str>) -> Option<(&str, bool)> {
    let (scheme, token) = header?.trim().split_once(' ')?;
    let has_key = scheme.eq_ignore_ascii_case("dpop");
    (has_key || scheme.eq_ignore_ascii_case("bearer"))
        .then(|| (token.trim(), has_key))
        .filter(|(t, _)| !t.is_empty())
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

    /// Whether a key keeper has made this access token. Its signature is good, but that
    /// says nothing if somebody has a copy of the keys.
    pub(crate) async fn is_from_a_keeper(&self, token: &str) -> Result<bool, ProviderError> {
        let json = jwt::payload(token).unwrap_or_default();
        let mark = Marked::read(&json);
        let is_known = mark.as_ref().is_some_and(|mark| {
            let known = self.key_keepers.read();
            known.get(mark.run()).is_some_and(|key| mark.is_by(key))
        });
        if is_known {
            return Ok(true);
        }
        for _ in 0..ASKED_AGAIN {
            match self.authority.origin_of_token(token.into()) {
                Ok(TokenOrigin::Keeper(key)) => {
                    let key = b64::decode(&key).unwrap_or_default();
                    let key = VerifyingKey::from_bytes(Algorithm::EdDSA, &key);
                    if let (Some(mark), Ok(key)) = (&mark, key) {
                        let known = &mut self.key_keepers.write();
                        if known.len() >= MOST_KEEPERS {
                            known.clear();
                        }
                        known.insert(mark.run().into(), key);
                    }
                    return Ok(true);
                }
                Ok(TokenOrigin::Enrolled | TokenOrigin::Older) => return Ok(true),
                Ok(TokenOrigin::Copy) | Err(Refusal::Expired | Refusal::Forbidden(_)) => {
                    return Ok(false);
                }
                // Another instance has just started, and this one hasn't heard of it yet.
                Ok(TokenOrigin::Unknown) => tokio::time::sleep(ASKED_AFTER).await,
                Err(e) => return Err(ProviderError::Internal(e.to_string())),
            }
        }
        Ok(false)
    }

    /// Authenticate a request to an IAMS API: valid token, required scope,
    /// and a user who still exists, is active and belongs to the token's tenant.
    pub async fn authenticate_bearer(
        &self,
        presented: impl Into<Presented<'_>>,
        required_scope: &'static str,
    ) -> Result<Result<Authenticated, BearerError>, ProviderError> {
        let Presented {
            authorization,
            sender,
        } = presented.into();
        let Some((token, has_key)) = access_token(authorization) else {
            return Ok(Err(BearerError::Missing));
        };
        let claims = match self.verify_access_token(token) {
            Ok(c) => c,
            Err(e) => {
                self.is_decoy(token, &sender).await?;
                return Ok(Err(BearerError::InvalidToken(e)));
            }
        };
        if !self.is_from_a_keeper(token).await? {
            return Ok(Err(BearerError::InvalidToken(JwtError::BadSignature)));
        }
        let found = self
            .user_as_it_is(claims.sub)
            .await?
            .filter(|(_, u)| (u.id, u.tenant_id) == (claims.sub, claims.tid) && u.is_active());
        let Some((user, now)) = found else {
            return Ok(Err(BearerError::InactiveUser));
        };
        // A role that was taken away a moment ago, too: whoever goes on from here looks at
        // what the store has.
        let has_roles = (&now.roles, &now.role_ends) == (&user.roles, &user.role_ends);
        if !self.still_counts(&now, claims.iat) || !has_roles {
            return Ok(Err(BearerError::Revoked));
        }
        if !claims.has_scope(required_scope) {
            return Ok(Err(BearerError::InsufficientScope(required_scope)));
        }
        // The token is genuine. Whether it was given to the caller is another
        // question.
        if let Err(e) = self.belongs_to(&claims, token, has_key, &sender).await? {
            self.report_stolen(&claims, &user, &e, sender.ip).await?;
            return Ok(Err(e));
        }
        Ok(Ok(Authenticated {
            claims,
            user,
            token: token.into(),
            possession: sender.possession,
        }))
    }

    /// The area of the admin API that a token is for, if it is a genuine one.
    /// [`Self::authenticate_bearer`] has the rest of the checks.
    pub fn admin_area(&self, authorization: Option<&str>) -> Option<&'static str> {
        let (token, _) = access_token(authorization)?;
        let claims = self.verify_access_token(token).ok()?;
        ADMIN_SCOPES.into_iter().find(|s| claims.has_scope(s))
    }

    async fn belongs_to(
        &self,
        claims: &AccessClaims,
        token: &str,
        has_key: bool,
        sender: &Sender,
    ) -> Result<Result<(), BearerError>, ProviderError> {
        let refused = |e| Ok(Err(BearerError::Possession(e)));
        match (&claims.cnf, &sender.possession) {
            (Some(cnf), Some(possession)) if has_key => {
                let now = self.now();
                let (issuer, admin_url) = (&self.config.issuer, &self.config.admin_url);
                let admin_url = admin_url.as_deref();
                let proof = match possession.verify(issuer, admin_url, Some(token), now) {
                    Ok(proof) => proof,
                    Err(e) => return refused(e),
                };
                if proof.key != cnf.jkt {
                    return refused(DpopError::BadSignature);
                }
                let once = format!("proof {}", proof.id);
                if !self.is_first(&once, proof.expires).await? {
                    return refused(DpopError::UsedBefore);
                }
            }
            // As an ordinary token, or without a proof, from somebody who has
            // no key.
            (Some(_), _) => return refused(DpopError::Malformed),
            (None, _) if has_key => return refused(DpopError::Malformed),
            (None, _) => {}
        }
        let here = || sender.ip.as_deref().and_then(network_of);
        if self.config.admin_same_network == SameNetwork::Always
            && claims.net.is_some()
            && claims.net != here()
        {
            return Ok(Err(BearerError::Elsewhere));
        }
        Ok(Ok(()))
    }

    /// Someone has a genuine token that isn't theirs. The owner should know,
    /// but not a thousand times.
    async fn report_stolen(
        &self,
        claims: &AccessClaims,
        user: &User,
        why: &BearerError,
        ip: Option<String>,
    ) -> Result<(), ProviderError> {
        let why = match why {
            BearerError::Elsewhere => "another network".to_string(),
            BearerError::Possession(e) => e.to_string(),
            _ => return Ok(()),
        };
        self.record(
            Event::new(&claims.client_id, "oauth.token_refused", Outcome::Denied)
                .tenant(user.tenant_id)
                .target(user.id)
                .ip(ip.clone())
                .detail("reason", why)
                .detail("jti", &claims.jti),
        )?;
        let once = format!("elsewhere {}", claims.jti);
        let until = claims.exp + self.config.leeway;
        let for_admins = ADMIN_SCOPES.iter().any(|s| claims.has_scope(s));
        if for_admins && self.is_news(&once, until).await {
            let kind = alert::AlertKind::TokenElsewhere;
            self.alert(user, kind, &alert::Visitor::from(ip)).await;
        }
        Ok(())
    }

    /// OIDC UserInfo response for the caller.
    pub async fn userinfo(
        &self,
        presented: impl Into<Presented<'_>>,
    ) -> Result<Result<Value, BearerError>, ProviderError> {
        let auth = match self.authenticate_bearer(presented, SCOPE_OPENID).await? {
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
        assert_eq!(access_token(Some("Bearer abc")), Some(("abc", false)));
        assert_eq!(access_token(Some("bearer   abc ")), Some(("abc", false)));
        assert_eq!(access_token(Some("DPoP abc")), Some(("abc", true)));
        assert_eq!(access_token(Some("Basic abc")), None);
        assert_eq!(access_token(Some("Bearer ")), None);
        assert_eq!(access_token(None), None);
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
