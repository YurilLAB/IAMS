//! `POST /token` and `POST /revoke`.

use base64::Engine;
use iams_audit::{Event, Outcome};
use iams_core::model::{ClientKind, KnownDevice, OAuthClient, RefreshToken, User};
use iams_core::{Redemption, StoreError, UserId};
use iams_crypto::dpop::DpopError;
use iams_crypto::issued::series_of;
use iams_crypto::{Secret, client_key, hash};
use serde::{Deserialize, Serialize};

use crate::alert::{AlertKind, Visitor};
use crate::authority::policies::{Device, Missing};
use crate::authority::{
    CONFIRM_FOR_SECS, Confirmed, DECOY, FreshRefreshToken, Proof, Refusal, Sender, Tokens,
    Unconfirmed, reason,
};
use crate::defence::APPLICATION_ELSEWHERE;
use crate::login::FLOW_RETRIES;
use crate::{ADMIN_SCOPES, Provider, ProviderError, parse_scopes};

/// The grant type by which a browser goes on with a sign-in that its user has confirmed.
/// The administrator console has it.
pub const CONFIRM_BROWSER: &str = "urn:iams:confirm-browser";

/// Form body of a token request.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct TokenRequest {
    /// `authorization_code`, `refresh_token` or [`CONFIRM_BROWSER`].
    pub grant_type: Option<String>,
    /// Authorization code.
    pub code: Option<Secret>,
    /// Redirect URI used in the authorization request.
    pub redirect_uri: Option<String>,
    /// PKCE verifier.
    pub code_verifier: Option<Secret>,
    /// Refresh token.
    pub refresh_token: Option<Secret>,
    /// The sign-in that waits, for [`CONFIRM_BROWSER`].
    pub waiting: Option<Secret>,
    /// What the browser has made of the code in the message, for the same.
    pub answer: Option<String>,
    /// Optional narrower scope on refresh.
    pub scope: Option<String>,
    /// Client ID (public clients, or `client_secret_post`).
    pub client_id: Option<String>,
    /// Client secret (`client_secret_post`).
    pub client_secret: Option<Secret>,
    /// What `client_assertion` is (`private_key_jwt`).
    pub client_assertion_type: Option<String>,
    /// What the application has signed to say who it is.
    pub client_assertion: Option<Secret>,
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
    /// What `client_assertion` is.
    pub client_assertion_type: Option<String>,
    /// What the application has signed to say who it is.
    pub client_assertion: Option<Secret>,
}

/// How an application says who it is: with one of these, or only with its
/// `client_id` if it is a public one.
#[derive(Debug, Default)]
pub struct ClientAuth<'a> {
    /// `client_id`
    pub id: Option<&'a str>,
    /// `client_secret`
    pub secret: Option<&'a str>,
    /// `client_assertion_type`
    pub assertion_type: Option<&'a str>,
    /// `client_assertion`
    pub assertion: Option<&'a str>,
    /// `Authorization: Basic`
    pub basic: Option<BasicCredentials>,
}

/// What of that it has sent.
enum Shown<'a> {
    Nothing,
    Secret(Secret),
    Assertion(&'a str),
}

/// Successful token response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenResponse {
    /// JWT access token.
    pub access_token: String,
    /// `Bearer`, or `DPoP` if the token goes with the application's key.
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

    fn invalid_proof(why: DpopError) -> Self {
        let description = match why {
            DpopError::WrongTime => "the DPoP proof is from another time; is the clock right?",
            DpopError::WrongRequest => "the DPoP proof is for another address or method",
            _ => "the DPoP proof is not valid",
        };
        Self::new("invalid_dpop_proof", description)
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
    /// There is a message on its way to the owner of the account. With what is in it, the
    /// browser can go on.
    Unconfirmed {
        /// For the browser to keep.
        waiting: String,
        /// So many seconds.
        expires_in: u64,
    },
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
        match e {
            ProviderError::Busy => Self::OAuth(OAuthError {
                error: "temporarily_unavailable",
                description: "too many secrets are being checked; try again in a moment",
                status: 503,
                basic_challenge: false,
            }),
            e if e.is_passing() => Self::OAuth(OAuthError {
                error: "temporarily_unavailable",
                description: "IAMS can't answer that at the moment; try again in some seconds",
                status: 503,
                basic_challenge: false,
            }),
            e => Self::Internal(e),
        }
    }
}

impl From<iams_core::StoreError> for TokenError {
    fn from(e: iams_core::StoreError) -> Self {
        ProviderError::from(e).into()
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

/// What a stranger calls themselves, for the audit log. A mistake in the settings
/// of an application should be easy to find there, but nobody gets to write
/// sentences into it, which a person or an AI might take for instructions.
fn client_id_or_not(id: &str) -> &str {
    let could_be = (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b));
    if could_be { id } else { "not a client_id" }
}

fn valid_verifier(v: &str) -> bool {
    (43..=128).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// For the log. Somebody has used something twice, which has to be there even if the store can't
/// revoke anything at the moment.
fn how_many(revoked: &Result<usize, StoreError>) -> String {
    match revoked {
        Ok(n) => n.to_string(),
        Err(_) => "unknown, the store has failed".into(),
    }
}

impl Provider {
    /// Authenticate the calling client.
    pub async fn authenticate_client(
        &self,
        auth: ClientAuth<'_>,
        sender: &Sender,
    ) -> Result<OAuthClient, TokenError> {
        let from = sender.ip.as_deref();
        let via_basic = auth.basic.is_some();
        let assertion = match (auth.assertion_type, auth.assertion) {
            (None, None) => None,
            (Some(client_key::ASSERTION_TYPE), Some(assertion)) => Some(assertion),
            _ => {
                return Err(OAuthError::new(
                    "invalid_request",
                    "client_assertion needs the client_assertion_type for JWTs",
                )
                .into());
            }
        };
        let (id, shown) = match (auth.basic, auth.secret, assertion) {
            (None, None, None) => (None, Shown::Nothing),
            (Some(b), None, None) => (Some(b.client_id), Shown::Secret(b.client_secret)),
            (None, Some(secret), None) => (None, Shown::Secret(secret.into())),
            // Nobody has checked yet whether that is true.
            (None, None, Some(assertion)) => (
                client_key::claimed_client(assertion),
                Shown::Assertion(assertion),
            ),
            _ => {
                return Err(OAuthError::new(
                    "invalid_request",
                    "use exactly one client authentication method",
                )
                .into());
            }
        };
        let id = match (id, auth.id) {
            (Some(id), Some(other)) if id != other => {
                return Err(OAuthError::new("invalid_request", "client_id mismatch").into());
            }
            (Some(id), _) => id,
            (None, Some(id)) => id.to_string(),
            (None, None) => return Err(OAuthError::invalid_client(false).into()),
        };
        let fail = async |reason: &str, shown: Shown<'_>| -> Result<OAuthClient, TokenError> {
            let decoy = match shown {
                Shown::Secret(secret) => self.is_decoy(&secret, sender).await?,
                Shown::Assertion(_) | Shown::Nothing => false,
            };
            let reason = if decoy { DECOY } else { reason };
            self.record(
                Event::new(client_id_or_not(&id), "oauth.client_auth", Outcome::Failure)
                    .ip(from.map(String::from))
                    .detail("reason", reason),
            )?;
            Err(OAuthError::invalid_client(via_basic).into())
        };
        let Some(client) = self.store.client(&id).await? else {
            let decoy = self.authority.decoy_client().map_err(ProviderError::from)?;
            if let Shown::Secret(secret) = &shown
                && id == decoy
            {
                self.check_no_secret(secret, from).await?;
            }
            return fail("unknown_client", shown).await;
        };
        match (&client.kind, shown) {
            (ClientKind::Public, Shown::Nothing) => return Ok(client),
            (ClientKind::Public, shown) => {
                return fail("secret_sent_by_public_client", shown).await;
            }
            (ClientKind::Confidential { secret_hash }, Shown::Secret(s)) => {
                let is_right = self.check_client_secret(&client, secret_hash, &s, from);
                if !is_right.await? {
                    return fail("bad_secret", Shown::Secret(s)).await;
                }
            }
            (ClientKind::Confidential { .. }, shown) => return fail("missing_secret", shown).await,
            (ClientKind::Keys { .. }, Shown::Assertion(assertion)) => {
                let asked = self
                    .authority
                    .check_client_assertion(client.clone(), assertion.into());
                let once = match asked.map_err(ProviderError::from)? {
                    Ok(once) => once,
                    Err(why) => return fail(&why, Shown::Nothing).await,
                };
                let what = format!("assertion {}", once.what);
                if !self.is_first(&what, once.until).await? {
                    return fail("assertion_used_before", Shown::Nothing).await;
                }
            }
            // A secret from before it had a key, for example.
            (ClientKind::Keys { .. }, shown) => return fail("missing_assertion", shown).await,
            // It has no business here.
            (ClientKind::Saml(_), shown) => return fail("knows_only_saml", shown).await,
        }
        if !client.may_be_at(from) {
            // Somebody has it who shouldn't. They hear the same as if it were
            // wrong.
            self.record(
                Event::new(&client.client_id, APPLICATION_ELSEWHERE, Outcome::Denied)
                    .tenant(client.tenant_id)
                    .target(&client.client_id)
                    .ip(from.map(String::from))
                    .detail("application", &client.name),
            )?;
            return fail("wrong_network", Shown::Nothing).await;
        }
        Ok(client)
    }

    /// Whether a sign-in made at `auth_time` can still be turned into tokens.
    ///
    /// Signing a user out revokes the refresh tokens that exist at that moment.
    /// A code not yet redeemed, or a refresh racing with the sign-out, would slip
    /// through, so the time of the sign-in itself is checked as well.
    pub(crate) fn still_valid(&self, user: &User, client: &OAuthClient, auth_time: u64) -> bool {
        user.is_active() && user.tenant_id == client.tenant_id && self.still_counts(user, auth_time)
    }

    /// Token endpoint.
    pub async fn token(
        &self,
        req: TokenRequest,
        basic: Option<BasicCredentials>,
        sender: impl Into<Sender>,
    ) -> Result<TokenResponse, TokenError> {
        let sender = sender.into();
        // Before a code or refresh token is used up, so that a clock which is
        // wrong costs nobody their sign-in.
        if let Some(possession) = &sender.possession {
            let (issuer, admin_url) = (&self.config.issuer, self.config.admin_url.as_deref());
            if let Err(e) = possession.verify(issuer, admin_url, None, self.now()) {
                return Err(OAuthError::invalid_proof(e).into());
            }
        }
        let client = self
            .authenticate_client(
                ClientAuth {
                    id: req.client_id.as_deref(),
                    secret: req.client_secret.as_deref(),
                    assertion_type: req.client_assertion_type.as_deref(),
                    assertion: req.client_assertion.as_deref(),
                    basic,
                },
                &sender,
            )
            .await?;
        match req.grant_type.as_deref() {
            Some("authorization_code") => self.grant_code(&client, &req, sender).await,
            Some("refresh_token") => self.grant_refresh(&client, &req, sender).await,
            Some(CONFIRM_BROWSER) => self.grant_confirmed(&client, &req, sender).await,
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
        sender: Sender,
    ) -> Result<TokenResponse, TokenError> {
        let ip = sender.ip.clone();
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
                // RFC 6749 §4.1.2: revoke everything issued from this code,
                // even if that is only just happening.
                let revoked = self.store.revoke_family(&c.code_hash, self.now()).await;
                self.record(
                    Event::new(&client.client_id, "oauth.code_replay", Outcome::Denied)
                        .tenant(c.tenant_id)
                        .target(c.user_id)
                        .ip(ip)
                        .detail("revoked_refresh_tokens", how_many(&revoked)),
                )?;
                revoked?;
                return Err(OAuthError::invalid_grant("code already used").into());
            }
        };
        let now = self.now();
        let checks = [
            (
                issued.client_id == client.client_id,
                "code was issued to another client",
            ),
            (
                now <= issued.expires_at && !issued.grant.is_empty(),
                "code expired",
            ),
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
            .filter(|u| self.still_valid(u, client, issued.auth_time))
            .ok_or(OAuthError::invalid_grant("sign-in is no longer valid"))?;

        let tokens = self.authority.redeem_code(
            issued.grant,
            code.to_string(),
            verifier.to_string(),
            redirect_uri.to_string(),
            Box::new(user),
            client.clone(),
            sender,
        );
        let tokens = self.or_report(
            tokens,
            client,
            issued.user_id,
            &issued.code_hash,
            false,
            ip.clone(),
        );
        let tokens = tokens.await?;
        if tokens.elsewhere {
            let visitor = Visitor::from(ip.clone());
            self.tell_that_code_was_elsewhere(issued.user_id, client, &visitor)
                .await?;
        }
        let now = self.now();
        let (user, scope) = (issued.user_id, issued.scopes.join(" "));
        self.respond(tokens, client, user, scope, ip, |fresh| RefreshToken {
            token_hash: hash::fingerprint(&fresh.token),
            family_id: issued.code_hash,
            mark: series_of(&fresh.token).unwrap_or_default(),
            client_id: issued.client_id,
            tenant_id: issued.tenant_id,
            user_id: issued.user_id,
            scopes: issued.scopes.clone(),
            auth_time: issued.auth_time,
            amr: issued.amr,
            issued_at: fresh.approved_issue.unwrap_or(now),
            expires_at: fresh.expires_at,
            consumed: false,
            revoked: false,
            grant: fresh.grant.clone(),
        })
        .await
    }

    /// The browser has what the message to the owner of the account said.
    async fn grant_confirmed(
        &self,
        client: &OAuthClient,
        req: &TokenRequest,
        sender: Sender,
    ) -> Result<TokenResponse, TokenError> {
        let ip = sender.ip.clone();
        let (Some(waiting), Some(answer)) = (req.waiting.as_deref(), req.answer.as_deref()) else {
            return Err(OAuthError::invalid_request("waiting and answer are required").into());
        };
        let over = || OAuthError::invalid_grant("it is too late for this; sign in again");
        let user = match self.authority.who_waits(waiting.into()) {
            Ok(id) => self.store.user(id).await?,
            Err(Refusal::Expired) => None,
            Err(e) => return Err(ProviderError::Refused(e).into()),
        };
        let user = user.filter(|u| u.is_active() && u.tenant_id == client.tenant_id);
        let user = user.ok_or_else(over)?;
        let id = user.id;
        let confirmed = self.authority.confirm_browser(
            waiting.into(),
            answer.into(),
            Box::new(user),
            client.clone(),
            sender,
        );
        let Confirmed {
            key,
            tokens,
            scopes,
        } = match confirmed {
            Ok(confirmed) => confirmed,
            Err(Refusal::Expired) => return Err(over().into()),
            Err(Refusal::Wrong(why)) => {
                return Err(match why.as_str() {
                    reason::NO_CODE => OAuthError::invalid_grant(
                        "the link is from another message; open the one that came last",
                    ),
                    reason::OTHER_BROWSER => OAuthError::invalid_grant(
                        "another browser than this one has signed in with your account; your \
                         administrators have been told",
                    ),
                    _ => OAuthError::invalid_grant("the browser has to show its key"),
                }
                .into());
            }
            Err(e) => {
                let e = self.or_report(Err(e), client, id, "", false, ip).await;
                return Err(e.err().unwrap_or_else(|| over().into()));
            }
        };
        // At any other instance, too.
        let what = format!("browser {}", hash::fingerprint(waiting));
        let until = self.now() + CONFIRM_FOR_SECS;
        if !self.is_first(&what, until).await? {
            return Err(over().into());
        }
        self.keep_key(id, key).await?;
        // The console has no use for another one.
        let refresh = None;
        Ok(self
            .answer(Tokens { refresh, ..tokens }, id, scopes.join(" "))
            .await)
    }

    /// Keep the key of a browser with the account of whoever has confirmed it.
    async fn keep_key(&self, id: UserId, key: KnownDevice) -> Result<(), ProviderError> {
        for _ in 0..FLOW_RETRIES {
            let Some(before) = self.store.user(id).await? else {
                break;
            };
            let mut user = before.clone();
            user.remember_key(key.clone());
            match self.save_user(&before, user, Proof::Nothing).await {
                Err(ProviderError::Store(StoreError::Conflict(_))) => {}
                done => return done.map(drop),
            }
        }
        // They have to confirm it once more the next time.
        Ok(())
    }

    /// Send the owner of the account what it takes to confirm their browser.
    async fn ask_to_confirm(
        &self,
        id: UserId,
        client: &OAuthClient,
        asked: Unconfirmed,
        ip: Option<String>,
    ) -> Result<TokenError, ProviderError> {
        let Unconfirmed {
            waiting,
            code,
            expires_in,
        } = asked;
        let kind = AlertKind::ConfirmBrowser {
            code,
            page: client.redirect_uris.first().cloned().unwrap_or_default(),
        };
        let is_on_its_way = match self.store.user(id).await? {
            Some(user) => self.try_alert(&user, kind, &Visitor::from(ip)).await,
            None => false,
        };
        Ok(if is_on_its_way {
            TokenError::Unconfirmed {
                waiting,
                expires_in,
            }
        } else {
            let why = "you have to confirm this browser by e-mail, and there can't be a message \
                       for you now; try again later";
            OAuthError::invalid_grant(why).into()
        })
    }

    async fn grant_refresh(
        &self,
        client: &OAuthClient,
        req: &TokenRequest,
        sender: Sender,
    ) -> Result<TokenResponse, TokenError> {
        let ip = sender.ip.clone();
        let Some(presented) = req.refresh_token.as_deref() else {
            return Err(OAuthError::new("invalid_request", "refresh_token is required").into());
        };
        let fingerprint = hash::fingerprint(presented);
        let used = match self.store.consume_refresh(&fingerprint).await? {
            Redemption::Fresh(t) => Ok(t),
            Redemption::Replayed(t) => Err(t),
            // Only the last ones are kept. A thief who renews often enough must
            // not be able to make the owner's look unknown.
            Redemption::Missing => match self.family_of(presented).await? {
                Some(t) => Err(t),
                None => {
                    self.is_decoy(presented, &sender).await?;
                    return Err(OAuthError::invalid_grant("unknown refresh token").into());
                }
            },
        };
        let rt = match used {
            Ok(t) => t,
            Err(t) => {
                let revoked = self.store.revoke_family(&t.family_id, self.now()).await;
                self.record(
                    Event::new(&client.client_id, "oauth.refresh_reuse", Outcome::Denied)
                        .tenant(t.tenant_id)
                        .target(t.user_id)
                        .ip(ip)
                        .detail("revoked_refresh_tokens", how_many(&revoked)),
                )?;
                revoked?;
                return Err(OAuthError::invalid_grant("refresh token already used").into());
            }
        };
        if rt.client_id != client.client_id {
            // A stolen token presented by another client: kill the family.
            let revoked = self.store.revoke_family(&rt.family_id, self.now()).await;
            self.record(
                Event::new(
                    &client.client_id,
                    "oauth.refresh_wrong_client",
                    Outcome::Denied,
                )
                .tenant(rt.tenant_id)
                .target(rt.user_id)
                .ip(ip)
                .detail("revoked_refresh_tokens", how_many(&revoked)),
            )?;
            revoked?;
            return Err(
                OAuthError::invalid_grant("refresh token was issued to another client").into(),
            );
        }
        if self.now() >= rt.expires_at {
            return Err(OAuthError::invalid_grant("refresh token expired").into());
        }
        if rt.grant.is_empty() {
            let why = "refresh token is from an older version of IAMS";
            return Err(OAuthError::invalid_grant(why).into());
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
            .filter(|u| self.still_valid(u, client, rt.auth_time))
            .ok_or(OAuthError::invalid_grant("sign-in is no longer valid"))?;

        let for_admins = rt.scopes.iter().any(|s| ADMIN_SCOPES.contains(&&**s));
        let tokens = self.authority.refresh(
            rt.grant.clone(),
            presented.to_string(),
            scopes.clone(),
            Box::new(user),
            client.clone(),
            sender,
        );
        let tokens = self.or_report(
            tokens,
            client,
            rt.user_id,
            &rt.family_id,
            for_admins,
            ip.clone(),
        );
        let tokens = tokens.await?;
        let now = self.now();
        let (user, scope) = (rt.user_id, scopes.join(" "));
        self.respond(tokens, client, user, scope, ip, |fresh| RefreshToken {
            token_hash: hash::fingerprint(&fresh.token),
            mark: series_of(&fresh.token).unwrap_or_default(),
            issued_at: fresh.approved_issue.unwrap_or(now),
            expires_at: fresh.expires_at,
            consumed: false,
            revoked: false,
            grant: fresh.grant.clone(),
            ..rt
        })
        .await
    }

    /// Some token of the same sign-in as this one, which nobody knows any more.
    async fn family_of(&self, token: &str) -> Result<Option<RefreshToken>, ProviderError> {
        Ok(match series_of(token) {
            Some(mark) => self.store.family_marked(&mark).await?,
            None => None,
        })
    }

    /// The tokens, or what to tell the application. If somebody else has its
    /// refresh token, that is the end of it.
    async fn or_report(
        &self,
        answer: Result<Tokens, Refusal>,
        client: &OAuthClient,
        user: UserId,
        family: &str,
        tell_owner: bool,
        ip: Option<String>,
    ) -> Result<Tokens, TokenError> {
        let why = match answer {
            Ok(tokens) => return Ok(tokens),
            Err(Refusal::Failed(why)) => {
                return Err(ProviderError::Refused(Refusal::Failed(why)).into());
            }
            Err(Refusal::Wrong(why)) => why,
            Err(Refusal::Policy { missing, .. }) => {
                // On record already. An application that tries again gets no other answer,
                // so its user signs in again when they may.
                self.store.revoke_family(family, self.now()).await?;
                let why = match missing {
                    Missing::Device(Device::Confirmed) => {
                        "a policy of the organisation takes the IAMS console, in a browser that \
                         you confirm by e-mail; without an address, you can't"
                    }
                    _ => "a policy of the organisation doesn't allow this now",
                };
                return Err(OAuthError::invalid_grant(why).into());
            }
            Err(Refusal::Unconfirmed(asked)) => {
                return Err(self.ask_to_confirm(user, client, asked, ip).await?);
            }
            Err(_) => return Err(OAuthError::invalid_grant("sign-in is no longer valid").into()),
        };
        self.store.revoke_family(family, self.now()).await?;
        self.record(
            Event::new(&client.client_id, "oauth.token", Outcome::Denied)
                .tenant(client.tenant_id)
                .target(user)
                .ip(ip.clone())
                .detail("reason", &why),
        )?;
        let kind = match why.as_str() {
            reason::NOT_THIS_COMPUTER => Some(AlertKind::CodeElsewhere {
                name: client.name.clone(),
                stopped: true,
            }),
            _ => tell_owner.then_some(AlertKind::TokenElsewhere),
        };
        if let Some(kind) = kind
            && let Some(user) = self.store.user(user).await?
        {
            self.alert(&user, kind, &Visitor::from(ip)).await;
        }
        let error = match why.as_str() {
            reason::NO_KEY => OAuthError {
                error: "invalid_dpop_proof",
                ..OAuthError::invalid_grant("administrators need an application that uses DPoP")
            },
            reason::OTHER_NETWORK => {
                OAuthError::invalid_grant("administrators have to sign in again in another network")
            }
            reason::NOT_THIS_COMPUTER => OAuthError::invalid_grant(
                "this application has to run on the computer that the browser runs on",
            ),
            _ => OAuthError::invalid_grant("the refresh token goes with another key"),
        };
        Err(error.into())
    }

    /// Turn the authority's answer into a response, and keep what is needed
    /// to refresh.
    async fn respond(
        &self,
        tokens: Tokens,
        client: &OAuthClient,
        user: UserId,
        scope: String,
        ip: Option<String>,
        refresh: impl FnOnce(&FreshRefreshToken) -> RefreshToken,
    ) -> Result<TokenResponse, TokenError> {
        if let Some(fresh) = &tokens.refresh {
            match self.store.put_refresh(refresh(fresh)).await {
                // Somebody else has shown the same code or token in the
                // meantime. One of the two is a thief, and nobody knows which.
                Err(StoreError::Ended) => {
                    self.record(
                        Event::new(&client.client_id, "oauth.token", Outcome::Denied)
                            .tenant(client.tenant_id)
                            .target(user)
                            .ip(ip)
                            .detail("reason", "the sign-in has ended in the meantime"),
                    )?;
                    let why = "sign-in is no longer valid";
                    return Err(OAuthError::invalid_grant(why).into());
                }
                done => done?,
            }
        }
        Ok(self.answer(tokens, user, scope).await)
    }

    async fn answer(&self, tokens: Tokens, user: UserId, scope: String) -> TokenResponse {
        self.note_use(user, tokens.last_use).await;
        TokenResponse {
            access_token: tokens.access_token,
            token_type: if tokens.has_key { "DPoP" } else { "Bearer" }.into(),
            expires_in: tokens.expires_in,
            scope,
            id_token: tokens.id_token,
            refresh_token: tokens.refresh.map(|r| r.token),
        }
    }

    /// Revocation endpoint (RFC 7009). Revoking a refresh token revokes its
    /// whole family. Unknown tokens and tokens of other clients are ignored
    /// without telling the caller.
    pub async fn revoke(
        &self,
        req: RevokeRequest,
        basic: Option<BasicCredentials>,
        sender: impl Into<Sender>,
    ) -> Result<(), TokenError> {
        let sender = sender.into();
        let client = self
            .authenticate_client(
                ClientAuth {
                    id: req.client_id.as_deref(),
                    secret: req.client_secret.as_deref(),
                    assertion_type: req.client_assertion_type.as_deref(),
                    assertion: req.client_assertion.as_deref(),
                    basic,
                },
                &sender,
            )
            .await?;
        let ip = sender.ip;
        let Some(token) = req.token.as_deref() else {
            return Err(OAuthError::new("invalid_request", "token is required").into());
        };
        let found = match self.store.refresh(&hash::fingerprint(token)).await? {
            None => self.family_of(token).await?,
            found => found,
        };
        if let Some(rt) = found {
            if rt.client_id == client.client_id {
                let n = self.store.revoke_family(&rt.family_id, self.now()).await?;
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
