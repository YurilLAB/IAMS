//! `GET /authorize`: validate the request and start a sign-in flow.

use iams_core::UserId;
use iams_core::model::{LoginStage, OAuthClient, PendingAuthorization};
use iams_crypto::{hash, random};
use serde::Deserialize;

use crate::alert::Visitor;
use crate::authority::{Going, NewSession, Typing, Wish};
use crate::login::{LoginOutcome, or_expired};
use crate::passkey::PasskeyRequest;
use crate::sessions::Known;
use crate::{
    ACR_PASSKEY, ADMIN_SCOPES, Provider, ProviderError, SCOPE_ADMIN, parse_scopes, redirect_with,
};

/// Query parameters of an authorization request.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuthorizeParams {
    /// Must be `code`.
    pub response_type: Option<String>,
    /// Client ID.
    pub client_id: Option<String>,
    /// Must exactly match a registered URI.
    pub redirect_uri: Option<String>,
    /// Requested scopes.
    pub scope: Option<String>,
    /// Opaque client state.
    pub state: Option<String>,
    /// OIDC nonce.
    pub nonce: Option<String>,
    /// PKCE challenge.
    pub code_challenge: Option<String>,
    /// Must be `S256`.
    pub code_challenge_method: Option<String>,
    /// Only `query` (the default for `code`) is supported.
    pub response_mode: Option<String>,
    /// `login`: sign in, whatever happened before. `select_account`: choose who.
    /// `none`: no page.
    pub prompt: Option<String>,
    /// They have to have signed in within so many seconds.
    pub max_age: Option<String>,
    /// How they should have signed in. Only [`ACR_PASSKEY`] is known.
    pub acr_values: Option<String>,
    /// An ID token of whoever the application expects.
    pub id_token_hint: Option<String>,
    /// Request objects are not supported.
    pub request: Option<String>,
    /// Request URIs are not supported.
    pub request_uri: Option<String>,
}

/// What the HTTP layer should do next.
#[derive(Debug)]
pub enum AuthorizeOutcome {
    /// Show the sign-in form. `flow_secret` must be set as an HttpOnly cookie
    /// so the form can only be completed by this browser.
    Login {
        /// What somebody is about to do.
        pending: Box<PendingAuthorization>,
        /// What the form has to bring back.
        page: String,
        /// Cookie value.
        flow_secret: String,
        /// Client display name.
        client_name: String,
        /// Set when passwordless sign-in should be offered.
        passkey: Option<PasskeyRequest>,
        /// To encrypt the password with.
        typing: Typing,
        /// Somebody has signed in before, and can go on by pressing a button.
        known_as: Option<String>,
        /// Whoever has a session can't go on with that, and this is why.
        not_allowed: Option<String>,
    },
    /// They have signed in before. As with
    /// [`LoginOutcome::Redirect`].
    GoOn(String, Option<NewSession>),
    /// The client or redirect URI is invalid: show an error page and
    /// **never** redirect (RFC 6749 §4.1.2.1).
    Reject(&'static str),
    /// Redirect an OAuth error response back to the (validated) client.
    RedirectError(String),
    /// The same for an application that knows SAML: it gets a form.
    Statement(crate::saml::Answer),
}

/// What an application wants, when it is clear that it may.
pub(crate) struct Begin {
    pub client: OAuthClient,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: String,
    pub wish: Wish,
    /// It is about nobody else.
    pub expected: Option<UserId>,
    pub no_page: bool,
}

const MAX_STATE_LEN: usize = 1024;
const MAX_NONCE_LEN: usize = 512;

/// Whether an application may ask for these scopes, all at once.
pub(crate) fn scopes_allowed(client: &OAuthClient, scopes: &[String]) -> Result<(), &'static str> {
    let any_area = client.allowed_scopes.contains(SCOPE_ADMIN);
    let allowed = |s: &String| {
        client.allowed_scopes.contains(s) || (any_area && ADMIN_SCOPES.contains(&s.as_str()))
    };
    if !scopes.iter().all(allowed) {
        return Err("a requested scope is not allowed for this client");
    }
    if scopes.iter().any(|s| s == SCOPE_ADMIN) {
        return Err(
            "iams:admin is split into areas: request iams:admin:users, iams:admin:recovery, \
             iams:admin:roles or iams:admin:clients",
        );
    }
    // One token, one part of IAMS: whoever steals it gets no further.
    if scopes.iter().filter(|s| s.starts_with("iams:")).count() > 1 {
        return Err("request one iams: scope at a time; each token opens one part of IAMS");
    }
    Ok(())
}

impl Provider {
    /// Validate an authorization request from somebody who has not been here before.
    pub async fn authorize(&self, p: AuthorizeParams) -> Result<AuthorizeOutcome, ProviderError> {
        self.authorize_from(p, &Visitor::default()).await
    }

    /// Validate an authorization request, and go on at once if what this browser has
    /// from before will do.
    pub async fn authorize_from(
        &self,
        p: AuthorizeParams,
        visitor: &Visitor,
    ) -> Result<AuthorizeOutcome, ProviderError> {
        let Some(client_id) = p.client_id.as_deref() else {
            return Ok(AuthorizeOutcome::Reject(
                "The request is missing client_id.",
            ));
        };
        let client = self.store.client(client_id).await?;
        // Whoever has found the name next to a decoy gets the answer that they
        // would get for a real one.
        if client.is_none() && client_id != self.authority.decoy_client()? {
            return Ok(AuthorizeOutcome::Reject("Unknown application."));
        }
        let Some(redirect_uri) = p.redirect_uri.as_deref() else {
            return Ok(AuthorizeOutcome::Reject(
                "The request is missing redirect_uri.",
            ));
        };
        let is_registered = |c: &OAuthClient| c.redirect_uris.iter().any(|r| r == redirect_uri);
        let Some(client) = client.filter(is_registered) else {
            return Ok(AuthorizeOutcome::Reject(
                "The redirect_uri is not registered for this application.",
            ));
        };
        if client.saml().is_some() {
            return Ok(AuthorizeOutcome::Reject(
                "This application signs people in with SAML, and in no other way.",
            ));
        }

        // From here on errors go back to the client.
        let state = p.state.as_deref().filter(|s| s.len() <= MAX_STATE_LEN);
        let fail = |error: &str, description: &str| {
            let mut params = vec![("error", error), ("error_description", description)];
            if let Some(s) = state {
                params.push(("state", s));
            }
            params.push(("iss", self.config.issuer.as_str()));
            Ok(AuthorizeOutcome::RedirectError(redirect_with(
                redirect_uri,
                &params,
            )))
        };

        if p.state.as_ref().is_some_and(|s| s.len() > MAX_STATE_LEN) {
            return fail("invalid_request", "state is too long");
        }
        if p.request.is_some() {
            return fail("request_not_supported", "request objects are not supported");
        }
        if p.request_uri.is_some() {
            return fail("request_uri_not_supported", "request_uri is not supported");
        }
        if p.response_mode.as_deref().is_some_and(|m| m != "query") {
            return fail("invalid_request", "only response_mode=query is supported");
        }
        if p.response_type.as_deref() != Some("code") {
            return fail(
                "unsupported_response_type",
                "only response_type=code is supported",
            );
        }
        let scopes = parse_scopes(p.scope.as_deref().unwrap_or_default());
        if scopes.is_empty() {
            return fail("invalid_scope", "scope is required");
        }
        if let Err(why) = scopes_allowed(&client, &scopes) {
            return fail("invalid_scope", why);
        }
        let Some(challenge) = p.code_challenge.as_deref() else {
            return fail("invalid_request", "PKCE code_challenge is required");
        };
        if p.code_challenge_method.as_deref() != Some("S256") {
            return fail("invalid_request", "code_challenge_method must be S256");
        }
        let challenge_ok = challenge.len() == 43
            && challenge
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !challenge_ok {
            return fail("invalid_request", "code_challenge is malformed");
        }
        if p.nonce.as_ref().is_some_and(|n| n.len() > MAX_NONCE_LEN) {
            return fail("invalid_request", "nonce is too long");
        }
        let prompts: Vec<_> = p.prompt.iter().flat_map(|p| p.split(' ')).collect();
        let no_page = prompts.contains(&"none");
        if no_page && prompts.len() > 1 {
            return fail("invalid_request", "prompt=none goes with nothing else");
        }
        let max_age = p.max_age.as_deref().map(str::parse::<u64>).transpose();
        let Ok(max_age) = max_age else {
            return fail("invalid_request", "max_age must be a number of seconds");
        };
        let mut acr_values = p.acr_values.iter().flat_map(|v| v.split(' '));
        let wish = Wish {
            fresh: prompts.contains(&"login") || max_age == Some(0),
            select: prompts.contains(&"select_account"),
            max_age,
            passkey: acr_values.any(|v| v == ACR_PASSKEY),
        };
        let hint = p.id_token_hint.as_deref();
        let expected = hint.map(|token| self.read_hint(token).map(|claims| claims.sub));
        if expected == Some(None) {
            return fail(
                "invalid_request",
                "id_token_hint is not an ID token from here",
            );
        }
        let expected = expected.flatten();

        let begin = Begin {
            redirect_uri: redirect_uri.to_string(),
            scopes,
            state: state.map(str::to_string),
            nonce: p.nonce,
            code_challenge: challenge.to_string(),
            wish,
            expected,
            no_page,
            client,
        };
        match self.begin(begin, visitor).await? {
            Ok(outcome) => Ok(outcome),
            Err((error, why)) => fail(error, why),
        }
    }

    /// The request is in order, whatever kind of application it is from. If there is
    /// nothing to be done about it, the application has to hear why.
    pub(crate) async fn begin(
        &self,
        what: Begin,
        visitor: &Visitor,
    ) -> Result<Result<AuthorizeOutcome, (&'static str, &'static str)>, ProviderError> {
        let Begin {
            client, no_page, ..
        } = what;
        let fail = |error, why| Ok(Err((error, why)));
        let flow_secret = random::token();
        let flow_fingerprint = hash::fingerprint(&flow_secret);
        let requested = self.authority.request(
            client.clone(),
            what.redirect_uri.clone(),
            what.scopes.clone(),
            what.nonce.clone(),
            what.code_challenge.clone(),
            flow_fingerprint.clone(),
            what.wish,
        )?;
        let known = self
            .known(&requested.request, visitor, what.expected)
            .await?;
        let pending = PendingAuthorization {
            id: random::token(),
            flow_fingerprint,
            client_id: client.client_id.clone(),
            tenant_id: client.tenant_id,
            redirect_uri: what.redirect_uri,
            scopes: what.scopes,
            state: what.state,
            nonce: what.nonce,
            code_challenge: what.code_challenge,
            stage: LoginStage::Password,
            attempts: 0,
            webauthn_challenge: requested.challenge,
            request: requested.request,
            expires_at: self.now() + self.config.login_ttl,
            version: 0,
        };
        let mut not_allowed = None;
        if let Some(Known { going, user }) = &known
            && *going == Going::Ahead
        {
            match or_expired(self.go_on(pending.clone(), user, visitor).await)? {
                LoginOutcome::Redirect(url, session) => {
                    return Ok(Ok(AuthorizeOutcome::GoOn(url, session)));
                }
                LoginOutcome::NotAllowed(_) if no_page => {
                    return fail(
                        "access_denied",
                        "a policy of the organisation is against it",
                    );
                }
                // Somebody else may have a go.
                LoginOutcome::NotAllowed(why) => not_allowed = Some(why),
                // It has ended this very moment.
                _ if no_page => return fail("login_required", "nobody is signed in"),
                _ => {}
            }
        }
        if no_page {
            return if known.is_some() {
                fail("interaction_required", "somebody has to press a button")
            } else {
                fail("login_required", "nobody is signed in")
            };
        }
        Ok(Ok(AuthorizeOutcome::Login {
            page: self.first_page(&pending).await?,
            passkey: self.passwordless_request(&pending),
            typing: self.typing(&pending)?,
            pending: Box::new(pending),
            flow_secret,
            client_name: client.name,
            known_as: known
                .map(|k| k.user.username)
                .filter(|_| not_allowed.is_none()),
            not_allowed,
        }))
    }
}
