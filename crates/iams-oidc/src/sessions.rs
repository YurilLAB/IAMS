//! One sign-in for several applications, and signing out of it.
//!
//! What a session is and whether it will do is up to the authority. This is what
//! happens around it: whether to show a page, and which one.

use iams_core::model::{AuthCode, LoginStage, OAuthClient, PendingAuthorization, User};
use iams_core::{StoreError, UserId};
use iams_crypto::jwt::{self, Validation};
use iams_crypto::{hash, random};
use serde::Deserialize;

use crate::alert::Visitor;
use crate::authority::{
    BoundSession, Finished, Going, NewSession, Presence, Proof, Refusal, SessionOf,
};
use crate::claims::IdClaims;
use crate::login::{LoginOutcome, MSG_EXPIRED, or_expired};
use crate::{Provider, ProviderError, SAVE_RETRIES, redirect_with};

/// "Continue as", on the first page.
#[derive(Debug, Clone, Deserialize)]
pub struct GoOnForm {
    /// Flow handle.
    pub pending: String,
}

/// What an application sends along when somebody signs out (OpenID Connect
/// RP-Initiated Logout 1.0).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct LogoutParams {
    /// An ID token that it once got for them.
    pub id_token_hint: Option<String>,
    /// Client ID.
    pub client_id: Option<String>,
    /// Must exactly match a registered URI.
    pub post_logout_redirect_uri: Option<String>,
    /// Opaque client state.
    pub state: Option<String>,
}

impl LogoutParams {
    /// All that there are, by name.
    pub fn pairs(&self) -> Vec<(&'static str, &str)> {
        let all = [
            ("id_token_hint", &self.id_token_hint),
            ("client_id", &self.client_id),
            ("post_logout_redirect_uri", &self.post_logout_redirect_uri),
            ("state", &self.state),
        ];
        let given = all.into_iter();
        given
            .filter_map(|(name, value)| Some((name, value.as_deref()?)))
            .collect()
    }
}

/// What the HTTP layer should do next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogoutOutcome {
    /// Nobody is signed in any more. Back to the application, if there is one.
    Done(Option<String>),
    /// Ask whether they want that: another site may have sent them here.
    Ask {
        /// Whose session it is.
        username: String,
    },
}

/// Somebody who can go on without signing in.
pub(crate) struct Known {
    pub going: Going,
    /// Whose session it is, and what they are called.
    pub user: User,
}

const MAX_STATE_LEN: usize = 1024;

impl Provider {
    /// Whose session the browser has, if that is worth anything.
    async fn session_of(
        &self,
        visitor: &Visitor,
    ) -> Result<Option<(SessionOf, User)>, ProviderError> {
        let Some(cookie) = visitor.session.clone() else {
            return Ok(None);
        };
        if self.config.session_max == 0 {
            return Ok(None);
        }
        let Some(session) = self.authority.session_of(cookie)? else {
            return Ok(None);
        };
        let user = self.store.user(session.user).await?;
        Ok(user.map(|user| (session, user)))
    }

    /// Whether whoever has this browser can go on to what was requested, and as
    /// whom. An application can say whom it expects.
    pub(crate) async fn known(
        &self,
        request: &str,
        visitor: &Visitor,
        expected: Option<UserId>,
    ) -> Result<Option<Known>, ProviderError> {
        let Some((_, user)) = self.session_of(visitor).await? else {
            return Ok(None);
        };
        if expected.is_some_and(|id| id != user.id) {
            return Ok(None);
        }
        let going = self.authority.can_go_on(
            request.to_string(),
            visitor.session.clone().unwrap_or_default(),
            visitor.here.clone(),
            Box::new(user.clone()),
            visitor.ip.clone(),
            visitor.managed,
        );
        Ok(match going {
            Ok(Going::SignIn) | Err(Refusal::Expired | Refusal::Outdated) => None,
            Ok(going) => Some(Known { going, user }),
            Err(e) => return Err(e.into()),
        })
    }

    /// Go on to what was requested in a flow that the caller has taken.
    pub(crate) async fn go_on(
        &self,
        flow: PendingAuthorization,
        user: &User,
        visitor: &Visitor,
    ) -> Result<LoginOutcome, ProviderError> {
        let code = random::token();
        let done = self.authority.go_on(
            flow.request.clone(),
            visitor.session.clone().unwrap_or_default(),
            visitor.here.clone(),
            Box::new(user.clone()),
            hash::fingerprint(&code),
            visitor.ip.clone(),
            visitor.managed,
        )?;
        self.hand_over(flow, user.id, code, done).await
    }

    /// "Continue as", on the first page.
    pub async fn submit_go_on(
        &self,
        form: GoOnForm,
        flow_cookie: Option<&str>,
        visitor: &Visitor,
    ) -> Result<LoginOutcome, ProviderError> {
        let Some(flow) = self.load_flow(&form.pending, flow_cookie).await? else {
            return Ok(LoginOutcome::Failed(MSG_EXPIRED));
        };
        if flow.stage != LoginStage::Password {
            return Ok(LoginOutcome::Failed(MSG_EXPIRED));
        }
        let Some(known) = self.known(&flow.request, visitor, None).await? else {
            // It has ended while the page was open. They can still sign in.
            let client_name = self.client_name(&flow.client_id).await?;
            return self.password_form(&flow, client_name, Some(MSG_SESSION_OVER));
        };
        let Some(flow) = self.store.take_pending(&flow.id).await? else {
            return Ok(LoginOutcome::Failed(MSG_EXPIRED));
        };
        or_expired(self.go_on(flow, &known.user, visitor).await)
    }

    /// The application gets a code for what the authority has granted, by way of the
    /// browser.
    pub(crate) async fn hand_over(
        &self,
        flow: PendingAuthorization,
        user_id: UserId,
        code: String,
        done: Finished,
    ) -> Result<LoginOutcome, ProviderError> {
        self.store
            .put_code(AuthCode {
                code_hash: hash::fingerprint(&code),
                client_id: flow.client_id,
                tenant_id: flow.tenant_id,
                user_id,
                redirect_uri: done.redirect_uri.clone(),
                scopes: flow.scopes,
                nonce: flow.nonce,
                code_challenge: flow.code_challenge,
                auth_time: done.auth_time,
                amr: done.amr,
                expires_at: done
                    .approved_expiry
                    .unwrap_or_else(|| self.now() + self.config.code_ttl),
                used: false,
                grant: done.grant,
            })
            .await?;
        self.note_use(user_id, done.last_use).await;
        let mut params = vec![("code", code.as_str())];
        if let Some(state) = flow.state.as_deref() {
            params.push(("state", state));
        }
        params.push(("iss", self.config.issuer.as_str()));
        // An application that knows SAML gets no codes. They are for the next page.
        let to = done
            .saml
            .map(|client_id| self.saml_answer_address(&client_id));
        let url = redirect_with(to.as_deref().unwrap_or(&done.redirect_uri), &params);
        Ok(LoginOutcome::Redirect(url, done.session))
    }

    // ---- the key of the browser ----------------------------------------

    /// The browser has made a key for its session. Nothing if it is worth nothing.
    pub fn bind_session(
        &self,
        visitor: &Visitor,
        proof: String,
    ) -> Result<Option<BoundSession>, ProviderError> {
        let Some(session) = visitor.session.clone() else {
            return Ok(None);
        };
        let bound = self
            .authority
            .bind_session(session, proof, visitor.ip.clone());
        or_nothing(bound)
    }

    /// Whether the browser still has the key of the session with this name (see
    /// [`BoundSession`]). Nothing if that is over.
    pub async fn show_here(
        &self,
        name: String,
        proof: Option<String>,
    ) -> Result<Option<Presence>, ProviderError> {
        let Some(here) = or_nothing(self.authority.show_here(name, proof))? else {
            return Ok(None);
        };
        let session = &here.session;
        let user = self.user_as_it_is(session.user).await?;
        let goes_on = user.is_some_and(|(_, user)| {
            user.is_active()
                && user.accepts_token_issued_at(session.at)
                && !user.has_ended(&session.id)
        });
        Ok(goes_on.then_some(here.presence))
    }

    // ---- signing out ---------------------------------------------------

    /// Somebody wants to sign out, or somebody else wants them to. `is_sure` once
    /// they have said so themselves.
    pub async fn logout(
        &self,
        params: &LogoutParams,
        visitor: &Visitor,
        is_sure: bool,
    ) -> Result<LogoutOutcome, ProviderError> {
        let hint = params.id_token_hint.as_deref();
        let hint = hint.and_then(|token| self.read_hint(token));
        let back = self.way_back(params, hint.as_ref()).await?;
        let Some((session, user)) = self.session_of(visitor).await? else {
            return Ok(LogoutOutcome::Done(back));
        };
        // Only an application that they use in this session has such a token.
        let is_theirs = hint.is_some_and(|h| h.sid.as_ref() == Some(&session.id));
        if !is_sure && !is_theirs && !user.has_ended(&session.id) {
            return Ok(LogoutOutcome::Ask {
                username: user.username,
            });
        }
        self.end_session(&session, user, visitor).await?;
        Ok(LogoutOutcome::Done(back))
    }

    async fn end_session(
        &self,
        session: &SessionOf,
        mut user: User,
        visitor: &Visitor,
    ) -> Result<(), ProviderError> {
        for _ in 0..SAVE_RETRIES {
            if user.has_ended(&session.id) {
                return Ok(());
            }
            let mut after = user.clone();
            after.end_session(&session.id, session.ends, self.now());
            let proof = Proof::Session {
                session: visitor.session.clone().unwrap_or_default(),
            };
            match self.save_user(&user, after, proof).await {
                // Somebody has signed out somewhere else at the same moment, perhaps at
                // another instance. That one has to know as well.
                Err(ProviderError::Store(StoreError::Conflict(_))) => {}
                done => return done.map(drop),
            }
            let Some(newer) = self.store.user(user.id).await? else {
                return Ok(());
            };
            user = newer;
        }
        // The authority knows, and says so to whoever asks. It will be saved.
        Ok(())
    }

    /// An ID token from here, however old it is.
    pub(crate) fn read_hint(&self, token: &str) -> Option<IdClaims> {
        let claims = token.split('.').nth(1).and_then(iams_crypto::b64::decode)?;
        let claims: serde_json::Value = serde_json::from_slice(&claims).ok()?;
        let validation = Validation {
            issuer: &self.config.issuer,
            audience: claims.get("aud")?.as_str()?,
            typ: jwt::TYP_ID_TOKEN,
            now: self.now(),
            leeway: u64::MAX,
        };
        jwt::decode(&self.keys, token, &validation).ok()
    }

    /// Where they may go after that. Nowhere if the application isn't known or has
    /// not registered it.
    async fn way_back(
        &self,
        params: &LogoutParams,
        hint: Option<&IdClaims>,
    ) -> Result<Option<String>, ProviderError> {
        let Some(uri) = params.post_logout_redirect_uri.as_deref() else {
            return Ok(None);
        };
        let audience = hint.map(|h| h.aud.as_str());
        let named = params.client_id.as_deref();
        let is_other = named.is_some() && audience.is_some() && named != audience;
        let Some(client_id) = named.or(audience).filter(|_| !is_other) else {
            return Ok(None);
        };
        let client = self.store.client(client_id).await?;
        let is_registered =
            |c: &OAuthClient| c.post_logout_redirect_uris.iter().any(|known| known == uri);
        if !client.as_ref().is_some_and(is_registered) {
            return Ok(None);
        }
        let state = params.state.as_deref();
        let state = state.filter(|s| s.len() <= MAX_STATE_LEN);
        let state: Vec<_> = state.map(|s| ("state", s)).into_iter().collect();
        Ok(Some(redirect_with(uri, &state)))
    }
}

/// On the first page, after "Continue as".
pub const MSG_SESSION_OVER: &str = "You have been signed out in the meantime. Sign in again.";

fn or_nothing<T>(answer: Result<T, Refusal>) -> Result<Option<T>, ProviderError> {
    match answer {
        Ok(answer) => Ok(Some(answer)),
        Err(Refusal::Expired | Refusal::Outdated | Refusal::Wrong(_)) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// For the HTTP layer.
impl NewSession {
    /// The value of the header by which a browser makes a key, if it can.
    pub fn registration(&self, path: &str) -> Option<String> {
        let challenge = self.challenge.as_ref()?;
        let algorithm = iams_crypto::dbsc::ALGORITHM;
        Some(format!(
            r#"({algorithm});path="{path}";challenge="{challenge}""#
        ))
    }
}
