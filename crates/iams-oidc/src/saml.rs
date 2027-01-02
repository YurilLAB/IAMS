//! Sign-ins for applications that only know SAML 2.0.
//!
//! ```text
//! application  -> /saml/{id}/sso      a request; anybody can write one
//!                 the same sign-in as for any other application
//!              -> /saml/{id}/answer   with a code, in the browser that has come with the request
//! browser      -> application         a form with the signed statement
//! ```
//!
//! What an application asks for only chooses among things that an administrator has
//! registered. The statement comes from the key keeper, after the same checks as
//! tokens.

use iams_core::Redemption;
use iams_core::model::OAuthClient;
use iams_crypto::{b64, hash, random};
use iams_saml::context;
use iams_saml::request::AuthnRequest;
use iams_saml::statement::No;
use serde::{Deserialize, Serialize};

use crate::alert::Visitor;
use crate::authority::{Refusal, Wish, reason};
use crate::authorize::{AuthorizeOutcome, Begin};
use crate::discovery::{SAML_ANSWER_PATH, SAML_PATH, SAML_SSO_PATH, path_of};
use crate::login::{LoginOutcome, MSG_EXPIRED, or_expired};
use crate::{Provider, ProviderError, SCOPE_OPENID};

/// What an application may want to have back. The standard says 80 bytes, and most don't
/// know that.
const LONGEST_RELAY_STATE: usize = 2048;

const MSG_USED: &str =
    "This page is only good once. Go back to the application, and open it again.";
const MSG_NO_EMAIL: &str = "This application knows people by their e-mail address, and your \
    account has none. Ask whoever looks after your account to add it.";

/// What the key keeper has to know about a request. It keeps that along with the code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asked {
    /// The ID of the request. None if somebody has started here.
    pub request: Option<String>,
    /// Which kinds of sign-in will do. Any, if there is nothing.
    pub contexts: Vec<String>,
}

impl Asked {
    fn write(&self) -> String {
        serde_json::json!(self).to_string()
    }

    pub(crate) fn read(text: Option<&str>) -> Option<Self> {
        serde_json::from_str(text?).ok()
    }
}

/// What the browser takes to the application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// Where to.
    pub to: String,
    /// The signed document.
    pub document: String,
    /// What the application wanted to have back.
    pub relay_state: Option<String>,
}

/// What comes after a sign-in.
#[derive(Debug)]
pub enum Answered {
    /// Take this to the application.
    With(Answer),
    /// They can't go there, and this is why.
    Not(String),
}

/// What IAMS is called by this application (`entityID`). The metadata is there.
pub fn name_of(issuer: &str, client_id: &str) -> String {
    format!("{issuer}{SAML_PATH}/{client_id}")
}

/// Only the browser that has come with the request can go on with the code. `browser` is
/// what it has in a cookie, and `id` what this sign-in is called.
fn verifier(browser: &str, id: &str) -> String {
    let what = format!("iams/saml-sign-in/v1 {id}");
    b64::encode(hash::hmac_sha256(browser.as_bytes(), what.as_bytes()))
}

impl Provider {
    async fn saml_client(&self, client_id: &str) -> Result<Option<OAuthClient>, ProviderError> {
        let client = self.store.client(client_id).await?;
        Ok(client.filter(|c| c.saml().is_some()))
    }

    fn saml_address(&self, path: &str, client_id: &str) -> String {
        format!("{}{}", self.config.issuer, path_of(path, client_id))
    }

    /// What the application has to know, for import.
    pub async fn saml_metadata(&self, client_id: &str) -> Result<Option<String>, ProviderError> {
        let Some(client) = self.saml_client(client_id).await? else {
            return Ok(None);
        };
        let certificate = self.authority.certificate(client, false)?;
        let name = name_of(&self.config.issuer, client_id);
        let address = self.saml_address(SAML_SSO_PATH, client_id);
        Ok(Some(iams_saml::statement::metadata(
            &name,
            &address,
            &certificate,
        )))
    }

    /// An application has sent somebody, or they have started here.
    pub async fn begin_saml(
        &self,
        client_id: &str,
        request: Option<AuthnRequest>,
        relay_state: Option<String>,
        browser: &str,
        visitor: &Visitor,
    ) -> Result<AuthorizeOutcome, ProviderError> {
        let reject = |why| Ok(AuthorizeOutcome::Reject(why));
        let client = self.saml_client(client_id).await?;
        let Some((client, saml)) = client.and_then(|c| c.saml().cloned().map(|s| (c, s))) else {
            return reject("Unknown application.");
        };
        let relay_state = relay_state.filter(|r| !r.is_empty());
        if relay_state
            .as_ref()
            .is_some_and(|r| r.len() > LONGEST_RELAY_STATE)
        {
            return reject("The application wants to have too much back (RelayState).");
        }
        let first = client.redirect_uris.first().cloned();
        let (answer_to, asked, wish, no_page) = match request {
            None if !saml.starts_here => {
                return reject("Open the application itself. It sends you here to sign in.");
            }
            None => {
                let asked = Asked {
                    request: None,
                    contexts: Vec::new(),
                };
                (first, asked, Wish::default(), false)
            }
            Some(request) => {
                if request.issuer != saml.entity_id {
                    return reject(
                        "The request is not from the application that this address is for: its \
                         Issuer is another one than the entity_id that is registered here.",
                    );
                }
                let here = self.saml_address(SAML_SSO_PATH, client_id);
                if request.destination.is_some_and(|d| d != here) {
                    return reject("The request is for another address (Destination).");
                }
                let is_registered = |to: &String| client.redirect_uris.contains(to);
                let to = match request.answer_to {
                    Some(to) if !is_registered(&to) => {
                        return reject(
                            "The application wants the answer at an address that is not \
                             registered for it (AssertionConsumerServiceURL).",
                        );
                    }
                    Some(to) => Some(to),
                    None => first,
                };
                let asked = Asked {
                    request: Some(request.id),
                    contexts: request.contexts,
                };
                let wish = Wish {
                    fresh: request.force,
                    ..Wish::default()
                };
                (to, asked, wish, request.passive)
            }
        };
        let Some(answer_to) = answer_to else {
            return reject("There is no address registered for the answer.");
        };
        let id = asked.request.clone();
        let refuse = |no: No| {
            // Nobody can be refused who has started here: they haven't asked for anything.
            let id = id.clone().unwrap_or_default();
            let (client, to) = (client.clone(), answer_to.clone());
            let document = self
                .authority
                .refuse_statement(client, to.clone(), id, no)?;
            Ok(AuthorizeOutcome::Statement(Answer {
                to,
                document,
                relay_state: relay_state.clone(),
            }))
        };
        if context::name(&asked.contexts, true).is_none() {
            return refuse(No::Context);
        }
        let known = |c: &String| context::name(std::slice::from_ref(c), true).is_some();
        let asked = Asked {
            contexts: asked.contexts.into_iter().filter(known).collect(),
            ..asked
        };
        let sign_in = random::token();
        let begin = Begin {
            client: client.clone(),
            redirect_uri: answer_to.clone(),
            scopes: vec![SCOPE_OPENID.into()],
            // Not in the address by itself, or it could be mistaken for something else.
            state: Some(format!(
                "{sign_in}.{}",
                relay_state.as_deref().unwrap_or_default()
            )),
            nonce: Some(asked.write()),
            code_challenge: hash::pkce_s256(&verifier(browser, &sign_in)),
            wish,
            expected: None,
            no_page,
        };
        match self.begin(begin, visitor).await? {
            Ok(outcome) => Ok(outcome),
            Err(("access_denied", _)) => refuse(No::Denied),
            Err(_) => refuse(No::Passive),
        }
    }

    /// Where the browser goes with the code, instead of to the application.
    pub(crate) fn saml_answer_address(&self, client_id: &str) -> String {
        self.saml_address(SAML_ANSWER_PATH, client_id)
    }

    /// Somebody has signed in, and `browser` is back with the code.
    pub async fn answer_saml(
        &self,
        client_id: &str,
        code: &str,
        state: &str,
        browser: &str,
        visitor: &Visitor,
    ) -> Result<Answered, ProviderError> {
        let not = |why: &str| Ok(Answered::Not(why.into()));
        let Some(client) = self.saml_client(client_id).await? else {
            return not(MSG_EXPIRED);
        };
        let Some((sign_in, relay_state)) = state.split_once('.') else {
            return not(MSG_EXPIRED);
        };
        let issued = match self.store.redeem_code(&hash::fingerprint(code)).await? {
            Redemption::Fresh(issued) => issued,
            // They have pressed "back", for example. There is nothing to take away.
            Redemption::Replayed(_) => return not(MSG_USED),
            Redemption::Missing => return not(MSG_EXPIRED),
        };
        let verifier = verifier(browser, sign_in);
        let (challenge, expected) = (hash::pkce_s256(&verifier), issued.code_challenge);
        if issued.client_id != client.client_id
            || self.now() > issued.expires_at
            || !hash::ct_eq(challenge.as_bytes(), expected.as_bytes())
        {
            return not(MSG_EXPIRED);
        }
        let user = self.store.user(issued.user_id).await?;
        let user = user.filter(|u| self.still_valid(u, &client, issued.auth_time));
        let Some(user) = user else {
            return not(MSG_EXPIRED);
        };
        let mut roles = self.store.list_roles(user.tenant_id).await?;
        roles.retain(|r| user.has_role(r.id, self.now()));
        let stated = self.authority.state(
            issued.grant,
            code.into(),
            verifier,
            Box::new(user),
            roles,
            client,
            visitor.ip.clone(),
        );
        if matches!(&stated, Err(Refusal::Wrong(why)) if why == reason::NO_EMAIL) {
            return not(MSG_NO_EMAIL);
        }
        let stated = match stated {
            Ok(stated) => stated,
            Err(why) => {
                return match or_expired(Err(why.into()))? {
                    LoginOutcome::NotAllowed(why) => Ok(Answered::Not(why)),
                    _ => not(MSG_EXPIRED),
                };
            }
        };
        Ok(Answered::With(Answer {
            to: stated.answer_to,
            document: stated.document,
            relay_state: Some(relay_state).filter(|r| !r.is_empty()).map(Into::into),
        }))
    }
}
