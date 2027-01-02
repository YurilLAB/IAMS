//! Statements for applications that only know SAML.
//!
//! Until somebody has signed in, everything is as for any other application, and the
//! authority makes the same kind of code. Whoever has that and its verifier gets a
//! statement for it instead of tokens, after the same checks.
//!
//! **Each application has a key of its own.** A statement says who it is for, and there are
//! applications that don't look at that. They could be shown a statement that was made for
//! another one. With another key, they don't believe it.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use iams_audit::{Event, Outcome};
use iams_core::model::{OAuthClient, Role, User};
use iams_core::saml::{Fact, NameBy, Saml};
use iams_crypto::rsa::RsaKey;
use iams_crypto::{Shielded, random};
use iams_fault::Mutex;
use iams_saml::context;
use iams_saml::statement::{self, NameFormat, No, Statement};

use super::{LocalAuthority, is_genuine};
use crate::authority::{Refusal, Sender, Stated, reason};
use crate::saml::{Asked, name_of};

/// Where one of them is, or will be soon.
type Place = Arc<OnceLock<RsaKey>>;

/// One for each application and each of its certificates. They come from one secret, so
/// they are the same after a restart and at every instance.
pub(super) struct SamlKeys {
    secret: Shielded,
    /// It takes a while to find one.
    found: Mutex<HashMap<String, Place>>,
}

impl std::fmt::Debug for SamlKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SamlKeys")
    }
}

impl SamlKeys {
    pub(super) fn new(secret: impl Into<Shielded>) -> Self {
        Self {
            secret: secret.into(),
            found: Mutex::default(),
        }
    }

    /// Only for applications that are registered, or there would be no end to them.
    fn with<T>(&self, client: &OAuthClient, number: u32, then: impl FnOnce(&RsaKey) -> T) -> T {
        let name = format!("{}/{number}", client.client_id);
        // The organisation as well: the ID can go to another one some day.
        let purpose = format!("saml/{}/{name}", client.tenant_id);
        // Others don't have to wait for it.
        let place = self
            .found
            .lock()
            .entry(purpose.clone())
            .or_default()
            .clone();
        let derive = || {
            self.secret
                .with(|secret| RsaKey::derive(secret, &purpose, &name))
        };
        then(place.get_or_init(derive))
    }
}

impl LocalAuthority {
    /// How to talk to it, if it knows SAML and these are its settings.
    fn settings<'a>(&self, client: &'a OAuthClient) -> Result<&'a Saml, Refusal> {
        self.genuine_client(client)?;
        let not =
            || Refusal::forbidden("make a statement for an application that doesn't take one");
        let saml = client.saml().ok_or_else(not)?;
        if self.has_old_secret(client) {
            return Err(Refusal::Outdated);
        }
        Ok(saml)
    }

    pub(in crate::authority) fn certificate(
        &self,
        client: OAuthClient,
        next: bool,
    ) -> Result<String, Refusal> {
        let number = self.settings(&client)?.certificate;
        let number = number.saturating_add(u32::from(next));
        let encoded = |key: &RsaKey| STANDARD.encode(key.certificate());
        Ok(self.saml.with(&client, number, encoded))
    }

    pub(in crate::authority) fn refuse_statement(
        &self,
        client: OAuthClient,
        answer_to: String,
        request: String,
        no: No,
    ) -> Result<String, Refusal> {
        let number = self.settings(&client)?.certificate;
        if !client.redirect_uris.contains(&answer_to) || !iams_saml::request::is_id(&request) {
            return Err(Refusal::forbidden("sign something else"));
        }
        let issuer = name_of(&self.rules.read().issuer, &client.client_id);
        let now = self.now();
        Ok(self.saml.with(&client, number, |key| {
            statement::refusal(&issuer, &answer_to, &request, now, no, key)
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::authority) fn state(
        &self,
        grant: String,
        code: String,
        verifier: String,
        user: Box<User>,
        roles: Vec<Role>,
        client: OAuthClient,
        ip: Option<String>,
    ) -> Result<Stated, Refusal> {
        let saml = self.settings(&client)?.clone();
        let (grant, for_code, user) = self.spend_code(&grant, &code, &verifier, &user, &client)?;
        let sender = Sender {
            ip: ip.clone(),
            ..Sender::default()
        };
        let until = self.check_policies_again(&grant, &user, &client, &sender)?;
        let asked = Asked::read(for_code.nonce.as_deref());
        let asked = asked.ok_or_else(|| Refusal::forbidden("make up a question"))?;
        let now = self.now();
        let issuer = name_of(&self.rules.read().issuer, &client.client_id);
        let answer_to = for_code.redirect_uri;
        let event = |outcome: Outcome| {
            Event::new(&client.client_id, "saml.statement", outcome)
                .tenant(user.tenant_id)
                .target(user.id)
                .ip(ip.clone())
        };

        let is_strong = grant.amr.iter().any(|m| m == "mfa");
        let Some(context) = context::name(&asked.contexts, is_strong) else {
            self.record(event(Outcome::Denied).detail("reason", "it takes another sign-in"))?;
            let request = asked.request.unwrap_or_default();
            return Ok(Stated {
                document: self.refuse_statement(client, answer_to.clone(), request, No::Context)?,
                answer_to,
            });
        };

        let (name, name_format) = match saml.name {
            NameBy::Id => (Some(user.id.to_string()), NameFormat::Persistent),
            NameBy::Username => (Some(user.username.clone()), NameFormat::Unspecified),
            NameBy::Email => (user.email.clone(), NameFormat::Email),
        };
        let Some(name) = name else {
            self.record(event(Outcome::Denied).detail("reason", reason::NO_EMAIL))?;
            return Err(Refusal::Wrong(reason::NO_EMAIL.into()));
        };
        let statement = Statement {
            issuer,
            audience: saml.entity_id.clone(),
            answer_to: answer_to.clone(),
            request: asked.request,
            name,
            name_format,
            attributes: self.attributes(&saml, &user, &roles),
            signed_in_at: grant.auth_time,
            context: context.into(),
            session: grant.sid.clone().unwrap_or_else(random::token),
            session_ends: Some(until.min(self.end_of_sign_in(&grant.amr, grant.auth_time))),
            at: now,
        };
        let signed = self
            .saml
            .with(&client, saml.certificate, |key| statement.signed(key));
        let document = signed.map_err(|e| Refusal::Failed(e.to_string()))?;
        self.record(event(Outcome::Success).detail("name", &statement.name))?;
        Ok(Stated {
            document,
            answer_to,
        })
    }

    /// When the application should have them sign in again.
    fn end_of_sign_in(&self, amr: &[String], at: u64) -> u64 {
        let session = match self.rules.read().session_max {
            // There are none, so an application on its own.
            0 => self.rules.read().refresh_token_ttl,
            max => max,
        };
        at.saturating_add(session)
            .min(self.password_due_at(amr, at))
    }

    /// What the application wants to know. An attribute without a value isn't there: an
    /// application could take an empty one for something.
    fn attributes(&self, saml: &Saml, user: &User, roles: &[Role]) -> Vec<(String, Vec<String>)> {
        let key = self.records_key();
        // A server can keep one to itself. Then they can do less, not more.
        let theirs = user.roles_at(self.now()).filter_map(|id| {
            let mut all = roles.iter();
            all.find(|r| r.id == *id && r.tenant_id == user.tenant_id && is_genuine(key, *r))
        });
        let mut theirs: Vec<&str> = theirs.map(|r| r.name.as_str()).collect();
        theirs.sort_unstable();
        let one = |value: &str| vec![value.to_owned()];
        let maybe = |value: &Option<String>| value.iter().cloned().collect();
        let all = saml.attributes.iter().map(|(name, fact)| {
            let values = match fact {
                Fact::Id => one(&user.id.to_string()),
                Fact::Username => one(&user.username),
                Fact::Email => maybe(&user.email),
                Fact::Name => maybe(&user.display_name),
                Fact::Text(text) => one(text),
                Fact::Roles => theirs.iter().map(ToString::to_string).collect(),
                Fact::ByRole(texts) => theirs
                    .iter()
                    .filter_map(|r| texts.get(*r).cloned())
                    .collect(),
            };
            (name.clone(), values)
        });
        all.filter(|(_, values): &(_, Vec<_>)| !values.is_empty())
            .collect()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use iams_core::model::ClientKind;
    use iams_crypto::hash;

    use super::*;

    /// An application goes by the certificate that somebody has given it. If the next
    /// version of IAMS made another one, nobody would get in there after the update.
    #[test]
    fn a_new_version_has_the_same_keys() {
        let client: OAuthClient = serde_json::from_value(serde_json::json!({
            "client_id": "wiki",
            "tenant_id": "01890a5d-ac96-774b-bcce-b302099a8057",
            "name": "Wiki",
            "kind": ClientKind::Public,
            "redirect_uris": [],
            "allowed_scopes": [],
            "created_at": 0,
        }))
        .unwrap();
        let keys = SamlKeys::new([7; 32]);
        let encoded = keys.with(&client, 2, |key| STANDARD.encode(key.certificate()));
        // Somebody has found the same key from the description, with another program.
        let expected = "wQXIcISdkK-qAuZkf-py01elx8QiJeewv_bZ7Nzv69k";
        assert_eq!(hash::fingerprint(&encoded), expected);
    }
}
