//! What an administrator was shown, in the words of the application.
//!
//! An application with a key of its own signs the method and the address of each
//! request. The address says whose account it is about, by its ID, but neither the
//! name that somebody has read on the screen nor what is in the request: which
//! role, which e-mail address. All of that goes through the server. So the
//! application can sign these as well, in the claim [`CHANGE`] of its proof, and
//! the authority compares them with the change that it is about to sign.
//!
//! [`CHANGE`]: iams_crypto::dpop::CHANGE

use std::collections::BTreeSet;

use iams_core::model::{ClientKind, OAuthClient, Opening, Role, User};
use iams_core::saml::Saml;
use iams_core::validate;
use serde::Deserialize;
use serde_json::Value;

use super::records::Change;

/// How far the clocks of the application and the server may be apart, and how
/// long a request may be on its way.
const ABOUT_NOW: u64 = 2 * 60;

/// What a change comes down to. Whatever is not there is as it always is.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Said {
    /// Which kind, where the address doesn't tell: when saying yes to a request.
    change: Option<String>,
    /// The name of the account.
    user: Option<String>,
    /// Where its mail goes from now on.
    email: Option<String>,
    /// What people read. Of an account, or an application.
    name: Option<String>,
    for_emergencies: bool,
    decoy: bool,
    /// It has a password already.
    password: bool,
    /// The system that looks after the account from now on.
    source: Option<String>,
    /// By name.
    role: Option<String>,
    /// How long somebody has it.
    hours: Option<u64>,
    /// The same as Unix time.
    until: Option<u64>,
    /// Of a new role.
    permissions: BTreeSet<String>,
    /// Of an application, from here on.
    public: bool,
    redirect_uris: BTreeSet<String>,
    scopes: BTreeSet<String>,
    backchannel_logout_uri: Option<String>,
    post_logout_redirect_uris: BTreeSet<String>,
    own_sign_in: bool,
    networks: BTreeSet<String>,
    /// How to talk to it, if it only knows SAML.
    saml: Option<Saml>,
    /// Nothing that an application says is the same as this.
    #[serde(skip)]
    has_keys: bool,
}

impl Said {
    /// About an account that isn't there yet.
    pub(super) fn of_new_user(user: &User, is_decoy: bool) -> Self {
        Self {
            user: Some(user.username.clone()),
            email: user.email.clone(),
            name: user.display_name.clone(),
            for_emergencies: user.for_emergencies,
            decoy: is_decoy,
            password: user.password_hash.is_some(),
            ..Self::default()
        }
    }

    /// About `changes` to an account, which make it into `after`.
    pub(super) fn of_user(after: &User, changes: &BTreeSet<Change>, roles: &[Role]) -> Self {
        let mut said = Self {
            user: Some(after.username.clone()),
            ..Self::default()
        };
        // A role that isn't known by name is still something to be said.
        let name = |id| {
            let role = roles.iter().find(|r| r.id == id);
            Some(role.map(|r| r.name.clone()).unwrap_or_default())
        };
        for change in changes {
            match change {
                Change::Email => said.email = Some(after.email.clone().unwrap_or_default()),
                Change::RoleGiven(id) | Change::RoleTaken(id) => said.role = name(*id),
                Change::RoleLent(id, end) => (said.role, said.until) = (name(*id), Some(*end)),
                Change::ForEmergencies => said.for_emergencies = true,
                _ => {}
            }
        }
        said
    }

    /// About another system looking after an account.
    pub(super) fn with_source(mut self, before: &User, after: &User) -> Self {
        let source = |u: &User| u.provisioned.as_ref().map(|p| p.source.clone());
        self.source = source(after).filter(|now| source(before).as_ref() != Some(now));
        self
    }

    /// About saying yes to a request for that.
    pub(super) fn in_answer_to(self, change: &Opening) -> Self {
        let kind = match change {
            Opening::MfaReset => "mfa_reset",
            Opening::Email { .. } => "email",
            Opening::Role { .. } => "role",
            Opening::Enable => "enable",
        };
        Self {
            change: Some(kind.into()),
            ..self
        }
    }

    pub(super) fn of_new_role(role: &Role) -> Self {
        Self {
            role: Some(role.name.clone()),
            permissions: role.permissions.iter().map(ToString::to_string).collect(),
            ..Self::default()
        }
    }

    pub(super) fn of_new_client(client: &OAuthClient) -> Self {
        Self {
            name: Some(client.name.clone()),
            public: client.is_public(),
            redirect_uris: client.redirect_uris.iter().cloned().collect(),
            scopes: client.allowed_scopes.clone(),
            own_sign_in: client.own_sign_in,
            has_keys: matches!(client.kind, ClientKind::Keys { .. }),
            saml: client.saml().cloned(),
            ..Self::of_addresses(client)
        }
    }

    fn of_addresses(client: &OAuthClient) -> Self {
        Self {
            backchannel_logout_uri: client.backchannel_logout_uri.clone(),
            post_logout_redirect_uris: client.post_logout_redirect_uris.iter().cloned().collect(),
            networks: client.networks.iter().cloned().collect(),
            ..Self::default()
        }
    }

    /// About a change to an application, by the last part of its address.
    pub(super) fn of_client(after: &OAuthClient, what: &str) -> Self {
        let now = Self::of_addresses(after);
        let changed = match what {
            "backchannel-logout-uri" => Self {
                backchannel_logout_uri: now.backchannel_logout_uri,
                ..Self::default()
            },
            "post-logout-redirect-uris" => Self {
                post_logout_redirect_uris: now.post_logout_redirect_uris,
                ..Self::default()
            },
            "networks" => Self {
                networks: now.networks,
                ..Self::default()
            },
            "own-sign-in" => Self {
                own_sign_in: after.own_sign_in,
                ..Self::default()
            },
            "saml" => Self {
                saml: after.saml().cloned(),
                ..Self::default()
            },
            "jwks" => Self {
                has_keys: true,
                ..Self::default()
            },
            _ => Self::default(),
        };
        Self {
            name: Some(after.name.clone()),
            ..changed
        }
    }

    /// Whether `claim`, which was signed at that Unix time, says the same.
    pub(super) fn is(&self, claim: &Value, signed_at: u64) -> bool {
        let Ok(claim) = Self::deserialize(claim) else {
            return false;
        };
        let (hours, claim) = (claim.hours, claim.in_our_words());
        let same_end = match (hours, self.until) {
            (Some(hours), Some(end)) => {
                let meant = signed_at.saturating_add(hours.saturating_mul(3600));
                claim.until.is_none() && meant.abs_diff(end) <= ABOUT_NOW
            }
            (Some(_), None) => false,
            (None, end) => claim.until == end,
        };
        let claim = Self {
            until: self.until,
            ..claim
        };
        same_end && claim == *self
    }

    /// The API tidies up what people type, so that makes no difference here.
    fn in_our_words(self) -> Self {
        let tidy = |text: String| text.trim().to_string();
        let networks: Vec<_> = self.networks.into_iter().collect();
        let nothing = |uri: &String| !uri.is_empty();
        Self {
            user: self.user.map(|u| validate::username(&u).unwrap_or(u)),
            email: self.email.map(tidy),
            name: self.name.map(tidy),
            role: self.role.map(tidy),
            backchannel_logout_uri: self.backchannel_logout_uri.filter(nothing),
            networks: validate::networks(&networks)
                .unwrap_or(networks)
                .into_iter()
                .collect(),
            hours: None,
            ..self
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use iams_core::model::Provisioned;
    use iams_core::{Permission, RoleId, TenantId};
    use serde_json::json;

    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn alice() -> User {
        let mut user = User::new(TenantId::generate(), "alice".into(), 0);
        user.email = Some("alice@acme.example".into());
        user.display_name = Some("Alice A".into());
        user
    }

    fn role(name: &str) -> Role {
        Role {
            id: RoleId::generate(),
            tenant_id: TenantId::generate(),
            name: name.into(),
            description: None,
            permissions: ["iams:users:read", "wiki:page:*"]
                .map(|p| Permission::parse(p).unwrap())
                .into(),
            created_at: 0,
            card: Default::default(),
        }
    }

    fn shop() -> OAuthClient {
        OAuthClient {
            client_id: "c_1".into(),
            tenant_id: TenantId::generate(),
            name: "Shop".into(),
            kind: ClientKind::Confidential {
                secret_hash: String::new(),
            },
            redirect_uris: vec![
                "https://shop.example/a".into(),
                "https://shop.example/b".into(),
            ],
            allowed_scopes: ["openid", "email"].map(String::from).into(),
            backchannel_logout_uri: Some("https://shop.example/out".into()),
            networks: vec!["203.0.113.0/24".into()],
            post_logout_redirect_uris: vec!["https://shop.example/bye".into()],
            own_sign_in: true,
            created_at: 0,
            card: Default::default(),
        }
    }

    /// One that only knows SAML.
    fn old() -> OAuthClient {
        let saml = json!({ "entity_id": "old", "attributes": { "mail": "email" } });
        OAuthClient {
            name: "Old".into(),
            kind: ClientKind::Saml(Saml::deserialize(saml).unwrap()),
            redirect_uris: vec!["https://old.example/acs".into()],
            allowed_scopes: ["openid".into()].into(),
            backchannel_logout_uri: None,
            networks: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            own_sign_in: false,
            ..shop()
        }
    }

    /// Everything that somebody can be shown, and how an application says it.
    fn all() -> Vec<(&'static str, Said, Value)> {
        let (user, roles) = (alice(), [role("helpdesk"), role("auditor")]);
        let [helpdesk, auditor] = [roles[0].id, roles[1].id];
        let of =
            |change| Said::of_user(&user, &BTreeSet::from([change, Change::SignedOut]), &roles);
        let mut handed_over = user.clone();
        handed_over.provisioned = Some(Provisioned::by("hr", None));
        let end = NOW + 8 * 3600;
        let lent = Change::RoleLent(helpdesk, end);
        let yes = |change, kind: Opening| of(change).in_answer_to(&kind);
        let to = |email: &str| Opening::Email {
            email: email.into(),
        };
        let as_role = |until| Opening::Role {
            role: helpdesk,
            until,
        };
        vec![
            ("disable", of(Change::Disabled), json!({"user": "alice"})),
            (
                "address",
                of(Change::Email),
                json!({"user": "alice", "email": "alice@acme.example"}),
            ),
            (
                "role",
                of(Change::RoleGiven(helpdesk)),
                json!({"user": "alice", "role": "helpdesk"}),
            ),
            (
                "another role",
                of(Change::RoleTaken(auditor)),
                json!({"user": "alice", "role": "auditor"}),
            ),
            (
                "role for hours",
                of(lent),
                json!({"user": "alice", "role": "helpdesk", "hours": 8}),
            ),
            (
                "emergencies",
                of(Change::ForEmergencies),
                json!({"user": "alice", "for_emergencies": true}),
            ),
            (
                "another system",
                of(Change::Provisioned).with_source(&user, &handed_over),
                json!({"user": "alice", "source": "hr"}),
            ),
            (
                "yes: reset",
                yes(Change::TotpRemoved, Opening::MfaReset),
                json!({"change": "mfa_reset", "user": "alice"}),
            ),
            (
                "yes: enable",
                yes(Change::Enabled, Opening::Enable),
                json!({"change": "enable", "user": "alice"}),
            ),
            (
                "yes: address",
                yes(Change::Email, to("alice@acme.example")),
                json!({"change": "email", "user": "alice", "email": "alice@acme.example"}),
            ),
            (
                "yes: role",
                yes(Change::RoleGiven(helpdesk), as_role(None)),
                json!({"change": "role", "user": "alice", "role": "helpdesk"}),
            ),
            (
                "yes: role for hours",
                yes(lent, as_role(Some(end))),
                json!({"change": "role", "user": "alice", "role": "helpdesk", "until": end}),
            ),
            (
                "new account",
                Said::of_new_user(&user, false),
                json!({"user": "alice", "email": "alice@acme.example", "name": "Alice A"}),
            ),
            (
                "new decoy",
                Said::of_new_user(&user, true),
                json!({
                    "user": "alice", "email": "alice@acme.example", "name": "Alice A", "decoy": true
                }),
            ),
            (
                "new role",
                Said::of_new_role(&roles[0]),
                json!({"role": "helpdesk", "permissions": ["wiki:page:*", "iams:users:read"]}),
            ),
            (
                "new application",
                Said::of_new_client(&shop()),
                json!({
                    "name": "Shop",
                    "redirect_uris": ["https://shop.example/b", "https://shop.example/a"],
                    "scopes": ["openid", "email"],
                    "backchannel_logout_uri": "https://shop.example/out",
                    "post_logout_redirect_uris": ["https://shop.example/bye"],
                    "networks": ["203.0.113.0/24"],
                    "own_sign_in": true,
                }),
            ),
            (
                "networks",
                Said::of_client(&shop(), "networks"),
                json!({"name": "Shop", "networks": ["203.0.113.0/24"]}),
            ),
            (
                "sign-out address",
                Said::of_client(&shop(), "backchannel-logout-uri"),
                json!({"name": "Shop", "backchannel_logout_uri": "https://shop.example/out"}),
            ),
            (
                "way back",
                Said::of_client(&shop(), "post-logout-redirect-uris"),
                json!({"name": "Shop", "post_logout_redirect_uris": ["https://shop.example/bye"]}),
            ),
            (
                "own sign-in",
                Said::of_client(&shop(), "own-sign-in"),
                json!({"name": "Shop", "own_sign_in": true}),
            ),
            (
                "new application for SAML",
                Said::of_new_client(&old()),
                json!({
                    "name": "Old",
                    "redirect_uris": ["https://old.example/acs"],
                    "scopes": ["openid"],
                    "saml": { "entity_id": "old", "attributes": { "mail": "email" } },
                }),
            ),
            (
                "what it hears",
                Said::of_client(&old(), "saml"),
                json!({
                    "name": "Old",
                    "saml": {
                        "entity_id": "old", "name": "id", "attributes": { "mail": "email" },
                        "certificate": 1, "starts_here": false
                    },
                }),
            ),
            (
                "new secret",
                Said::of_client(&shop(), "rotate-secret"),
                json!({"name": "Shop"}),
            ),
        ]
    }

    #[test]
    fn what_was_seen_fits_one_change_and_no_other() {
        let all = all();
        for (what, said, claim) in &all {
            assert!(said.is(claim, NOW), "{what}: {said:?}");
            for (other, _, claim) in all.iter().filter(|o| o.0 != *what) {
                assert!(!said.is(claim, NOW), "{other} is not {what}");
            }
        }
    }

    /// The same with one thing in it that is different, for each of them.
    fn others(value: &Value) -> Vec<Value> {
        match value {
            Value::String(text) => vec![json!(format!("{text}x"))],
            Value::Bool(yes) => vec![json!(!yes)],
            Value::Number(n) => vec![json!(n.as_u64().unwrap() + 1)],
            Value::Array(all) => vec![json!([all, &[json!("x")][..]].concat())],
            Value::Object(all) => {
                let mut found = Vec::new();
                for (word, value) in all {
                    for another in others(value) {
                        let mut all = all.clone();
                        all[word] = another;
                        found.push(all.into());
                    }
                }
                let mut more = all.clone();
                more.insert("x".into(), json!("x"));
                found.push(more.into());
                found
            }
            Value::Null => Vec::new(),
        }
    }

    #[test]
    fn every_word_counts() {
        for (what, said, claim) in all() {
            for word in claim.as_object().unwrap().keys() {
                let mut without = claim.clone();
                without.as_object_mut().unwrap().remove(word);
                assert!(!said.is(&without, NOW), "{what} without {word}");
                for another in others(&claim[word]) {
                    let mut other = claim.clone();
                    other[word] = another;
                    assert!(!said.is(&other, NOW), "{what} with another {word}: {other}");
                }
            }
            let mut more = claim.clone();
            more["something"] = json!("else");
            assert!(
                !said.is(&more, NOW),
                "{what}: nobody would know what that is"
            );
        }
        for nothing in [json!(null), json!("alice"), json!([]), json!({})] {
            assert!(!Said::of_new_user(&alice(), false).is(&nothing, NOW));
        }
    }

    /// The API takes them, so nobody is turned away for them here.
    #[test]
    fn capitals_and_blanks_are_no_difference() {
        let said = Said::of_new_user(&alice(), false);
        let typed = json!({"user": " Alice", "email": "alice@acme.example ", "name": " Alice A"});
        assert!(said.is(&typed, NOW));
        let mut shop = shop();
        shop.networks = validate::networks(&["203.0.113.7".into()]).unwrap();
        let typed = json!({"name": "Shop", "networks": ["203.0.113.7/32", " 203.0.113.7"]});
        assert!(Said::of_client(&shop, "networks").is(&typed, NOW));
        shop.backchannel_logout_uri = None;
        let gone = Said::of_client(&shop, "backchannel-logout-uri");
        assert!(gone.is(&json!({"name": "Shop", "backchannel_logout_uri": ""}), NOW));
        assert!(gone.is(
            &json!({"name": "Shop", "backchannel_logout_uri": null}),
            NOW
        ));
    }

    #[test]
    fn hours_count_from_when_it_was_signed() {
        let (user, role) = (alice(), role("helpdesk"));
        let lent = |end| {
            let change = BTreeSet::from([Change::RoleLent(role.id, end)]);
            Said::of_user(&user, &change, std::slice::from_ref(&role))
        };
        let claim = json!({"user": "alice", "role": "helpdesk", "hours": 8});
        let end = NOW + 8 * 3600;
        for (end, ok) in [
            (end - 121, false),
            (end - 120, true),
            (end + 120, true),
            (end + 121, false),
            (end + 3600, false),
        ] {
            assert_eq!(lent(end).is(&claim, NOW), ok, "{end}");
        }
        // For good is not for eight hours, and not the other way round either.
        let change = BTreeSet::from([Change::RoleGiven(role.id)]);
        let for_good = Said::of_user(&user, &change, std::slice::from_ref(&role));
        assert!(!for_good.is(&claim, NOW));
        assert!(!lent(end).is(&json!({"user": "alice", "role": "helpdesk"}), NOW));
        let both = json!({"user": "alice", "role": "helpdesk", "hours": 8, "until": end + 3600});
        assert!(!lent(end).is(&both, NOW), "which of them?");
        let endless = json!({"user": "alice", "role": "helpdesk", "hours": u64::MAX});
        assert!(!lent(end).is(&endless, NOW));
    }

    /// Nothing is said about them, so nobody can have seen them.
    #[test]
    fn keys_and_passwords_are_not_hidden() {
        let mut user = alice();
        user.password_hash = Some("...".into());
        let said = Said::of_new_user(&user, false);
        let mut claim = json!({"user": "alice", "email": "alice@acme.example", "name": "Alice A"});
        assert!(!said.is(&claim, NOW));
        claim["password"] = json!(true);
        assert!(said.is(&claim, NOW));
        assert!(!Said::of_client(&shop(), "jwks").is(&json!({"name": "Shop"}), NOW));
        let of_unknown = Said::of_user(&user, &[Change::RoleGiven(RoleId::generate())].into(), &[]);
        assert!(!of_unknown.is(&json!({"user": "alice"}), NOW));
    }
}
