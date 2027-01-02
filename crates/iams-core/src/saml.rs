//! What there is to know about an application that only knows SAML 2.0.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::validate::{InvalidInput, slug};

/// So many attributes, or roles in one of them.
const MOST: usize = 100;
/// Longest name or value.
const LONGEST: usize = 1024;

/// How to talk to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Saml {
    /// What it calls itself (`entityID`). Statements are for nobody else.
    pub entity_id: String,
    /// How it wants to have people named (`NameID`).
    #[serde(default)]
    pub name: NameBy,
    /// What else it wants to know about them, by the name that it has for it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, Fact>,
    /// The number of its certificate. The next one has another key.
    #[serde(default = "first")]
    pub certificate: u32,
    /// People may start here, and turn up there without having been sent. It can't tell
    /// then who has sent them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub starts_here: bool,
}

fn first() -> u32 {
    1
}

/// Names of people.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NameBy {
    /// Their ID. It is theirs for ever, whatever else changes.
    #[default]
    Id,
    /// Their username.
    Username,
    /// Their e-mail address. Whoever has none can't use the application.
    Email,
}

/// Something about somebody.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fact {
    /// Their ID.
    Id,
    /// Their username.
    Username,
    /// Their e-mail address, if they have one.
    Email,
    /// Their name, if somebody has said it.
    Name,
    /// The names of their roles.
    Roles,
    /// The same for everybody.
    Text(String),
    /// One text for each role that they have, by the name of the role.
    ByRole(BTreeMap<String, String>),
}

impl Saml {
    /// Whether it can be used.
    pub fn check(&self) -> Result<(), InvalidInput> {
        let wrong = |field, reason: &str| InvalidInput {
            field,
            reason: reason.into(),
        };
        let id = &self.entity_id;
        if !is_text(id) || id.contains(char::is_whitespace) {
            return Err(wrong(
                "entity_id",
                "must be 1-1024 characters without spaces: what the application calls itself",
            ));
        }
        if self.certificate == 0 {
            return Err(wrong("certificate", "the first one is number 1"));
        }
        if self.attributes.len() > MOST || !self.attributes.keys().all(|k| is_text(k)) {
            return Err(wrong(
                "attributes",
                "at most 100, with names of 1-1024 printable characters",
            ));
        }
        for fact in self.attributes.values() {
            let is_good = match fact {
                Fact::Text(text) => is_text(text),
                Fact::ByRole(texts) => {
                    let is_role = |name: &String| slug(name).as_ref() == Ok(name);
                    (1..=MOST).contains(&texts.len())
                        && texts
                            .iter()
                            .all(|(role, text)| is_role(role) && is_text(text))
                }
                Fact::Id | Fact::Username | Fact::Email | Fact::Name | Fact::Roles => true,
            };
            if !is_good {
                return Err(wrong(
                    "attributes",
                    "a text has 1-1024 printable characters, and by_role has names of roles \
                     with a text for each",
                ));
            }
        }
        Ok(())
    }

    /// For one whose settings nobody can be sure of: it only hears who somebody is, by a name
    /// that nobody else ever gets, and somebody has to set the rest again.
    #[must_use]
    pub fn least(&self) -> Self {
        Self {
            entity_id: self.entity_id.clone(),
            name: NameBy::Id,
            attributes: BTreeMap::new(),
            certificate: self.certificate,
            starts_here: false,
        }
    }

    /// Whether the name that it has for somebody could be another one's some day, or
    /// another name theirs.
    pub fn has_lasting_names(&self) -> bool {
        self.name == NameBy::Id
    }
}

/// It can be written in XML, and people can read it.
fn is_text(text: &str) -> bool {
    let is_printable = |c: char| !c.is_control() && !matches!(c, '\u{fffe}' | '\u{ffff}');
    !text.trim().is_empty() && text.len() <= LONGEST && text.chars().all(is_printable)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::json;

    use super::*;

    fn some() -> Saml {
        serde_json::from_value(json!({
            "entity_id": "https://wiki.example/metadata",
            "name": "email",
            "attributes": {
                "mail": "email",
                "groups": "roles",
                "level": { "text": "2" },
                "https://aws.amazon.com/SAML/Attributes/Role": {
                    "by_role": { "cloud-admin": "arn:aws:iam::1:role/a,arn:aws:iam::1:saml-provider/b" }
                }
            }
        }))
        .unwrap()
    }

    #[test]
    fn written_as_people_would() {
        let saml = some();
        assert_eq!(saml.check(), Ok(()));
        assert_eq!(
            (saml.name, saml.certificate, saml.starts_here),
            (NameBy::Email, 1, false)
        );
        assert!(!saml.has_lasting_names());
        assert_eq!(saml.attributes["mail"], Fact::Email);
        assert_eq!(saml.attributes["level"], Fact::Text("2".into()));
        let again: Saml = serde_json::from_value(serde_json::to_value(&saml).unwrap()).unwrap();
        assert_eq!(again, saml);
        let least: Saml = serde_json::from_value(json!({ "entity_id": "wiki" })).unwrap();
        assert_eq!((least.check(), least.name), (Ok(()), NameBy::Id));
        assert!(least.has_lasting_names());
        let by_username = json!({ "entity_id": "wiki", "name": "username" });
        let by_username: Saml = serde_json::from_value(by_username).unwrap();
        assert!(!by_username.has_lasting_names());
        for wrong in [
            json!({}),
            json!({ "entity_id": "a", "name": "phone" }),
            json!({ "entity_id": "a", "attributes": { "a": "phone" } }),
            json!({ "entity_id": "a", "attribute": {} }),
        ] {
            assert!(serde_json::from_value::<Saml>(wrong).is_err());
        }
    }

    #[test]
    fn what_cannot_be() {
        let with = |change: fn(&mut Saml)| {
            let mut saml = some();
            change(&mut saml);
            saml.check().map_err(|e| e.field)
        };
        let role = |name: &str, text: &str| {
            let mut saml = some();
            let texts = [(name.to_owned(), text.to_owned())].into();
            saml.attributes.insert("role".into(), Fact::ByRole(texts));
            saml.check().map_err(|e| e.field)
        };
        assert_eq!(with(|s| s.entity_id = String::new()), Err("entity_id"));
        assert_eq!(with(|s| s.entity_id = "a b".into()), Err("entity_id"));
        assert_eq!(with(|s| s.entity_id = "a\n".into()), Err("entity_id"));
        assert_eq!(with(|s| s.entity_id = "a".repeat(1025)), Err("entity_id"));
        assert_eq!(with(|s| s.entity_id = "a".repeat(1024)), Ok(()));
        assert_eq!(with(|s| s.certificate = 0), Err("certificate"));
        let add = |name: &str, fact: Fact| {
            let mut saml = some();
            saml.attributes.insert(name.into(), fact);
            saml.check().map_err(|e| e.field)
        };
        assert_eq!(add("", Fact::Id), Err("attributes"));
        assert_eq!(add("a\u{0}", Fact::Id), Err("attributes"));
        assert_eq!(add("a", Fact::Text("\u{ffff}".into())), Err("attributes"));
        assert_eq!(add("a", Fact::Text(" ".into())), Err("attributes"));
        assert_eq!(add("a", Fact::Text("Zoë & <b>".into())), Ok(()));
        assert_eq!(add("a", Fact::ByRole(BTreeMap::new())), Err("attributes"));
        assert_eq!(
            (role("ops", "x"), role("Ops", "x")),
            (Ok(()), Err("attributes"))
        );
        assert_eq!(role("ops", ""), Err("attributes"));
        let mut many = some();
        many.attributes = (0..101).map(|n| (n.to_string(), Fact::Id)).collect();
        assert!(many.check().is_err());
        many.attributes.remove("0");
        assert!(many.check().is_ok());
    }
}
