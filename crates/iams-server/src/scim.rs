//! The language of SCIM 2.0 (RFC 7643 and RFC 7644), as far as it is about people.
//!
//! Systems that speak it take liberties, and some of those would be dangerous here:
//! one says `"active": "False"`, in quotation marks, when somebody has left. Whoever
//! took that for text, or for something that is not a truth value, would let them
//! stay. So this understands what the common ones say (going by what Microsoft
//! writes about Entra ID), and refuses the rest where it matters.
//!
//! If a request says that somebody has left and there is something wrong with the
//! rest of it, that is all that counts.

use axum::http::StatusCode;
use iams_core::model::User;
use iams_oidc::provisioning::Says;
use serde_json::{Map, Value, json};

/// The schema of an account.
pub const USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const LIST: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const ERROR: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
const SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Schema";
const RESOURCE_TYPE: &str = "urn:ietf:params:scim:schemas:core:2.0:ResourceType";
const CONFIG: &str = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig";

/// Where it is spoken.
pub const PATH: &str = "/scim/v2";

/// What is wrong with a request, in the words of RFC 7644, section 3.12.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wrong {
    /// HTTP status.
    pub status: StatusCode,
    /// One of the keywords there, if one fits.
    pub kind: Option<&'static str>,
    /// For whoever looks after the other system.
    pub detail: String,
}

impl Wrong {
    /// With one of the keywords.
    pub fn new(status: StatusCode, kind: Option<&'static str>, detail: impl Into<String>) -> Self {
        let detail = detail.into();
        Self {
            status,
            kind,
            detail,
        }
    }

    fn value(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, Some("invalidValue"), detail)
    }

    fn syntax(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, Some("invalidSyntax"), detail)
    }

    fn filter(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, Some("invalidFilter"), detail)
    }

    /// As it is sent.
    pub fn to_json(&self) -> Value {
        let mut error = json!({
            "schemas": [ERROR],
            "status": self.status.as_str(),
            "detail": self.detail,
        });
        if let Some(kind) = self.kind {
            error["scimType"] = kind.into();
        }
        error
    }
}

/// What a request says about somebody.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Heard {
    /// Their user name.
    pub username: Option<String>,
    /// Everything else that IAMS keeps.
    pub says: Says,
    /// Something else doesn't make sense.
    pub problem: Option<Wrong>,
}

impl Heard {
    /// What is to be done, if `username` is what the account is called.
    pub fn about(self, username: &str) -> Result<Says, Wrong> {
        let is_same = |name: &String| name.trim().eq_ignore_ascii_case(username);
        let problem = self.problem.or_else(|| {
            let other = self.username.filter(|name| !is_same(name));
            other.map(|_| {
                Wrong::new(
                    StatusCode::BAD_REQUEST,
                    Some("mutability"),
                    "userName never changes: applications may know the person by it",
                )
            })
        });
        match problem {
            // The one thing that can't wait.
            Some(_) if self.says.active == Some(false) => Ok(Says {
                active: Some(false),
                ..Says::default()
            }),
            Some(problem) => Err(problem),
            None => Ok(self.says),
        }
    }

    fn note(&mut self, result: Result<(), Wrong>) {
        if let Err(wrong) = result {
            self.problem.get_or_insert(wrong);
        }
    }

    /// One attribute, and what it is now. `path` is in small letters.
    fn hear(&mut self, path: &str, value: &Value) -> Result<(), Wrong> {
        match path {
            // If somebody says both that a person is there and that they aren't, they
            // aren't.
            "active" => {
                let is_there = truth(value)? && self.says.active != Some(false);
                self.says.active = Some(is_there);
            }
            "username" => self.username = Some(text("userName", value)?),
            "externalid" => self.says.external_id = Some(text_or_none("externalId", value)?),
            "displayname" => self.says.display_name = Some(text_or_none("displayName", value)?),
            // There is one name here. The one that is made to be shown counts more.
            "name" => {
                let whole = value.as_object().and_then(full_name);
                self.says.display_name = self.says.display_name.take().or(whole.map(Some));
            }
            "name.formatted" => {
                let whole = text_or_none("name.formatted", value)?;
                self.says.display_name = self.says.display_name.take().or(whole.map(Some));
            }
            "emails" => self.says.email = address(value)?.or(self.says.email.take()),
            path if is_first_address(path) => {
                self.says.email = address(value)?.or(self.says.email.take());
            }
            // Everything at once, with the schema for a name.
            path if path == USER.to_ascii_lowercase() => match value {
                Value::Object(object) => self.hear_all(object),
                _ => return Err(Wrong::value("a schema must have an object")),
            },
            // Better a refusal than somebody who stays without anybody noticing.
            path if path.split(|c: char| !c.is_alphanumeric()).next() == Some("active") => {
                return Err(Wrong::new(
                    StatusCode::BAD_REQUEST,
                    Some("invalidPath"),
                    "active has no parts",
                ));
            }
            // IAMS keeps nothing else about anybody. A phone number is no reason to
            // turn down the rest.
            _ => {}
        }
        Ok(())
    }

    /// All attributes of an object, whose names can be paths.
    fn hear_all(&mut self, object: &Map<String, Value>) {
        // The same in other letters would be the same attribute.
        let mut names: Vec<_> = object.keys().map(|name| path_of(name)).collect();
        names.sort();
        if names.windows(2).any(|two| two[0] == two[1]) {
            self.note(Err(Wrong::syntax("the same attribute is there twice")));
        }
        let mut entries: Vec<_> = object.iter().map(|(k, v)| (path_of(k), v)).collect();
        // `displayName` before `name`.
        entries.sort_by(|(a, _), (b, _)| a.cmp(b));
        for (path, value) in entries {
            let heard = self.hear(&path, value);
            self.note(heard);
        }
    }
}

/// An attribute in small letters and without the schema in front.
fn path_of(name: &str) -> String {
    let path = name.trim().to_ascii_lowercase();
    let schema = format!("{}:", USER.to_ascii_lowercase());
    path.strip_prefix(&schema).map(String::from).unwrap_or(path)
}

/// Older versions of Entra ID wrap simple values: `[{"$ref": null, "value": "x"}]`.
fn unwrapped(value: &Value) -> &Value {
    match value {
        Value::Array(all) if all.len() == 1 => unwrapped(&all[0]),
        Value::Object(object) => object.get("value").unwrap_or(value),
        value => value,
    }
}

fn truth(value: &Value) -> Result<bool, Wrong> {
    let value = unwrapped(value);
    let word = value.as_str().map(|s| s.trim().to_ascii_lowercase());
    match (value.as_bool(), word.as_deref()) {
        (Some(truth), _) => Ok(truth),
        (_, Some("true")) => Ok(true),
        (_, Some("false")) => Ok(false),
        _ => Err(Wrong::value("active must be true or false")),
    }
}

fn text_or_none(name: &str, value: &Value) -> Result<Option<String>, Wrong> {
    match unwrapped(value) {
        Value::Null => Ok(None),
        Value::String(s) if s.trim().is_empty() => Ok(None),
        Value::String(s) => Ok(Some(s.clone())),
        // Some call people by number.
        Value::Number(n) => Ok(Some(n.to_string())),
        _ => Err(Wrong::value(format!("{name} must be text"))),
    }
}

fn text(name: &str, value: &Value) -> Result<String, Wrong> {
    text_or_none(name, value)?.ok_or_else(|| Wrong::value(format!("{name} must be text")))
}

fn full_name(name: &Map<String, Value>) -> Option<String> {
    let part = |wanted: &str| {
        let mut all = name.iter();
        let (_, value) = all.find(|(k, _)| k.eq_ignore_ascii_case(wanted))?;
        value.as_str().map(str::trim).filter(|s| !s.is_empty())
    };
    part("formatted").map(String::from).or_else(|| {
        let both: Vec<_> = [part("givenName"), part("familyName")]
            .into_iter()
            .flatten()
            .collect();
        (!both.is_empty()).then(|| both.join(" "))
    })
}

/// `emails[type eq "work"].value` is the one that people have at work.
fn is_first_address(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("emails[") else {
        return false;
    };
    let Some((which, rest)) = rest.split_once(']') else {
        return false;
    };
    let words: Vec<_> = which.split_whitespace().collect();
    let which = matches!(
        words[..],
        ["type", "eq", "\"work\""] | ["primary", "eq", "true" | "\"true\""]
    );
    which && matches!(rest, "" | ".value")
}

/// The one of several addresses that counts. Nothing if there is none.
fn address(value: &Value) -> Result<Option<String>, Wrong> {
    let Value::Array(all) = value else {
        return text_or_none("emails", value);
    };
    let is = |one: &&Value, name: &str, what: &[Value]| {
        one.as_object().is_some_and(|o| {
            let mut entries = o.iter();
            entries.any(|(k, v)| k.eq_ignore_ascii_case(name) && what.contains(v))
        })
    };
    let find = |name, what: &[Value]| all.iter().find(|one| is(one, name, what));
    let chosen = find("primary", &[true.into(), "true".into(), "True".into()])
        .or_else(|| find("type", &["work".into(), "Work".into()]))
        .or(all.first());
    chosen.map_or(Ok(None), |one| text_or_none("emails", one))
}

fn object(body: &[u8]) -> Result<Map<String, Value>, Wrong> {
    match serde_json::from_slice(body) {
        Ok(Value::Object(object)) => Ok(object),
        Ok(_) => Err(Wrong::syntax("the request must be a JSON object")),
        Err(e) => Err(Wrong::syntax(format!("the request is not JSON: {e}"))),
    }
}

/// A whole account, as in `POST` and `PUT`.
pub fn read_user(body: &[u8]) -> Result<Heard, Wrong> {
    let mut heard = Heard::default();
    heard.hear_all(&object(body)?);
    Ok(heard)
}

/// Some changes, as in `PATCH`.
pub fn read_patch(body: &[u8]) -> Result<Heard, Wrong> {
    let body = object(body)?;
    let mut entries = body.iter();
    let operations = entries.find(|(k, _)| k.eq_ignore_ascii_case("operations"));
    let Some((_, Value::Array(operations))) = operations else {
        return Err(Wrong::syntax("there are no Operations in the request"));
    };
    let mut heard = Heard::default();
    for operation in operations {
        // One after the other: the last word counts.
        let mut next = Heard::default();
        let result = read_operation(operation, &mut next);
        next.note(result);
        heard.username = next.username.or(heard.username);
        heard.problem = heard.problem.or(next.problem);
        let (says, new) = (&mut heard.says, next.says);
        says.active = new.active.or(says.active);
        says.display_name = new.display_name.or(says.display_name.take());
        says.email = new.email.or(says.email.take());
        says.external_id = new.external_id.or(says.external_id.take());
    }
    Ok(heard)
}

fn read_operation(operation: &Value, heard: &mut Heard) -> Result<(), Wrong> {
    let field = |name: &str| {
        let object = operation.as_object()?;
        let mut entries = object.iter();
        entries
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    };
    let op = field("op").and_then(Value::as_str).unwrap_or_default();
    let path = match field("path") {
        None | Some(Value::Null) => None,
        Some(Value::String(path)) => Some(path_of(path)),
        Some(_) => {
            return Err(Wrong::new(
                StatusCode::BAD_REQUEST,
                Some("invalidPath"),
                "path must be text",
            ));
        }
    };
    let value = field("value").unwrap_or(&Value::Null);
    match (op.to_ascii_lowercase().as_str(), path) {
        ("add" | "replace", Some(path)) => heard.hear(&path, value),
        ("add" | "replace", None) => match value {
            Value::Object(object) => {
                heard.hear_all(object);
                Ok(())
            }
            _ => Err(Wrong::value("without a path, value must be an object")),
        },
        ("remove", None) => Err(Wrong::new(
            StatusCode::BAD_REQUEST,
            Some("noTarget"),
            "remove needs a path",
        )),
        ("remove", Some(path)) => match path.as_str() {
            "displayname" | "externalid" => heard.hear(&path, &Value::Null),
            "active" | "username" | "emails" => Err(cannot_remove(&path)),
            path if is_first_address(path) => Err(cannot_remove(path)),
            _ => Ok(()),
        },
        _ => Err(Wrong::syntax("op must be add, replace or remove")),
    }
}

fn cannot_remove(path: &str) -> Wrong {
    Wrong::new(
        StatusCode::BAD_REQUEST,
        Some("mutability"),
        format!("{path} can be replaced, but not removed"),
    )
}

/// The user name that somebody looks for. There is nothing else to look for: a list
/// of all accounts is for administrators.
pub fn read_filter(filter: Option<&str>) -> Result<String, Wrong> {
    let Some(filter) = filter.map(str::trim).filter(|f| !f.is_empty()) else {
        return Err(Wrong::new(
            StatusCode::BAD_REQUEST,
            Some("tooMany"),
            "there is no list of all accounts; ask for one with filter=userName eq \"...\"",
        ));
    };
    let only = "the only filter is userName eq \"...\"";
    let (attribute, rest) = filter
        .split_once(char::is_whitespace)
        .ok_or_else(|| Wrong::filter(only))?;
    let rest = rest.trim_start();
    let value = rest
        .split_once(char::is_whitespace)
        .filter(|(op, _)| op.eq_ignore_ascii_case("eq"))
        .map(|(_, value)| value.trim());
    match value {
        Some(value) if path_of(attribute) == "username" => {
            serde_json::from_str(value).map_err(|_| Wrong::filter(only))
        }
        _ => Err(Wrong::filter(only)),
    }
}

/// An account, for the system that looks after it. It says no more than that system
/// has said itself, and whether the account is on.
pub fn user(user: &User, issuer: &str) -> Value {
    let mut out = json!({
        "schemas": [USER],
        "id": user.id.to_string(),
        "userName": user.username,
        "active": user.is_active(),
        "meta": {
            "resourceType": "User",
            "location": format!("{issuer}{PATH}/Users/{}", user.id),
        },
    });
    let created = i64::try_from(user.created_at).ok();
    if let Some(at) = created.and_then(|at| jiff::Timestamp::from_second(at).ok()) {
        out["meta"]["created"] = at.to_string().into();
    }
    if let Some(name) = &user.display_name {
        out["displayName"] = name.as_str().into();
    }
    if let Some(email) = &user.email {
        out["emails"] = json!([{ "value": email, "type": "work", "primary": true }]);
    }
    let theirs = user.provisioned.as_ref();
    if let Some(id) = theirs.and_then(|p| p.external_id.as_deref()) {
        out["externalId"] = id.into();
    }
    out
}

/// Everything that was found.
pub fn list(found: &[Value]) -> Value {
    json!({
        "schemas": [LIST],
        "totalResults": found.len(),
        "startIndex": 1,
        "itemsPerPage": found.len(),
        "Resources": found,
    })
}

/// What IAMS understands of SCIM.
pub fn config(issuer: &str) -> Value {
    json!({
        "schemas": [CONFIG],
        "patch": { "supported": true },
        "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
        "filter": { "supported": true, "maxResults": 1 },
        "changePassword": { "supported": false },
        "sort": { "supported": false },
        "etag": { "supported": false },
        "authenticationSchemes": [{
            "type": "oauthbearertoken",
            "name": "Token",
            "description": "The token from `iams new-provisioning-token`",
            "primary": true,
        }],
        "meta": {
            "resourceType": "ServiceProviderConfig",
            "location": format!("{issuer}{PATH}/ServiceProviderConfig"),
        },
    })
}

/// There are people, and no groups: roles in IAMS are for administrators to give.
pub fn resource_type(issuer: &str) -> Value {
    json!({
        "schemas": [RESOURCE_TYPE],
        "id": "User",
        "name": "User",
        "endpoint": "/Users",
        "description": "Somebody who signs in",
        "schema": USER,
        "meta": {
            "resourceType": "ResourceType",
            "location": format!("{issuer}{PATH}/ResourceTypes/User"),
        },
    })
}

/// What there is to know about people.
pub fn schema(issuer: &str) -> Value {
    let attribute = |name: &str, kind: &str, mutability: &str, required: bool, about: &str| {
        json!({
            "name": name,
            "type": kind,
            "multiValued": false,
            "description": about,
            "required": required,
            "caseExact": false,
            "mutability": mutability,
            "returned": "default",
            "uniqueness": if name == "userName" { "server" } else { "none" },
        })
    };
    let mut emails = attribute(
        "emails",
        "complex",
        "readWrite",
        false,
        "The primary one, or the one at work. Invitations and alerts go there",
    );
    emails["multiValued"] = true.into();
    emails["subAttributes"] = json!([
        attribute("value", "string", "readWrite", false, "The address"),
        attribute("type", "string", "readWrite", false, "Always work"),
        attribute("primary", "boolean", "readWrite", false, "Always true"),
    ]);
    json!({
        "schemas": [SCHEMA],
        "id": USER,
        "name": "User",
        "description": "Somebody who signs in",
        "attributes": [
            attribute(
                "userName",
                "string",
                "immutable",
                true,
                "1-64 characters: a-z, 0-9, '.', '_', '-' and '@'",
            ),
            attribute("displayName", "string", "readWrite", false, "What people read"),
            attribute(
                "active",
                "boolean",
                "readWrite",
                false,
                "Whether they are there. If not, they are signed out everywhere at once",
            ),
            emails,
        ],
        "meta": {
            "resourceType": "Schema",
            "location": format!("{issuer}{PATH}/Schemas/{USER}"),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use iams_core::TenantId;
    use iams_core::model::{Provisioned, UserStatus};

    fn patch(operations: &Value) -> Heard {
        let body = json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": operations,
        });
        read_patch(body.to_string().as_bytes()).unwrap()
    }

    /// In all the places where nobody has been seen to say it, but could.
    #[test]
    fn has_left_is_never_passed_over() {
        let schema = json!({ (USER): { "active": "False" } });
        let whole = read_user(schema.to_string().as_bytes()).unwrap();
        let both = json!({ "active": false, (USER): { "Active": true } });
        let both = read_user(both.to_string().as_bytes()).unwrap();
        let at = json!([{ "op": "replace", "path": USER, "value": { "active": false } }]);
        let inside = json!([{ "op": "replace", "value": schema }]);
        for heard in [whole, both, patch(&at), patch(&inside)] {
            assert_eq!(heard.about("dana").unwrap().active, Some(false));
        }
        for path in ["active.value", "active[value eq \"true\"]", "ACTIVE "] {
            let odd = json!([{ "op": "replace", "path": path, "value": false }]);
            let heard = patch(&odd).about("dana");
            match path {
                "ACTIVE " => assert_eq!(heard.unwrap().active, Some(false)),
                _ => assert_eq!(heard.unwrap_err().kind, Some("invalidPath")),
            }
        }
    }

    fn whole(body: &Value) -> Heard {
        read_user(body.to_string().as_bytes()).unwrap()
    }

    fn off(heard: &Heard) -> bool {
        heard.says.active == Some(false) && heard.problem.is_none()
    }

    /// Each of these is from a real system, or allowed by the standard. Whoever is
    /// not understood here stays.
    #[test]
    fn somebody_has_left_in_every_way_of_saying_so() {
        for operation in [
            json!({ "op": "replace", "path": "active", "value": false }),
            json!({ "op": "Replace", "path": "active", "value": "False" }),
            json!({ "op": "REPLACE", "path": "Active", "value": " false " }),
            json!({ "op": "add", "path": "active", "value": "FALSE" }),
            json!({ "op": "Replace", "value": { "active": false } }),
            json!({ "op": "replace", "value": { "Active": "False", "title": "x" } }),
            json!({ "OP": "replace", "Path": "active", "VALUE": false }),
            json!({ "op": "replace", "path": null, "value": { "active": false } }),
            json!({ "op": "Replace", "path": "active", "value": [{ "$ref": null, "value": "False" }] }),
            json!({
                "op": "replace",
                "path": "urn:ietf:params:scim:schemas:core:2.0:User:active",
                "value": false,
            }),
            json!({
                "op": "replace",
                "value": { "urn:ietf:params:scim:schemas:core:2.0:User:active": false },
            }),
        ] {
            assert!(off(&patch(&json!([operation]))), "{operation}");
        }
        for body in [
            json!({ "userName": "dana", "active": false }),
            json!({ "USERNAME": "dana", "ACTIVE": "False" }),
        ] {
            assert!(off(&whole(&body)), "{body}");
        }
    }

    #[test]
    fn whatever_is_not_a_truth_value_is_an_error() {
        for value in [
            json!(null),
            json!(""),
            json!("no"),
            json!("0"),
            json!(0),
            json!([]),
            json!([false, false]),
            json!({}),
        ] {
            let operation = json!([{ "op": "replace", "path": "active", "value": value }]);
            let heard = patch(&operation);
            assert_eq!(heard.says.active, None, "{value}");
            assert_eq!(heard.problem.unwrap().kind, Some("invalidValue"), "{value}");
            let heard = whole(&json!({ "active": value }));
            assert!(heard.problem.is_some(), "{value}");
        }
        let removed = patch(&json!([{ "op": "remove", "path": "active" }]));
        assert_eq!(removed.problem.unwrap().kind, Some("mutability"));
    }

    #[test]
    fn if_somebody_has_left_nothing_else_matters() {
        let gone = Says {
            active: Some(false),
            ..Says::default()
        };
        for others in [
            json!({ "op": "replace", "path": "userName", "value": "other" }),
            json!({ "op": "replace", "path": "displayName", "value": { "a": 1 } }),
            json!({ "op": "move", "path": "title" }),
            json!({ "op": "remove" }),
            json!({ "op": "replace", "path": 5, "value": 5 }),
            json!({ "op": "replace", "value": "x" }),
            json!("what is this?"),
        ] {
            let left = json!({ "op": "Replace", "path": "active", "value": "False" });
            for both in [json!([others, left]), json!([left, others])] {
                let heard = patch(&both);
                assert_eq!(heard.about("dana").unwrap(), gone, "{both}");
            }
            assert!(patch(&json!([others])).about("dana").is_err(), "{others}");
        }
        let body = json!({ "userName": "other", "active": false, "displayName": [1, 2] });
        assert_eq!(whole(&body).about("dana").unwrap(), gone);
        // Both at once: they are not there.
        for twice in [
            r#"{"active": true, "ACTIVE": false}"#,
            r#"{"ACTIVE": true, "active": false}"#,
        ] {
            let heard = read_user(twice.as_bytes()).unwrap();
            assert_eq!(heard.about("dana").unwrap(), gone);
        }
        // One after the other is something else.
        let heard = patch(&json!([
            { "op": "replace", "path": "active", "value": false },
            { "op": "replace", "path": "active", "value": true },
        ]));
        assert_eq!(heard.about("dana").unwrap().active, Some(true));
    }

    #[test]
    fn a_whole_account() {
        let body = json!({
            "schemas": [USER, "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],
            "externalId": "0a21f0f2",
            "userName": "Dana@acme.example",
            "active": true,
            "emails": [
                { "primary": false, "type": "home", "value": "dana@home.example" },
                { "primary": true, "type": "work", "value": "dana@acme.example" },
            ],
            "meta": { "resourceType": "User" },
            "name": { "formatted": "D. S.", "familyName": "Smith", "givenName": "Dana" },
            "displayName": "Dana Smith",
            "roles": ["admin"],
            "password": "chosen by somebody else",
            "groups": [{ "value": "administrators" }],
            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {
                "active": false,
                "employeeNumber": "7",
            },
        });
        let heard = whole(&body);
        assert_eq!(heard.username.as_deref(), Some("Dana@acme.example"));
        let says = heard.about("dana@acme.example").unwrap();
        let expected = Says {
            active: Some(true),
            display_name: Some(Some("Dana Smith".into())),
            email: Some("dana@acme.example".into()),
            external_id: Some(Some("0a21f0f2".into())),
        };
        assert_eq!(says, expected);
        // What isn't said stays as it is.
        let little = whole(&json!({ "userName": "dana" }));
        assert_eq!(little.about("dana").unwrap(), Says::default());
        let other = whole(&json!({ "userName": "dana2" })).about("dana");
        assert_eq!(other.unwrap_err().kind, Some("mutability"));
    }

    #[test]
    fn names_come_in_several_shapes() {
        let name = |body: Value| whole(&body).says.display_name.flatten();
        let parts = json!({ "name": { "givenName": "Dana", "FamilyName": " Smith " } });
        assert_eq!(name(parts).as_deref(), Some("Dana Smith"));
        let formatted = json!({ "name": { "formatted": "Dana S.", "givenName": "Dana" } });
        assert_eq!(name(formatted).as_deref(), Some("Dana S."));
        assert_eq!(name(json!({ "name": {} })), None);
        let heard = whole(&json!({ "name": {} }));
        assert_eq!(heard.says.display_name, None, "nothing is said about it");
        // Entra ID sends the parts one by one. They are no whole name.
        let heard = patch(&json!([
            { "op": "Add", "path": "name.givenName", "value": "Dana" },
            { "op": "Add", "path": "name.formatted", "value": "Dana Smith" },
        ]));
        assert_eq!(heard.says.display_name, Some(Some("Dana Smith".into())));
        let heard = patch(&json!([{ "op": "remove", "path": "displayName" }]));
        assert_eq!(heard.says.display_name, Some(None));
        let heard = patch(&json!([{ "op": "Replace", "path": "externalId", "value": 77 }]));
        assert_eq!(heard.says.external_id, Some(Some("77".into())));
    }

    #[test]
    fn the_address_at_work_is_the_one() {
        let set = |path: &str, value: Value| {
            let operation = json!([{ "op": "Replace", "path": path, "value": value }]);
            patch(&operation).says.email
        };
        for path in [
            "emails[type eq \"work\"].value",
            "Emails[Type eq \"Work\"].Value",
            "emails[primary eq true].value",
            "emails[type eq \"work\"]",
        ] {
            let email = set(path, json!("dana@acme.example"));
            assert_eq!(email.as_deref(), Some("dana@acme.example"), "{path}");
        }
        let one = json!([{ "type": "work", "value": "dana@acme.example" }]);
        assert_eq!(set("emails", one).as_deref(), Some("dana@acme.example"));
        for path in [
            "emails[type eq \"home\"].value",
            "emails[type eq \"other\"].value",
            "emails[type ne \"work\"].value",
            "emails[type eq \"work\"].type",
            "phoneNumbers[type eq \"work\"].value",
            "emails[",
            "emails[]",
        ] {
            assert_eq!(set(path, json!("dana@acme.example")), None, "{path}");
        }
        let several = |emails: Value| whole(&json!({ "emails": emails })).says.email;
        let home = json!({ "type": "home", "value": "home" });
        let work = json!({ "type": "work", "value": "work" });
        let first = json!({ "type": "home", "value": "first", "primary": true });
        assert_eq!(several(json!([home, work])).as_deref(), Some("work"));
        assert_eq!(
            several(json!([home, work, first])).as_deref(),
            Some("first")
        );
        assert_eq!(several(json!([home])).as_deref(), Some("home"));
        assert_eq!(several(json!([])), None);
        assert_eq!(several(json!(null)), None);
        let removed = patch(&json!([{ "op": "remove", "path": "emails[type eq \"work\"]" }]));
        assert_eq!(removed.problem.unwrap().kind, Some("mutability"));
    }

    #[test]
    fn only_one_account_can_be_looked_for() {
        for (filter, name) in [
            ("userName eq \"dana\"", "dana"),
            (
                "  USERNAME   EQ   \"Dana@acme.example\" ",
                "Dana@acme.example",
            ),
            (
                "urn:ietf:params:scim:schemas:core:2.0:User:userName eq \"dana\"",
                "dana",
            ),
            (r#"userName eq "a \"quoted\" name""#, "a \"quoted\" name"),
        ] {
            assert_eq!(read_filter(Some(filter)).as_deref(), Ok(name), "{filter}");
        }
        for filter in [None, Some(""), Some("  ")] {
            assert_eq!(read_filter(filter).unwrap_err().kind, Some("tooMany"));
        }
        for filter in [
            "userName",
            "userName pr",
            "userName eq",
            "userName eq dana",
            "userName eq \"dana",
            "userName sw \"d\"",
            "userName ne \"dana\"",
            "userName eq \"dana\" or active eq true",
            "externalId eq \"7\"",
            "active eq true",
            "not (userName eq \"dana\")",
        ] {
            let wrong = read_filter(Some(filter)).unwrap_err();
            assert_eq!(wrong.kind, Some("invalidFilter"), "{filter}");
        }
    }

    #[test]
    fn what_makes_no_sense_is_said_in_the_words_of_the_standard() {
        for bad in ["", "[]", "\"x\"", "{", "{\"Operations\": {}}", "{}"] {
            let wrong = read_patch(bad.as_bytes()).unwrap_err();
            assert_eq!(wrong.kind, Some("invalidSyntax"), "{bad}");
            let error = wrong.to_json();
            assert_eq!(error["status"], "400");
            assert_eq!(error["schemas"], json!([ERROR]));
        }
        assert_eq!(patch(&json!([])), Heard::default());
        // Deep enough to be a problem for whoever goes through it.
        let deep = format!(
            "{{\"active\": {}false{}}}",
            "[".repeat(20_000),
            "]".repeat(20_000)
        );
        assert!(read_user(deep.as_bytes()).is_err());
    }

    #[test]
    fn an_account_says_no_more_than_the_source_knows() {
        let mut dana = User::new(TenantId::generate(), "dana".into(), 1_800_000_000);
        dana.password_hash = Some("secret".into());
        let out = user(&dana, "https://id.example");
        assert_eq!(out["active"], true);
        assert_eq!(out["meta"]["created"], "2027-01-15T08:00:00Z");
        let mut names: Vec<_> = out.as_object().unwrap().keys().cloned().collect();
        names.sort();
        assert_eq!(names, ["active", "id", "meta", "schemas", "userName"]);
        dana.provisioned = Some(Provisioned::by("hr", Some("7".into())));
        dana.email = Some("dana@acme.example".into());
        dana.display_name = Some("Dana".into());
        for status in [UserStatus::Disabled, UserStatus::Unused] {
            dana.status = status;
            let out = user(&dana, "https://id.example");
            assert_eq!(out["active"], false);
            assert_eq!(out["externalId"], "7");
            assert_eq!(out["emails"][0]["value"], "dana@acme.example");
            let at = format!("https://id.example/scim/v2/Users/{}", dana.id);
            assert_eq!(out["meta"]["location"], at);
            assert!(!out.to_string().contains("secret"));
            // It understands what it says itself.
            let heard = whole(&out);
            assert_eq!(heard.says.email, dana.email);
            assert_eq!(heard.says.active, Some(false));
        }
    }
}
