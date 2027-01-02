//! What an application asks for: `<samlp:AuthnRequest>`.
//!
//! Anybody can write one, so nothing in it is believed. It chooses among things that an
//! administrator has registered. A signature on it would only say who has written it, which
//! doesn't matter then, so nobody looks at that.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::names::{ASSERTION, POST, PROTOCOL};
use crate::xml::{self, Element, MOST_BYTES, NotXml, escape_text, escape_value};

/// Longest ID that goes back to the application.
const LONGEST_ID: usize = 256;

/// Why a request is no good. The text is for whoever sets up the application.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BadRequest {
    /// Not what the browser should have brought.
    #[error("the request can't be decoded")]
    Coding,
    /// See [`xml`].
    #[error("the request can't be read: {0}")]
    Xml(#[from] NotXml),
    /// It is XML, but not a request for a sign-in with SAML 2.0.
    #[error("{0}")]
    Not(&'static str),
}

/// What it asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthnRequest {
    /// Goes back with the answer, so that the application knows that it has asked.
    pub id: String,
    /// Who it says it is.
    pub issuer: String,
    /// Where it wants the answer.
    pub answer_to: Option<String>,
    /// Where it has sent the browser.
    pub destination: Option<String>,
    /// People should sign in now, whatever they did before.
    pub force: bool,
    /// Nobody should see a page.
    pub passive: bool,
    /// How it wants to have people named.
    pub name_format: Option<String>,
    /// Which kinds of sign-in it takes. Any, if there is nothing.
    pub contexts: Vec<String>,
}

/// From the address: compressed, then in Base64.
pub fn from_address(parameter: &str) -> Result<AuthnRequest, BadRequest> {
    let compressed = decode(parameter)?;
    let document = miniz_oxide::inflate::decompress_to_vec_with_limit(&compressed, MOST_BYTES)
        .map_err(|_| BadRequest::Coding)?;
    parse(document)
}

impl AuthnRequest {
    /// The same request for an address, without whatever else was in it.
    pub fn for_address(&self) -> String {
        let mut out = format!(
            r#"<p:AuthnRequest xmlns:p="{PROTOCOL}" xmlns:a="{ASSERTION}" Version="2.0" ID="{}""#,
            escape_value(&self.id)
        );
        let flag = |is: bool| is.then_some("true");
        let all = [
            ("AssertionConsumerServiceURL", self.answer_to.as_deref()),
            ("Destination", self.destination.as_deref()),
            ("ForceAuthn", flag(self.force)),
            ("IsPassive", flag(self.passive)),
        ];
        for (name, value) in all {
            let value = value.map(escape_value);
            out += &value.map_or_else(String::new, |v| format!(r#" {name}="{v}""#));
        }
        out += &format!("><a:Issuer>{}</a:Issuer>", escape_text(&self.issuer));
        if let Some(format) = self.name_format.as_deref().map(escape_value) {
            out += &format!(r#"<p:NameIDPolicy Format="{format}"/>"#);
        }
        if !self.contexts.is_empty() {
            let one = |c: &String| {
                let name = "a:AuthnContextClassRef";
                format!("<{name}>{}</{name}>", escape_text(c))
            };
            let all: String = self.contexts.iter().map(one).collect();
            out += &format!("<p:RequestedAuthnContext>{all}</p:RequestedAuthnContext>");
        }
        out += "</p:AuthnRequest>";
        STANDARD.encode(miniz_oxide::deflate::compress_to_vec(out.as_bytes(), 6))
    }
}

/// From a form: only in Base64.
pub fn from_form(parameter: &str) -> Result<AuthnRequest, BadRequest> {
    parse(decode(parameter)?)
}

fn decode(parameter: &str) -> Result<Vec<u8>, BadRequest> {
    if parameter.len() > MOST_BYTES * 4 / 3 + 1024 {
        return Err(BadRequest::Coding);
    }
    // Some break the lines.
    let clean: String = parameter.split_ascii_whitespace().collect();
    STANDARD.decode(clean).map_err(|_| BadRequest::Coding)
}

fn parse(document: Vec<u8>) -> Result<AuthnRequest, BadRequest> {
    let document = String::from_utf8(document).map_err(|_| BadRequest::Coding)?;
    read(&document)
}

/// The document itself.
pub fn read(document: &str) -> Result<AuthnRequest, BadRequest> {
    let root = xml::read(document)?;
    if !root.is(PROTOCOL, "AuthnRequest") {
        return Err(BadRequest::Not("this isn't a request for a sign-in"));
    }
    if root.attribute("Version") != Some("2.0") {
        return Err(BadRequest::Not("only SAML 2.0 will do"));
    }
    let id = root.attribute("ID").unwrap_or_default();
    if !is_id(id) {
        return Err(BadRequest::Not("the request has no proper ID"));
    }
    let issuer = root.only(ASSERTION, "Issuer")?;
    let issuer = issuer.map(|i| i.text.trim()).unwrap_or_default();
    if issuer.is_empty() {
        return Err(BadRequest::Not("the request doesn't say who it is from"));
    }
    if root.attribute("ProtocolBinding").is_some_and(|b| b != POST) {
        return Err(BadRequest::Not(
            "the answer comes as a form (HTTP-POST), and in no other way",
        ));
    }
    let owned = |name: &str| root.attribute(name).map(ToOwned::to_owned);
    if root.attribute("AssertionConsumerServiceIndex").is_some() {
        return Err(BadRequest::Not(
            "write the address for the answer (AssertionConsumerServiceURL) or nothing, not its number",
        ));
    }
    let policy = root.only(PROTOCOL, "NameIDPolicy")?;
    Ok(AuthnRequest {
        id: id.into(),
        issuer: issuer.into(),
        answer_to: owned("AssertionConsumerServiceURL"),
        destination: owned("Destination"),
        force: truth(&root, "ForceAuthn")?,
        passive: truth(&root, "IsPassive")?,
        name_format: policy
            .and_then(|p| p.attribute("Format"))
            .map(ToOwned::to_owned),
        contexts: contexts(&root)?,
    })
}

/// It goes into an attribute of the same kind in the answer. There, only a name will do.
pub fn is_id(id: &str) -> bool {
    let is_part = |c: char| c.is_ascii_alphanumeric() || "_-.".contains(c);
    id.len() <= LONGEST_ID
        && id.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && id.chars().all(is_part)
}

fn truth(of: &Element, name: &str) -> Result<bool, BadRequest> {
    match of.attribute(name) {
        None | Some("false" | "0") => Ok(false),
        Some("true" | "1") => Ok(true),
        Some(_) => Err(BadRequest::Not("neither true nor false")),
    }
}

/// Those that would do. `minimum` and the like need an order that nobody agrees on.
fn contexts(root: &Element) -> Result<Vec<String>, BadRequest> {
    let Some(wanted) = root.only(PROTOCOL, "RequestedAuthnContext")? else {
        return Ok(Vec::new());
    };
    if !matches!(
        wanted.attribute("Comparison"),
        None | Some("exact" | "minimum")
    ) {
        return Err(BadRequest::Not(
            "only \"exact\" and \"minimum\" kinds of sign-in can be asked for",
        ));
    }
    let named = wanted.children.iter();
    let named = named.filter(|c| c.is(ASSERTION, "AuthnContextClassRef"));
    Ok(named.map(|c| c.text.trim().into()).collect())
}
