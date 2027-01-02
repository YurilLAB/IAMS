//! What an application gets to hear: `<samlp:Response>` with a signed `<saml:Assertion>`.
//!
//! A signature is about the *canonical form* of an element (Exclusive XML Canonicalization):
//! one way to write it, out of many that mean the same. Everybody who checks one has to
//! rewrite the element first. Here, elements are written like that from the start:
//!
//! * a namespace is declared where its prefix is first used, and nowhere else;
//! * then come the attributes, in the order of their names (none has a prefix);
//! * with double quotes, and without `/>`, line breaks or anything else that isn't needed.
//!
//! So the text that is signed is the text that is sent. The tests have other programs check
//! that they see it in the same way.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use iams_crypto::rsa::RsaKey;
use iams_crypto::{hash, random};
use serde::{Deserialize, Serialize};

use crate::names::{ASSERTION, METADATA, POST, PROTOCOL, REDIRECT, SIGNATURE};
use crate::xml::{escape_text, escape_value, is_allowed};

const EXCLUSIVE: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
/// The clock of an application may be so many seconds behind.
const BEHIND_SECS: u64 = 60;
/// How long the application has to look at it. Browsers bring it at once.
pub const COUNTS_FOR_SECS: u64 = 180;

/// How somebody is named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameFormat {
    /// By something that stays the same, whatever they are called.
    Persistent,
    /// By their e-mail address.
    Email,
    /// By a name that the application knows what to do with.
    Unspecified,
}

impl NameFormat {
    /// What the standard calls it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Persistent => "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
            Self::Email => "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
            Self::Unspecified => "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
        }
    }
}

/// Who somebody is, for one application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    /// Who says so.
    pub issuer: String,
    /// For whom. Nobody else should believe it.
    pub audience: String,
    /// Where the browser takes it.
    pub answer_to: String,
    /// The request, if there was one.
    pub request: Option<String>,
    /// The name of whoever has signed in.
    pub name: String,
    /// What kind of name that is.
    pub name_format: NameFormat,
    /// What else the application should know. Several values are possible.
    pub attributes: Vec<(String, Vec<String>)>,
    /// When they signed in.
    pub signed_in_at: u64,
    /// How.
    pub context: String,
    /// Which sign-in this is.
    pub session: String,
    /// When they have to sign in again.
    pub session_ends: Option<u64>,
    /// Now.
    pub at: u64,
}

/// Something about this account can't be written in XML.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a character that XML doesn't have")]
pub struct Unwritable;

/// Why there is no statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum No {
    /// Nobody should have seen a page, but somebody has to.
    Passive,
    /// Not that kind of sign-in.
    Context,
    /// They aren't allowed to go there.
    Denied,
}

impl Statement {
    /// Signed with `key`, twice: some applications check the one signature, and some the
    /// other one.
    pub fn signed(&self, key: &RsaKey) -> Result<String, Unwritable> {
        self.signed_as(key, &new_id(), &new_id())
    }

    fn signed_as(&self, key: &RsaKey, id: &str, answer: &str) -> Result<String, Unwritable> {
        let texts = [
            &self.issuer,
            &self.audience,
            &self.answer_to,
            &self.name,
            &self.context,
            &self.session,
        ];
        let named = self.attributes.iter();
        let named = named.flat_map(|(name, values)| values.iter().chain([name]));
        let all = texts.into_iter().chain(&self.request).chain(named);
        if all.flat_map(|t| t.chars()).any(|c| !is_allowed(c)) {
            return Err(Unwritable);
        }
        let assertion = sign(&self.assertion(id), id, key);
        let request = self.request.as_deref();
        let response = response(
            &self.issuer,
            &self.answer_to,
            request,
            self.at,
            answer,
            &format!("{}{assertion}", status(&["Success"])),
        );
        Ok(sign(&response, answer, key))
    }

    /// Without the signature.
    fn assertion(&self, id: &str) -> String {
        let mut out = format!(
            r#"<saml:Assertion xmlns:saml="{ASSERTION}" ID="{id}" IssueInstant="{}" Version="2.0">"#,
            time(self.at)
        );
        let until = time(self.at + COUNTS_FOR_SECS);
        out += &element("saml:Issuer", &[], &escape_text(&self.issuer));
        // Who.
        let format = [("Format", self.name_format.as_str())];
        let name = element("saml:NameID", &format, &escape_text(&self.name));
        let mut data = Vec::new();
        if let Some(request) = &self.request {
            data.push(("InResponseTo", request.as_str()));
        }
        data.extend([
            ("NotOnOrAfter", until.as_str()),
            ("Recipient", &self.answer_to),
        ]);
        let data = element("saml:SubjectConfirmationData", &data, "");
        // Whoever brings it is the one.
        let bearer = [("Method", "urn:oasis:names:tc:SAML:2.0:cm:bearer")];
        let bearer = element("saml:SubjectConfirmation", &bearer, &data);
        out += &element("saml:Subject", &[], &(name + &bearer));
        // For whom, and for how long.
        let from = time(self.at.saturating_sub(BEHIND_SECS));
        let audience = element("saml:Audience", &[], &escape_text(&self.audience));
        let audience = element("saml:AudienceRestriction", &[], &audience);
        let between = [("NotBefore", from.as_str()), ("NotOnOrAfter", &until)];
        out += &element("saml:Conditions", &between, &audience);
        // How.
        let (since, ends) = (time(self.signed_in_at), self.session_ends.map(time));
        let mut session = vec![
            ("AuthnInstant", since.as_str()),
            ("SessionIndex", &self.session),
        ];
        session.extend(ends.as_deref().map(|ends| ("SessionNotOnOrAfter", ends)));
        let context = element(
            "saml:AuthnContextClassRef",
            &[],
            &escape_text(&self.context),
        );
        let context = element("saml:AuthnContext", &[], &context);
        out += &element("saml:AuthnStatement", &session, &context);
        // What else. An empty list isn't allowed.
        if !self.attributes.is_empty() {
            let mut all = String::new();
            for (name, values) in &self.attributes {
                let values = values.iter();
                let values = values.map(|v| element("saml:AttributeValue", &[], &escape_text(v)));
                // Most have addresses for names, and some check that it says so.
                let is_address = name.contains(':');
                let format = ["basic", "uri"][usize::from(is_address)];
                let format = format!("urn:oasis:names:tc:SAML:2.0:attrname-format:{format}");
                let about = [("Name", name.as_str()), ("NameFormat", &format)];
                all += &element("saml:Attribute", &about, &values.collect::<String>());
            }
            out += &element("saml:AttributeStatement", &[], &all);
        }
        out + "</saml:Assertion>"
    }
}

/// There is no statement, and this is why. Signed all the same.
pub fn refusal(
    issuer: &str,
    answer_to: &str,
    request: &str,
    at: u64,
    no: No,
    key: &RsaKey,
) -> String {
    refusal_as(&new_id(), issuer, answer_to, request, at, no, key)
}

fn refusal_as(
    id: &str,
    issuer: &str,
    answer_to: &str,
    request: &str,
    at: u64,
    no: No,
    key: &RsaKey,
) -> String {
    let reason = match no {
        No::Passive => "NoPassive",
        No::Context => "NoAuthnContext",
        No::Denied => "RequestDenied",
    };
    let status = status(&["Responder", reason]);
    let answer = response(issuer, answer_to, Some(request), at, id, &status);
    sign(&answer, id, key)
}

/// What an application needs to know about IAMS: a document to import. The certificate is
/// in Base64.
pub fn metadata(issuer: &str, address: &str, certificate: &str) -> String {
    let mut out = format!(
        r#"<md:EntityDescriptor xmlns:md="{METADATA}" entityID="{}">"#,
        escape_value(issuer)
    );
    out += &format!(
        r#"<md:IDPSSODescriptor WantAuthnRequestsSigned="false" protocolSupportEnumeration="{PROTOCOL}">"#
    );
    out += &format!(
        r#"<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="{SIGNATURE}"><ds:X509Data><ds:X509Certificate>{certificate}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"#
    );
    for binding in [REDIRECT, POST] {
        let at = [("Binding", binding), ("Location", address)];
        out += &element("md:SingleSignOnService", &at, "");
    }
    out + "</md:IDPSSODescriptor></md:EntityDescriptor>"
}

/// `<name attributes>content</name>`. The attributes have to be in the order of their names.
fn element(name: &str, attributes: &[(&str, &str)], content: &str) -> String {
    debug_assert!(attributes.is_sorted_by(|a, b| a.0 < b.0), "{name}");
    let mut out = format!("<{name}");
    for (name, value) in attributes {
        out += &format!(r#" {name}="{}""#, escape_value(value));
    }
    out + ">" + content + "</" + name + ">"
}

fn status(codes: &[&str]) -> String {
    let codes = codes.iter().rev().fold(String::new(), |inner, code| {
        let value = format!("urn:oasis:names:tc:SAML:2.0:status:{code}");
        element("samlp:StatusCode", &[("Value", &value)], &inner)
    });
    element("samlp:Status", &[], &codes)
}

/// Without the signature.
fn response(
    issuer: &str,
    answer_to: &str,
    request: Option<&str>,
    at: u64,
    id: &str,
    content: &str,
) -> String {
    let at = time(at);
    let mut about = vec![("Destination", answer_to), ("ID", id)];
    about.extend(request.map(|r| ("InResponseTo", r)));
    about.extend([("IssueInstant", at.as_str()), ("Version", "2.0")]);
    let mut out = format!(r#"<samlp:Response xmlns:samlp="{PROTOCOL}""#);
    for (name, value) in about {
        out += &format!(r#" {name}="{}""#, escape_value(value));
    }
    out += &format!(
        r#"><saml:Issuer xmlns:saml="{ASSERTION}">{}</saml:Issuer>"#,
        escape_text(issuer)
    );
    out + content + "</samlp:Response>"
}

/// Put a signature where the standard wants it: after the issuer, which comes first.
fn sign(whole: &str, id: &str, key: &RsaKey) -> String {
    const ISSUER_ENDS: &str = "</saml:Issuer>";
    let digest = STANDARD.encode(hash::sha256(whole));
    let about = format!(
        concat!(
            r#"<ds:CanonicalizationMethod Algorithm="{c14n}"></ds:CanonicalizationMethod>"#,
            r#"<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256">"#,
            r##"</ds:SignatureMethod><ds:Reference URI="#{id}"><ds:Transforms>"##,
            r#"<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature">"#,
            r#"</ds:Transform><ds:Transform Algorithm="{c14n}"></ds:Transform></ds:Transforms>"#,
            r#"<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256">"#,
            r#"</ds:DigestMethod><ds:DigestValue>{digest}</ds:DigestValue></ds:Reference>"#,
        ),
        c14n = EXCLUSIVE,
        id = id,
        digest = digest,
    );
    // It is an element of its own when it is signed, so it has the namespace there.
    let signed = format!(r#"<ds:SignedInfo xmlns:ds="{SIGNATURE}">{about}</ds:SignedInfo>"#);
    let signature = STANDARD.encode(key.sign(signed.as_bytes()));
    let certificate = STANDARD.encode(key.certificate());
    let after = whole.find(ISSUER_ENDS).expect("written here") + ISSUER_ENDS.len();
    let (before, after) = whole.split_at(after);
    format!(
        concat!(
            r#"{before}<ds:Signature xmlns:ds="{space}"><ds:SignedInfo>{about}</ds:SignedInfo>"#,
            "<ds:SignatureValue>{signature}</ds:SignatureValue>",
            "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>{certificate}</ds:X509Certificate>",
            "</ds:X509Data></ds:KeyInfo></ds:Signature>{after}",
        ),
        before = before,
        space = SIGNATURE,
        about = about,
        signature = signature,
        certificate = certificate,
        after = after,
    )
}

/// Never the same twice, and a proper name.
fn new_id() -> String {
    format!("_{}", random::token())
}

fn time(at: u64) -> String {
    let at = i64::try_from(at).ok();
    let at = at.and_then(|at| jiff::Timestamp::from_second(at).ok());
    at.unwrap_or(jiff::Timestamp::MAX)
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::xml::{self, Element};
    use proptest::prelude::*;

    const AT: u64 = 1_798_400_000;

    fn key() -> RsaKey {
        RsaKey::derive(&[7; 32], "test", "IAMS test")
    }

    /// With everything that needs care: characters that have to be written in another way,
    /// in all places where somebody else chooses them.
    fn some() -> Statement {
        Statement {
            issuer: "https://id.example.com/saml/wiki".into(),
            audience: "https://wiki.example/metadata?a=1&b=2".into(),
            answer_to: "https://wiki.example/acs?a=1&b=2".into(),
            request: Some("_asked".into()),
            name: "Zoë O'Neill <\"zoe\"@acme.example> &\r\n\tCo ]]>".into(),
            name_format: NameFormat::Unspecified,
            attributes: vec![
                ("email".into(), vec!["zoe@acme.example".into()]),
                (
                    "https://aws.amazon.com/SAML/Attributes/Role".into(),
                    vec!["a&b".into(), "<c>".into(), "日本 \"d\"".into()],
                ),
                ("none".into(), vec![]),
            ],
            signed_in_at: AT - 100,
            context: "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport".into(),
            session: "_s\"1".into(),
            session_ends: Some(AT + 3600),
            at: AT,
        }
    }

    fn plain() -> Statement {
        Statement {
            request: None,
            attributes: vec![],
            session_ends: None,
            name: "zoe@acme.example".into(),
            name_format: NameFormat::Email,
            ..some()
        }
    }

    fn no() -> String {
        let (issuer, to) = ("https://id.example.com/saml/wiki", "https://wiki.example/a");
        refusal_as("_two", issuer, to, "_asked", AT, No::Passive, &key())
    }

    /// Documents that other programs have looked at. If one of them has to change, let them
    /// look again, with the certificate that is in it:
    ///
    /// ```sh
    /// xmlsec1 --verify --enabled-key-data x509 --trusted-pem certificate.pem \
    ///     --id-attr:ID urn:oasis:names:tc:SAML:2.0:assertion:Assertion \
    ///     --id-attr:ID urn:oasis:names:tc:SAML:2.0:protocol:Response \
    ///     --node-xpath '/*/*[local-name()="Signature"]' statement.xml
    /// ```
    ///
    /// and the same with `/*/*/*` for the statement in it.
    #[test]
    fn these_are_the_documents_that_others_have_checked() {
        let key = key();
        let signed = |s: Statement| s.signed_as(&key, "_one", "_two").unwrap();
        let issuer = "https://id.example.com/saml/wiki";
        let all = [
            (
                "statement",
                signed(some()),
                include_str!("../golden/statement.xml"),
            ),
            (
                "plain",
                signed(plain()),
                include_str!("../golden/plain.xml"),
            ),
            ("no", no(), include_str!("../golden/no.xml")),
            (
                "metadata",
                metadata(
                    issuer,
                    &format!("{issuer}/sso"),
                    &STANDARD.encode(key.certificate()),
                ),
                include_str!("../golden/metadata.xml"),
            ),
        ];
        if let Some(dir) = std::env::var_os("IAMS_WRITE_GOLDEN") {
            for (name, now, _) in &all {
                let file = std::path::Path::new(&dir).join(format!("{name}.xml"));
                std::fs::write(file, now).unwrap();
            }
        }
        for (name, now, then) in all {
            // Not `assert_eq`: nobody could read that.
            assert!(now == then, "{name} is another one");
        }
    }

    /// The child of that name, and the one of that name in there, and so on.
    fn at<'a>(root: &'a Element, path: &[&str]) -> &'a Element {
        path.iter().fold(root, |e, name| {
            let mut found = e.children.iter().filter(|c| c.name == *name);
            let first = found.next().unwrap_or_else(|| panic!("no {name}"));
            assert!(found.next().is_none(), "{name} twice");
            first
        })
    }

    #[test]
    fn it_says_what_it_should() {
        let read = xml::read(&some().signed(&key()).unwrap()).unwrap();
        assert!(read.is(PROTOCOL, "Response"));
        let about = |e: &Element, name: &str| e.attribute(name).map(ToOwned::to_owned);
        assert_eq!(about(&read, "Destination"), Some(some().answer_to));
        assert_eq!(about(&read, "InResponseTo").as_deref(), Some("_asked"));
        assert_eq!(
            about(&read, "IssueInstant").as_deref(),
            Some("2026-12-27T19:33:20Z")
        );
        assert_eq!(at(&read, &["Issuer"]).text, some().issuer);
        let code = at(&read, &["Status", "StatusCode"]);
        assert_eq!(
            about(code, "Value").as_deref(),
            Some("urn:oasis:names:tc:SAML:2.0:status:Success")
        );

        let it = at(&read, &["Assertion"]);
        assert!(it.is(ASSERTION, "Assertion"));
        assert_ne!(about(it, "ID"), about(&read, "ID"));
        assert_eq!(at(it, &["Issuer"]).text, some().issuer);
        let name = at(it, &["Subject", "NameID"]);
        assert_eq!(name.text, some().name);
        assert_eq!(about(name, "Format").unwrap(), some().name_format.as_str());
        let brought = at(it, &["Subject", "SubjectConfirmation"]);
        assert_eq!(
            about(brought, "Method").as_deref(),
            Some("urn:oasis:names:tc:SAML:2.0:cm:bearer")
        );
        let brought = at(brought, &["SubjectConfirmationData"]);
        assert_eq!(about(brought, "Recipient"), Some(some().answer_to));
        assert_eq!(about(brought, "InResponseTo").as_deref(), Some("_asked"));
        let until = Some("2026-12-27T19:36:20Z");
        assert_eq!(about(brought, "NotOnOrAfter").as_deref(), until);
        let when = at(it, &["Conditions"]);
        assert_eq!(
            about(when, "NotBefore").as_deref(),
            Some("2026-12-27T19:32:20Z")
        );
        assert_eq!(about(when, "NotOnOrAfter").as_deref(), until);
        assert_eq!(
            at(when, &["AudienceRestriction", "Audience"]).text,
            some().audience
        );
        let how = at(it, &["AuthnStatement"]);
        assert_eq!(
            about(how, "AuthnInstant").as_deref(),
            Some("2026-12-27T19:31:40Z")
        );
        assert_eq!(about(how, "SessionIndex"), Some(some().session));
        assert_eq!(
            about(how, "SessionNotOnOrAfter").as_deref(),
            Some("2026-12-27T20:33:20Z")
        );
        let kind = at(how, &["AuthnContext", "AuthnContextClassRef"]);
        assert_eq!(kind.text, some().context);
        let more = &at(it, &["AttributeStatement"]).children;
        let more = more.iter().map(|a| {
            let values = a.children.iter().map(|v| v.text.clone()).collect();
            (about(a, "Name").unwrap(), values)
        });
        assert_eq!(more.collect::<Vec<_>>(), some().attributes);
    }

    #[test]
    fn nobody_has_asked_and_there_is_nothing_else_to_say() {
        let read = xml::read(&plain().signed(&key()).unwrap()).unwrap();
        assert_eq!(read.attribute("InResponseTo"), None);
        let it = at(&read, &["Assertion"]);
        let brought = ["Subject", "SubjectConfirmation", "SubjectConfirmationData"];
        assert_eq!(at(it, &brought).attribute("InResponseTo"), None);
        let how = at(it, &["AuthnStatement"]);
        assert_eq!(how.attribute("SessionNotOnOrAfter"), None);
        assert!(it.children.iter().all(|c| c.name != "AttributeStatement"));
        assert!(!read.children.is_empty());
    }

    #[test]
    fn a_refusal_says_why_and_nothing_about_anybody() {
        for (no, inner) in [
            (No::Passive, "NoPassive"),
            (No::Context, "NoAuthnContext"),
            (No::Denied, "RequestDenied"),
        ] {
            let said = refusal(
                "https://id.example",
                "https://a.example/",
                "_x",
                AT,
                no,
                &key(),
            );
            let read = xml::read(&said).unwrap();
            assert_eq!(read.attribute("InResponseTo"), Some("_x"));
            let code = at(&read, &["Status", "StatusCode"]);
            let status = "urn:oasis:names:tc:SAML:2.0:status:";
            assert_eq!(
                code.attribute("Value"),
                Some(&*format!("{status}Responder"))
            );
            let code = at(code, &["StatusCode"]);
            assert_eq!(code.attribute("Value"), Some(&*format!("{status}{inner}")));
            assert!(!said.contains("Assertion>") && said.contains("<ds:SignatureValue>"));
        }
    }

    #[test]
    fn no_two_have_the_same_id() {
        let ids = |s: String| {
            let read = xml::read(&s).unwrap();
            let id = |e: &Element| e.attribute("ID").unwrap().to_owned();
            [id(&read), id(at(&read, &["Assertion"]))]
        };
        let (one, two) = (
            ids(some().signed(&key()).unwrap()),
            ids(some().signed(&key()).unwrap()),
        );
        let all: std::collections::HashSet<_> = one.iter().chain(&two).collect();
        assert_eq!(all.len(), 4);
        // Long enough that nobody guesses one, and a name as XML wants it.
        assert!(all.iter().all(|id| id.len() > 40 && id.starts_with('_')));
    }

    /// Nobody could tell what the application would make of it.
    #[test]
    fn what_cannot_be_written_is_not_signed() {
        let with = |change: fn(&mut Statement)| {
            let mut s = some();
            change(&mut s);
            s.signed(&key())
        };

        let all: [fn(&mut Statement); 9] = [
            |s| s.issuer = "a\u{0}b".into(),
            |s| s.audience = "\u{b}".into(),
            |s| s.answer_to = "\u{ffff}".into(),
            |s| s.request = Some("\u{1f}".into()),
            |s| s.name = "a\u{0}b".into(),
            |s| s.context = "a\u{0}b".into(),
            |s| s.session = "a\u{0}b".into(),
            |s| s.attributes[1].0 = "a\u{0}b".into(),
            |s| s.attributes[1].1[2] = "a\u{0}b".into(),
        ];
        for (n, change) in all.into_iter().enumerate() {
            assert_eq!(with(change), Err(Unwritable), "{n}");
        }
        assert!(with(|_| {}).is_ok());
    }

    #[test]
    fn times_are_written_the_way_the_standard_wants_them() {
        assert_eq!(time(0), "1970-01-01T00:00:00Z");
        assert_eq!(time(AT), "2026-12-27T19:33:20Z");
        // It doesn't fail, whatever comes.
        assert_eq!(time(u64::MAX), "9999-12-30T22:00:00Z");
    }

    /// What is signed is what is there, seen by somebody who takes it apart again.
    #[test]
    fn the_digests_and_signatures_are_about_the_text_that_is_sent() {
        let key = key();
        let whole = some().signed_as(&key, "_one", "_two").unwrap();
        let cut = |text: &str, from: &str, to: &str| {
            let start = text.find(from).unwrap();
            let end = start + text[start..].find(to).unwrap() + to.len();
            (
                text[start..end].to_owned(),
                text[..start].to_owned() + &text[end..],
            )
        };
        let check = |element: &str| {
            let (signature, rest) = cut(element, "<ds:Signature ", "</ds:Signature>");
            let value = |name: &str| {
                let (it, _) = cut(
                    &signature,
                    &format!("<ds:{name}>"),
                    &format!("</ds:{name}>"),
                );
                it[name.len() + 5..it.len() - name.len() - 6].to_owned()
            };
            assert_eq!(value("DigestValue"), STANDARD.encode(hash::sha256(rest)));
            let (info, _) = cut(&signature, "<ds:SignedInfo>", "</ds:SignedInfo>");
            let info = info.replacen(
                "<ds:SignedInfo>",
                &format!(r#"<ds:SignedInfo xmlns:ds="{SIGNATURE}">"#),
                1,
            );
            assert_eq!(
                value("SignatureValue"),
                STANDARD.encode(key.sign(info.as_bytes()))
            );
            assert_eq!(value("X509Certificate"), STANDARD.encode(key.certificate()));
        };
        let (inner, _) = cut(&whole, "<saml:Assertion ", "</saml:Assertion>");
        check(&inner);
        check(&whole);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// Whatever the texts are: what comes out has the same elements, and the texts.
        #[test]
        fn nobody_can_add_anything_by_being_called_something(
            name in any::<String>(),
            values in proptest::collection::vec(any::<String>(), 0..4),
        ) {
            let s = Statement {
                name: name.clone(),
                attributes: vec![(name.clone(), values.clone())],
                ..some()
            };
            // The signature takes long and has nothing to do with it.
            let text = s.assertion("_one");
            let is_fine = [&name].into_iter().chain(&values).all(|t| t.chars().all(is_allowed));
            if !is_fine {
                prop_assert_eq!(s.signed_as(&key(), "_one", "_two"), Err(Unwritable));
                return Ok(());
            }
            let read = xml::read(&text).unwrap();
            prop_assert_eq!(&at(&read, &["Subject", "NameID"]).text, &name);
            let more = at(&read, &["AttributeStatement", "Attribute"]);
            prop_assert_eq!(more.attribute("Name"), Some(name.as_str()));
            let got: Vec<_> = more.children.iter().map(|v| v.text.clone()).collect();
            prop_assert_eq!(got, values);
        }
    }
}
