//! SAML 2.0, in one direction: IAMS tells applications who somebody is.
//!
//! Most break-ins through SAML happened where somebody else's signature was checked:
//! one part of a program looks at the element that is signed, and another one takes the
//! name from an element that isn't. There is nothing of the kind here. IAMS reads
//! *requests* ([`request`]), which only say what an application would like and are not
//! believed in anything, and writes *statements* ([`statement`]).
//!
//! * Requests go through a reader ([`xml`]) for as much XML as they need: no document
//!   types, no entities but the five that everybody has, no comments, and limits for
//!   everything.
//! * Statements are written in the canonical form in the first place. So what is signed is
//!   what is sent, and nothing in between could read it in another way.

pub mod context;
pub mod request;
pub mod statement;
pub mod xml;

/// Names that the standard has for things.
pub mod names {
    /// Of protocol messages.
    pub const PROTOCOL: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
    /// Of statements.
    pub const ASSERTION: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
    /// Of metadata.
    pub const METADATA: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
    /// Of signatures.
    pub const SIGNATURE: &str = "http://www.w3.org/2000/09/xmldsig#";
    /// The browser gets a form and sends it to the application.
    pub const POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
    /// The browser is sent to an address.
    pub const REDIRECT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
}
