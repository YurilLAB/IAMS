//! What applications send that only know SAML, and what others read in our answers.
//!
//! Holes in SAML come from two programs that read the same document in two ways. So
//! whatever IAMS takes, another library has to take as well, and see the same in it.

#![no_main]

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use iams_saml::request;
use iams_saml::xml::{self, Element, escape_text, escape_value, is_allowed};
use libfuzzer_sys::fuzz_target;
use roxmltree::{Document, Node};

/// A line that ends with nothing but a carriage return, or next to one that is written as a
/// number: the other library takes some of them for something else than the standard says
/// (section 2.11). Nothing that IAMS looks at in a request has lines.
fn without_ends(text: &str) -> String {
    text.chars().filter(|c| !"\r\n".contains(*c)).collect()
}

fn same(ours: &Element, theirs: Node, has_returns: bool) {
    assert_eq!(ours.name, theirs.tag_name().name());
    assert_eq!(
        ours.space,
        theirs.tag_name().namespace().unwrap_or_default()
    );
    let mut here: Vec<_> = ours.attributes.iter().collect();
    let mut there: Vec<_> = theirs.attributes().collect();
    here.sort_by_key(|a| (&a.space, &a.name));
    there.sort_by_key(|a| (a.namespace().unwrap_or_default(), a.name()));
    assert_eq!(here.len(), there.len());
    for (a, b) in here.into_iter().zip(there) {
        assert_eq!(a.space, b.namespace().unwrap_or_default());
        assert_eq!((&*a.name, &*a.value), (b.name(), b.value()));
    }
    let text = theirs.children().filter(Node::is_text);
    let text: String = text.filter_map(|n| n.text()).collect();
    if has_returns {
        assert_eq!(without_ends(&ours.text), without_ends(&text));
    } else {
        assert_eq!(ours.text, text);
    }
    let children: Vec<_> = theirs.children().filter(Node::is_element).collect();
    assert_eq!(ours.children.len(), children.len());
    for (a, b) in ours.children.iter().zip(children) {
        same(a, b, has_returns);
    }
}

fuzz_target!(|data: &[u8]| {
    // As it comes: something that was compressed.
    if let Ok(request) = request::from_address(&STANDARD.encode(data)) {
        assert_eq!(request::from_address(&request.for_address()), Ok(request));
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let read = xml::read(text);
    if let Ok(root) = &read {
        let document = text.trim_start_matches('\u{feff}');
        let theirs = Document::parse(document).expect("IAMS takes it, and others don't");
        same(root, theirs.root_element(), text.contains('\r'));
    }
    let request = request::from_form(&STANDARD.encode(data));
    assert_eq!(request, request::read(text));
    if let Ok(request) = request {
        assert!(read.is_ok());
        assert_eq!(request::from_address(&request.for_address()), Ok(request));
    }

    // Names and addresses of people, in a document of ours.
    let name: String = text.chars().filter(|c| is_allowed(*c)).collect();
    let (value, content) = (escape_value(&name), escape_text(&name));
    let document = format!("<a b=\"{value}\">{content}</a>");
    let theirs = Document::parse(&document).expect("no XML");
    let root = theirs.root_element();
    assert_eq!(root.attribute("b"), Some(&*name));
    assert_eq!(root.text().unwrap_or_default(), name);
    assert_eq!(root.children().filter(|c| !c.is_text()).count(), 0);
});
