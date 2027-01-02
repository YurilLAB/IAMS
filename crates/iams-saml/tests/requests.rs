//! Requests, as applications send them and as nobody should.

#![allow(clippy::unwrap_used)]

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use iams_saml::request::{AuthnRequest, BadRequest, from_address, from_form, read};
use iams_saml::xml::{self, MOST_BYTES, NotXml};
use proptest::prelude::*;

const SPACES: &str = "xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" \
                      xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"";
const ISSUER: &str = "<saml:Issuer>https://wiki.example/metadata</saml:Issuer>";

/// With these attributes, and this in it.
fn request(attributes: &str, content: &str) -> String {
    format!(
        "<samlp:AuthnRequest {SPACES} ID=\"_1\" Version=\"2.0\" \
         IssueInstant=\"2026-12-28T00:00:00Z\" {attributes}>{content}</samlp:AuthnRequest>"
    )
}

fn why(document: &str) -> String {
    read(document).unwrap_err().to_string()
}

/// Written by somebody else: python3-saml.
const OF_PYTHON: &str = r#"<samlp:AuthnRequest
  xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
  xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
  ID="ONELOGIN_5ba93c9db0cff93f52b521d7420e43f6eda2784f"
  Version="2.0"
  ProviderName="SP test"
  IssueInstant="2026-12-28T00:00:00Z"
  Destination="https://id.example.com/saml/wiki/sso"
  ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
  AssertionConsumerServiceURL="https://wiki.example/acs?a=1&amp;b=2">
    <saml:Issuer>https://wiki.example/metadata</saml:Issuer>
    <samlp:NameIDPolicy
        Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"
        AllowCreate="true" />
    <samlp:RequestedAuthnContext Comparison="exact">
        <saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef>
    </samlp:RequestedAuthnContext>
</samlp:AuthnRequest>"#;

#[test]
fn a_request_as_applications_write_them() {
    let expected = AuthnRequest {
        id: "ONELOGIN_5ba93c9db0cff93f52b521d7420e43f6eda2784f".into(),
        issuer: "https://wiki.example/metadata".into(),
        answer_to: Some("https://wiki.example/acs?a=1&b=2".into()),
        destination: Some("https://id.example.com/saml/wiki/sso".into()),
        force: false,
        passive: false,
        name_format: Some("urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified".into()),
        contexts: vec!["urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport".into()],
    };
    assert_eq!(read(OF_PYTHON).as_ref(), Ok(&expected));
    let with_all = format!("\u{feff}<?xml version='1.0' encoding=\"utf-8\"?>\r\n{OF_PYTHON}\n");
    assert_eq!(read(&with_all).as_ref(), Ok(&expected));

    // The two ways to bring one.
    let form = STANDARD.encode(OF_PYTHON);
    assert_eq!(from_form(&form).as_ref(), Ok(&expected));
    let lines: Vec<_> = form
        .as_bytes()
        .chunks(76)
        .map(|l| str::from_utf8(l).unwrap())
        .collect();
    assert_eq!(from_form(&lines.join("\r\n")).as_ref(), Ok(&expected));
    let packed = STANDARD.encode(miniz_oxide::deflate::compress_to_vec(
        OF_PYTHON.as_bytes(),
        9,
    ));
    assert_eq!(from_address(&packed).as_ref(), Ok(&expected));
    // Those from a form go on as an address.
    assert_eq!(
        from_address(&expected.for_address()).as_ref(),
        Ok(&expected)
    );
    // Neither is the other one.
    assert_eq!(from_address(&form), Err(BadRequest::Coding));
    assert_eq!(from_form(&packed), Err(BadRequest::Coding));
}

#[test]
fn the_least_and_the_most_it_can_say() {
    let least = read(&request("", ISSUER)).unwrap();
    assert_eq!((least.force, least.passive), (false, false));
    assert_eq!(
        (least.answer_to, least.destination, least.name_format),
        (None, None, None)
    );
    assert_eq!(least.contexts, [""; 0]);

    let truth = |is: &str| {
        let r = read(&request(
            &format!("ForceAuthn=\"{is}\" IsPassive=\"{is}\""),
            ISSUER,
        ));
        r.map(|r| (r.force, r.passive))
    };
    assert_eq!(
        (truth("true"), truth("1")),
        (Ok((true, true)), Ok((true, true)))
    );
    assert_eq!(
        (truth("false"), truth("0")),
        (Ok((false, false)), Ok((false, false)))
    );
    assert!(truth("True").is_err() && truth("").is_err());

    // A signature is nobody's business.
    let signed = format!(
        "{ISSUER}<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo/>\
         </ds:Signature><samlp:Extensions><x xmlns=\"urn:x\">y</x></samlp:Extensions>"
    );
    assert!(read(&request("", &signed)).is_ok());
}

#[test]
fn what_is_no_request() {
    let other = |from: &str, to: &str| {
        let text = request("", ISSUER);
        assert!(text.contains(from));
        why(&text.replace(from, to))
    };
    assert!(other("samlp:AuthnRequest", "samlp:LogoutRequest").contains("isn't a request"));
    assert!(other("SAML:2.0:protocol", "SAML:1.0:protocol").contains("isn't a request"));
    assert!(other("Version=\"2.0\"", "Version=\"1.1\"").contains("SAML 2.0"));
    assert!(other(" Version=\"2.0\"", "").contains("SAML 2.0"));
    for id in ["", "1", "a b", "a:b", "ä", "a&quot;", &"a".repeat(257)] {
        let why = other("\"_1\"", &format!("\"{id}\""));
        assert!(why.contains("proper ID"), "{id}: {why}");
    }
    assert!(
        read(&request("", ISSUER).replace("\"_1\"", &format!("\"{}\"", "a".repeat(256)))).is_ok()
    );
    assert!(other(ISSUER, "").contains("who it is from"));
    assert!(other(ISSUER, "<saml:Issuer> </saml:Issuer>").contains("who it is from"));
    // The issuer of something else.
    assert!(
        other(
            ISSUER,
            &format!("<samlp:Extensions>{ISSUER}</samlp:Extensions>")
        )
        .contains("who")
    );
    // One reader could take the first, and another one the last.
    assert!(other(ISSUER, &format!("{ISSUER}{ISSUER}")).contains("twice"));

    let with = |attributes: &str, more: &str| why(&request(attributes, &format!("{ISSUER}{more}")));
    let artifact = "ProtocolBinding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact\"";
    assert!(with(artifact, "").contains("HTTP-POST"));
    assert!(with("AssertionConsumerServiceIndex=\"0\"", "").contains("number"));
    let kinds =
        |comparison: &str| format!("<samlp:RequestedAuthnContext Comparison=\"{comparison}\"/>");
    assert!(with("", &kinds("better")).contains("exact"));
    assert!(with("", &kinds("maximum")).contains("exact"));
}

#[test]
fn a_reader_for_nothing_but_elements_attributes_and_text() {
    let fine = "<a xmlns=\"urn:x\" b='1' c=\"&lt;&#65;&#x42;'\">t&amp;<d:e xmlns:d=\"urn:y\" d:f=\"2\"/>u</a >";
    let a = xml::read(fine).unwrap();
    assert!(a.is("urn:x", "a"));
    assert_eq!(
        (a.attribute("b"), a.attribute("c")),
        (Some("1"), Some("<AB'"))
    );
    assert_eq!(a.text, "t&u");
    let e = a.only("urn:y", "e").unwrap().unwrap();
    // It has a namespace, so it is another one than `f`.
    assert_eq!(
        (e.attribute("f"), e.attributes[0].space.as_str()),
        (None, "urn:y")
    );

    let bad = [
        // Documents that reach out, or grow.
        "<!DOCTYPE a><a/>",
        "<!DOCTYPE a [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><a>&x;</a>",
        "<a>&x;</a>",
        "<a b=\"&x;\"/>",
        // Things that readers disagree about.
        "<a>b<!-- -->c</a>",
        "<!-- --><a/>",
        "<a/><!-- -->",
        "<a><![CDATA[b]]></a>",
        "<a><?b?></a>",
        "<?b?><a/>",
        "<a b=\"1\" b=\"2\"/>",
        "<a xmlns:x=\"urn:x\" xmlns:y=\"urn:x\" x:b=\"1\" y:b=\"2\"/>",
        "<a xmlns:x=\"urn:x\" xmlns:x=\"urn:y\"/>",
        "<a xmlns=\"urn:x\" xmlns=\"urn:y\"/>",
        "<a>]]></a>",
        "<a>\u{0}</a>",
        "<a>&#0;</a>",
        "<a>&#xFFFF;</a>",
        "<a>&#xD800;</a>",
        "<a>&#+65;</a>",
        "<a>&#x;</a>",
        "<a>&#X41;</a>",
        "<a>&#99999999999;</a>",
        "<a>& b</a>",
        "<a>&amp</a>",
        // Nor is this XML.
        "",
        " ",
        "a",
        "<a>",
        "<a",
        "<a/",
        "<a/><b/>",
        "<a/>b",
        "b<a/>",
        "<a></b>",
        "<a xmlns:x=\"urn:x\" xmlns:y=\"urn:x\"><x:b></y:b></a>",
        "<a b/>",
        "<a b=1/>",
        "<a b=\"1/>",
        "<a b=\"1\"c=\"2\"/>",
        "<a b=\"<\"/>",
        "<1/>",
        "<a:b/>",
        "<a:b:c xmlns:a=\"urn:x\"/>",
        "<:a/>",
        "<a:/>",
        "<a x:b=\"1\"/>",
        "<ä/>",
        "<a xmlns:=\"urn:x\"/>",
        "<a xmlns:1=\"urn:x\"/>",
        "<a xmlns:x:y=\"urn:x\"/>",
        "<a xmlns:x=\"\"/>",
        "<a xmlns:xml=\"urn:x\"/>",
        "<a xmlns:xmlns=\"urn:x\"/>",
        "<a xmlns:x=\"http://www.w3.org/2000/xmlns/\"/>",
        "<a xmlns:x=\"http://www.w3.org/XML/1998/namespace\"/>",
        // And only the one kind of it.
        "<?xml?><a/>",
        "<?xml version=\"1.1\"?><a/>",
        "<?xml encoding=\"utf-8\"?><a/>",
        "<?xml version=\"1.0\" encoding=\"utf-16\"?><a/>",
        "<?xml version=\"1.0\" encoding=\"utf-7\"?><a/>",
        "<?xml version=\"1.0\" standalone=\"maybe\"?><a/>",
        "<?xml version=\"1.0\"encoding=\"utf-8\"?><a/>",
        "<?xml version=\"1.0\" version=\"1.0\"?><a/>",
        " <?xml version=\"1.0\"?><a/>",
        // Right, but there are readers that don't take it.
        "<?xml\nversion=\"1.0\"?><a/>",
    ];
    for text in bad {
        assert!(xml::read(text).is_err(), "{text}");
    }
    assert!(
        xml::read("<?xml version=\"1.0\" encoding='UTF-8' standalone=\"no\" ?>\n<a/>\n").is_ok()
    );
}

#[test]
fn a_namespace_ends_with_its_element() {
    let read = xml::read(
        "<a xmlns=\"urn:x\" xmlns:p=\"urn:p\"><b xmlns=\"\" xmlns:p=\"urn:q\"><p:c/></b><d/><p:e/></a>",
    )
    .unwrap();
    let names: Vec<_> = read
        .children
        .iter()
        .map(|c| (&*c.space, &*c.name))
        .collect();
    assert_eq!(names, [("", "b"), ("urn:x", "d"), ("urn:p", "e")]);
    assert!(read.children[0].children[0].is("urn:q", "c"));
    assert!(xml::read("<a><b xmlns:p=\"urn:p\"/><p:c/></a>").is_err());
}

/// As every reader has to do it. A tab in an attribute is a space, unless it is written as
/// a number.
#[test]
fn line_ends_and_spaces() {
    let a = xml::read("<a b=\"1\r\n2\t3&#9;4\">x\r\ny\rz&#13;</a>").unwrap();
    assert_eq!(a.attribute("b"), Some("1 2 3\t4"));
    assert_eq!(a.text, "x\ny\nz\r");
    // What is written as a number is no part of a line end.
    let a = xml::read("<a>&#13;\n&#13;\r&lt;\r&lt;\r\n</a>").unwrap();
    assert_eq!(a.text, "\r\n\r\n<\n<\n");
}

#[test]
fn there_is_a_limit_to_everything() {
    let is = |text: String| xml::read(&text).map(|_| ());
    let deep = |n: usize| is("<a>".repeat(n) + &"</a>".repeat(n));
    assert_eq!(deep(16), Ok(()));
    assert_eq!(deep(17), Err(NotXml("too many elements")));
    // It would be the end of the stack for some.
    assert!(deep(9000).is_err());
    let wide = |n: usize| is(format!("<a>{}</a>", "<b/>".repeat(n)));
    assert_eq!((wide(499), wide(500).is_err()), (Ok(()), true));
    let attributes = |n: usize| {
        let all: String = (0..n).map(|n| format!(" b{n}=\"\"")).collect();
        is(format!("<a{all}/>"))
    };
    assert_eq!((attributes(32), attributes(33).is_err()), (Ok(()), true));
    let spaces = |n: usize| {
        let all: String = (0..n).map(|n| format!(" xmlns:b{n}=\"urn:x\"")).collect();
        is(format!("<a{all}/>"))
    };
    assert_eq!((spaces(32), spaces(33).is_err()), (Ok(()), true));
    let long = |n: usize| is(format!("<a>{}</a>", "b".repeat(n - 7)));
    assert_eq!(
        (long(MOST_BYTES), long(MOST_BYTES + 1).is_err()),
        (Ok(()), true)
    );
    let space = |n: usize| is(format!("<a xmlns=\"{}\"/>", "b".repeat(n)));
    assert_eq!((space(200), space(201).is_err()), (Ok(()), true));

    // Something small that grows a thousand times.
    let bomb = miniz_oxide::deflate::compress_to_vec(&vec![b' '; 50 << 20], 9);
    assert!(bomb.len() < MOST_BYTES, "{}", bomb.len());
    assert_eq!(
        from_address(&STANDARD.encode(&bomb)),
        Err(BadRequest::Coding)
    );
    assert_eq!(
        from_form(&"A".repeat(MOST_BYTES * 2)),
        Err(BadRequest::Coding)
    );
}

proptest! {
    #[test]
    fn nothing_makes_it_fall_over(text in any::<String>(), more in "[<>/a:=\"'&;#x!?\\[\\]-]{0,60}") {
        let _ = xml::read(&text);
        let _ = xml::read(&more);
        let _ = from_address(&text);
        let _ = from_form(&STANDARD.encode(&more));
        let _ = read(&request("", &format!("{ISSUER}{more}")));
    }

    #[test]
    fn a_request_can_be_sent_on(
        (id, issuer) in ("[a-zA-Z_][a-zA-Z0-9_.-]{0,20}", "[!-~]{1,30}"),
        texts in proptest::collection::vec(proptest::option::of("[ -~äé]{0,20}"), 3),
        contexts in proptest::collection::vec("[!-~]{0,20}", 0..4),
        (force, passive) in (any::<bool>(), any::<bool>()),
    ) {
        let [answer_to, destination, name_format] = texts.try_into().unwrap();
        let request = AuthnRequest {
            id, issuer, answer_to, destination, force, passive, name_format, contexts,
        };
        prop_assert_eq!(from_address(&request.for_address()), Ok(request));
    }

    /// Whatever somebody is called, it is the same after it has been written and read.
    #[test]
    fn written_and_read_it_is_the_same(text in any::<String>()) {
        let document = format!(
            "<a b=\"{}\">{}</a>", xml::escape_value(&text), xml::escape_text(&text)
        );
        let read = xml::read(&document);
        if text.chars().all(xml::is_allowed) {
            let read = read.unwrap();
            prop_assert_eq!(read.attribute("b"), Some(text.as_str()));
            prop_assert_eq!(read.text, text);
            prop_assert!(read.children.is_empty() && read.attributes.len() == 1);
        } else {
            prop_assert!(read.is_err());
        }
    }
}
