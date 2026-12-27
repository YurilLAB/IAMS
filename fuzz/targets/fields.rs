//! What people and applications type: names, addresses, codes, credentials.
//!
//! Whatever has been let through once must be let through again and stay the same,
//! or a record that was saved could not be read any more.

#![no_main]

use iams_core::network::Cidr;
use iams_core::validate;
use iams_crypto::{b64, issued};
use iams_mfa::{recovery, totp};
use iams_oidc::parse_scopes;
use iams_oidc::token::parse_basic;
use iams_server::html::esc;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    let checks: [fn(&str) -> Result<String, iams_core::validate::InvalidInput>; 6] = [
        validate::username,
        validate::slug,
        validate::email,
        |t| validate::display_text("name", t),
        validate::redirect_uri,
        validate::scope,
    ];
    for (i, check) in checks.into_iter().enumerate() {
        let Ok(once) = check(text) else { continue };
        assert_eq!(
            check(&once).as_ref(),
            Ok(&once),
            "check {i} changes its mind"
        );
        assert!(!once.chars().any(char::is_control), "check {i}: {once:?}");
    }
    if let Ok(address) = validate::redirect_uri(text) {
        let url = url::Url::parse(&address).expect("an address");
        assert!(!matches!(
            url.scheme(),
            "javascript" | "data" | "file" | "blob"
        ));
        let is_here = validate::is_on_this_computer(&address);
        assert!(
            url.scheme() != "http" || is_here,
            "readable on the way: {address}"
        );
        assert!(url.username().is_empty() && url.password().is_none());
    }

    if let Ok(network) = Cidr::of_somebody(text) {
        let written = network.to_string();
        assert_eq!(Cidr::of_somebody(&written), Ok(network), "{written}");
        assert_eq!(validate::networks(&[text.into()]), Ok(vec![written]));
    }

    let scopes = parse_scopes(text);
    assert_eq!(parse_scopes(&scopes.join(" ")), scopes);
    let _ = parse_basic(text);
    let _ = parse_basic(&format!("Basic {text}"));

    if let Some(bytes) = b64::decode(text) {
        // One spelling only, or a token that was used could be used again.
        assert_eq!(b64::encode(&bytes), text);
    }
    if let Some(secret) = totp::decode_secret(text) {
        assert_eq!(
            totp::decode_secret(&totp::encode_secret(&secret)),
            Some(secret)
        );
    }
    let _ = recovery::looks_like_recovery_code(text);
    let _ = recovery::hash_code(text);
    let _ = (
        issued::series_of(text),
        issued::carried(text),
        issued::at_start(text.as_bytes()),
    );

    let escaped = esc(text);
    assert!(!escaped.contains(['<', '>', '"', '\'']), "{escaped}");
});
