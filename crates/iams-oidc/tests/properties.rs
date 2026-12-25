//! Property-based tests for client-supplied protocol inputs.

#![allow(clippy::unwrap_used)]

use base64::Engine;
use iams_oidc::parse_scopes;
use iams_oidc::token::{BasicCredentials, parse_basic};
use proptest::prelude::*;

fn form_encode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn basic_auth_parser_never_panics(s in ".{0,80}") {
        let _ = parse_basic(&s);
        let _ = parse_basic(&format!("Basic {s}"));
    }

    /// RFC 6749 §2.3.1: form-encode, join with ':', base64. Any id/secret
    /// (including ':' and non-ASCII) must survive the round trip exactly.
    #[test]
    fn basic_auth_round_trips(id in ".{1,30}", secret in ".{0,40}") {
        let raw = format!("{}:{}", form_encode(&id), form_encode(&secret));
        let header = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(raw));
        prop_assert_eq!(parse_basic(&header), Some(BasicCredentials { client_id: id, client_secret: secret.into() }));
    }

    #[test]
    fn scopes_are_unique_and_non_empty(s in "[a-z: ]{0,60}") {
        let scopes = parse_scopes(&s);
        let mut seen = std::collections::HashSet::new();
        for sc in &scopes {
            prop_assert!(!sc.is_empty() && !sc.contains(' '));
            prop_assert!(seen.insert(sc.clone()));
        }
    }
}
