//! Input normalisation and validation for identifiers people type.

use crate::store::StoreError;

/// Why an input was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{field}: {reason}")]
pub struct InvalidInput {
    /// Field name.
    pub field: &'static str,
    /// Human-readable reason.
    pub reason: String,
}

impl From<InvalidInput> for StoreError {
    fn from(e: InvalidInput) -> Self {
        StoreError::Invalid(e.to_string())
    }
}

fn invalid(field: &'static str, reason: impl Into<String>) -> InvalidInput {
    InvalidInput {
        field,
        reason: reason.into(),
    }
}

/// Usernames are case-insensitive: trimmed and lower-cased, 1-64 characters
/// from `a-z 0-9 . _ - @`. Restricting the alphabet rules out homoglyph and
/// Unicode-normalisation tricks.
pub fn username(input: &str) -> Result<String, InvalidInput> {
    let u = input.trim().to_ascii_lowercase();
    if u.is_empty() || u.len() > 64 {
        return Err(invalid("username", "must be 1-64 characters"));
    }
    if !u
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-@".contains(&b))
    {
        return Err(invalid(
            "username",
            "may only contain a-z, 0-9, '.', '_', '-' and '@'",
        ));
    }
    Ok(u)
}

/// Tenant slugs: 1-63 characters of `a-z 0-9 -`, not starting or ending with `-`.
pub fn slug(input: &str) -> Result<String, InvalidInput> {
    let s = input.trim().to_ascii_lowercase();
    let ok = (1..=63).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-');
    if ok {
        Ok(s)
    } else {
        Err(invalid(
            "slug",
            "must be 1-63 characters of a-z, 0-9 and '-'",
        ))
    }
}

/// Minimal e-mail sanity check (deliverability is not our job).
pub fn email(input: &str) -> Result<String, InvalidInput> {
    let e = input.trim();
    let ok = e.len() <= 254
        && !e.chars().any(|c| c.is_whitespace() || c.is_control())
        && matches!(e.split_once('@'), Some((l, d)) if !l.is_empty() && d.contains('.') && !d.contains('@'));
    if ok {
        Ok(e.to_string())
    } else {
        Err(invalid("email", "is not a valid address"))
    }
}

/// Free-text display names: 1-128 characters, no control characters.
pub fn display_text(field: &'static str, input: &str) -> Result<String, InvalidInput> {
    let t = input.trim();
    if t.is_empty() || t.chars().count() > 128 || t.chars().any(char::is_control) {
        return Err(invalid(field, "must be 1-128 printable characters"));
    }
    Ok(t.to_string())
}

/// OAuth `redirect_uri` registration rules: absolute, HTTPS unless the host
/// is a loopback address (RFC 8252 §7.3), no credentials or fragment, and in
/// **canonical form**: the string must be exactly what a WHATWG URL parser
/// serialises it to. Exact-match comparison is only safe if the registered
/// string and the URL the browser is sent to are the same thing, so forms
/// like `/a/../b`, `HTTPS://Host`, `:443` or a missing `/` path are refused.
pub fn redirect_uri(input: &str) -> Result<String, InvalidInput> {
    let err = |reason: &str| invalid("redirect_uri", reason);
    if input.len() > 2048 {
        return Err(err("is too long"));
    }
    let url = url::Url::parse(input).map_err(|_| err("must be an absolute URL"))?;
    if url.cannot_be_a_base() || url.host_str().is_none_or(str::is_empty) {
        return Err(err("must be an absolute URL with a host"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(err("must not contain credentials"));
    }
    if url.fragment().is_some() {
        return Err(err("must not contain a fragment"));
    }
    let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    match url.scheme() {
        "https" => {}
        "http" if loopback => {}
        _ => {
            return Err(err(
                "must use https (http is only allowed for loopback hosts)",
            ));
        }
    }
    const RESERVED: &[&str] = &[
        "code",
        "state",
        "iss",
        "error",
        "error_description",
        "error_uri",
        "id_token",
        "access_token",
        "token_type",
        "expires_in",
        "session_state",
    ];
    if url
        .query_pairs()
        .any(|(k, _)| RESERVED.contains(&k.as_ref()))
    {
        return Err(err(
            "must not carry OAuth response parameters (code, state, iss, error, ...) in its query",
        ));
    }
    if url.as_str() != input {
        return Err(invalid(
            "redirect_uri",
            format!("must be written in canonical form: {}", url.as_str()),
        ));
    }
    Ok(input.to_string())
}

/// OAuth scope token (RFC 6749 §3.3), restricted to a sensible alphabet.
pub fn scope(input: &str) -> Result<String, InvalidInput> {
    let ok = (1..=64).contains(&input.len())
        && input
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-:".contains(&b));
    if ok {
        Ok(input.to_string())
    } else {
        Err(invalid(
            "scope",
            "must be 1-64 characters of A-Z a-z 0-9 . _ - :",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usernames() {
        assert_eq!(username("  Alice.Smith ").unwrap(), "alice.smith");
        assert_eq!(username("jo@acme.example").unwrap(), "jo@acme.example");
        for bad in ["", "a b", "аdmin", "x".repeat(65).as_str(), "admin\u{200b}"] {
            assert!(username(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn slugs() {
        assert_eq!(slug("Acme-Pty").unwrap(), "acme-pty");
        for bad in ["", "-acme", "acme-", "ac me", "acme_pty"] {
            assert!(slug(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn emails() {
        assert!(email("jo@acme.example").is_ok());
        for bad in [
            "jo",
            "jo@",
            "@acme.example",
            "jo@acme",
            "jo @acme.example",
            "a@b@c.d",
        ] {
            assert!(email(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn redirect_uris() {
        for ok in [
            "https://app.example/cb",
            "https://app.example:8443/cb?x=1",
            "http://localhost:9000/callback",
            "http://127.0.0.1/cb",
            "http://[::1]:8080/cb",
        ] {
            assert!(redirect_uri(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://app.example/cb",
            "https://app.example/cb#frag",
            "/relative",
            "javascript:alert(1)",
            "https://user:pw@app.example/cb",
            "http://localhost.evil.example/cb",
            "https:///cb",
            "https://app.example/a/../b",
            "https://APP.example/cb",
            "https://app.example",
            "https://app.example:443/cb",
            "HTTPS://app.example/cb",
            "https://app.example/cb ",
            "https://app.example/cb?code=x",
            "https://app.example/cb?state=x&a=b",
            "https://app.example/cb?%69ss=x",
        ] {
            assert!(redirect_uri(bad).is_err(), "{bad}");
        }
        assert!(
            redirect_uri("https://app.example")
                .unwrap_err()
                .reason
                .contains("https://app.example/")
        );
    }

    #[test]
    fn scopes() {
        assert!(scope("openid").is_ok());
        assert!(scope("iams:admin").is_ok());
        assert!(scope("bad scope").is_err());
        assert!(scope("").is_err());
    }
}
