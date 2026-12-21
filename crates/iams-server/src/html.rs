//! Server-rendered sign-in pages. No JavaScript; every dynamic value is
//! HTML-escaped; the stylesheet is allowed by hash in the CSP.

use base64::Engine;
use iams_crypto::hash::sha256;
use iams_oidc::discovery::{LOGIN_MFA_PATH, LOGIN_PATH};

const STYLE: &str = "\
*{box-sizing:border-box}\
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;\
font:16px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0f172a;color:#0f172a}\
main{background:#fff;width:100%;max-width:380px;padding:32px;border-radius:12px;\
box-shadow:0 10px 30px rgba(0,0,0,.35)}\
h1{font-size:20px;margin:0 0 4px}\
p.sub{margin:0 0 24px;color:#475569;font-size:14px}\
label{display:block;font-size:14px;font-weight:600;margin:16px 0 6px}\
input{width:100%;padding:10px 12px;border:1px solid #cbd5e1;border-radius:8px;font-size:16px}\
input:focus{outline:2px solid #2563eb;border-color:#2563eb}\
button{margin-top:24px;width:100%;padding:11px;border:0;border-radius:8px;background:#2563eb;\
color:#fff;font-size:16px;font-weight:600;cursor:pointer}\
button:hover{background:#1d4ed8}\
.err{background:#fef2f2;color:#991b1b;border:1px solid #fecaca;padding:10px 12px;border-radius:8px;font-size:14px}\
footer{margin-top:24px;font-size:12px;color:#94a3b8;text-align:center}";

/// Content-Security-Policy for every response.
///
/// `form-action` is intentionally absent: browsers apply it to the redirect
/// that follows a form post, which would block the final hop to the client.
pub fn csp() -> String {
    let hash = base64::engine::general_purpose::STANDARD.encode(sha256(STYLE));
    format!(
        "default-src 'none'; style-src 'sha256-{hash}'; img-src 'none'; \
         frame-ancestors 'none'; base-uri 'none'"
    )
}

/// Escape text for HTML element and attribute contexts.
pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

fn page(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <meta name=\"robots\" content=\"noindex\">\
         <title>{}</title><style>{STYLE}</style></head><body><main>{body}\
         <footer>Secured by IAMS</footer></main></body></html>",
        esc(title)
    )
}

fn error_block(error: Option<&str>) -> String {
    error
        .map(|e| format!("<p class=\"err\" role=\"alert\">{}</p>", esc(e)))
        .unwrap_or_default()
}

/// Username and password form.
pub fn login(client_name: &str, pending_id: &str, error: Option<&str>) -> String {
    page(
        "Sign in",
        &format!(
            "<h1>Sign in</h1><p class=\"sub\">to continue to <strong>{client}</strong></p>{err}\
             <form method=\"post\" action=\"{LOGIN_PATH}\">\
             <input type=\"hidden\" name=\"pending\" value=\"{pending}\">\
             <label for=\"username\">Username</label>\
             <input id=\"username\" name=\"username\" autocomplete=\"username\" required autofocus \
             autocapitalize=\"none\" spellcheck=\"false\" maxlength=\"64\">\
             <label for=\"password\">Password</label>\
             <input id=\"password\" name=\"password\" type=\"password\" autocomplete=\"current-password\" \
             required maxlength=\"1024\">\
             <button type=\"submit\">Sign in</button></form>",
            client = esc(client_name),
            err = error_block(error),
            pending = esc(pending_id),
        ),
    )
}

/// TOTP / recovery code form.
pub fn second_factor(client_name: &str, pending_id: &str, error: Option<&str>) -> String {
    page(
        "Verify it's you",
        &format!(
            "<h1>Two-step verification</h1>\
             <p class=\"sub\">Enter the 6-digit code from your authenticator app to continue to \
             <strong>{client}</strong>. You can also use a recovery code.</p>{err}\
             <form method=\"post\" action=\"{LOGIN_MFA_PATH}\">\
             <input type=\"hidden\" name=\"pending\" value=\"{pending}\">\
             <label for=\"code\">Code</label>\
             <input id=\"code\" name=\"code\" autocomplete=\"one-time-code\" required autofocus \
             maxlength=\"32\" spellcheck=\"false\">\
             <button type=\"submit\">Verify</button></form>",
            client = esc(client_name),
            err = error_block(error),
            pending = esc(pending_id),
        ),
    )
}

/// Terminal error page.
pub fn error(message: &str) -> String {
    page(
        "Sign-in problem",
        &format!(
            "<h1>Something went wrong</h1>{}",
            error_block(Some(message))
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping() {
        assert_eq!(
            esc(r#"<script>alert("x")</script>&'"#),
            "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;&amp;&#x27;"
        );
    }

    #[test]
    fn pages_escape_client_names() {
        let html = login("<img src=x onerror=alert(1)>", "p\"id", Some("<b>"));
        assert!(!html.contains("<img"));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(html.contains("value=\"p&quot;id\""));
        assert!(!html.contains("<b>"));
    }

    #[test]
    fn csp_hash_matches_inline_style() {
        let expected = base64::engine::general_purpose::STANDARD.encode(sha256(STYLE));
        assert!(csp().contains(&expected));
        assert!(login("a", "b", None).contains(&format!("<style>{STYLE}</style>")));
        assert!(!csp().contains("unsafe-inline"));
    }
}
