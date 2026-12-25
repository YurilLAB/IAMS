//! Server-rendered sign-in pages. Every dynamic value is HTML-escaped.
//!
//! Browsers only expose passkeys to JavaScript, so there is exactly one
//! script. It is a constant: allowed by its hash in the CSP, never containing
//! request data (that travels in an escaped `data-` attribute), and only on
//! pages that use a passkey. Everything else works without it.

use base64::Engine;
use iams_crypto::hash::sha256;
use iams_oidc::discovery::{
    LOGIN_MFA_PATH, LOGIN_PASSKEY_PATH, LOGIN_PATH, PASSKEY_CONTINUE_PATH, PASSKEY_REGISTER_PATH,
};
use iams_oidc::passkey::{PasskeyCreation, PasskeyRequest};
use serde::Serialize;

const SCRIPT: &str = include_str!("passkey.js");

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
button:disabled{opacity:.6;cursor:default}\
button.alt{background:#fff;color:#1d4ed8;border:1px solid #cbd5e1}\
button.alt:hover{background:#f1f5f9}\
p.note{color:#475569;font-size:14px}\
ul.codes{list-style:none;margin:16px 0;padding:12px;background:#f1f5f9;border-radius:8px;\
font:15px/1.8 ui-monospace,Menlo,Consolas,monospace;text-align:center}\
[hidden]{display:none!important}\
.err{background:#fef2f2;color:#991b1b;border:1px solid #fecaca;padding:10px 12px;border-radius:8px;font-size:14px}\
footer{margin-top:24px;font-size:12px;color:#94a3b8;text-align:center}";

/// Content-Security-Policy for every response.
///
/// `form-action` is intentionally absent: browsers apply it to the redirect
/// that follows a form post, which would block the final hop to the client.
pub fn csp() -> String {
    let hash = |s: &str| base64::engine::general_purpose::STANDARD.encode(sha256(s));
    format!(
        "default-src 'none'; style-src 'sha256-{}'; script-src 'sha256-{}'; img-src 'none'; \
         frame-ancestors 'none'; base-uri 'none'",
        hash(STYLE),
        hash(SCRIPT)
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

/// A form that `passkey.js` completes. Hidden until the script has confirmed
/// that the browser can use passkeys. `options` is the browser's input.
fn passkey_form(
    action: &str,
    pending_id: &str,
    options: &impl Serialize,
    fields: &[&str],
    visible: &str,
) -> String {
    let options = serde_json::to_string(options).unwrap_or_default();
    let fields: String = fields
        .iter()
        .map(|f| format!("<input type=\"hidden\" name=\"{f}\">"))
        .collect();
    format!(
        "<form id=\"passkey\" method=\"post\" action=\"{action}\" data-options=\"{options}\" hidden>\
         <input type=\"hidden\" name=\"pending\" value=\"{pending}\">{fields}\
         <p id=\"passkey-problem\" class=\"err\" role=\"alert\" hidden></p>{visible}</form>\
         <script>{SCRIPT}</script>",
        options = esc(&options),
        pending = esc(pending_id),
    )
}

fn passkey_sign_in(pending_id: &str, request: &PasskeyRequest, class: &str) -> String {
    passkey_form(
        LOGIN_PASSKEY_PATH,
        pending_id,
        request,
        &[
            "credential_id",
            "client_data",
            "authenticator_data",
            "signature",
            "user_handle",
        ],
        &format!(
            "<button id=\"passkey-button\" class=\"{class}\" type=\"submit\">Use a passkey</button>"
        ),
    )
}

const PASSKEY_UNSUPPORTED: &str = "<p id=\"passkey-unsupported\" class=\"err\">\
    Passkeys need JavaScript and an up-to-date browser.</p>";

/// Username and password form, with passwordless sign-in if `passkey` is set.
pub fn login(
    client_name: &str,
    pending_id: &str,
    error: Option<&str>,
    passkey: Option<&PasskeyRequest>,
) -> String {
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
             <button type=\"submit\">Sign in</button></form>{passkey}",
            client = esc(client_name),
            err = error_block(error),
            pending = esc(pending_id),
            passkey = passkey
                .map(|p| passkey_sign_in(pending_id, p, "alt"))
                .unwrap_or_default(),
        ),
    )
}

/// Second-factor page. Accounts with a passkey (`totp` is false) are asked
/// for that or a recovery code; others for an authenticator-app code.
pub fn second_factor(
    client_name: &str,
    pending_id: &str,
    error: Option<&str>,
    passkey: Option<&PasskeyRequest>,
    totp: bool,
) -> String {
    let client = esc(client_name);
    let (intro, label, attributes, class) = if totp {
        (
            format!(
                "<p class=\"sub\">Enter the 6-digit code from your authenticator app to continue to \
                 <strong>{client}</strong>. You can also use a recovery code.</p>"
            ),
            "Code",
            "autocomplete=\"one-time-code\" autofocus",
            "",
        )
    } else {
        (
            format!(
                "<p class=\"sub\">Use your passkey to continue to <strong>{client}</strong>.</p>"
            ),
            "No passkey with you? Enter a recovery code",
            "autocomplete=\"off\"",
            "alt",
        )
    };
    page(
        "Verify it's you",
        &format!(
            "<h1>Two-step verification</h1>{intro}{err}{passkey}\
             <form method=\"post\" action=\"{LOGIN_MFA_PATH}\">\
             <input type=\"hidden\" name=\"pending\" value=\"{pending}\">\
             <label for=\"code\">{label}</label>\
             <input id=\"code\" name=\"code\" {attributes} required \
             maxlength=\"32\" spellcheck=\"false\">\
             <button class=\"{class}\" type=\"submit\">Verify</button></form>",
            err = error_block(error),
            pending = esc(pending_id),
            passkey = passkey
                .map(|p| format!(
                    "{PASSKEY_UNSUPPORTED}{}",
                    passkey_sign_in(pending_id, p, "")
                ))
                .unwrap_or_default(),
        ),
    )
}

/// Passkey registration, offered (or required) after signing in.
pub fn passkey_setup(
    client_name: &str,
    pending_id: &str,
    error: Option<&str>,
    creation: &PasskeyCreation,
    required: bool,
) -> String {
    let skip = if required {
        String::new()
    } else {
        format!(
            "<form method=\"post\" action=\"{PASSKEY_CONTINUE_PATH}\">\
             <input type=\"hidden\" name=\"pending\" value=\"{}\">\
             <button class=\"alt\" type=\"submit\">Not now</button></form>",
            esc(pending_id)
        )
    };
    let why = if required {
        "Your organisation requires a passkey"
    } else {
        "Set up a passkey"
    };
    page(
        "Set up a passkey",
        &format!(
            "<h1>{why}</h1>\
             <p class=\"sub\">You're signed in to <strong>{client}</strong>.</p>\
             <p class=\"note\">A passkey signs you in with your fingerprint, face or device PIN. \
             It only works on this site, so a fake sign-in page can't steal it.</p>\
             {err}{PASSKEY_UNSUPPORTED}{form}{skip}",
            client = esc(client_name),
            err = error_block(error),
            form = passkey_form(
                PASSKEY_REGISTER_PATH,
                pending_id,
                creation,
                &["client_data", "attestation_object"],
                "<label for=\"name\">Name this passkey</label>\
                 <input id=\"name\" name=\"name\" value=\"My passkey\" maxlength=\"64\" autocomplete=\"off\">\
                 <button id=\"passkey-button\" type=\"submit\">Create a passkey</button>",
            ),
        ),
    )
}

/// New recovery codes, shown once after registering a passkey.
pub fn recovery_codes(client_name: &str, pending_id: &str, codes: &[String]) -> String {
    let items: String = codes
        .iter()
        .map(|c| format!("<li>{}</li>", esc(c)))
        .collect();
    page(
        "Save your recovery codes",
        &format!(
            "<h1>Passkey added</h1>\
             <p class=\"note\">Save these recovery codes somewhere safe and offline. Each one works \
             once if you lose your passkey. <strong>They won't be shown again</strong>, and any \
             older codes have stopped working. Nobody from support will ever ask for one.</p>\
             <ul class=\"codes\">{items}</ul>\
             <form method=\"post\" action=\"{PASSKEY_CONTINUE_PATH}\">\
             <input type=\"hidden\" name=\"pending\" value=\"{pending}\">\
             <button type=\"submit\">I've saved them, continue to {client}</button></form>",
            pending = esc(pending_id),
            client = esc(client_name),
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
        let html = login("<img src=x onerror=alert(1)>", "p\"id", Some("<b>"), None);
        assert!(!html.contains("<img"));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(html.contains("value=\"p&quot;id\""));
        assert!(!html.contains("<b>"));
    }

    #[test]
    fn csp_hash_matches_inline_style() {
        let expected = base64::engine::general_purpose::STANDARD.encode(sha256(STYLE));
        assert!(csp().contains(&expected));
        assert!(login("a", "b", None, None).contains(&format!("<style>{STYLE}</style>")));
        assert!(!csp().contains("unsafe-inline"));
    }

    fn creation(name: &str) -> PasskeyCreation {
        PasskeyCreation {
            challenge: "c".into(),
            rp_id: "id.example.com".into(),
            rp_name: name.into(),
            user_id: "u".into(),
            user_name: name.into(),
            user_display_name: name.into(),
            algorithms: vec![-8],
            exclude_credentials: vec![],
        }
    }

    #[test]
    fn the_only_script_is_the_hashed_constant() {
        let expected = base64::engine::general_purpose::STANDARD.encode(sha256(SCRIPT));
        assert!(csp().contains(&format!("script-src 'sha256-{expected}'")));
        // The HTML parser would end the script here and the hash would differ.
        assert!(!SCRIPT.contains("</"));
        assert!(!login("a", "b", None, None).contains("<script"));

        // Names chosen by tenants and users reach the page only as escaped
        // attribute data, never inside the script or as markup.
        let evil = "\"></form><script>alert(1)</script>";
        let html = passkey_setup(evil, evil, None, &creation(evil), false);
        assert_eq!(html.matches("<script>").count(), 1);
        assert!(html.contains(&format!("<script>{SCRIPT}</script>")));
        assert!(!html.contains("alert(1)</script>"));
    }

    #[test]
    fn a_required_passkey_page_has_no_way_out() {
        let page = |required| passkey_setup("a", "b", None, &creation("x"), required);
        assert!(page(false).contains(PASSKEY_CONTINUE_PATH));
        assert!(!page(true).contains(PASSKEY_CONTINUE_PATH));
    }
}
