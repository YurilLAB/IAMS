//! Server-rendered sign-in pages. Every dynamic value is HTML-escaped.
//!
//! There are three scripts: browsers only expose passkeys to JavaScript, passwords
//! are encrypted for the key keeper before they are sent, and nobody has to press a
//! button to get on to an application that only knows SAML. They are
//! constants: allowed by their hash in the CSP, never containing request data
//! (that travels in escaped `data-` attributes), and only on pages that use
//! them. Everything but passkeys works without them.

use base64::Engine;
use iams_crypto::hash::sha256;
use iams_oidc::authority::Typing;
use iams_oidc::discovery::{
    ALERT_SECURE_PATH, ALERT_SIGN_OUT_PATH, INVITATION_ACCEPT_PATH, INVITATION_AGAIN_PATH,
    LOGIN_AGAIN_PATH, LOGIN_CODE_PATH, LOGIN_CONTINUE_PATH, LOGIN_MFA_PATH, LOGIN_PASSKEY_PATH,
    LOGIN_PATH, LOGOUT_CONFIRM_PATH, NOTICE_CONTINUE_PATH, PASSKEY_CONTINUE_PATH,
    PASSKEY_REGISTER_PATH,
};
use iams_oidc::passkey::{PasskeyCreation, PasskeyRequest};
use iams_oidc::saml::Answer;
use serde::Serialize;

const SCRIPT: &str = include_str!("passkey.js");
const PASSWORD_SCRIPT: &str = include_str!("password.js");
/// Presses the button. Whoever has no scripts does it by hand.
const SEND_SCRIPT: &str = "document.forms[0].submit()";

// Inputs are 16px because iPhones zoom in on anything smaller, and everything
// that can be tapped is at least 44px high.
const STYLE: &str = "\
*{box-sizing:border-box}\
html{-webkit-text-size-adjust:100%;text-size-adjust:100%}\
body{margin:0;padding:16px;min-height:100vh;min-height:100dvh;display:flex;align-items:center;justify-content:center;\
font:16px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0f172a;color:#0f172a}\
main{background:#fff;width:100%;max-width:380px;padding:32px;border-radius:12px;overflow-wrap:anywhere;\
box-shadow:0 10px 30px rgba(0,0,0,.35)}\
@media(max-width:400px){main{padding:24px 20px}}\
h1{font-size:20px;margin:0 0 4px}\
p.sub{margin:0 0 24px;color:#475569;font-size:14px}\
label{display:block;font-size:14px;font-weight:600;margin:16px 0 6px}\
input{width:100%;min-height:46px;padding:10px 12px;border:1px solid #cbd5e1;border-radius:8px;font-size:16px}\
input:focus{outline:2px solid #2563eb;border-color:#2563eb}\
label.check{display:flex;gap:10px;align-items:flex-start;padding:10px 0;font-weight:400}\
label.check input{flex:none;width:24px;height:24px;min-height:0;margin:0}\
button{margin-top:24px;width:100%;min-height:48px;padding:11px;border:0;border-radius:8px;background:#2563eb;\
color:#fff;font:inherit;font-weight:600;cursor:pointer;touch-action:manipulation}\
button:hover{background:#1d4ed8}\
button:disabled{opacity:.6;cursor:default}\
button.alt{background:#fff;color:#1d4ed8;border:1px solid #cbd5e1}\
button.alt:hover{background:#f1f5f9}\
button.stop{background:#b91c1c}\
button.stop:hover{background:#991b1b}\
summary{margin-top:16px;padding:11px 0;color:#1d4ed8;font-size:14px;cursor:pointer}\
p.note,li.note{color:#475569;font-size:14px}\
ul.codes{list-style:none;margin:16px 0;padding:12px;background:#f1f5f9;border-radius:8px;\
font:15px/1.8 ui-monospace,Menlo,Consolas,monospace;text-align:center}\
[hidden]{display:none!important}\
.err{background:#fef2f2;color:#991b1b;border:1px solid #fecaca;padding:10px 12px;border-radius:8px;font-size:14px}\
footer{margin-top:24px;font-size:12px;color:#64748b;text-align:center}";

/// Content-Security-Policy for every response.
///
/// `form-action` is intentionally absent: browsers apply it to the redirect
/// that follows a form post, which would block the final hop to the client.
pub fn csp() -> String {
    let hash = |s: &str| base64::engine::general_purpose::STANDARD.encode(sha256(s));
    format!(
        "default-src 'none'; style-src 'sha256-{}'; script-src 'sha256-{}' 'sha256-{}' 'sha256-{}'; \
         img-src 'none'; frame-ancestors 'none'; base-uri 'none'",
        hash(STYLE),
        hash(SCRIPT),
        hash(PASSWORD_SCRIPT),
        hash(SEND_SCRIPT)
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

// Apps that show web pages in a window of their own often leave passkeys out.
const PASSKEY_UNSUPPORTED: &str = "<p id=\"passkey-unsupported\" class=\"err\">\
    Passkeys don't work here. If this page opened inside another app, open it in your phone's \
    browser instead. Otherwise update your browser, and check that JavaScript is on.</p>";

/// Username and password form, with passwordless sign-in if `passkey` is set.
pub fn login(
    client_name: &str,
    pending_id: &str,
    error: Option<&str>,
    passkey: Option<&PasskeyRequest>,
    typing: &Typing,
    known_as: Option<&str>,
) -> String {
    page(
        "Sign in",
        &format!(
            "<h1>Sign in</h1><p class=\"sub\">to continue to <strong>{client}</strong></p>{err}{known}\
             <form method=\"post\" action=\"{LOGIN_PATH}\" data-key=\"{key}\" data-for=\"{challenge}\">\
             <input type=\"hidden\" name=\"pending\" value=\"{pending}\">\
             <input type=\"hidden\" name=\"sealed\">\
             <label for=\"username\">Username</label>\
             <input id=\"username\" name=\"username\" autocomplete=\"{autocomplete}\" required {autofocus} \
             autocapitalize=\"none\" autocorrect=\"off\" spellcheck=\"false\" enterkeyhint=\"next\" maxlength=\"64\">\
             <label for=\"password\">Password</label>\
             <input id=\"password\" name=\"password\" type=\"password\" autocomplete=\"current-password\" \
             enterkeyhint=\"go\" required maxlength=\"1024\">\
             <button type=\"submit\">Sign in</button></form><script>{PASSWORD_SCRIPT}</script>{passkey}",
            key = esc(&typing.key),
            challenge = esc(&typing.challenge),
            // "webauthn" lets the browser suggest a passkey in this field.
            autocomplete = if passkey.is_some() {
                "username webauthn"
            } else {
                "username"
            },
            known = known_as
                .map(|name| go_on(pending_id, name))
                .unwrap_or_default(),
            autofocus = if known_as.is_some() { "" } else { "autofocus" },
            client = esc(client_name),
            err = error_block(error),
            pending = esc(pending_id),
            passkey = passkey
                .map(|p| passkey_sign_in(pending_id, p, "alt"))
                .unwrap_or_default(),
        ),
    )
}

/// For somebody who has signed in already. The button isn't selected: another page could
/// have them hold down the Enter key while it sends them here.
fn go_on(pending_id: &str, username: &str) -> String {
    format!(
        "<form method=\"post\" action=\"{LOGIN_CONTINUE_PATH}\">\
         <input type=\"hidden\" name=\"pending\" value=\"{}\">\
         <button type=\"submit\">Continue as {}</button></form>\
         <p class=\"note\">Only if you have just opened that application yourself. Otherwise close \
         this page.</p><p class=\"note\">Or sign in with another account:</p>",
        esc(pending_id),
        esc(username),
    )
}

/// An application has sent somebody here to sign out, or another site.
pub fn sign_out(username: &str, params: &[(&str, &str)]) -> String {
    let hidden = |(name, value): &(&str, &str)| {
        format!(
            "<input type=\"hidden\" name=\"{name}\" value=\"{}\">",
            esc(value)
        )
    };
    let params: String = params.iter().map(hidden).collect();
    page(
        "Sign out",
        &format!(
            "<h1>Sign out?</h1><p>You are signed in as <strong>{}</strong>. This ends your \
             sign-in in this browser, for every application.</p>\
             <form method=\"post\" action=\"{LOGOUT_CONFIRM_PATH}\">{params}\
             <button type=\"submit\">Sign out</button></form>",
            esc(username),
        ),
    )
}

/// Nobody is signed in any more.
pub fn signed_out() -> String {
    page(
        "Signed out",
        "<h1>You are signed out</h1><p>If an application still shows something of yours, sign out there, too. On a \
         computer that others use, close the browser.</p>",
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
    let form = |id: &str, label: &str, attributes: &str, class: &str| {
        format!(
            "<form method=\"post\" action=\"{LOGIN_MFA_PATH}\">\
             <input type=\"hidden\" name=\"pending\" value=\"{pending}\">\
             <label for=\"{id}\">{label}</label>\
             <input id=\"{id}\" name=\"code\" {attributes} enterkeyhint=\"go\" required \
             maxlength=\"32\" spellcheck=\"false\">\
             <button class=\"{class}\" type=\"submit\">Verify</button></form>",
            pending = esc(pending_id),
        )
    };
    const RECOVERY: &str = "autocomplete=\"off\" autocapitalize=\"characters\" autocorrect=\"off\"";
    let body = if totp {
        // Two forms, because phones show digits only for the first one.
        format!(
            "<p class=\"sub\">Enter the code from your authenticator app to continue to \
             <strong>{client}</strong>.</p>{err}{code}\
             <details><summary>Use a recovery code instead</summary>{recovery}</details>",
            err = error_block(error),
            code = form(
                "code",
                "Code",
                "inputmode=\"numeric\" autocomplete=\"one-time-code\" autofocus",
                "",
            ),
            recovery = form("recovery", "Recovery code", RECOVERY, "alt"),
        )
    } else {
        format!(
            "<p class=\"sub\">Use your passkey to continue to <strong>{client}</strong>. If it is \
             on your phone, you can scan a code with that.</p>{err}{passkey}{recovery}",
            err = error_block(error),
            passkey = passkey
                .map(|p| format!(
                    "{PASSKEY_UNSUPPORTED}{}",
                    passkey_sign_in(pending_id, p, "")
                ))
                .unwrap_or_default(),
            recovery = form(
                "recovery",
                "No passkey with you? Enter a recovery code",
                RECOVERY,
                "alt",
            ),
        )
    };
    page(
        "Verify it's you",
        &format!("<h1>Two-step verification</h1>{body}"),
    )
}

/// The password was right, but this browser is new. Ask for the code that is
/// on its way by e-mail.
pub fn email_code(client_name: &str, pending_id: &str, error: Option<&str>) -> String {
    page(
        "Check your e-mail",
        &format!(
            "<h1>Check your e-mail</h1>\
             <p class=\"sub\">You haven't signed in with this browser before. A code is on its way \
             to the e-mail address of your account. Enter it here to continue to \
             <strong>{client}</strong>.</p>{err}\
             <form method=\"post\" action=\"{LOGIN_CODE_PATH}\">\
             <input type=\"hidden\" name=\"pending\" value=\"{pending}\">\
             <label for=\"code\">Code</label>\
             <input id=\"code\" name=\"code\" inputmode=\"numeric\" autocomplete=\"one-time-code\" \
             autofocus enterkeyhint=\"go\" required maxlength=\"32\" spellcheck=\"false\">\
             <button type=\"submit\">Continue</button></form>\
             <p class=\"note\">It can take a minute to arrive; look in your spam folder, too. Keep \
             this page open. Only type the code here: nobody from support will ever ask for it.</p>",
            client = esc(client_name),
            err = error_block(error),
            pending = esc(pending_id),
        ),
    )
}

/// Somebody is trying passwords, and this browser is new. Everybody gets this
/// page, whatever they have entered, or it would tell which passwords are right.
/// So it says everything that people may need to hear.
pub fn undisclosed(
    client_name: &str,
    pending_id: &str,
    error: Option<&str>,
    passkey: Option<&PasskeyRequest>,
) -> String {
    page(
        "One more step",
        &format!(
            "<h1>One more step</h1>\
             <p class=\"sub\">You haven't signed in with this browser before, and somebody is \
             trying other people's passwords at the moment. To continue to \
             <strong>{client}</strong>, enter a code.</p>{err}\
             <form method=\"post\" action=\"{LOGIN_CODE_PATH}\">\
             <input type=\"hidden\" name=\"pending\" value=\"{pending}\">\
             <label for=\"code\">Code</label>\
             <input id=\"code\" name=\"code\" autocomplete=\"one-time-code\" autofocus \
             autocapitalize=\"characters\" autocorrect=\"off\" enterkeyhint=\"go\" required \
             maxlength=\"32\" spellcheck=\"false\">\
             <button type=\"submit\">Continue</button></form>{passkey}\
             <p class=\"note\">If you use an authenticator app, it is the code from that, or one of \
             your recovery codes. Otherwise it comes by e-mail within a minute; look in your spam \
             folder, too. Only type it here: nobody from support will ever ask for it.</p>\
             <p class=\"note\">Nothing arrives? Your username or password may have been wrong. This \
             page doesn't say so, because attackers would like to know. Or your account may have \
             no other way to sign in: then use a browser that you have signed in with before, or \
             ask your administrator.</p>\
             <form method=\"post\" action=\"{LOGIN_AGAIN_PATH}\">\
             <input type=\"hidden\" name=\"pending\" value=\"{pending}\">\
             <button class=\"alt\" type=\"submit\">Enter the password again</button></form>",
            client = esc(client_name),
            err = error_block(error),
            pending = esc(pending_id),
            passkey = passkey
                .map(|p| passkey_sign_in(pending_id, p, "alt"))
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
             <p class=\"note\">On a computer you can also use your phone: choose \u{201c}phone or \
             tablet\u{201d} when asked, and scan the code with it.</p>\
             {err}{PASSKEY_UNSUPPORTED}{form}{skip}",
            client = esc(client_name),
            err = error_block(error),
            form = passkey_form(
                PASSKEY_REGISTER_PATH,
                pending_id,
                creation,
                &["client_data", "attestation_object", "transports"],
                "<label for=\"name\">Name this passkey</label>\
                 <input id=\"name\" name=\"name\" value=\"My passkey\" maxlength=\"64\" autocomplete=\"off\">\
                 <button id=\"passkey-button\" type=\"submit\">Create a passkey</button>",
            ),
        ),
    )
}

/// New recovery codes, shown once after registering a passkey.
pub fn passkey_added(
    client_name: &str,
    pending_id: &str,
    codes: &[String],
    from: Option<&str>,
) -> String {
    let wait = from.map_or(String::new(), |from| {
        format!(
            "<p class=\"note\"><strong>Your passkey starts working on {from}.</strong> Until then, \
             sign in as you did today. This browser is new to your account, or there was an alarm in \
             IAMS. The wait gives you the time to stop a passkey that somebody else has added.</p>",
            from = esc(from),
        )
    });
    let (title, saved, list) = if codes.is_empty() {
        ("Passkey added", "Continue", String::new())
    } else {
        let items: String = codes
            .iter()
            .map(|c| format!("<li>{}</li>", esc(c)))
            .collect();
        let too = if from.is_some() {
            " They start working at the same time."
        } else {
            ""
        };
        let list = format!(
            "<p class=\"note\">Save these recovery codes somewhere safe and offline. Each one works \
             once if you lose your passkey.{too} <strong>They won't be shown again</strong>, and \
             any older codes have stopped working. Nobody from support will ever ask for one.</p>\
             <ul class=\"codes\">{items}</ul>"
        );
        (
            "Save your recovery codes",
            "I've saved them, continue",
            list,
        )
    };
    page(
        title,
        &format!(
            "<h1>Passkey added</h1>{wait}{list}\
             <form method=\"post\" action=\"{PASSKEY_CONTINUE_PATH}\">\
             <input type=\"hidden\" name=\"pending\" value=\"{pending}\">\
             <button type=\"submit\">{saved} to {client}</button></form>",
            pending = esc(pending_id),
            client = esc(client_name),
        ),
    )
}

/// What was added to an account, for whoever has just signed in to it.
#[derive(Debug, Clone, Copy)]
pub struct Notice<'a> {
    /// Client display name.
    pub client_name: &'a str,
    /// Flow handle.
    pub pending_id: &'a str,
    /// Account.
    pub username: &'a str,
    /// What, with the time it was added.
    pub added: &'a [String],
    /// When it begins to work, in words.
    pub from: &'a str,
    /// The secret of a link to stop it with.
    pub token: &'a str,
}

/// "Was it you?", for the owner of an account whose mail may be read, and
/// deleted, by whoever it was.
pub fn notice(n: &Notice<'_>) -> String {
    let added: String = n
        .added
        .iter()
        .map(|m| format!("<p><strong>{}</strong></p>", esc(m)))
        .collect();
    page(
        "Did you add this?",
        &format!(
            "<h1>Did you add this?</h1>\
             <p class=\"sub\">Account <strong>{user}</strong></p>\
             <p>Somebody has added a way to sign in to your account, in a browser that was new to \
             it. It starts working on {from}.</p>{added}\
             <form method=\"post\" action=\"{NOTICE_CONTINUE_PATH}\">\
             <input type=\"hidden\" name=\"pending\" value=\"{pending}\">\
             <button type=\"submit\">It was me, continue to {client}</button></form>\
             <form method=\"post\" action=\"{ALERT_SIGN_OUT_PATH}\">\
             <input type=\"hidden\" name=\"t\" value=\"{token}\">\
             <button class=\"stop\" type=\"submit\">It wasn't me. Stop it</button></form>\
             <p class=\"note\">Stop it as well if somebody on the phone or in a chat asked you to \
             add it. Support never needs that.</p>",
            user = esc(n.username),
            from = esc(n.from),
            pending = esc(n.pending_id),
            client = esc(n.client_name),
            token = esc(n.token),
        ),
    )
}

/// Which alert a "this wasn't me" page is about.
#[derive(Debug, Clone, Copy)]
pub struct AlertContext<'a> {
    /// The link's secret.
    pub token: &'a str,
    /// Account.
    pub username: &'a str,
    /// When the event happened, in words.
    pub when: &'a str,
    /// It hasn't happened yet: an administrator was asked for it.
    pub is_request: bool,
}

/// Where the link in an alert leads. Deliberately only a question: mail
/// scanners open links too.
pub fn alert_question(c: AlertContext<'_>) -> String {
    let (question, what, button, note) = if c.is_request {
        (
            "Did you ask for this?",
            "If you didn't ask for what the e-mail describes, stop it now. That also signs \
             everyone out of your account, including you: you can sign in again straight away.",
            "I didn't ask for it. Stop it",
            "If you did, just close this page. Nothing has been changed.",
        )
    } else {
        (
            "Was this you?",
            "If you don't recognise what the e-mail describes, sign everyone out now. That \
             includes you: you can sign in again straight away.",
            "It wasn't me. Sign everyone out",
            "If it was you, just close this page. Nothing has been changed.",
        )
    };
    page(
        "Secure your account",
        &format!(
            "<h1>{question}</h1>\
             <p class=\"sub\">Account <strong>{user}</strong>, {when}</p>\
             <p>{what}</p>\
             <form method=\"post\" action=\"{ALERT_SIGN_OUT_PATH}\">\
             <input type=\"hidden\" name=\"t\" value=\"{token}\">\
             <button class=\"stop\" type=\"submit\">{button}</button></form>\
             <p class=\"note\">{note}</p>",
            user = esc(c.username),
            when = esc(c.when),
            token = esc(c.token),
        ),
    )
}

/// Everyone is signed out; offer to change the password. `added` are the
/// sign-in methods that an intruder may have added.
///
/// `typing` is there if the account has a password to change.
pub fn alert_secure(
    c: AlertContext<'_>,
    error: Option<&str>,
    typing: Option<&Typing>,
    added: &[String],
) -> String {
    let names = |tag: &str| -> String {
        added
            .iter()
            .map(|m| format!("<{tag}>{}</{tag}>", esc(m)))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let stopped = if c.is_request {
        "<p>Unless it was already approved, what the e-mail describes won't happen. Whoever asked \
         for it pretends to be you, so tell your administrators.</p>"
    } else {
        ""
    };
    let next = if let Some(typing) = typing {
        let remove = if added.is_empty() {
            String::new()
        } else {
            format!(
                "<label class=\"check\"><input type=\"checkbox\" name=\"remove_added\" value=\"yes\" checked>\
                 <span>Also remove what was added recently: {}. Leave this ticked unless you \
                 added all of it yourself.</span></label>",
                names("strong")
            )
        };
        format!(
            "<p>Now change your password, so that they can't come back.</p>{err}\
             <form method=\"post\" action=\"{ALERT_SECURE_PATH}\" data-key=\"{key}\" data-for=\"{challenge}\">\
             <input type=\"hidden\" name=\"t\" value=\"{token}\">\
             <input type=\"hidden\" name=\"challenge\" value=\"{challenge}\">\
             <input type=\"hidden\" name=\"sealed\">\
             <input type=\"text\" name=\"username\" value=\"{user}\" autocomplete=\"username\" hidden>\
             <label for=\"password\">Your password</label>\
             <input id=\"password\" name=\"password\" type=\"password\" autocomplete=\"current-password\" \
             enterkeyhint=\"next\" required maxlength=\"1024\">\
             <p class=\"note\">Has someone else changed it? Enter the one you had before.</p>\
             <label for=\"new_password\">New password</label>\
             <input id=\"new_password\" name=\"new_password\" type=\"password\" autocomplete=\"new-password\" \
             enterkeyhint=\"go\" required maxlength=\"1024\">{remove}\
             <button type=\"submit\">Change my password</button></form>\
             <script>{PASSWORD_SCRIPT}</script>",
            err = error_block(error),
            key = esc(&typing.key),
            challenge = esc(&typing.challenge),
            token = esc(c.token),
            user = esc(c.username),
        )
    } else {
        let what = if added.is_empty() {
            String::new()
        } else {
            format!(" Tell them this was added recently: {}.", names("strong"))
        };
        format!(
            "<p>Your account has no password to change. If you didn't add a passkey yourself, \
             ask your administrator to reset your sign-in methods.{what}</p>"
        )
    };
    page(
        "Secure your account",
        &format!(
            "<h1>Everyone is signed out</h1>\
             <p class=\"sub\">Account <strong>{}</strong></p>{stopped}{next}",
            esc(c.username)
        ),
    )
}

/// The account is back in its owner's hands.
pub fn alert_done(
    username: &str,
    removed: &[String],
    kept: &[String],
    recovery_codes_voided: bool,
) -> String {
    let mut done = vec![
        "Your new password works from now on.".to_string(),
        "Everyone who was signed in has been signed out.".into(),
    ];
    done.extend(removed.iter().map(|m| format!("Removed: {m}.")));
    if recovery_codes_voided {
        done.push(
            "Your recovery codes no longer work. You can get new ones by adding a passkey when \
             you next sign in."
                .into(),
        );
    }
    if kept.is_empty() {
        done.push(
            "Your account is protected by a password alone. Add a passkey when you next sign in."
                .into(),
        );
    } else {
        done.push(format!(
            "Still used to sign in: {}. If you don't recognise something, ask your administrator \
             to reset your sign-in methods.",
            kept.join(", ")
        ));
    }
    let items: String = done
        .iter()
        .map(|d| format!("<li>{}</li>", esc(d)))
        .collect();
    page(
        "Your account is secure",
        &format!(
            "<h1>Your account is secure</h1><p class=\"sub\">Account <strong>{}</strong></p>\
             <ul>{items}</ul>\
             <p class=\"note\">Did you use the old password anywhere else? Change it there too. \
             You can close this page and sign in as usual.</p>",
            esc(username)
        ),
    )
}

/// Somebody has opened the link in an invitation, and may choose a password.
pub fn invitation(
    token: &str,
    username: &str,
    organisation: &str,
    error: Option<&str>,
    typing: &Typing,
) -> String {
    page(
        "Choose your password",
        &format!(
            "<h1>Choose your password</h1>\
             <p class=\"sub\">For your account <strong>{user}</strong> at <strong>{org}</strong></p>\
             <p>Nobody else will know it: not {org}, and not whoever created the account.</p>{err}\
             <form method=\"post\" action=\"{INVITATION_ACCEPT_PATH}\" data-key=\"{key}\" data-for=\"{challenge}\">\
             <input type=\"hidden\" name=\"t\" value=\"{token}\">\
             <input type=\"hidden\" name=\"challenge\" value=\"{challenge}\">\
             <input type=\"hidden\" name=\"sealed\">\
             <input type=\"text\" name=\"username\" value=\"{user}\" autocomplete=\"username\" hidden>\
             <label for=\"new_password\">New password</label>\
             <input id=\"new_password\" name=\"new_password\" type=\"password\" autocomplete=\"new-password\" \
             enterkeyhint=\"go\" required maxlength=\"1024\">\
             <p class=\"note\">A few words that don't belong together are easy to remember and hard \
             to guess. Don't use one that you have somewhere else.</p>\
             <button type=\"submit\">This is my password</button></form>\
             <script>{PASSWORD_SCRIPT}</script>",
            err = error_block(error),
            key = esc(&typing.key),
            challenge = esc(&typing.challenge),
            token = esc(token),
            user = esc(username),
            org = esc(organisation),
        ),
    )
}

/// The link is too old, but whoever has it can have another one.
pub fn invitation_over(token: &str) -> String {
    page(
        "This link is too old",
        &format!(
            "<h1>This link is too old</h1>\
             <p>Your account is still waiting for you. You can get another link, to the same e-mail \
             address.</p>\
             <form method=\"post\" action=\"{INVITATION_AGAIN_PATH}\">\
             <input type=\"hidden\" name=\"t\" value=\"{token}\">\
             <button type=\"submit\">Send me another one</button></form>",
            token = esc(token),
        ),
    )
}

/// They have asked for one.
pub fn invitation_sent(is_on_its_way: bool) -> String {
    let (title, text) = if is_on_its_way {
        (
            "Look into your mailbox",
            "Another link is on its way. It works for 72 hours.",
        )
    } else {
        (
            "That didn't work",
            "There is no mail on its way. You may have asked for too many: try again in an hour, or \
             ask your administrator.",
        )
    };
    page(title, &format!("<h1>{title}</h1><p>{text}</p>"))
}

/// They have a password.
pub fn invitation_done(username: &str) -> String {
    page(
        "Your account is ready",
        &format!(
            "<h1>Your account is ready</h1><p class=\"sub\">Account <strong>{user}</strong></p>\
             <p>You can close this page, open the application that you want to use, and sign in \
             there as <strong>{user}</strong> with your new password.</p>\
             <p class=\"note\">When you do, add a passkey if you are asked to. Then nobody can get \
             in who only knows your password.</p>",
            user = esc(username)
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

/// The way on to an application that only knows SAML: with a form.
pub fn statement(answer: &Answer) -> String {
    let field = |name: &str, value: &str| {
        let value = esc(value);
        format!("<input type=\"hidden\" name=\"{name}\" value=\"{value}\">")
    };
    let document = base64::engine::general_purpose::STANDARD.encode(&answer.document);
    let relay_state = answer.relay_state.as_deref();
    page(
        "Signing in",
        &format!(
            "<h1>Nearly there</h1><p class=\"sub\">You are going on to the application.</p>\
             <form method=\"post\" action=\"{}\">{}{}<button type=\"submit\">Go on</button></form>\
             <script>{SEND_SCRIPT}</script>",
            esc(&answer.to),
            field("SAMLResponse", &document),
            relay_state.map_or_else(String::new, |r| field("RelayState", r)),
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

    fn typing(text: &str) -> Typing {
        Typing {
            key: text.into(),
            challenge: text.into(),
        }
    }

    #[test]
    fn pages_escape_client_names() {
        let (name, evil) = ("<img src=x onerror=alert(1)>", typing("\"><b>"));
        let html = login(name, "p\"id", Some("<b>"), None, &evil, None);
        assert!(!html.contains("<img"));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(html.contains("value=\"p&quot;id\""));
        assert!(!html.contains("<b>"));
    }

    #[test]
    fn csp_hash_matches_inline_style() {
        let expected = base64::engine::general_purpose::STANDARD.encode(sha256(STYLE));
        assert!(csp().contains(&expected));
        let html = login("a", "b", None, None, &typing("k"), None);
        assert!(html.contains(&format!("<style>{STYLE}</style>")));
        assert!(!csp().contains("unsafe-inline"));
    }

    #[test]
    fn the_common_page_has_nothing_of_the_account() {
        let html = undisclosed("<img src=x>", "p\"id", Some("<b>"), None);
        assert!(!html.contains("<img") && !html.contains("<b>") && !html.contains("<script"));
        assert!(html.contains("&lt;img src=x&gt;"));
        assert_eq!(html.matches("value=\"p&quot;id\"").count(), 2);
        let request = PasskeyRequest {
            challenge: "c\"c".into(),
            rp_id: "id.example.com".into(),
            allow_credentials: vec![],
        };
        // Any passkey may answer, so the page doesn't say which there are.
        let html = undisclosed("a", "b", None, Some(&request));
        assert!(html.contains("c&quot;c") || html.contains("c\\&quot;c"));
        assert_eq!(html.matches("<script").count(), 1);
        assert!(html.contains(&format!("<script>{SCRIPT}</script>")));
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
    fn the_only_scripts_are_the_hashed_constants() {
        let hash = |s| base64::engine::general_purpose::STANDARD.encode(sha256(s));
        let all = [SCRIPT, PASSWORD_SCRIPT, SEND_SCRIPT];
        let hashes = all.map(|s| format!("'sha256-{}'", hash(s))).join(" ");
        let allowed = format!("script-src {hashes};");
        assert!(csp().contains(&allowed));
        // The HTML parser would end the script here and the hash would differ.
        assert!(all.iter().all(|s| !s.contains("</")));
        let html = login("a", "b", None, None, &typing("k"), None);
        assert_eq!(html.matches("<script").count(), 1);
        assert!(html.contains(&format!("<script>{PASSWORD_SCRIPT}</script>")));
        // Both sides have to mean the same.
        let purpose = std::str::from_utf8(iams_oidc::authority::TYPED_PASSWORD).unwrap();
        assert!(PASSWORD_SCRIPT.contains(&format!("\"{purpose}\"")));

        // Names chosen by tenants and users reach the page only as escaped
        // attribute data, never inside the script or as markup.
        let evil = "\"></form><script>alert(1)</script>";
        let html = passkey_setup(evil, evil, None, &creation(evil), false);
        assert_eq!(html.matches("<script>").count(), 1);
        assert!(html.contains(&format!("<script>{SCRIPT}</script>")));
        assert!(!html.contains("alert(1)</script>"));

        // Whoever knows the address of an application chooses what it gets back.
        let html = statement(&Answer {
            to: "https://a.example/?b=\"c&d".into(),
            document: evil.into(),
            relay_state: Some(evil.into()),
        });
        assert_eq!(html.matches("<script>").count(), 1);
        assert!(html.contains(&format!("<script>{SEND_SCRIPT}</script>")));
        assert!(!html.contains("alert(1)</script>"));
        assert!(html.contains("action=\"https://a.example/?b=&quot;c&amp;d\""));
        assert_eq!(html.matches("<form").count(), 1);
    }

    #[test]
    fn alert_pages_escape_everything() {
        let evil = "\"><script>alert(1)</script>";
        for is_request in [false, true] {
            let c = AlertContext {
                token: evil,
                username: evil,
                when: evil,
                is_request,
            };
            let added = [evil.to_string()];
            for html in [
                alert_question(c),
                alert_secure(c, Some(evil), Some(&typing(evil)), &added),
                alert_secure(c, Some(evil), None, &added),
                alert_done(evil, &added, &added, true),
            ] {
                let html = html.replace(&format!("<script>{PASSWORD_SCRIPT}</script>"), "");
                assert!(!html.contains("<script"), "{html}");
                assert!(html.contains("&lt;script&gt;"));
            }
        }
    }

    #[test]
    fn a_required_passkey_page_has_no_way_out() {
        let page = |required| passkey_setup("a", "b", None, &creation("x"), required);
        assert!(page(false).contains(PASSKEY_CONTINUE_PATH));
        assert!(!page(true).contains(PASSKEY_CONTINUE_PATH));
    }
}
