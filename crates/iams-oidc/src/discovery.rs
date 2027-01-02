//! OpenID Provider metadata and JWKS.

use iams_crypto::client_key;
use serde_json::{Value, json};

use crate::{ACR_PASSKEY, Provider};

/// Authorization endpoint path.
pub const AUTHORIZE_PATH: &str = "/authorize";
/// Applications that only know SAML have addresses below this one, each its own.
pub const SAML_PATH: &str = "/saml";
/// There, they send people to sign in.
pub const SAML_SSO_PATH: &str = "/saml/{client_id}/sso";
/// There, people come back when they have.
pub const SAML_ANSWER_PATH: &str = "/saml/{client_id}/answer";
/// There is what the application has to know.
pub const SAML_METADATA_PATH: &str = "/saml/{client_id}/metadata";
/// Password form target.
pub const LOGIN_PATH: &str = "/login";
/// Second-factor form target.
pub const LOGIN_MFA_PATH: &str = "/login/mfa";
/// Submission of a code that came by e-mail.
pub const LOGIN_CODE_PATH: &str = "/login/code";
/// Back to the password.
pub const LOGIN_AGAIN_PATH: &str = "/login/again";
/// Passkey sign-in form target.
pub const LOGIN_PASSKEY_PATH: &str = "/login/passkey";
/// Passkey registration form target.
pub const PASSKEY_REGISTER_PATH: &str = "/login/passkey/register";
/// "Not now" / "Continue" on the passkey registration pages.
pub const PASSKEY_CONTINUE_PATH: &str = "/login/passkey/continue";
/// "It was me" on the page about a new way to sign in.
pub const NOTICE_CONTINUE_PATH: &str = "/login/notice/continue";
/// The page a security alert links to.
pub const ALERT_PATH: &str = "/security/alert";
/// "This wasn't me: sign everyone out" form target.
pub const ALERT_SIGN_OUT_PATH: &str = "/security/alert/sign-out";
/// "Change my password" form target.
pub const ALERT_SECURE_PATH: &str = "/security/alert/secure";
/// The page an invitation links to.
pub const INVITATION_PATH: &str = "/invitation";
/// "This is my password" form target.
pub const INVITATION_ACCEPT_PATH: &str = "/invitation/accept";
/// "Send me another one" form target.
pub const INVITATION_AGAIN_PATH: &str = "/invitation/again";
/// "Continue as" on the first page.
pub const LOGIN_CONTINUE_PATH: &str = "/login/continue";
/// Where a browser registers the key of its session.
pub const SESSION_BIND_PATH: &str = "/session/bind";
/// Where it shows that it has the key.
pub const SESSION_REFRESH_PATH: &str = "/session/refresh";
/// Where applications send people who sign out.
pub const LOGOUT_PATH: &str = "/logout";
/// "Sign out" form target.
pub const LOGOUT_CONFIRM_PATH: &str = "/logout/confirm";
/// Token endpoint path.
pub const TOKEN_PATH: &str = "/token";
/// Revocation endpoint path.
pub const REVOKE_PATH: &str = "/revoke";
/// Introspection endpoint path.
pub const INTROSPECT_PATH: &str = "/introspect";
/// UserInfo endpoint path.
pub const USERINFO_PATH: &str = "/userinfo";
/// JWKS path.
pub const JWKS_PATH: &str = "/jwks.json";
/// Discovery document path.
pub const DISCOVERY_PATH: &str = "/.well-known/openid-configuration";

/// One of the paths that each application has for itself.
pub fn path_of(path: &str, client_id: &str) -> String {
    path.replace("{client_id}", client_id)
}

impl Provider {
    /// OpenID Connect Discovery 1.0 metadata.
    pub fn discovery(&self) -> Value {
        let iss = &self.config.issuer;
        let url = |path: &str| format!("{iss}{path}");
        json!({
            "issuer": iss,
            "authorization_endpoint": url(AUTHORIZE_PATH),
            "token_endpoint": url(TOKEN_PATH),
            "userinfo_endpoint": url(USERINFO_PATH),
            "end_session_endpoint": url(LOGOUT_PATH),
            "jwks_uri": url(JWKS_PATH),
            "revocation_endpoint": url(REVOKE_PATH),
            "introspection_endpoint": url(INTROSPECT_PATH),
            "introspection_endpoint_auth_methods_supported": ["private_key_jwt", "client_secret_basic", "client_secret_post"],
            "introspection_endpoint_auth_signing_alg_values_supported": client_key::ALGORITHMS,
            "response_types_supported": ["code"],
            "response_modes_supported": ["query"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": [self.keys.active().alg().as_str()],
            "code_challenge_methods_supported": ["S256"],
            "dpop_signing_alg_values_supported": iams_crypto::dpop::ALGORITHMS,
            "token_endpoint_auth_methods_supported": ["private_key_jwt", "client_secret_basic", "client_secret_post", "none"],
            "token_endpoint_auth_signing_alg_values_supported": client_key::ALGORITHMS,
            "revocation_endpoint_auth_methods_supported": ["private_key_jwt", "client_secret_basic", "client_secret_post", "none"],
            "revocation_endpoint_auth_signing_alg_values_supported": client_key::ALGORITHMS,
            "scopes_supported": ["openid", "profile", "email", "offline_access", "iams:account", "iams:admin:users", "iams:admin:recovery", "iams:admin:roles", "iams:admin:clients"],
            "acr_values_supported": [ACR_PASSKEY],
            "claims_supported": ["sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "amr", "acr", "sid", "azp", "tid", "preferred_username", "name", "email"],
            "prompt_values_supported": ["login", "none", "select_account"],
            "authorization_response_iss_parameter_supported": true,
            "backchannel_logout_supported": !self.config.app_ports.is_empty(),
            "backchannel_logout_session_supported": self.config.session_max > 0 && !self.config.app_ports.is_empty(),
            "request_parameter_supported": false,
            "request_uri_parameter_supported": false,
            "claims_parameter_supported": false,
        })
    }

    /// Public signing keys.
    pub fn jwks(&self) -> Value {
        self.keys.jwks(self.now())
    }
}
