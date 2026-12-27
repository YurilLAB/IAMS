//! Permissions are colon-separated, lower-case strings such as
//! `iams:users:write`. A trailing `*` segment is a wildcard grant:
//! `iams:users:*` grants `iams:users:read` and `iams:users:write`, and `*`
//! alone grants everything. Wildcards are only valid in *grants*; a permission
//! being *checked* must always be concrete.

use std::fmt;

use serde::{Deserialize, Serialize};

const MAX_LEN: usize = 128;

/// A validated permission string.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Permission(String);

/// The permission string is not well formed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid permission {0:?}: use lower-case segments like `service:resource:action`")]
pub struct InvalidPermission(pub String);

impl Permission {
    /// Parse and validate.
    pub fn parse(s: &str) -> Result<Self, InvalidPermission> {
        let err = || InvalidPermission(s.to_string());
        if s.is_empty() || s.len() > MAX_LEN {
            return Err(err());
        }
        let segments: Vec<&str> = s.split(':').collect();
        let last = segments.len() - 1;
        for (i, seg) in segments.iter().enumerate() {
            if *seg == "*" {
                if i != last {
                    return Err(err());
                }
                continue;
            }
            let ok = !seg.is_empty()
                && seg.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
                });
            if !ok {
                return Err(err());
            }
        }
        Ok(Self(s.to_string()))
    }

    /// The permission string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether this is a wildcard grant.
    pub fn is_wildcard(&self) -> bool {
        self.0 == "*" || self.0.ends_with(":*")
    }

    /// Whether holding `self` implies holding `other`. Works for wildcard
    /// `other` too, which is how privilege-escalation checks ask "may this
    /// admin hand out `iams:users:*`?".
    pub fn covers(&self, other: &Permission) -> bool {
        if self.0 == other.0 {
            return true;
        }
        match self.0.strip_suffix('*') {
            Some(prefix) => other.0.len() > prefix.len() && other.0.starts_with(prefix),
            None => false,
        }
    }

    /// Whether `self` (a grant) authorises the concrete permission `required`.
    pub fn grants(&self, required: &Permission) -> bool {
        !required.is_wildcard() && self.covers(required)
    }
}

impl fmt::Display for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for Permission {
    type Error = InvalidPermission;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::parse(&s)
    }
}

impl From<Permission> for String {
    fn from(p: Permission) -> Self {
        p.0
    }
}

/// Built-in permissions checked by the IAMS admin API.
pub mod builtin {
    /// List users.
    pub const USERS_READ: &str = "iams:users:read";
    /// Create, update and disable users.
    pub const USERS_WRITE: &str = "iams:users:write";
    /// List roles.
    pub const ROLES_READ: &str = "iams:roles:read";
    /// Create roles.
    pub const ROLES_WRITE: &str = "iams:roles:write";
    /// Assign roles to users.
    pub const ROLES_ASSIGN: &str = "iams:roles:assign";
    /// Reset another user's MFA (helpdesk recovery). Sensitive.
    pub const USERS_MFA_RESET: &str = "iams:users:mfa-reset";
    /// List OAuth clients.
    pub const CLIENTS_READ: &str = "iams:clients:read";
    /// Register OAuth clients and rotate their secrets.
    pub const CLIENTS_WRITE: &str = "iams:clients:write";
    /// Rotate the secret of a client that can call IAMS's own APIs. Outside
    /// `iams:clients:*` on purpose: running ordinary applications must not
    /// come with a way into the identity system.
    pub const TRUSTED_CLIENTS_WRITE: &str = "iams:trusted-clients:write";

    /// Whoever has one of these is an administrator.
    pub const ALL: &[&str] = &[
        USERS_READ,
        USERS_WRITE,
        ROLES_READ,
        ROLES_WRITE,
        ROLES_ASSIGN,
        USERS_MFA_RESET,
        CLIENTS_READ,
        CLIENTS_WRITE,
        TRUSTED_CLIENTS_WRITE,
    ];
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Permission {
        Permission::parse(s).unwrap()
    }

    #[test]
    fn parsing() {
        for ok in [
            "*",
            "iams:*",
            "iams:users:read",
            "billing.v2:invoice-lines:read_all",
        ] {
            assert!(Permission::parse(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "IAMS:users",
            "a::b",
            ":a",
            "a:",
            "a:*:b",
            "*:a",
            "a b",
            "a:**",
            "ä",
        ] {
            assert!(Permission::parse(bad).is_err(), "{bad}");
        }
        assert!(Permission::parse(&"a".repeat(129)).is_err());
    }

    #[test]
    fn grants_concrete_permissions() {
        assert!(p("iams:users:read").grants(&p("iams:users:read")));
        assert!(!p("iams:users:read").grants(&p("iams:users:write")));
        assert!(p("iams:users:*").grants(&p("iams:users:write")));
        assert!(p("iams:*").grants(&p("iams:users:write")));
        assert!(p("*").grants(&p("billing:invoices:read")));
        // Prefix confusion: `iams:*` must not grant `iamsx:...` or bare `iams`.
        assert!(!p("iams:*").grants(&p("iamsx:users:read")));
        assert!(!p("iams:*").grants(&p("iams")));
        assert!(!p("iams:users:*").grants(&p("iams:users")));
    }

    #[test]
    fn wildcards_are_never_granted_by_grants() {
        assert!(!p("*").grants(&p("iams:*")));
        assert!(!p("iams:*").grants(&p("iams:*")));
    }

    #[test]
    fn covers_handles_wildcards_for_escalation_checks() {
        assert!(p("*").covers(&p("iams:*")));
        assert!(p("iams:*").covers(&p("iams:users:*")));
        assert!(p("iams:*").covers(&p("iams:*")));
        assert!(!p("iams:users:*").covers(&p("iams:*")));
        assert!(!p("iams:*").covers(&p("*")));
        assert!(!p("iams:users:read").covers(&p("iams:users:*")));
    }

    #[test]
    fn serde_validates() {
        let ok: Permission = serde_json::from_str("\"iams:users:read\"").unwrap();
        assert_eq!(ok.as_str(), "iams:users:read");
        assert!(serde_json::from_str::<Permission>("\"Bad Perm\"").is_err());
    }
}
