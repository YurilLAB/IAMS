//! A separate, closed configuration grammar for a supervised experimental service.
//! The normal server cannot load this file and no profile may select a
//! generic Store, an alternate dispatcher, a threshold or a signing key.
use super::{Digest, Domain, Lease, Report, Scope};
use crate::config::Isolation;
use crate::operators::quorum::wire::invalid;
use iams_crypto::b64;
use rustix::fs::OFlags;
use serde::Deserialize;
use std::{
    fs::File,
    io::{self, Read},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Server {
    keeper_quorum: bool,
    scan_errands: bool,
    isolation: Isolation,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pins {
    version: u32,
    enrollment: String,
    domain: String,
    startup: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    server: Server,
    quorum_grants: Option<Pins>,
    quorum_oidc: Option<Pins>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Profile {
    pub(super) scope: Scope,
    pub(super) root: [u8; 32],
    pub(super) domain: [u8; 32],
    pub(super) startup: [u8; 32],
}

impl std::fmt::Debug for Profile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Profile").finish_non_exhaustive()
    }
}

fn decode(text: &str) -> Option<[u8; 32]> {
    if text.len() != 43 {
        return None;
    }
    let pin: [u8; 32] = b64::decode(text)?.try_into().ok()?;
    (pin != [0; 32] && b64::encode(pin) == text).then_some(pin)
}

impl Profile {
    pub fn load(path: &Path) -> io::Result<Self> {
        let file = File::options()
            .read(true)
            .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
            .open(path)?;
        if !file.metadata()?.is_file() {
            return Err(invalid());
        }
        let mut text = String::new();
        file.take(4097).read_to_string(&mut text)?;
        Self::parse(&text).ok_or_else(invalid)
    }

    fn parse(text: &str) -> Option<Self> {
        if text.len() > 4096 {
            return None;
        }
        let doc: Document = toml::from_str(text).ok()?;
        let (scope, pins) = match (doc.quorum_grants, doc.quorum_oidc) {
            (Some(grants), None) => (Scope::Grant, grants),
            (None, Some(issuer)) => (Scope::Issuer, issuer),
            _ => return None,
        };
        if !doc.server.keeper_quorum
            || !doc.server.scan_errands
            || doc.server.isolation != Isolation::Require
            || pins.version != 1
        {
            return None;
        }
        let root = decode(&pins.enrollment)?;
        let domain = decode(&pins.domain)?;
        let startup = decode(&pins.startup)?;
        (root != domain && domain != startup && root != startup).then_some(Self {
            scope,
            root,
            domain,
            startup,
        })
    }

    pub fn scope(&self) -> &'static str {
        match self.scope {
            Scope::Grant => "role_grant",
            Scope::Issuer => "oidc_issuer",
        }
    }

    pub fn issuer(&self) -> bool {
        self.scope == Scope::Issuer
    }

    pub(crate) fn issuer_matches(&self, root: Digest, startup: Digest, domain: &Domain) -> bool {
        self.scope == Scope::Issuer
            && self.root == root
            && self.startup == startup
            && Lease::domain_pin(domain) == Some(self.domain)
    }

    pub(crate) fn grants(&self, root: Digest, startup: Digest, domain: &Domain) -> bool {
        self.scope == Scope::Grant
            && self.root == root
            && self.startup == startup
            && Lease::domain_pin(domain) == Some(self.domain)
    }

    /// A public health proof from the management channel. It contains
    /// neither grant credentials nor the admin request.
    pub fn inspect(
        &self,
        input: impl Read,
        nonce: &str,
        clock: &impl iams_core::Clock,
    ) -> Option<(u64, u64)> {
        let report = self.report(input, nonce, clock)?;
        Some((report.epoch, report.until))
    }

    /// Accept the original proof or one with challenged voter responses.
    /// Both have the same strict size bound and canonical encoding.
    pub fn report(
        &self,
        input: impl Read,
        nonce: &str,
        clock: &impl iams_core::Clock,
    ) -> Option<Report> {
        let nonce = decode(nonce)?;
        let mut bytes = Vec::new();
        input.take(4097).read_to_end(&mut bytes).ok()?;
        if bytes.len() > 4096 {
            return None;
        }
        let bytes = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
        let now = clock.now();
        let report = self.report_bytes(bytes, nonce, now)?;
        (now..report.until).contains(&clock.now()).then_some(report)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn exact_profile_no_weaker_options_or_legacy_startup() {
        let pin = |n| b64::encode([n; 32]);
        let text = format!(
            r#"[server]
keeper_quorum = true
scan_errands = true
isolation = "require"
[quorum_grants]
version = 1
enrollment = "{}"
domain = "{}"
startup = "{}"
"#,
            pin(1),
            pin(2),
            pin(3)
        );
        let profile = Profile::parse(&text).unwrap();
        assert_eq!(profile.root, [1; 32]);
        assert_eq!(profile.scope(), "role_grant");
        let oidc = text.replace("quorum_grants", "quorum_oidc");
        let issuer = Profile::parse(&oidc).unwrap();
        assert_eq!(issuer.scope(), "oidc_issuer");
        assert!(crate::config::Config::parse(&oidc).is_err());
        let (_, second) = oidc.split_once("[quorum_oidc]").unwrap();
        assert!(Profile::parse(&format!("{text}[quorum_oidc]{second}")).is_none());
        assert!(Profile::parse(text.split_once("[quorum_grants]").unwrap().0).is_none());
        assert!(crate::config::Config::parse(&text).is_err());
        for bad in [
            text.replace("keeper_quorum = true", "keeper_quorum = false"),
            text.replace("scan_errands = true", "scan_errands = false"),
            text.replace("require", "on"),
            text.replace("require", "off"),
            text.replace("version = 1", "version = 2"),
            text.replace(&pin(3), &pin(2)),
            text.replace(&pin(1), &pin(0)),
            text.replace(&pin(3), "a"),
            text.replace(&pin(2), &format!("{}=", pin(2))),
            format!("{text}threshold = 2\n"),
            format!("{text}version = 1\n"),
            format!("{text}[storage]\nbackend = \"file\"\n"),
            format!("{}{}", " ".repeat(4100), text),
        ] {
            assert!(Profile::parse(&bad).is_none());
            assert!(Profile::parse(&bad.replace("quorum_grants", "quorum_oidc")).is_none());
        }
    }
}
