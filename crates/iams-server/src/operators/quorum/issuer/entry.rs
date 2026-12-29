//! Linux entry point for a single-purpose OIDC service. There is no
//! ordinary server config, generic authority, local token signer or direct
//! database login on this path. The operator-approved enrollment includes
//! a new run key created inside the factor verifier before publication.
mod authority;
mod factor;
mod http;
mod supervisor;
pub use factor::run as verifier;
pub use http::run as serve;
pub use supervisor::{Links, Prepared, Service, Stopped};

use super::{Digest, Issuance, Policy};
use crate::operators::{
    Operators,
    quorum::{
        fingerprint,
        membership::lease::Lease,
        readiness::Proof,
        wire::{MAX, Wire, invalid},
    },
};
use iams_core::{Clock, SystemClock, TenantId, UserId};
use iams_crypto::{Algorithm, SigningKey, VerifyingKey, b64, hash::sha256};
use iams_oidc::{PasskeyPolicy, ProviderConfig, defence::NewBrowserCode};
use serde::{Deserialize, Serialize};
use std::{io, os::unix::net::UnixStream, path::Path};
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// The factor service's own independently provisioned secrets. Never send
/// this message on a voter, HTTP, scanner or Porter socket.
#[derive(Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Material {
    pub evidence: Digest,
    pub records: Digest,
    pub seal: Digest,
    pub typing: Digest,
    pub decoys: Digest,
    pub audit: Digest,
}

fn signing(secret: &Digest) -> io::Result<SigningKey> {
    SigningKey::from_secret_bytes(Algorithm::EdDSA, secret).map_err(|_| invalid())
}

fn public(key: &SigningKey) -> io::Result<Digest> {
    key.verifying_key()
        .to_bytes()
        .try_into()
        .map_err(|_| invalid())
}

/// Authenticated before requesting the run key. The issuer supervisor is
/// trusted for the independent enrollment, custody and last audit head.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub cluster: [u8; 16],
    pub operators: Operators,
    pub ordering: Digest,
    pub signer: Digest,
    pub issuer: String,
    pub tenant: TenantId,
    pub subject: UserId,
    pub client: String,
    pub client_digest: Digest,
    pub redirect: Digest,
    /// Last independently retained checkpoint. None requires an empty existing file.
    pub audit_head: Option<iams_audit::End>,
}

impl Enrollment {
    /// The secret commitment is computed only over independent random keys.
    /// Do not use passwords, tokens or recovery codes as key material.
    pub fn pin(&self, keys: &Material) -> io::Result<String> {
        let independent = [
            &keys.evidence,
            &keys.records,
            &keys.seal,
            &keys.typing,
            &keys.decoys,
            &keys.audit,
        ];
        if self.cluster == [0; 16]
            || independent
                .iter()
                .enumerate()
                .any(|(i, secret)| **secret == [0; 32] || independent[..i].contains(secret))
        {
            return Err(invalid());
        }
        let encoded = Zeroizing::new(
            serde_json::to_vec(&("iams oidc verifier launch v1", self, keys))
                .map_err(|_| invalid())?,
        );
        Ok(b64::encode(sha256(&*encoded)))
    }

    fn policy(&self, keys: &Material, run: Digest) -> io::Result<Policy> {
        Ok(Policy {
            tenant: self.tenant,
            subject: self.subject,
            issuer: self.issuer.clone(),
            client: self.client.clone(),
            client_digest: self.client_digest,
            redirect: self.redirect,
            verifier: public(&signing(&keys.evidence)?)?,
            records: public(&signing(&keys.records)?)?,
            run,
        })
    }

    fn permits(&self, plan: &Plan, expected: &Policy, view: &Issuance) -> bool {
        plan.policy == *expected
            && self.cluster == view.domain.cluster
            && self.signer == plan.signer
            && self.ordering == view.domain.ordering
            && self.operators == view.operators
    }
}

/// Where the audit log of the verifier ends.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Head {
    /// It has ended, and writes nothing any more.
    is_last: bool,
    end: Option<iams_audit::End>,
}

/// Public plan only. A current proof is required in addition to its pin.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub root: Digest,
    pub startup: Digest,
    pub lease: Lease,
    pub policy: Policy,
    pub signer: Digest,
}

impl Plan {
    pub fn pin(&self) -> Option<String> {
        Some(b64::encode(fingerprint(&(
            "iams personal oidc listener v1",
            self,
        ))?))
    }
    fn view(&self) -> Option<Issuance> {
        let last = self.lease.history.last()?;
        let d = &last.certificate.transition.to;
        if self.startup == [0; 32]
            || sha256(self.signer) != d.executor
            || !self.lease.active(
                self.root,
                d,
                &last.recorded,
                self.lease.challenge,
                SystemClock.now(),
            )
        {
            return None;
        }
        Issuance::new(d.clone(), last.recorded.clone(), self.policy.clone())
    }
    fn present(&self, view: &Issuance, proof: &Proof, challenge: Digest) -> bool {
        let Some(domain) = Lease::domain_pin(&view.domain) else {
            return false;
        };
        proof
            .verify_issuer(
                self.root,
                domain,
                self.startup,
                challenge,
                SystemClock.now(),
            )
            .is_some()
    }
    fn live(&self) -> bool {
        (self.lease.issued..self.lease.until).contains(&SystemClock.now())
    }
}

fn verification_only(key: &Digest) -> io::Result<VerifyingKey> {
    VerifyingKey::from_bytes(Algorithm::EdDSA, key).map_err(|_| invalid())
}

fn config(issuer: &str) -> io::Result<ProviderConfig> {
    let url = url::Url::parse(issuer).map_err(|_| invalid())?;
    // Only a bare HTTPS origin or the loopback development exception.
    if url.origin().ascii_serialization() != issuer
        || (url.scheme() != "https" && !iams_core::validate::is_on_this_computer(issuer))
    {
        return Err(invalid());
    }
    Ok(ProviderConfig {
        passkeys: PasskeyPolicy::Off,
        // This policy always requires an enrolled TOTP authenticator.
        // It has no channel to send a mail code or a logout notice.
        new_browser_code: NewBrowserCode::Never,
        app_ports: Vec::new(),
        ..ProviderConfig::new(issuer)
    })
}

// Keys, audit heads and private service handles never belong in diagnostics.
macro_rules! redacted {
    ($($name:ident),+) => {$(
        impl std::fmt::Debug for $name {
            fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    )+};
}
redacted!(Material, Enrollment, Plan, Prepared, Links, Service);

#[cfg(test)]
mod tests;
