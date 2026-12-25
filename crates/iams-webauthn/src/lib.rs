//! Server-side WebAuthn (passkey) verification.
//!
//! Passkeys resist phishing because the browser, not the user, decides which
//! site a credential works on: the origin is part of what gets signed, so a
//! look-alike page or an adversary-in-the-middle proxy never obtains anything
//! that this server would accept. That only holds if every binding is
//! checked, which is the whole job of this crate:
//!
//! * the challenge is the one issued for this attempt;
//! * the origin is exactly ours, and the page was not framed by another site;
//! * the authenticator was talking to our RP ID;
//! * the user was present **and verified** (PIN or biometric), so one passkey
//!   proves two factors;
//! * the signature is by the registered key, under that key's algorithm;
//! * the signature counter, when the authenticator keeps one, moves forward.
//!
//! Attestation (the vendor's statement about the device) is neither requested
//! nor evaluated: it would identify hardware, not the person, and IAMS makes
//! no claims based on it.

use iams_crypto::{CredentialKey, hash};
use serde::Deserialize;

mod cbor;
#[cfg(any(test, feature = "test-util"))]
pub mod testing;

use cbor::Value;

/// COSE algorithm identifiers offered to authenticators, in preference order:
/// EdDSA, ES256, RS256 (the last for Windows Hello on older TPMs).
pub const ALGORITHMS: [i64; 3] = [COSE_EDDSA, COSE_ES256, COSE_RS256];
const COSE_ES256: i64 = -7;
const COSE_EDDSA: i64 = -8;
const COSE_RS256: i64 = -257;

/// Longest credential ID allowed by the specification.
pub const MAX_CREDENTIAL_ID: usize = 1023;

/// Challenges shorter than this (in base64url characters; 22 = 128 bits) are
/// refused, so a missing challenge can never be "matched".
const MIN_CHALLENGE_CHARS: usize = 22;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;
const FLAG_ED: u8 = 0x80;

/// Why a ceremony was refused. Meant for the audit log; users get a generic
/// message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// `clientDataJSON` is not valid.
    #[error("malformed client data")]
    ClientData,
    /// Not the expected ceremony (`webauthn.create` / `webauthn.get`).
    #[error("wrong ceremony type")]
    CeremonyType,
    /// Not the challenge issued for this attempt.
    #[error("challenge mismatch")]
    Challenge,
    /// Signed for another site: what a phishing page produces.
    #[error("origin mismatch")]
    Origin,
    /// The ceremony ran inside another site's frame.
    #[error("cross-origin ceremony")]
    CrossOrigin,
    /// Authenticator data or attestation object is not valid.
    #[error("malformed authenticator data")]
    AuthenticatorData,
    /// The authenticator was talking to another RP ID.
    #[error("relying party mismatch")]
    RelyingParty,
    /// Nobody touched the authenticator.
    #[error("user not present")]
    UserPresence,
    /// No PIN or biometric check took place.
    #[error("user not verified")]
    UserVerification,
    /// Unsupported or invalid public key.
    #[error("unsupported public key")]
    PublicKey,
    /// The signature does not verify.
    #[error("bad signature")]
    Signature,
    /// The signature counter went backwards: possibly a cloned authenticator.
    #[error("signature counter went backwards")]
    Counter,
    /// Backup eligibility changed since registration, which must not happen.
    #[error("backup eligibility changed")]
    BackupEligibility,
}

impl Error {
    /// Stable identifier for audit records.
    pub fn code(self) -> &'static str {
        match self {
            Self::ClientData => "malformed_client_data",
            Self::CeremonyType => "wrong_ceremony",
            Self::Challenge => "challenge_mismatch",
            Self::Origin => "origin_mismatch",
            Self::CrossOrigin => "cross_origin",
            Self::AuthenticatorData => "malformed_authenticator_data",
            Self::RelyingParty => "rp_id_mismatch",
            Self::UserPresence => "user_not_present",
            Self::UserVerification => "user_not_verified",
            Self::PublicKey => "unsupported_public_key",
            Self::Signature => "bad_signature",
            Self::Counter => "counter_went_backwards",
            Self::BackupEligibility => "backup_eligibility_changed",
        }
    }
}

/// This server as WebAuthn sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelyingParty {
    id: String,
    origin: String,
    /// Always `true` outside this crate's own tests, which need it off to
    /// check signatures in W3C vectors made without user verification.
    require_user_verification: bool,
}

/// A newly registered credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    /// Credential ID chosen by the authenticator.
    pub credential_id: Vec<u8>,
    /// COSE-encoded public key, to be stored and passed to
    /// [`RelyingParty::verify_assertion`].
    pub public_key: Vec<u8>,
    /// Initial signature counter.
    pub sign_count: u32,
    /// The credential can be synced between devices.
    pub backup_eligible: bool,
}

/// What must be remembered about a credential to verify it later.
#[derive(Debug, Clone, Copy)]
pub struct StoredCredential<'a> {
    /// From [`Registration::public_key`].
    pub public_key: &'a [u8],
    /// Last seen signature counter.
    pub sign_count: u32,
    /// From [`Registration::backup_eligible`].
    pub backup_eligible: bool,
}

/// The browser's answer to `navigator.credentials.get()`, decoded.
#[derive(Debug, Clone, Copy)]
pub struct Assertion<'a> {
    /// `response.clientDataJSON`
    pub client_data: &'a [u8],
    /// `response.authenticatorData`
    pub authenticator_data: &'a [u8],
    /// `response.signature`
    pub signature: &'a [u8],
}

impl RelyingParty {
    /// Derive the RP ID and origin from the issuer URL. Returns `None` when
    /// browsers would refuse to use passkeys there: WebAuthn needs a domain
    /// name (not an IP address) and HTTPS, except on `localhost`.
    pub fn from_issuer(issuer: &str) -> Option<Self> {
        let url = url::Url::parse(issuer).ok()?;
        let id = match url.host()? {
            url::Host::Domain(d) if !d.is_empty() => d.to_string(),
            _ => return None,
        };
        let secure = url.scheme() == "https" || (url.scheme() == "http" && id == "localhost");
        secure.then(|| Self {
            origin: url.origin().ascii_serialization(),
            id,
            require_user_verification: true,
        })
    }

    /// RP ID (a domain name).
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The only origin ceremonies are accepted from.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Verify the result of `navigator.credentials.create()`.
    ///
    /// `challenge` is the base64url challenge issued for this attempt.
    pub fn verify_registration(
        &self,
        challenge: &str,
        client_data: &[u8],
        attestation_object: &[u8],
    ) -> Result<Registration, Error> {
        self.check_client_data("webauthn.create", challenge, client_data)?;
        let object = cbor::decode(attestation_object).ok_or(Error::AuthenticatorData)?;
        // `fmt` and `attStmt` are deliberately not looked at (see above).
        let raw = object
            .text_key("authData")
            .and_then(Value::as_bytes)
            .ok_or(Error::AuthenticatorData)?;
        let auth = AuthenticatorData::parse(raw)?;
        self.check_authenticator(&auth)?;
        let (credential_id, public_key) = auth.credential.ok_or(Error::AuthenticatorData)?;
        // Refuse unusable keys now rather than at the next sign-in.
        parse_cose_key(public_key)?;
        Ok(Registration {
            credential_id: credential_id.to_vec(),
            public_key: public_key.to_vec(),
            sign_count: auth.sign_count,
            backup_eligible: auth.flags & FLAG_BE != 0,
        })
    }

    /// Verify the result of `navigator.credentials.get()` against a stored
    /// credential. Returns the new signature counter to store.
    ///
    /// The caller must have looked `stored` up by credential ID *within the
    /// account being signed in to*, and must use each `challenge` only once.
    pub fn verify_assertion(
        &self,
        challenge: &str,
        stored: StoredCredential<'_>,
        assertion: Assertion<'_>,
    ) -> Result<u32, Error> {
        self.check_client_data("webauthn.get", challenge, assertion.client_data)?;
        let auth = AuthenticatorData::parse(assertion.authenticator_data)?;
        if auth.credential.is_some() {
            // Attested credential data must not appear in assertions.
            return Err(Error::AuthenticatorData);
        }
        self.check_authenticator(&auth)?;
        if (auth.flags & FLAG_BE != 0) != stored.backup_eligible {
            return Err(Error::BackupEligibility);
        }
        let mut signed = assertion.authenticator_data.to_vec();
        signed.extend_from_slice(&hash::sha256(assertion.client_data));
        if !parse_cose_key(stored.public_key)?.verify(&signed, assertion.signature) {
            return Err(Error::Signature);
        }
        // Synced passkeys always report zero. Anything else must increase.
        if (auth.sign_count != 0 || stored.sign_count != 0) && auth.sign_count <= stored.sign_count
        {
            return Err(Error::Counter);
        }
        Ok(auth.sign_count)
    }

    fn check_client_data(&self, ty: &str, challenge: &str, json: &[u8]) -> Result<(), Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct ClientData {
            #[serde(rename = "type")]
            ty: String,
            challenge: String,
            origin: String,
            #[serde(default)]
            cross_origin: Option<bool>,
            #[serde(default)]
            top_origin: Option<String>,
        }
        // Unknown members are allowed: the specification requires it.
        let c: ClientData = serde_json::from_slice(json).map_err(|_| Error::ClientData)?;
        if c.ty != ty {
            return Err(Error::CeremonyType);
        }
        if challenge.len() < MIN_CHALLENGE_CHARS
            || !hash::ct_eq(c.challenge.as_bytes(), challenge.as_bytes())
        {
            return Err(Error::Challenge);
        }
        if c.origin != self.origin {
            return Err(Error::Origin);
        }
        if c.cross_origin == Some(true) || c.top_origin.is_some() {
            return Err(Error::CrossOrigin);
        }
        Ok(())
    }

    fn check_authenticator(&self, auth: &AuthenticatorData<'_>) -> Result<(), Error> {
        if auth.rp_id_hash != hash::sha256(&self.id) {
            return Err(Error::RelyingParty);
        }
        if auth.flags & FLAG_UP == 0 {
            return Err(Error::UserPresence);
        }
        if self.require_user_verification && auth.flags & FLAG_UV == 0 {
            return Err(Error::UserVerification);
        }
        if auth.flags & FLAG_BS != 0 && auth.flags & FLAG_BE == 0 {
            // "Backed up" without "can be backed up" is a contradiction.
            return Err(Error::AuthenticatorData);
        }
        Ok(())
    }
}

struct AuthenticatorData<'a> {
    rp_id_hash: [u8; 32],
    flags: u8,
    sign_count: u32,
    /// Credential ID and COSE public key (registration only).
    credential: Option<(&'a [u8], &'a [u8])>,
}

impl<'a> AuthenticatorData<'a> {
    /// Layout (WebAuthn §6.1): RP ID hash (32), flags (1), counter (4), then
    /// attested credential data and extensions if their flags are set, and
    /// nothing else.
    fn parse(data: &'a [u8]) -> Result<Self, Error> {
        Self::parse_opt(data).ok_or(Error::AuthenticatorData)
    }

    fn parse_opt(data: &'a [u8]) -> Option<Self> {
        let (rp_id_hash, rest) = data.split_first_chunk::<32>()?;
        let (&flags, rest) = rest.split_first()?;
        let (count, mut rest) = rest.split_first_chunk::<4>()?;
        let mut credential = None;
        if flags & FLAG_AT != 0 {
            let (_aaguid, r) = rest.split_first_chunk::<16>()?;
            let (len, r) = r.split_first_chunk::<2>()?;
            let len = usize::from(u16::from_be_bytes(*len));
            if len == 0 || len > MAX_CREDENTIAL_ID {
                return None;
            }
            let (id, r) = r.split_at_checked(len)?;
            let (_, after_key) = cbor::decode_prefix(r)?;
            credential = Some((id, &r[..r.len() - after_key.len()]));
            rest = after_key;
        }
        if flags & FLAG_ED != 0 {
            let (extensions, r) = cbor::decode_prefix(rest)?;
            if !matches!(extensions, Value::Map(_)) {
                return None;
            }
            rest = r;
        }
        rest.is_empty().then_some(Self {
            rp_id_hash: *rp_id_hash,
            flags,
            sign_count: u32::from_be_bytes(*count),
            credential,
        })
    }
}

/// Parse a COSE_Key (RFC 9052/9053). `alg`, key type and curve must agree.
fn parse_cose_key(cose: &[u8]) -> Result<CredentialKey, Error> {
    let key = cbor::decode(cose).ok_or(Error::PublicKey)?;
    let int = |label| key.int_key(label).and_then(Value::as_int);
    let bytes = |label| {
        key.int_key(label)
            .and_then(Value::as_bytes)
            .ok_or(Error::PublicKey)
    };
    // Labels: 1 = kty, 3 = alg; then per type -1 = crv / n, -2 = x / e, -3 = y.
    let parsed = match (int(1), int(3), int(-1)) {
        (Some(2), Some(COSE_ES256), Some(1)) => CredentialKey::es256(bytes(-2)?, bytes(-3)?),
        (Some(1), Some(COSE_EDDSA), Some(6)) => CredentialKey::ed25519(bytes(-2)?),
        (Some(3), Some(COSE_RS256), None) => CredentialKey::rs256(bytes(-1)?, bytes(-2)?),
        _ => return Err(Error::PublicKey),
    };
    parsed.map_err(|_| Error::PublicKey)
}

#[cfg(test)]
mod tests;
