//! A software authenticator plus the browser part of a ceremony, for tests.
//! Every field can be set to something a real one would never produce.

use iams_crypto::{Algorithm, SigningKey, b64, hash, random};

use crate::{FLAG_AT, FLAG_BE, FLAG_BS, FLAG_UP, FLAG_UV};

/// One credential on one device.
#[derive(Debug)]
pub struct Authenticator {
    /// Private key.
    pub key: SigningKey,
    /// Credential ID.
    pub credential_id: Vec<u8>,
    /// Authenticator data flags.
    pub flags: u8,
    /// Signature counter.
    pub count: u32,
    /// RP ID the credential is scoped to.
    pub rp_id: String,
    /// Origin the browser reports.
    pub origin: String,
}

/// What `navigator.credentials.create()` returns.
#[derive(Debug, Clone)]
pub struct Created {
    /// `clientDataJSON`
    pub client_data: Vec<u8>,
    /// `attestationObject`
    pub attestation_object: Vec<u8>,
}

/// What `navigator.credentials.get()` returns.
#[derive(Debug, Clone)]
pub struct Got {
    /// `clientDataJSON`
    pub client_data: Vec<u8>,
    /// `authenticatorData`
    pub authenticator_data: Vec<u8>,
    /// `signature`
    pub signature: Vec<u8>,
}

impl Authenticator {
    /// A well-behaved, hardware-bound credential for `issuer`.
    pub fn new(issuer: &str) -> Self {
        let url = url::Url::parse(issuer).expect("issuer is a URL");
        Self {
            key: SigningKey::generate(Algorithm::EdDSA),
            credential_id: random::bytes::<16>().to_vec(),
            flags: FLAG_UP | FLAG_UV,
            count: 0,
            rp_id: url.host_str().expect("issuer has a host").into(),
            origin: url.origin().ascii_serialization(),
        }
    }

    /// Make this a synced passkey.
    pub fn synced(mut self) -> Self {
        self.flags |= FLAG_BE | FLAG_BS;
        self
    }

    /// COSE public key: `{1: 1, 3: -8, -1: 6, -2: x}`.
    pub fn cose_key(&self) -> Vec<u8> {
        let x = b64::decode(
            self.key.verifying_key().jwk()["x"]
                .as_str()
                .expect("OKP key"),
        )
        .expect("valid base64url");
        let mut k = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20];
        k.extend(x);
        k
    }

    /// Authenticator data without optional parts.
    pub fn header(&self, extra_flags: u8) -> Vec<u8> {
        let mut d = hash::sha256(&self.rp_id).to_vec();
        d.push(self.flags | extra_flags);
        d.extend(self.count.to_be_bytes());
        d
    }

    /// Authenticator data for a registration.
    pub fn registration_data(&self) -> Vec<u8> {
        let mut d = self.header(FLAG_AT);
        d.extend([0; 16]);
        let len = u16::try_from(self.credential_id.len()).expect("short credential ID");
        d.extend(len.to_be_bytes());
        d.extend(&self.credential_id);
        d.extend(self.cose_key());
        d
    }

    /// Sign authenticator data and client data as an assertion.
    pub fn sign(&self, auth_data: &[u8], client_data: &[u8]) -> Vec<u8> {
        let mut m = auth_data.to_vec();
        m.extend(hash::sha256(client_data));
        self.key.sign(&m)
    }

    /// `navigator.credentials.create()`
    pub fn create(&self, challenge: &str) -> Created {
        Created {
            client_data: client_data("webauthn.create", challenge, &self.origin, ""),
            attestation_object: attestation(&self.registration_data()),
        }
    }

    /// `navigator.credentials.get()`
    pub fn get(&self, challenge: &str) -> Got {
        let client_data = client_data("webauthn.get", challenge, &self.origin, "");
        let authenticator_data = self.header(0);
        Got {
            signature: self.sign(&authenticator_data, &client_data),
            client_data,
            authenticator_data,
        }
    }
}

/// `{"fmt": "none", "attStmt": {}, "authData": data}`
pub fn attestation(data: &[u8]) -> Vec<u8> {
    let mut o = vec![0xa3, 0x63];
    o.extend(b"fmt\x64none\x67attStmt\xa0\x68authData\x59");
    let len = u16::try_from(data.len()).expect("short authenticator data");
    o.extend(len.to_be_bytes());
    o.extend(data);
    o
}

/// `clientDataJSON`, with `extra` appended inside the object.
pub fn client_data(ty: &str, challenge: &str, origin: &str, extra: &str) -> Vec<u8> {
    format!(r#"{{"type":"{ty}","challenge":"{challenge}","origin":"{origin}"{extra}}}"#)
        .into_bytes()
}
