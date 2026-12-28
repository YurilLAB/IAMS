//! A certificate that somebody has made for themselves, as short as it can be.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use iams_crypto::{Algorithm, SigningKey};

/// One element of DER.
fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let content = parts.concat();
    let len = u16::try_from(content.len()).unwrap().to_be_bytes();
    let len: &[u8] = match content.len() {
        0..128 => &[len[1]],
        128..256 => &[0x81, len[1]],
        _ => &[0x82, len[0], len[1]],
    };
    [&[tag], len, &content].concat()
}

const SEQUENCE: u8 = 0x30;
const BITS: u8 = 0x03;
const BYTES: u8 = 0x04;
const OID: u8 = 0x06;

fn pem(what: &str, content: &[u8]) -> String {
    let text = STANDARD.encode(content);
    format!("-----BEGIN {what}-----\n{text}\n-----END {what}-----\n")
}

/// Certificate and private key for `localhost`, both in PEM.
pub fn for_localhost() -> (String, String) {
    let key = SigningKey::generate(Algorithm::EdDSA);
    let ed25519 = der(SEQUENCE, &[&der(OID, &[&[0x2b, 0x65, 0x70]])]);
    let common_name = der(OID, &[&[0x55, 0x04, 0x03]]);
    let name = der(SEQUENCE, &[&common_name, &der(0x0c, &[b"localhost"])]);
    let name = der(SEQUENCE, &[&der(0x31, &[&name])]);
    let time = |t: &str| der(0x17, &[t.as_bytes()]);
    let valid = der(SEQUENCE, &[&time("200101000000Z"), &time("491231235959Z")]);
    let public = der(BITS, &[&[0], &key.verifying_key().to_bytes()]);
    let public = der(SEQUENCE, &[&ed25519, &public]);
    let names = der(SEQUENCE, &[&der(0x82, &[b"localhost"])]);
    let names = der(
        SEQUENCE,
        &[&der(OID, &[&[0x55, 0x1d, 0x11]]), &der(BYTES, &[&names])],
    );
    let version = der(0xa0, &[&der(0x02, &[&[2]])]);
    let extensions = der(0xa3, &[&der(SEQUENCE, &[&names])]);
    let number = der(0x02, &[&[1]]);
    let about = der(
        SEQUENCE,
        &[
            &version,
            &number,
            &ed25519,
            &name,
            &valid,
            &name,
            &public,
            &extensions,
        ],
    );
    let signature = der(BITS, &[&[0], &key.sign(&about)]);
    let certificate = der(SEQUENCE, &[&about, &ed25519, &signature]);
    let secret = der(BYTES, &[&der(BYTES, &[&key.secret_bytes().unwrap()])]);
    let secret = der(SEQUENCE, &[&der(0x02, &[&[0]]), &ed25519, &secret]);
    (
        pem("CERTIFICATE", &certificate),
        pem("PRIVATE KEY", &secret),
    )
}
