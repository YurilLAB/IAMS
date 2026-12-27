//! What a browser and an authenticator send for a passkey. The first byte says
//! which part is replaced by the rest, while everything else stays genuine.
//!
//! Without the private key, nothing signs in, however it is put together.

#![no_main]

use std::sync::LazyLock;

use iams_crypto::{Algorithm, SigningKey};
use iams_webauthn::testing::{Authenticator, Created, Got, attestation};
use iams_webauthn::{Assertion, Registration, RelyingParty, StoredCredential};
use libfuzzer_sys::fuzz_target;

const ISSUER: &str = "https://id.example";
const CHALLENGE: &str = "Y2hhbGxlbmdlY2hhbGxlbmdl";

struct Genuine {
    site: RelyingParty,
    key: Authenticator,
    made: Created,
    got: Got,
    stored: Registration,
}

static GENUINE: LazyLock<Genuine> = LazyLock::new(|| {
    let site = RelyingParty::from_issuer(ISSUER).expect("a site");
    let key = Authenticator {
        key: SigningKey::from_secret_bytes(Algorithm::EdDSA, &[9; 32]).expect("a key"),
        credential_id: vec![5; 16],
        ..Authenticator::new(ISSUER)
    };
    let made = key.create(CHALLENGE);
    let stored = site.verify_registration(CHALLENGE, &made.client_data, &made.attestation_object);
    Genuine {
        stored: stored.expect("a passkey"),
        got: key.get(CHALLENGE),
        site,
        made,
        key,
    }
});

/// Whether somebody gets in with this for the passkey `with`.
fn signs_in(with: &Registration, client_data: &[u8], data: &[u8], signature: &[u8]) -> bool {
    let stored = StoredCredential {
        public_key: &with.public_key,
        sign_count: with.sign_count,
        backup_eligible: with.backup_eligible,
    };
    let assertion = Assertion {
        client_data,
        authenticator_data: data,
        signature,
    };
    GENUINE
        .site
        .verify_assertion(CHALLENGE, stored, assertion)
        .is_ok()
}

fn add(client_data: &[u8], object: &[u8]) {
    let Ok(new) = GENUINE
        .site
        .verify_registration(CHALLENGE, client_data, object)
    else {
        return;
    };
    let got = &GENUINE.got;
    let is_the_same = new.public_key == GENUINE.stored.public_key;
    assert_eq!(
        signs_in(
            &new,
            &got.client_data,
            &got.authenticator_data,
            &got.signature
        ),
        is_the_same
    );
    // Nor is there a key for which every signature is right.
    for signature in [vec![0; 64], vec![1; 64], vec![0; 256], vec![1; 256]] {
        assert!(!signs_in(
            &new,
            &got.client_data,
            &got.authenticator_data,
            &signature
        ));
    }
}

fuzz_target!(|input: &[u8]| {
    let Some((which, rest)) = input.split_first() else {
        return;
    };
    let (g, got) = (&*GENUINE, &GENUINE.got);
    match which % 6 {
        0 => add(&g.made.client_data, rest),
        1 => add(rest, &g.made.attestation_object),
        2 => add(&g.made.client_data, &attestation(rest)),
        3 => {
            // Whoever has the key can sign what they like, but not for elsewhere.
            let signature = g.key.sign(rest, &got.client_data);
            if signs_in(&g.stored, &got.client_data, rest, &signature) {
                assert_eq!(rest[..32], got.authenticator_data[..32]);
            }
        }
        4 => {
            let signature = g.key.sign(&got.authenticator_data, rest);
            if signs_in(&g.stored, rest, &got.authenticator_data, &signature) {
                let text = String::from_utf8_lossy(rest);
                assert!(
                    text.contains("id.example") || text.contains("\\u"),
                    "{text}"
                );
            }
        }
        _ => {
            let (a, b) = rest.split_at(rest.len() / 2);
            assert!(!signs_in(&g.stored, a, b, &got.signature));
            let in_place = signs_in(&g.stored, &got.client_data, &got.authenticator_data, rest);
            assert_eq!(in_place, rest == got.signature);
        }
    }
});
