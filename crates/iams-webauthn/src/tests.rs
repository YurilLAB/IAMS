//! Official W3C vectors, then an attack on every single check.

use iams_crypto::b64;
use proptest::prelude::*;

use super::testing::{Authenticator, attestation, client_data};
use super::*;

const ISSUER: &str = "https://id.example.com";
const CHALLENGE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn rp() -> RelyingParty {
    RelyingParty::from_issuer(ISSUER).unwrap()
}

#[test]
fn relying_party_from_issuer() {
    let rp = rp();
    assert_eq!((rp.id(), rp.origin()), ("id.example.com", ISSUER));
    let rp = RelyingParty::from_issuer("https://id.example.com:8443/iams").unwrap();
    assert_eq!(rp.origin(), "https://id.example.com:8443");
    let rp = RelyingParty::from_issuer("http://localhost:8080").unwrap();
    assert_eq!(
        (rp.id(), rp.origin()),
        ("localhost", "http://localhost:8080")
    );
    for unusable in [
        "http://127.0.0.1:8080",
        "https://192.0.2.1",
        "https://[::1]",
        "http://id.example.com",
        "nonsense",
    ] {
        assert_eq!(RelyingParty::from_issuer(unusable), None, "{unusable}");
    }
}

// ---- W3C test vectors ------------------------------------------------------

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Outcome of a vector: refused at registration, refused at sign-in, or fine.
#[derive(Debug, PartialEq)]
enum Outcome {
    Registration(Error),
    Assertion(Error),
    Ok,
}

fn run_vector(rp: &RelyingParty, v: &serde_json::Value) -> Outcome {
    let get = |k: &str| unhex(v[k].as_str().unwrap());
    let challenge = |k: &str| b64::encode(get(k));
    let reg = match rp.verify_registration(
        &challenge("reg_challenge"),
        &get("reg_client_data"),
        &get("attestation_object"),
    ) {
        Ok(r) => r,
        Err(e) => return Outcome::Registration(e),
    };
    assert_eq!(reg.credential_id, get("credential_id"));
    let verify = |signature: &[u8]| {
        rp.verify_assertion(
            &challenge("auth_challenge"),
            stored(&reg),
            Assertion {
                client_data: &get("auth_client_data"),
                authenticator_data: &get("authenticator_data"),
                signature,
            },
        )
    };
    let signature = get("signature");
    match verify(&signature) {
        Ok(_) => {
            let mut forged = signature;
            *forged.last_mut().unwrap() ^= 1;
            assert_eq!(verify(&forged), Err(Error::Signature));
            Outcome::Ok
        }
        Err(e) => Outcome::Assertion(e),
    }
}

#[test]
fn w3c_vectors() {
    let file: serde_json::Value =
        serde_json::from_str(include_str!("testdata/w3c_vectors.json")).unwrap();
    let strict = RelyingParty::from_issuer("https://example.org").unwrap();
    let lenient = RelyingParty {
        require_user_verification: false,
        ..strict.clone()
    };
    let vectors = file["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), 15);
    let mut fully_verified = 0;
    for v in vectors {
        let name = v["name"].as_str().unwrap();
        let want = match name {
            // Framed ceremonies are valid WebAuthn but refused here by policy.
            "none-es256-crossOrigin" | "none-es256-topOrigin" => {
                Outcome::Registration(Error::CrossOrigin)
            }
            // Algorithms IAMS does not offer.
            "packed-es384" | "packed-es512" | "packed-ed448" => {
                Outcome::Registration(Error::PublicKey)
            }
            _ => Outcome::Ok,
        };
        assert_eq!(run_vector(&lenient, v), want, "{name}");
        // The production setting may only ever be stricter, and only by
        // insisting on user verification.
        match run_vector(&strict, v) {
            Outcome::Registration(Error::UserVerification)
            | Outcome::Assertion(Error::UserVerification) => {}
            got => {
                assert_eq!(got, want, "{name}");
                fully_verified += usize::from(got == Outcome::Ok);
            }
        }
    }
    assert!(fully_verified > 0, "no vector exercised the strict path");
}

// ---- attacks, with a software authenticator ---------------------------------

fn create_data() -> Vec<u8> {
    client_data("webauthn.create", CHALLENGE, ISSUER, "")
}

fn get_data() -> Vec<u8> {
    client_data("webauthn.get", CHALLENGE, ISSUER, "")
}

fn register(a: &Authenticator) -> Result<Registration, Error> {
    rp().verify_registration(
        CHALLENGE,
        &create_data(),
        &attestation(&a.registration_data()),
    )
}

fn stored(r: &Registration) -> StoredCredential<'_> {
    StoredCredential {
        public_key: &r.public_key,
        sign_count: r.sign_count,
        backup_eligible: r.backup_eligible,
    }
}

/// Sign in with a correctly signed assertion over the given client data.
fn assert_with(a: &Authenticator, reg: &Registration, cd: &[u8]) -> Result<u32, Error> {
    let ad = a.header(0);
    let sig = a.sign(&ad, cd);
    rp().verify_assertion(
        CHALLENGE,
        stored(reg),
        Assertion {
            client_data: cd,
            authenticator_data: &ad,
            signature: &sig,
        },
    )
}

#[test]
fn register_then_sign_in() {
    let a = Authenticator::new(ISSUER);
    let reg = register(&a).unwrap();
    assert_eq!(reg.credential_id, a.credential_id);
    assert!(!reg.backup_eligible);
    assert_eq!(assert_with(&a, &reg, &get_data()), Ok(0));
}

#[test]
fn a_phishing_proxy_gets_nothing() {
    // The victim is on a look-alike site that relays our real challenge. The
    // authenticator signs whatever origin the browser reports, so every
    // signature here is genuine; only the origin gives it away.
    let a = Authenticator::new(ISSUER);
    let reg = register(&a).unwrap();
    for origin in [
        "https://id.example.com.evil.net",
        "https://id-example.com",
        "https://evil.id.example.com",
        "https://example.com",
        "http://id.example.com",
        "https://id.example.com:444",
        "https://id.example.com/",
        "https://ID.example.com",
        "null",
        "",
    ] {
        let cd = client_data("webauthn.get", CHALLENGE, origin, "");
        assert_eq!(assert_with(&a, &reg, &cd), Err(Error::Origin), "{origin}");
        let cd = client_data("webauthn.create", CHALLENGE, origin, "");
        assert_eq!(
            rp().verify_registration(CHALLENGE, &cd, &attestation(&a.registration_data())),
            Err(Error::Origin),
            "{origin}"
        );
    }
    // Same for a credential scoped to another RP ID.
    let mut other = Authenticator::new(ISSUER);
    other.rp_id = "evil.net".into();
    assert_eq!(register(&other), Err(Error::RelyingParty));
    let genuine = Authenticator {
        rp_id: "evil.net".into(),
        ..a
    };
    assert_eq!(
        assert_with(&genuine, &reg, &get_data()),
        Err(Error::RelyingParty)
    );
}

#[test]
fn client_data_is_fully_checked() {
    let a = Authenticator::new(ISSUER);
    let reg = register(&a).unwrap();
    let other = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    for (cd, want) in [
        (
            client_data("webauthn.create", CHALLENGE, ISSUER, ""),
            Error::CeremonyType,
        ),
        (
            client_data("webauthn.get", other, ISSUER, ""),
            Error::Challenge,
        ),
        (
            client_data("webauthn.get", "", ISSUER, ""),
            Error::Challenge,
        ),
        (
            client_data("webauthn.get", CHALLENGE, ISSUER, r#","crossOrigin":true"#),
            Error::CrossOrigin,
        ),
        (
            client_data(
                "webauthn.get",
                CHALLENGE,
                ISSUER,
                r#","topOrigin":"https://evil.net""#,
            ),
            Error::CrossOrigin,
        ),
        // Two origins: whichever one a parser picks, refuse.
        (
            client_data(
                "webauthn.get",
                CHALLENGE,
                "https://evil.net",
                &format!(r#","origin":"{ISSUER}""#),
            ),
            Error::ClientData,
        ),
        (b"{}".to_vec(), Error::ClientData),
        (b"".to_vec(), Error::ClientData),
    ] {
        assert_eq!(
            assert_with(&a, &reg, &cd),
            Err(want),
            "{}",
            String::from_utf8_lossy(&cd)
        );
    }
    // Unknown members and an explicit crossOrigin:false are fine.
    let cd = client_data(
        "webauthn.get",
        CHALLENGE,
        ISSUER,
        r#","crossOrigin":false,"future":{"x":1}"#,
    );
    assert_eq!(assert_with(&a, &reg, &cd), Ok(0));
}

#[test]
fn a_missing_challenge_never_matches() {
    // A flow stored without a challenge (e.g. by an older version) must not
    // be satisfiable by an equally empty challenge from the client.
    let a = Authenticator::new(ISSUER);
    let reg = register(&a).unwrap();
    for weak in ["", "AAAA", "AAAAAAAAAAAAAAAAAAAAA"] {
        let cd = client_data("webauthn.get", weak, ISSUER, "");
        let ad = a.header(0);
        let sig = a.sign(&ad, &cd);
        let got = rp().verify_assertion(
            weak,
            stored(&reg),
            Assertion {
                client_data: &cd,
                authenticator_data: &ad,
                signature: &sig,
            },
        );
        assert_eq!(got, Err(Error::Challenge), "{weak:?}");
    }
}

#[test]
fn presence_and_verification_are_required() {
    let mut a = Authenticator::new(ISSUER);
    let reg = register(&a).unwrap();
    for (flags, want) in [
        (0, Error::UserPresence),
        (FLAG_UV, Error::UserPresence),
        (FLAG_UP, Error::UserVerification),
        (FLAG_UP | FLAG_UV | FLAG_BS, Error::AuthenticatorData),
        (FLAG_UP | FLAG_UV | FLAG_BE, Error::BackupEligibility),
    ] {
        a.flags = flags;
        assert_eq!(assert_with(&a, &reg, &get_data()), Err(want), "{flags:#x}");
    }
    for (flags, want) in [
        (FLAG_UV, Error::UserPresence),
        (FLAG_UP, Error::UserVerification),
        (FLAG_UP | FLAG_UV | FLAG_BS, Error::AuthenticatorData),
    ] {
        a.flags = flags;
        assert_eq!(register(&a), Err(want), "{flags:#x}");
    }
}

#[test]
fn only_the_registered_key_signs_in() {
    let a = Authenticator::new(ISSUER);
    let reg = register(&a).unwrap();
    let thief = Authenticator::new(ISSUER);
    assert_eq!(
        assert_with(&thief, &reg, &get_data()),
        Err(Error::Signature)
    );
}

#[test]
fn a_counter_that_goes_backwards_is_refused() {
    let mut a = Authenticator::new(ISSUER);
    a.count = 5;
    let mut reg = register(&a).unwrap();
    assert_eq!(reg.sign_count, 5);
    for (count, want) in [
        (6, Ok(6)),
        (5, Err(Error::Counter)),
        (4, Err(Error::Counter)),
        (0, Err(Error::Counter)),
    ] {
        a.count = count;
        assert_eq!(assert_with(&a, &reg, &get_data()), want, "{count}");
    }
    // An authenticator that starts counting later is fine.
    reg.sign_count = 0;
    a.count = 1;
    assert_eq!(assert_with(&a, &reg, &get_data()), Ok(1));
}

#[test]
fn authenticator_data_layout_is_exact() {
    let a = Authenticator::new(ISSUER);
    let reg = register(&a).unwrap();
    let cd = get_data();
    let check = |ad: &[u8]| {
        rp().verify_assertion(
            CHALLENGE,
            stored(&reg),
            Assertion {
                client_data: &cd,
                authenticator_data: ad,
                signature: &a.sign(ad, &cd),
            },
        )
    };
    let good = a.header(0);
    assert_eq!(check(&good), Ok(0));
    for len in 0..good.len() {
        assert_eq!(check(&good[..len]), Err(Error::AuthenticatorData), "{len}");
    }
    let with = |flags: u8, tail: &[u8]| {
        let mut d = a.header(flags);
        d.extend(tail);
        d
    };
    assert_eq!(check(&with(0, &[0])), Err(Error::AuthenticatorData));
    // Extensions: a map is fine, anything else or anything after it is not.
    let ext = b"\xa1\x6bcredProtect\x02";
    assert_eq!(check(&with(FLAG_ED, ext)), Ok(0));
    assert_eq!(check(&with(FLAG_ED, &[])), Err(Error::AuthenticatorData));
    assert_eq!(
        check(&with(FLAG_ED, &[0x01])),
        Err(Error::AuthenticatorData)
    );
    assert_eq!(
        check(&with(FLAG_ED, &[ext, &[0][..]].concat())),
        Err(Error::AuthenticatorData)
    );
    // Attested credential data belongs in registrations only...
    assert_eq!(check(&a.registration_data()), Err(Error::AuthenticatorData));
    // ...and must be there.
    assert_eq!(
        rp().verify_registration(CHALLENGE, &create_data(), &attestation(&a.header(0))),
        Err(Error::AuthenticatorData)
    );
}

#[test]
fn unusable_public_keys_are_refused_at_registration() {
    let a = Authenticator::new(ISSUER);
    let good = a.registration_data();
    let key_at = good.len() - a.cose_key().len();
    let with_key = |key: &[u8]| {
        let mut d = good[..key_at].to_vec();
        d.extend(key);
        rp().verify_registration(CHALLENGE, &create_data(), &attestation(&d))
    };
    assert!(with_key(&a.cose_key()).is_ok());
    let edit = |at: usize, v: u8| {
        let mut k = a.cose_key();
        k[at] = v;
        k
    };
    for (key, why) in [
        (edit(2, 0x02), "EC2 key type with EdDSA"),
        (edit(4, 0x26), "OKP key claiming ES256"),
        (edit(6, 0x01), "wrong curve"),
        (vec![0xa0], "empty key"),
        // {1: 4, 3: 5, -1: ...}: a symmetric (HMAC) "public" key.
        (
            [&[0xa3, 0x01, 0x04, 0x03, 0x05, 0x20, 0x44][..], b"abcd"].concat(),
            "symmetric key",
        ),
    ] {
        assert_eq!(with_key(&key), Err(Error::PublicKey), "{why}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Arbitrary bytes never panic and never verify.
    #[test]
    fn garbage_is_refused(a in any::<Vec<u8>>(), b in any::<Vec<u8>>(), c in any::<Vec<u8>>()) {
        prop_assert!(rp().verify_registration(CHALLENGE, &create_data(), &a).is_err());
        prop_assert!(rp().verify_registration(CHALLENGE, &a, &b).is_err());
        let reg = register(&Authenticator::new(ISSUER)).unwrap();
        for client_data in [&a, &get_data()] {
            let assertion = Assertion { client_data, authenticator_data: &b, signature: &c };
            prop_assert!(rp().verify_assertion(CHALLENGE, stored(&reg), assertion).is_err());
        }
    }

    /// Flipping any bit of a valid assertion breaks it.
    #[test]
    fn any_bit_flip_breaks_an_assertion(which in 0usize..3, at in any::<prop::sample::Index>(), bit in 0u8..8) {
        let a = Authenticator::new(ISSUER);
        let reg = register(&a).unwrap();
        let mut parts = [get_data(), a.header(0), Vec::new()];
        parts[2] = a.sign(&parts[1], &parts[0]);
        let i = at.index(parts[which].len());
        parts[which][i] ^= 1 << bit;
        let assertion = Assertion {
            client_data: &parts[0],
            authenticator_data: &parts[1],
            signature: &parts[2],
        };
        prop_assert!(rp().verify_assertion(CHALLENGE, stored(&reg), assertion).is_err());
    }

    /// Mutated or truncated attestation objects never panic, and whatever is
    /// accepted still carries a usable key.
    #[test]
    fn mutated_registrations_are_safe(at in any::<prop::sample::Index>(), byte in any::<u8>(), cut in any::<prop::sample::Index>()) {
        let mut o = attestation(&Authenticator::new(ISSUER).registration_data());
        let i = at.index(o.len());
        o[i] = byte;
        if let Ok(r) = rp().verify_registration(CHALLENGE, &create_data(), &o) {
            prop_assert!(parse_cose_key(&r.public_key).is_ok());
            prop_assert!(!r.credential_id.is_empty());
        }
        let n = cut.index(o.len());
        prop_assert!(rp().verify_registration(CHALLENGE, &create_data(), &o[..n]).is_err());
    }
}
