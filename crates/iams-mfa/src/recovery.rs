//! Single-use recovery codes.
//!
//! Each code carries 80 bits of entropy (16 base32 characters, shown as
//! `XXXX-XXXX-XXXX-XXXX`), which makes a fast hash safe for storage. Only
//! hashes are kept; the plaintext is shown to the user exactly once.

use iams_crypto::{b64, hash};
use subtle::ConstantTimeEq;

/// How many codes a user gets at a time.
pub const COUNT: usize = 10;

/// Freshly generated codes: show `plaintext` once, persist `hashes`.
#[derive(Debug)]
pub struct RecoveryCodes {
    /// Human-readable codes for the user.
    pub plaintext: Vec<String>,
    /// Hashes to store.
    pub hashes: Vec<String>,
}

/// Generate `count` recovery codes.
pub fn generate(count: usize) -> RecoveryCodes {
    let plaintext: Vec<String> = (0..count)
        .map(|_| {
            let raw = data_encoding::BASE32_NOPAD.encode(&*iams_crypto::random::bytes::<10>());
            raw.as_bytes()
                .chunks(4)
                .map(|c| std::str::from_utf8(c).expect("base32 is ASCII"))
                .collect::<Vec<_>>()
                .join("-")
        })
        .collect();
    let hashes = plaintext.iter().map(|c| hash_code(c)).collect();
    RecoveryCodes { plaintext, hashes }
}

/// Canonical form: upper-case, separators and whitespace removed.
pub fn normalize(input: &str) -> String {
    input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Whether `input` is shaped like a recovery code (vs. a TOTP code).
pub fn looks_like_recovery_code(input: &str) -> bool {
    let n = normalize(input);
    n.len() == 16
        && n.bytes()
            .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b))
}

/// Hash for storage.
pub fn hash_code(code: &str) -> String {
    b64::encode(hash::sha256(
        format!("iams-recovery-v1:{}", normalize(code)).as_bytes(),
    ))
}

/// If `input` matches a stored hash, remove it (single use) and return `true`.
pub fn consume(hashes: &mut Vec<String>, input: &str) -> bool {
    let candidate = hash_code(input);
    let mut found = None;
    for (i, h) in hashes.iter().enumerate() {
        let eq: bool = h.as_bytes().ct_eq(candidate.as_bytes()).into();
        if eq && found.is_none() {
            found = Some(i);
        }
    }
    match found {
        Some(i) => {
            hashes.swap_remove(i);
            true
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_distinct_well_formed_codes() {
        let codes = generate(10);
        assert_eq!(codes.plaintext.len(), 10);
        assert_eq!(codes.hashes.len(), 10);
        for c in &codes.plaintext {
            assert_eq!(c.len(), 19, "{c}");
            assert!(looks_like_recovery_code(c));
        }
        let mut uniq = codes.plaintext.clone();
        uniq.sort();
        uniq.dedup();
        assert_eq!(uniq.len(), 10);
        assert!(
            codes
                .hashes
                .iter()
                .all(|h| !codes.plaintext.iter().any(|p| h.contains(p.as_str())))
        );
    }

    #[test]
    fn codes_are_single_use_and_forgiving_about_formatting() {
        let codes = generate(3);
        let mut hashes = codes.hashes.clone();
        let sloppy = codes.plaintext[1].to_lowercase().replace('-', " ");
        assert!(consume(&mut hashes, &sloppy));
        assert_eq!(hashes.len(), 2);
        assert!(!consume(&mut hashes, &codes.plaintext[1]));
        assert!(!consume(&mut hashes, "AAAA-AAAA-AAAA-AAAA"));
        assert!(consume(&mut hashes, &codes.plaintext[0]));
        assert!(consume(&mut hashes, &codes.plaintext[2]));
        assert!(hashes.is_empty());
    }

    #[test]
    fn totp_codes_do_not_look_like_recovery_codes() {
        assert!(!looks_like_recovery_code("123456"));
        assert!(!looks_like_recovery_code("12345678"));
    }
}
