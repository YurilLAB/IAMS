//! RFC 6238 TOTP (HMAC-SHA1, as every authenticator app expects).

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Secret length in bytes (160 bits, as recommended by RFC 4226 §4).
pub const SECRET_LEN: usize = 20;

/// TOTP parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpConfig {
    /// Code length (6-8).
    pub digits: u32,
    /// Time step in seconds.
    pub period: u64,
    /// Accepted steps either side of the current one.
    pub skew_steps: u64,
}

impl Default for TotpConfig {
    fn default() -> Self {
        Self {
            digits: 6,
            period: 30,
            skew_steps: 1,
        }
    }
}

impl TotpConfig {
    /// Reject configurations that would weaken TOTP or overflow.
    pub fn is_valid(&self) -> bool {
        (6..=8).contains(&self.digits) && (15..=120).contains(&self.period) && self.skew_steps <= 2
    }

    /// The time step that `now` belongs to.
    pub fn step_at(&self, now: u64) -> u64 {
        now / self.period
    }
}

/// Generate a new random 160-bit TOTP secret.
pub fn generate_secret() -> Zeroizing<Vec<u8>> {
    Zeroizing::new(iams_crypto::random::bytes::<SECRET_LEN>().to_vec())
}

/// RFC 4226 HOTP value for `counter`.
pub fn hotp(secret: &[u8], counter: u64, digits: u32) -> u32 {
    let mut mac =
        <Hmac<Sha1> as Mac>::new_from_slice(secret).expect("HMAC accepts keys of any length");
    mac.update(&counter.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let offset = usize::from(h[19] & 0x0f);
    let bin = (u32::from(h[offset] & 0x7f) << 24)
        | (u32::from(h[offset + 1]) << 16)
        | (u32::from(h[offset + 2]) << 8)
        | u32::from(h[offset + 3]);
    bin % 10u32.pow(digits)
}

/// The TOTP code for Unix time `now`.
pub fn code_at(secret: &[u8], now: u64, cfg: &TotpConfig) -> String {
    format_code(hotp(secret, now / cfg.period, cfg.digits), cfg.digits)
}

fn format_code(value: u32, digits: u32) -> String {
    format!("{value:0width$}", width = digits as usize)
}

/// Verify a user-supplied code.
///
/// Returns the matched time step on success. Codes from a step at or before
/// `last_used_step` are refused, so an observed code cannot be replayed even
/// inside its validity window. Callers must persist the returned step.
pub fn verify(
    secret: &[u8],
    input: &str,
    now: u64,
    cfg: &TotpConfig,
    last_used_step: Option<u64>,
) -> Option<u64> {
    let code: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if code.len() != cfg.digits as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let current = now / cfg.period;
    let mut matched = None;
    // Check every candidate step so timing does not reveal which one matched.
    for step in current.saturating_sub(cfg.skew_steps)..=current.saturating_add(cfg.skew_steps) {
        let candidate = format_code(hotp(secret, step, cfg.digits), cfg.digits);
        let eq: bool = candidate.as_bytes().ct_eq(code.as_bytes()).into();
        if eq && matched.is_none() {
            matched = Some(step);
        }
    }
    match (matched, last_used_step) {
        (Some(step), Some(last)) if step <= last => None,
        (m, _) => m,
    }
}

/// Base32 (RFC 4648, unpadded) encoding of a secret, as shown to users.
pub fn encode_secret(secret: &[u8]) -> String {
    data_encoding::BASE32_NOPAD.encode(secret)
}

/// Decode a base32 secret as shown to users (case-insensitive, spaces ignored).
pub fn decode_secret(encoded: &str) -> Option<Vec<u8>> {
    let cleaned: String = encoded
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    data_encoding::BASE32_NOPAD.decode(cleaned.as_bytes()).ok()
}

/// `otpauth://` provisioning URI understood by authenticator apps.
pub fn provisioning_uri(issuer: &str, account: &str, secret: &[u8], cfg: &TotpConfig) -> String {
    format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits={}&period={}",
        pct(issuer),
        pct(account),
        encode_secret(secret),
        pct(issuer),
        cfg.digits,
        cfg.period
    )
}

fn pct(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC_SECRET: &[u8] = b"12345678901234567890";

    #[test]
    fn hotp_matches_rfc4226_appendix_d() {
        let expected = [
            755224, 287082, 359152, 969429, 338314, 254676, 287922, 162583, 399871, 520489,
        ];
        for (counter, want) in expected.iter().enumerate() {
            assert_eq!(
                hotp(RFC_SECRET, counter as u64, 6),
                *want,
                "counter {counter}"
            );
        }
    }

    #[test]
    fn totp_matches_rfc6238_appendix_b_sha1() {
        let cfg = TotpConfig {
            digits: 8,
            period: 30,
            skew_steps: 0,
        };
        for (t, want) in [
            (59, "94287082"),
            (1_111_111_109, "07081804"),
            (1_111_111_111, "14050471"),
            (1_234_567_890, "89005924"),
            (2_000_000_000, "69279037"),
            (20_000_000_000, "65353130"),
        ] {
            assert_eq!(code_at(RFC_SECRET, t, &cfg), want, "t={t}");
        }
    }

    #[test]
    fn verify_accepts_current_and_skewed_steps_only() {
        let cfg = TotpConfig::default();
        let now = 1_700_000_015;
        let secret = generate_secret();
        for offset in [-30i64, 0, 30] {
            let code = code_at(&secret, (now as i64 + offset) as u64, &cfg);
            assert!(
                verify(&secret, &code, now, &cfg, None).is_some(),
                "{offset}"
            );
        }
        for offset in [-90i64, -60, 60, 90] {
            let code = code_at(&secret, (now as i64 + offset) as u64, &cfg);
            assert!(
                verify(&secret, &code, now, &cfg, None).is_none(),
                "{offset}"
            );
        }
    }

    #[test]
    fn verify_blocks_replay() {
        let cfg = TotpConfig::default();
        let now = 1_700_000_015;
        let secret = generate_secret();
        let code = code_at(&secret, now, &cfg);
        let step = verify(&secret, &code, now, &cfg, None).unwrap();
        assert!(verify(&secret, &code, now, &cfg, Some(step)).is_none());
        let next = code_at(&secret, now + 30, &cfg);
        assert_eq!(
            verify(&secret, &next, now + 30, &cfg, Some(step)),
            Some(step + 1)
        );
    }

    #[test]
    fn verify_rejects_malformed_input() {
        let cfg = TotpConfig::default();
        let secret = generate_secret();
        for bad in ["", "12345", "1234567", "abcdef", "12345a", "١٢٣٤٥٦"] {
            assert!(
                verify(&secret, bad, 1_700_000_000, &cfg, None).is_none(),
                "{bad}"
            );
        }
        let code = code_at(&secret, 1_700_000_000, &cfg);
        let spaced = format!("{} {}", &code[..3], &code[3..]);
        assert!(verify(&secret, &spaced, 1_700_000_000, &cfg, None).is_some());
    }

    #[test]
    fn provisioning_uri_is_encoded() {
        let uri = provisioning_uri(
            "Acme Co",
            "jo@acme.example",
            RFC_SECRET,
            &TotpConfig::default(),
        );
        assert!(uri.starts_with("otpauth://totp/Acme%20Co:jo%40acme.example?secret="));
        assert!(uri.contains("&issuer=Acme%20Co&"));
        assert!(uri.contains(&encode_secret(RFC_SECRET)));
        let shown = encode_secret(RFC_SECRET).to_lowercase();
        assert_eq!(decode_secret(&shown).unwrap(), RFC_SECRET);
    }

    #[test]
    fn config_validation() {
        assert!(TotpConfig::default().is_valid());
        let too_long = TotpConfig {
            digits: 10,
            ..TotpConfig::default()
        };
        assert!(!too_long.is_valid());
        let too_lenient = TotpConfig {
            skew_steps: 10,
            ..TotpConfig::default()
        };
        assert!(!too_lenient.is_valid());
    }
}
