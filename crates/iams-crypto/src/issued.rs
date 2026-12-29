//! Secrets that IAMS gives out for longer than a few minutes.
//!
//! They end up in configuration files, chats and logs, and people who break in
//! search for exactly that. So they are easy to recognise: a prefix says what
//! it is, and a checksum that it really is one. Tools that look for leaked
//! secrets can then report them without false alarms, which is why GitHub and
//! others use the same construction.
//!
//! ```text
//! iams_cs_ 9mXq...43 letters and digits... 0Zk3Tq
//!          └── 256 random bits ──────────┘ └ CRC-32
//! ```
//!
//! The checksum is no protection: anybody can compute it.
//!
//! Refresh tokens that replace each other begin alike: the first half of their
//! bits stays, the second half is new. So a stolen one is recognised long after
//! it was used, without keeping every one of them, and still nobody can guess
//! the next one.

use std::ops::Range;

use crate::{hash, random};

const DIGITS: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
/// 62^43 is a little more than 2^256.
const BODY: usize = 43;
/// 62^6 is more than 2^32.
const CHECKSUM: usize = 6;
/// So many bytes are the same in all secrets of a series.
const SERIES: usize = 16;

/// What a secret is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Shows that a request comes from a certain application.
    ClientSecret,
    /// Keeps somebody signed in to an application.
    RefreshToken,
    /// Lets another system say who works there.
    ProvisioningToken,
    /// Opens backups, see [`crate::locked`].
    RecoveryKey,
    /// Approves commands, see [`crate::operator`].
    OperatorKey,
    /// Identifies a key keeper to its peers, see [`crate::keeper`].
    KeeperKey,
}

impl Kind {
    /// Every kind.
    pub const ALL: [Self; 6] = [
        Self::ClientSecret,
        Self::RefreshToken,
        Self::ProvisioningToken,
        Self::RecoveryKey,
        Self::OperatorKey,
        Self::KeeperKey,
    ];

    /// How such a secret begins.
    pub fn prefix(self) -> &'static str {
        match self {
            Self::ClientSecret => "iams_cs_",
            Self::RefreshToken => "iams_rt_",
            Self::ProvisioningToken => "iams_pt_",
            Self::RecoveryKey => "iams_rk_",
            Self::OperatorKey => "iams_ok_",
            Self::KeeperKey => "iams_kk_",
        }
    }

    /// In words.
    pub fn describe(self) -> &'static str {
        match self {
            Self::ClientSecret => "IAMS client secret",
            Self::RefreshToken => "IAMS refresh token",
            Self::ProvisioningToken => "IAMS provisioning token",
            Self::RecoveryKey => "IAMS recovery key",
            Self::OperatorKey => "IAMS operator key",
            Self::KeeperKey => "IAMS keeper key",
        }
    }

    /// A new one.
    pub fn generate(self) -> String {
        let mut text = self.prefix().to_string();
        while text.len() < self.prefix().len() + BODY {
            for byte in *random::bytes::<64>() {
                // 248 is the last multiple of 62: beyond it, some digits would
                // be more likely than others.
                if byte < 248 && text.len() < self.prefix().len() + BODY {
                    text.push(char::from(DIGITS[usize::from(byte % 62)]));
                }
            }
        }
        with_checksum(text)
    }

    /// The first of a series, or the one that follows `before`.
    pub fn next(self, before: Option<&str>) -> String {
        let mut payload = *random::bytes::<32>();
        if let Some((_, old)) = before.and_then(carried) {
            payload[..SERIES].copy_from_slice(&old[..SERIES]);
        }
        self.carrying(&payload)
    }

    /// One that carries `payload`, which has to look random.
    pub fn carrying(self, payload: &[u8; 32]) -> String {
        let mut rest = *payload;
        let mut digits = [b'0'; BODY];
        for digit in digits.iter_mut().rev() {
            // Long division by 62.
            let mut remainder = 0;
            for byte in &mut rest {
                let value = remainder * 256 + u32::from(*byte);
                *byte = u8::try_from(value / 62).expect("less than 256");
                remainder = value % 62;
            }
            *digit = DIGITS[remainder as usize];
        }
        with_checksum(format!(
            "{}{}",
            self.prefix(),
            String::from_utf8_lossy(&digits)
        ))
    }
}

/// Fingerprint of what is the same in all secrets of the series that `text`
/// belongs to.
pub fn series_of(text: &str) -> Option<String> {
    let (_, payload) = carried(text)?;
    let start = crate::b64::encode(&payload[..SERIES]);
    Some(hash::fingerprint(&format!("iams/series/{start}")))
}

/// What `text` carries, if it is a secret of any kind and nothing else.
pub fn carried(text: &str) -> Option<(Kind, [u8; 32])> {
    let (kind, whole) = at_start(text.as_bytes())?;
    if whole.end != text.len() {
        return None;
    }
    let mut payload = [0; 32];
    let start = kind.prefix().len();
    for digit in &text.as_bytes()[start..start + BODY] {
        let mut carry = DIGITS.iter().position(|d| d == digit)?;
        for byte in payload.iter_mut().rev() {
            let value = usize::from(*byte) * 62 + carry;
            *byte = u8::try_from(value % 256).expect("less than 256");
            carry = value / 256;
        }
        if carry > 0 {
            // A few random ones are too large for 256 bits.
            return None;
        }
    }
    Some((kind, payload))
}

fn with_checksum(mut text: String) -> String {
    let checksum = checksum(text.as_bytes());
    text.push_str(&checksum);
    text
}

/// CRC-32 (IEEE 802.3) in base 62.
fn checksum(text: &[u8]) -> String {
    let mut crc = u32::MAX;
    for byte in text {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg());
        }
    }
    let mut rest = !crc;
    let mut digits = [b'0'; CHECKSUM];
    for digit in digits.iter_mut().rev() {
        *digit = DIGITS[(rest % 62) as usize];
        rest /= 62;
    }
    String::from_utf8_lossy(&digits).into_owned()
}

/// The secret that `text` begins with, and how long it is.
pub fn at_start(text: &[u8]) -> Option<(Kind, Range<usize>)> {
    let kind = Kind::ALL
        .into_iter()
        .find(|k| text.starts_with(k.prefix().as_bytes()))?;
    let signed = kind.prefix().len() + BODY;
    let whole = text.get(..signed + CHECKSUM)?;
    let (rest, given) = whole.split_at(signed);
    let letters = rest[kind.prefix().len()..].iter();
    let right = letters.copied().all(|b| b.is_ascii_alphanumeric())
        && checksum(rest).as_bytes() == given
        // Not only the beginning of something longer.
        && !text.get(whole.len()).is_some_and(u8::is_ascii_alphanumeric);
    right.then_some((kind, 0..whole.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_they_carry_comes_back() {
        let mut counting = [0; 32];
        counting.iter_mut().zip(1..).for_each(|(byte, n)| *byte = n);
        for payload in [[0; 32], [255; 32], counting, *random::bytes()] {
            for kind in Kind::ALL {
                let text = kind.carrying(&payload);
                assert_eq!(text.len(), kind.generate().len());
                assert_eq!(carried(&text), Some((kind, payload)));
                assert_eq!(carried(&format!("{text} ")), None);
                assert_eq!(carried(&text[1..]), None);
            }
        }
        // The largest number with 43 digits is more than 256 bits.
        let too_large = with_checksum(format!("iams_cs_{}", "z".repeat(BODY)));
        assert_eq!(carried(&too_large), None);
        assert_eq!(carried("iams_cs_"), None);
    }

    #[test]
    fn a_series_has_a_beginning_in_common_and_nothing_else() {
        let kind = Kind::RefreshToken;
        let mut last = kind.next(None);
        let series = series_of(&last).unwrap();
        let mut ends = std::collections::HashSet::new();
        for _ in 0..200 {
            let next = kind.next(Some(&last));
            assert_eq!(series_of(&next).as_ref(), Some(&series));
            assert!(ends.insert(carried(&next).unwrap().1[SERIES..].to_vec()));
            assert_ne!(series_of(&kind.next(None)).as_ref(), Some(&series));
            last = next;
        }
        // Nothing of it is in the fingerprint.
        assert_ne!(series, hash::fingerprint(&last));
        assert!(!series.contains(&last[8..16]));
        // One that nobody can go on from is as good as none.
        for odd in ["", "iams_rt_", &last[1..]] {
            assert_eq!(series_of(odd), None);
            assert_ne!(series_of(&kind.next(Some(odd))), Some(series.clone()));
        }
    }

    #[test]
    fn the_checksum_is_the_common_one() {
        // The check value in every catalogue of CRCs: 0xCBF43926.
        let mut value = 0xCBF4_3926_u32;
        let mut digits = Vec::new();
        for _ in 0..CHECKSUM {
            digits.insert(0, DIGITS[(value % 62) as usize]);
            value /= 62;
        }
        assert_eq!(checksum(b"123456789").as_bytes(), digits);
    }

    #[test]
    fn new_ones_are_recognised_and_changed_ones_are_not() {
        let mut seen = std::collections::HashSet::new();
        for kind in Kind::ALL {
            for _ in 0..200 {
                let secret = kind.generate();
                assert_eq!(secret.len(), 57);
                let found = at_start(secret.as_bytes());
                assert_eq!(found, Some((kind, 0..57)));
                let in_text = format!("{secret}\", next");
                assert_eq!(at_start(in_text.as_bytes()), found);
                for i in 0..secret.len() {
                    let mut other = secret.clone().into_bytes();
                    other[i] = if other[i] == b'x' { b'y' } else { b'x' };
                    assert_eq!(at_start(&other), None);
                }
                for other in [&secret[..56], &secret[1..], &format!("{secret}x")] {
                    assert_eq!(at_start(other.as_bytes()), None);
                }
                assert!(seen.insert(secret));
            }
        }
    }

    #[test]
    fn every_digit_is_as_likely_as_the_others() {
        let mut counts = [0u32; 62];
        for _ in 0..2000 {
            let secret = Kind::ClientSecret.generate();
            for b in &secret.as_bytes()[8..8 + BODY] {
                counts[DIGITS.iter().position(|d| d == b).unwrap()] += 1;
            }
        }
        // 86,000 digits, 1387 of each on average, give or take 37.
        assert!(
            counts.iter().all(|n| (1130..1650).contains(n)),
            "{counts:?}"
        );
    }
}
