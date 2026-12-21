//! Property-based tests for TOTP and recovery codes.

#![allow(clippy::unwrap_used)]

use iams_mfa::{TotpConfig, recovery, totp};
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn current_code_verifies_and_cannot_be_replayed(secret in prop::collection::vec(any::<u8>(), 10..40), now in 1_000_000u64..4_000_000_000) {
        let cfg = TotpConfig::default();
        let code = totp::code_at(&secret, now, &cfg);
        let step = totp::verify(&secret, &code, now, &cfg, None).unwrap();
        prop_assert!(totp::verify(&secret, &code, now, &cfg, Some(step)).is_none());
    }

    /// A code that matches none of the window steps never verifies.
    #[test]
    fn codes_outside_the_window_never_verify(secret in prop::collection::vec(any::<u8>(), 10..40), now in 1_000_000u64..4_000_000_000, guess in 0u32..1_000_000) {
        let cfg = TotpConfig::default();
        let guess = format!("{guess:06}");
        let window: Vec<String> = [now - 30, now, now + 30].iter().map(|t| totp::code_at(&secret, *t, &cfg)).collect();
        let result = totp::verify(&secret, &guess, now, &cfg, None);
        prop_assert_eq!(result.is_some(), window.contains(&guess));
    }

    #[test]
    fn verify_never_panics(secret in prop::collection::vec(any::<u8>(), 0..40), input in ".{0,20}", now in any::<u64>()) {
        let _ = totp::verify(&secret, &input, now, &TotpConfig::default(), None);
    }

    #[test]
    fn recovery_codes_are_single_use(n in 1usize..12, pick in any::<prop::sample::Index>()) {
        let codes = recovery::generate(n);
        let mut hashes = codes.hashes.clone();
        let chosen = &codes.plaintext[pick.index(n)];
        prop_assert!(recovery::consume(&mut hashes, chosen));
        prop_assert_eq!(hashes.len(), n - 1);
        prop_assert!(!recovery::consume(&mut hashes, chosen));
    }

    #[test]
    fn secrets_survive_display_round_trip(secret in prop::collection::vec(any::<u8>(), 1..40)) {
        let shown = totp::encode_secret(&secret);
        prop_assert_eq!(totp::decode_secret(&shown.to_lowercase()).unwrap(), secret);
    }
}
