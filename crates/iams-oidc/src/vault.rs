//! Work on sealed secrets that can be left to somebody else, so that the
//! process facing the internet needs neither the key nor anyone's TOTP seed.

use std::fmt::Debug;

use iams_core::UserId;
use iams_crypto::{SealError, SealKey};
use iams_mfa::{TotpConfig, totp};
use zeroize::Zeroizing;

use crate::Provider;

/// Seals and opens secrets at rest.
pub trait Vault: Debug + Send + Sync {
    /// Encrypt `plaintext` bound to `context`.
    fn seal(&self, context: &[u8], plaintext: &[u8]) -> String;

    /// Decrypt a value sealed with the same context. A vault may refuse to
    /// give out TOTP seeds; [`Self::check_totp`] works without them.
    fn open(&self, context: &[u8], sealed: &str) -> Result<Zeroizing<Vec<u8>>, SealError>;

    /// Check a code from the authenticator app of `user` against its sealed
    /// seed. Returns the time step it belongs to, which must be later than
    /// `last_used_step`. A vault with a clock of its own ignores `now`.
    fn check_totp(
        &self,
        user: UserId,
        sealed_seed: &str,
        code: &str,
        last_used_step: Option<u64>,
        now: u64,
        cfg: &TotpConfig,
    ) -> Result<Option<u64>, SealError>;
}

impl Vault for SealKey {
    fn seal(&self, context: &[u8], plaintext: &[u8]) -> String {
        self.seal(context, plaintext)
    }

    fn open(&self, context: &[u8], sealed: &str) -> Result<Zeroizing<Vec<u8>>, SealError> {
        self.open(context, sealed)
    }

    fn check_totp(
        &self,
        user: UserId,
        sealed_seed: &str,
        code: &str,
        last_used_step: Option<u64>,
        now: u64,
        cfg: &TotpConfig,
    ) -> Result<Option<u64>, SealError> {
        let seed = self.open(&Provider::totp_context(user), sealed_seed)?;
        Ok(totp::verify(&seed, code, now, cfg, last_used_step))
    }
}
