//! Multi-factor authentication primitives for IAMS.
//!
//! * [`totp`] - RFC 6238 time-based one-time passwords with a bounded skew
//!   window, constant-time comparison and per-user replay protection.
//! * [`recovery`] - single-use 80-bit recovery codes stored as hashes.
//!
//! WebAuthn / passkeys are on the roadmap and will live here too.

pub mod recovery;
pub mod totp;

pub use totp::TotpConfig;
