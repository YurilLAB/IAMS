//! Cryptographic building blocks for IAMS.
//!
//! Everything in this crate is deliberately small and opinionated:
//!
//! * one way to do each job, with no algorithm negotiation driven by input;
//! * secrets are compared in constant time and wiped from memory on drop;
//! * opaque tokens are stored as SHA-256 fingerprints, never in the clear;
//! * JWTs are verified against a key ring where **the key decides the
//!   algorithm**, so `alg: none` and algorithm-confusion attacks cannot work.

pub mod agent;
pub mod b64;
pub mod client_key;
pub mod credential;
pub mod dbsc;
pub mod dpop;
pub mod hash;
pub mod hpke;
pub mod issued;
pub mod jwt;
pub mod keeper;
pub mod keys;
pub mod locked;
pub mod operator;
pub mod random;
pub mod rsa;
pub mod seal;
pub mod secret;
pub mod shield;

pub use credential::CredentialKey;
pub use keys::{Algorithm, KeyError, KeyRing, Retired, Signer, SigningKey, VerifyingKey};
pub use seal::{SealError, SealKey};
pub use secret::Secret;
pub use shield::{Shielded, clear_stack};
