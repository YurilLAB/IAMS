//! Local, single-host protocol fixture. No production trust or credentials.
#![allow(clippy::unwrap_used, clippy::expect_used)]
// The LLVM exit hook writes a profile and diagnostics after confinement.
// Measure the caller only. The coverage job builds a normal worker from
// the same checkout first. Every other run uses Cargo's test binary.
#[cfg(target_os = "linux")]
const IAMS: &str = match (
    option_env!("CARGO_LLVM_COV"),
    option_env!("IAMS_COVERAGE_WORKER"),
) {
    (Some(_), Some(binary)) => binary,
    _ => env!("CARGO_BIN_EXE_iams"),
};

#[cfg(target_os = "linux")]
#[path = "../common/mod.rs"]
mod common;
#[cfg(target_os = "linux")]
mod fixture;
#[cfg(target_os = "linux")]
fn main() {
    fixture::run()
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("quorum process fixture requires Linux")
}
