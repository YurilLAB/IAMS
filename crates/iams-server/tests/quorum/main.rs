//! Local, single-host protocol fixture. No production trust or credentials.
#![allow(clippy::unwrap_used, clippy::expect_used)]
#[cfg(target_os = "linux")]
#[path = "../common/worker.rs"]
mod worker;
#[cfg(target_os = "linux")]
use worker::IAMS;

#[cfg(target_os = "linux")]
#[path = "../common/mod.rs"]
mod common;
#[cfg(target_os = "linux")]
mod fixture;
#[cfg(target_os = "linux")]
#[path = "../common/methods.rs"]
mod methods;
#[cfg(target_os = "linux")]
fn main() {
    fixture::run()
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("quorum process fixture requires Linux")
}
