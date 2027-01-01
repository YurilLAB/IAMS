//! IAMS identity provider server.
//!
//! The binary (`iams`) lives in `main.rs`; everything here is a library so it
//! can be embedded and tested without a network socket.

pub mod accept;
pub mod administrators;
pub mod anchor;
pub mod app;
pub mod ask;
pub mod backup;
pub mod bootstrap;
pub mod checks;
pub mod collector;
pub mod config;
pub mod confine;
pub mod connections;
pub mod console;
pub mod crashes;
pub mod created;
pub mod enroll;
pub mod errands;
pub mod fetch;
pub mod files;
pub mod find;
pub mod harden;
pub mod hardware;
pub mod hibp;
pub mod html;
pub mod http;
pub mod instances;
pub mod isolation;
pub mod keeper;
pub mod keystore;
pub mod lanes;
pub mod let_in;
pub mod letters;
pub mod limits;
pub mod link;
pub mod logout;
pub mod mail;
pub mod metrics;
pub mod mistakes;
pub mod notices;
pub mod operators;
pub mod orders;
pub mod others;
pub mod output;
pub mod passphrase;
pub mod patience;
pub mod plain;
pub mod policies;
pub mod porter;
pub mod pulse;
pub mod put_away;
pub mod ready;
pub mod records;
pub mod routes;
pub mod runtime;
#[cfg(target_os = "linux")]
pub mod scanner;
pub mod scim;
pub mod sending;
pub mod signing;
pub mod sites;
pub mod stock;
pub mod takeback;
#[cfg(test)]
mod turns;
pub mod when;

pub use app::{AppState, Shared, admin_router, router};
