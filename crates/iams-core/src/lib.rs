//! IAMS domain model.
//!
//! * [`model`] - tenants, users, roles and OAuth records.
//! * [`permission`] / [`rbac`] - deny-by-default, tenant-isolated RBAC.
//! * [`password`] / [`policy`] - Argon2id hashing, NIST-style password rules
//!   and account lockout.
//! * [`store`] - the storage trait, with an in-memory / snapshot backend in
//!   [`memory`].

pub mod breached;
pub mod clock;
#[cfg(any(test, feature = "test-util"))]
pub mod conformance;
pub mod contents;
pub mod hours;
pub mod ids;
pub mod memory;
pub mod model;
pub mod network;
pub mod password;
pub mod permission;
pub mod policy;
pub mod rbac;
pub mod saml;
pub mod store;
pub mod validate;

pub use clock::{Clock, ManualClock, SystemClock};
pub use contents::{Contents, Portable};
pub use ids::{RoleId, TenantId, UserId};
pub use memory::MemoryStore;
pub use permission::Permission;
pub use store::{
    FoundUsers, IdleUsers, InstanceMessage, Listed, LoginGate, RecordKind, Redemption, Store,
    StoreError,
};
