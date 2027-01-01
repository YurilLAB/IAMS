//! Everything in a store at once: for a backup, and to begin again with one.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::model::{OAuthClient, Role, Tenant, User};
use crate::store::StoreError;

/// What a store has that nobody could make again. Nothing about who is signed in: that
/// ends by itself, and is only good for whoever gets hold of a copy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contents {
    /// Organisations.
    pub tenants: Vec<Tenant>,
    /// Accounts.
    pub users: Vec<User>,
    /// Roles.
    pub roles: Vec<Role>,
    /// Applications.
    pub clients: Vec<OAuthClient>,
    /// How much there was that isn't any of this. Somebody else has put it there, and
    /// that is no reason to go without a backup.
    #[serde(skip)]
    pub unreadable: usize,
}

impl Contents {
    /// Whether there is nothing.
    pub fn is_empty(&self) -> bool {
        self.tenants.is_empty()
            && self.users.is_empty()
            && self.roles.is_empty()
            && self.clients.is_empty()
            && self.unreadable == 0
    }
}

/// A store that can be taken along as a whole.
#[async_trait]
pub trait Portable: Send + Sync + std::fmt::Debug {
    /// Everything, as it was at one moment.
    async fn contents(&self) -> Result<Contents, StoreError>;
    /// Begin with that. All of it, or nothing if anything goes wrong. Fails with
    /// [`StoreError::Conflict`] if there is something in the store already.
    async fn fill(&self, contents: Contents) -> Result<(), StoreError>;
    /// Put this in the place of everything that there is, all at once: accounts go by their
    /// names, as their IDs may be new. Everybody is signed out. What isn't in `contents` goes
    /// if our role in the database may take it away. Otherwise it stays as it is.
    async fn replace(&self, contents: Contents) -> Result<(), StoreError>;
}

/// What to say if there is.
pub const NOT_EMPTY: &str = "there is something in the store";
