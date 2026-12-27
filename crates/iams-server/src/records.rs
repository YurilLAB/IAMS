//! Signing records that were in the store before IAMS signed any.
//!
//! This happens once, at the first start after the update, before anybody can
//! reach the server. It can't tell what is genuine from what an intruder may
//! have added before that, so it is worth looking through the accounts then.
//! Later, unsigned records are ignored. `iams sign-records` shows them, and
//! signs them for people who have restored an old backup or lost the master
//! key.

use std::fmt;

use iams_core::model::{OAuthClient, Role, User};
use iams_core::{Store, StoreError};
use iams_crypto::VerifyingKey;
use iams_oidc::authority::records::{Record, is_genuine};
use iams_oidc::authority::{Authority, Proof, Refusal};

/// What went wrong.
#[derive(Debug, thiserror::Error)]
pub enum SignError {
    /// Storage.
    #[error("store: {0}")]
    Store(#[from] StoreError),
    /// The authority.
    #[error("cannot sign: {0}")]
    Refused(#[from] Refusal),
}

/// Records without a valid signature.
#[derive(Debug, Default)]
pub struct Unsigned {
    /// Accounts.
    pub users: Vec<User>,
    /// Roles.
    pub roles: Vec<Role>,
    /// Applications.
    pub clients: Vec<OAuthClient>,
}

impl fmt::Display for Unsigned {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} account(s), {} role(s) and {} application(s)",
            self.users.len(),
            self.roles.len(),
            self.clients.len()
        )
    }
}

impl Unsigned {
    /// Look through the whole store, which must not be a guarded one. Also
    /// says how many records are genuine.
    pub async fn find(raw: &dyn Store, key: &VerifyingKey) -> Result<(Self, usize), StoreError> {
        fn sift<R: Record>(key: &VerifyingKey, all: Vec<R>, unsigned: &mut Vec<R>) -> usize {
            let (genuine, mut other): (Vec<R>, Vec<R>) =
                all.into_iter().partition(|r| is_genuine(key, r));
            unsigned.append(&mut other);
            genuine.len()
        }
        let (mut found, mut genuine) = (Self::default(), 0);
        for tenant in raw.list_tenants().await? {
            let id = tenant.id;
            genuine += sift(key, raw.list_roles(id).await?, &mut found.roles);
            genuine += sift(key, raw.list_users(id).await?, &mut found.users);
            genuine += sift(key, raw.list_clients(id).await?, &mut found.clients);
        }
        Ok((found, genuine))
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.users.is_empty() && self.roles.is_empty() && self.clients.is_empty()
    }

    /// Sign them all as they are, at the time of `now`.
    pub async fn sign(
        self,
        raw: &dyn Store,
        authority: &dyn Authority,
        now: u64,
    ) -> Result<(), SignError> {
        for role in self.roles {
            raw.update_role(authority.sign_role(role, Proof::Setup)?)
                .await?;
        }
        for mut user in self.users {
            // Nobody can tell when it was last used, as that was signed with the
            // same key. It would be switched off at once.
            if user.is_active() {
                user.enabled_at = now;
            }
            let sign =
                |user: &User| authority.change_user(None, Box::new(user.clone()), Proof::Setup);
            let signed = match sign(&user) {
                // Sealed with a master key that is gone, or never any good.
                Err(Refusal::Failed(why)) => {
                    let name = &user.username;
                    tracing::warn!(user = %name, why, "the password of this account is lost");
                    user.password_hash = None;
                    user.previous_password = None;
                    sign(&user)?
                }
                signed => signed?,
            };
            raw.update_user(*signed).await?;
        }
        for client in self.clients {
            let id = client.client_id.clone();
            let signed = match authority.change_client(None, client, Proof::Setup) {
                Ok(signed) => signed,
                Err(Refusal::Failed(why)) => {
                    tracing::warn!(client = %id, why, "this application can't be signed");
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            raw.update_client(signed).await?;
        }
        Ok(())
    }
}
