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
use iams_core::{Contents, Store, StoreError, UserId};
use iams_crypto::VerifyingKey;
use iams_oidc::authority::records::{Record, is_genuine};
use iams_oidc::authority::{Authority, Proof, Refusal};

/// Attempts to save an account that somebody else is changing, too.
const TRIES: usize = 8;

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

/// All that is in the store, one after the other.
pub async fn everything(raw: &dyn Store) -> Result<Contents, StoreError> {
    let mut all = Contents {
        tenants: raw.list_tenants().await?,
        ..Contents::default()
    };
    for tenant in &all.tenants {
        all.roles.extend(raw.list_roles(tenant.id).await?);
        all.users.extend(raw.list_users(tenant.id).await?);
        all.clients.extend(raw.list_clients(tenant.id).await?);
    }
    Ok(all)
}

/// Whether the store belongs to somebody with another master key: there are signatures, and
/// none that is good for this one. Usually, the first record says that it isn't so.
pub async fn is_of_another_key(raw: &dyn Store, key: &VerifyingKey) -> Result<bool, StoreError> {
    fn look<R: Record>(key: &VerifyingKey, all: &[R], is_signed: &mut bool) -> bool {
        *is_signed |= all.iter().any(|r| !r.card().signature.is_empty());
        all.iter().any(|r| is_genuine(key, r))
    }
    let mut is_signed = false;
    let tenants = raw.list_tenants().await?;
    for tenant in &tenants {
        if look(key, &raw.list_roles(tenant.id).await?, &mut is_signed) {
            return Ok(false);
        }
    }
    for tenant in &tenants {
        if look(key, &raw.list_clients(tenant.id).await?, &mut is_signed)
            || look(key, &raw.list_users(tenant.id).await?, &mut is_signed)
        {
            return Ok(false);
        }
    }
    Ok(is_signed)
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
        let all = everything(raw).await?;
        let mut found = Self::default();
        let genuine = sift(key, all.roles, &mut found.roles)
            + sift(key, all.users, &mut found.users)
            + sift(key, all.clients, &mut found.clients);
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

/// Sign which browsers the accounts know, as the store has it. If somebody has
/// begun with that, it is over, unless it was `interrupted` here. Says how many
/// browsers there were.
pub async fn sign_browsers(
    raw: &dyn Store,
    key: &VerifyingKey,
    authority: &dyn Authority,
    interrupted: bool,
) -> Result<usize, SignError> {
    let mut accounts: Vec<UserId> = Vec::new();
    for tenant in raw.list_tenants().await? {
        for user in raw.list_users(tenant.id).await? {
            let known = &user.known_devices;
            if known.is_empty() || !is_genuine(key, &user) {
                continue;
            }
            for browser in known.iter().filter(|b| !b.signature.is_empty()) {
                let account = Box::new(user.clone());
                if !interrupted && authority.is_known_browser(account, browser.clone())? {
                    return Ok(0);
                }
            }
            accounts.push(user.id);
        }
    }
    let mut signed = 0;
    for id in accounts {
        // Another instance may be at work.
        for _ in 0..TRIES {
            let Some(mut user) = raw.user(id).await? else {
                break;
            };
            let account = Box::new(user.clone());
            let unsigned = user.known_devices.iter_mut();
            let unsigned: Vec<_> = unsigned.filter(|b| b.signature.is_empty()).collect();
            let count = unsigned.len();
            for browser in unsigned {
                let fingerprint = browser.fingerprint.clone();
                let last_seen = browser.last_seen;
                // Known since now. An intruder could have added it before.
                *browser = authority.know_browser(account.clone(), fingerprint, Proof::Setup)?;
                browser.last_seen = last_seen;
            }
            match raw.update_user(user).await {
                Ok(()) => {
                    signed += count;
                    break;
                }
                Err(StoreError::Conflict(_)) => {}
                Err(StoreError::NotFound) => break,
                Err(e) => return Err(e.into()),
            }
        }
    }
    Ok(signed)
}
