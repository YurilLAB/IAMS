//! Create the tenants, roles, users and clients declared in the config file.
//! Idempotent: anything that already exists is left untouched, so changes
//! made through the admin API are never overwritten on restart.

use std::collections::BTreeSet;

use iams_core::model::{Card, ClientKind, OAuthClient, Role, Tenant, User};
use iams_core::{Permission, RoleId, Store, StoreError, TenantId, validate};
use iams_oidc::authority::{Authority, Proof, Refusal};

use crate::config::{Config, TenantSeed};

/// Bootstrap failure.
#[derive(Debug, thiserror::Error)]
#[error("bootstrap: {0}")]
pub struct BootstrapError(String);

impl From<StoreError> for BootstrapError {
    fn from(e: StoreError) -> Self {
        Self(e.to_string())
    }
}

impl From<validate::InvalidInput> for BootstrapError {
    fn from(e: validate::InvalidInput) -> Self {
        Self(e.to_string())
    }
}

impl From<Refusal> for BootstrapError {
    fn from(e: Refusal) -> Self {
        Self(e.to_string())
    }
}

/// Where records go, and who signs them.
#[derive(Debug, Clone, Copy)]
pub struct Target<'a> {
    /// The store as it is: a record that somebody has tampered with still
    /// exists, and must not be created again.
    pub raw: &'a dyn Store,
    /// Only genuine records.
    pub store: &'a dyn Store,
    /// Signs new ones.
    pub authority: &'a dyn Authority,
}

/// Apply every `[[tenants]]` entry.
pub async fn apply(to: Target<'_>, cfg: &Config, now: u64) -> Result<(), BootstrapError> {
    for seed in &cfg.tenants {
        apply_tenant(to, seed, now).await?;
    }
    Ok(())
}

async fn apply_tenant(to: Target<'_>, seed: &TenantSeed, now: u64) -> Result<(), BootstrapError> {
    let Target {
        raw,
        store,
        authority,
    } = to;
    // Asked first, `store` reports what is there but not genuine. That must not
    // be created again.
    let slug = validate::slug(&seed.slug)?;
    let tenant = match store.tenant_by_slug(&slug).await? {
        Some(t) => t,
        None => {
            let t = Tenant {
                id: TenantId::generate(),
                slug: slug.clone(),
                name: validate::display_text("tenant name", &seed.name)?,
                created_at: now,
            };
            store.create_tenant(t.clone()).await?;
            tracing::info!(tenant = %slug, "created tenant");
            t
        }
    };

    for r in &seed.roles {
        let name = validate::slug(&r.name)?;
        if store.role_by_name(tenant.id, &name).await?.is_some()
            || raw.role_by_name(tenant.id, &name).await?.is_some()
        {
            continue;
        }
        let permissions = r
            .permissions
            .iter()
            .map(|p| Permission::parse(p).map_err(|e| BootstrapError(e.to_string())))
            .collect::<Result<BTreeSet<_>, _>>()?;
        let role = Role {
            id: RoleId::generate(),
            tenant_id: tenant.id,
            name: name.clone(),
            description: r.description.clone(),
            permissions,
            created_at: now,
            card: Card::default(),
        };
        let role = authority.sign_role(role, Proof::Setup)?;
        store.create_role(role).await?;
        tracing::info!(tenant = %slug, role = %name, "created role");
    }

    for u in &seed.users {
        let username = validate::username(&u.username)?;
        let (id, name) = (tenant.id, &*username);
        if store.user_by_username(id, name).await?.is_some()
            || raw.user_by_username(id, name).await?.is_some()
        {
            continue;
        }
        let mut user = User::new(tenant.id, username.clone(), now);
        user.email = u.email.as_deref().map(validate::email).transpose()?;
        user.display_name = u
            .display_name
            .as_deref()
            .map(|d| validate::display_text("display_name", d))
            .transpose()?;
        user.password_hash = u.password_hash.clone();
        user.for_emergencies = u.for_emergencies;
        for role_name in &u.roles {
            let role = store
                .role_by_name(tenant.id, &validate::slug(role_name)?)
                .await?
                .ok_or_else(|| {
                    BootstrapError(format!("user {username}: unknown role {role_name}"))
                })?;
            user.roles.insert(role.id);
        }
        let user = authority.change_user(None, Box::new(user), Proof::Setup)?;
        store.create_user(*user).await?;
        tracing::info!(tenant = %slug, user = %username, "created user");
    }

    for c in &seed.clients {
        if store.client(&c.client_id).await?.is_some() || raw.client(&c.client_id).await?.is_some()
        {
            continue;
        }
        if c.client_id.is_empty()
            || c.client_id.len() > 64
            || !c
                .client_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        {
            return Err(BootstrapError(format!(
                "invalid client_id {:?}",
                c.client_id
            )));
        }
        if c.redirect_uris.is_empty() {
            return Err(BootstrapError(format!(
                "client {} needs a redirect_uri",
                c.client_id
            )));
        }
        let redirect_uris = c
            .redirect_uris
            .iter()
            .map(|u| validate::redirect_uri(u))
            .collect::<Result<Vec<_>, _>>()?;
        let allowed_scopes = c
            .scopes
            .iter()
            .map(|s| validate::scope(s))
            .collect::<Result<BTreeSet<_>, _>>()?;
        let kind = match &c.secret_hash {
            Some(h) => ClientKind::Confidential {
                secret_hash: h.clone(),
            },
            None => ClientKind::Public,
        };
        let client = OAuthClient {
            client_id: c.client_id.clone(),
            tenant_id: tenant.id,
            name: validate::display_text("client name", &c.name)?,
            kind,
            redirect_uris,
            allowed_scopes,
            created_at: now,
            card: Card::default(),
        };
        let client = authority.change_client(None, client, Proof::Setup)?;
        store.create_client(client).await?;
        tracing::info!(tenant = %slug, client = %c.client_id, "registered client");
    }
    Ok(())
}
