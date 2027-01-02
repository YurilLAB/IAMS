//! Create the tenants, roles, users and clients declared in the config file.
//! Idempotent: anything that already exists is left untouched, so changes
//! made through the admin API are never overwritten on restart.
//!
//! Each is created once. If one is missing later, somebody may have taken it
//! out of the store to get it back with its first password, so that is
//! reported, and nothing else happens.

use std::collections::BTreeSet;

use iams_audit::{AuditError, AuditLog, Event, Outcome};
use iams_core::model::{Card, ClientKind, OAuthClient, Role, Tenant, User};
use iams_core::password::{is_usable, is_weak};
use iams_core::{Permission, RoleId, Store, StoreError, TenantId, validate};
use iams_crypto::client_key::ClientKey;
use iams_crypto::hash;
use iams_oidc::SCOPE_OPENID;
use iams_oidc::authority::{Authority, Proof, Refusal, Source};

use crate::config::{Config, RoleSeed, TenantSeed, UserSeed};
use crate::console;

/// Bootstrap failure.
#[derive(Debug, thiserror::Error)]
#[error("bootstrap: {0}")]
pub struct BootstrapError(pub(crate) String);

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

impl From<AuditError> for BootstrapError {
    fn from(e: AuditError) -> Self {
        Self(e.to_string())
    }
}

/// Something is new in the configuration file, and nobody has approved it.
pub const NOT_ADDED: &str = "system.not_added";

/// Where records go, and who signs them.
#[derive(Debug, Clone, Copy)]
pub struct Target<'a> {
    /// The store as it is: a record that somebody has tampered with still
    /// exists, and must not be created again.
    pub raw: &'a dyn Store,
    /// Only genuine records.
    pub store: &'a dyn Store,
    /// Signs new ones, and knows which there were.
    pub authority: &'a dyn Authority,
    /// Says what was created.
    pub audit: &'a AuditLog,
    /// Create what is missing even if it was there before.
    pub again: bool,
    /// Whether there are operators, who approve whatever gives power away. What is new in
    /// the configuration file does.
    pub has_operators: bool,
}

impl Target<'_> {
    /// Whether to create this entry, which isn't in the store.
    fn may_create(&self, entry: &str, now: u64) -> Result<bool, BootstrapError> {
        if self.again {
            return Ok(true);
        }
        if !self.authority.was_created(entry.into())? {
            return self.may_add(entry, now);
        }
        let event = Event::new("system", "system.record_missing", Outcome::Failure);
        self.audit.record(now, event.detail("entry", entry))?;
        tracing::warn!(
            entry,
            "the configuration file has created this before, but it isn't in the store any more; \
             it is not created again unless you run `iams sign-records --accept`"
        );
        Ok(false)
    }

    /// Whether something in the configuration file that wasn't there before counts. Whoever
    /// can change the file could otherwise add an administrator.
    fn may_add(&self, entry: &str, now: u64) -> Result<bool, BootstrapError> {
        if self.again || !self.has_operators {
            return Ok(true);
        }
        let event = Event::new("system", NOT_ADDED, Outcome::Denied);
        self.audit.record(now, event.detail("entry", entry))?;
        tracing::error!(
            entry,
            "this is new in the configuration file, and the operators haven't approved it: run \
             `iams sign-records --accept`"
        );
        Ok(false)
    }

    /// On record before it is in the store.
    fn record(&self, entry: &str, in_tenant: TenantId, now: u64) -> Result<(), BootstrapError> {
        let event = Event::new("system", "system.record_created", Outcome::Success);
        let event = event.tenant(in_tenant).detail("entry", entry);
        self.audit.record(now, event)?;
        Ok(())
    }
}

/// Whoever has pasted it wrongly would otherwise hear that their password is wrong.
fn usable(what: &str, of: &str, hash: &str, from: &str) -> Result<(), BootstrapError> {
    is_usable(hash).then_some(()).ok_or_else(|| {
        BootstrapError(format!(
            "the {what} of the {of} is not a complete Argon2id hash: a part of it is missing, or \
             something else is with it. `iams {from}` makes one; copy all of the line that begins \
             with $argon2id$, and nothing else"
        ))
    })
}

fn organisation(slug: &str) -> String {
    format!("organisation {slug}")
}

pub(crate) fn role(slug: &str, name: &str) -> String {
    format!("role {slug}/{name}")
}

pub(crate) fn account(slug: &str, name: &str) -> String {
    format!("account {slug}/{name}")
}

pub(crate) fn application(slug: &str, id: &str) -> String {
    format!("application {slug}/{id}")
}

/// Where the console of an organisation is, which gets codes to sign in with.
fn console_at(slug: &str, uris: &[String]) -> String {
    format!("console of {slug} at {}", uris.join(" "))
}

/// A system that says who works there, with everything that it may.
fn source_entry(slug: &str, source: &Source) -> String {
    let Source {
        name,
        tenant: _,
        token_hash,
        expires,
        networks,
        email_domains,
        most_disabled,
        changes_addresses,
    } = source;
    let networks: Vec<_> = networks.iter().map(ToString::to_string).collect();
    let all = format!(
        "{token_hash} {expires} {networks:?} {email_domains:?} {most_disabled:?} {changes_addresses}"
    );
    format!("system {slug}/{name} ({})", hash::fingerprint(&all))
}

/// Everything in the configuration file, and whether the store has it, genuine
/// or not.
pub async fn entries(raw: &dyn Store, cfg: &Config) -> Result<Vec<(String, bool)>, BootstrapError> {
    let mut all = Vec::new();
    for seed in &cfg.tenants {
        let slug = validate::slug(&seed.slug)?;
        let tenant = raw.tenant_by_slug(&slug).await?.map(|t| t.id);
        all.push((organisation(&slug), tenant.is_some()));
        for r in &seed.roles {
            let name = validate::slug(&r.name)?;
            let there = match tenant {
                Some(id) => raw.role_by_name(id, &name).await?.is_some(),
                None => false,
            };
            all.push((role(&slug, &name), there));
        }
        for u in &seed.users {
            let name = validate::username(&u.username)?;
            let there = match tenant {
                Some(id) => raw.user_by_username(id, &name).await?.is_some(),
                None => false,
            };
            all.push((account(&slug, &name), there));
        }
        for c in &seed.clients {
            let there = raw.client(&c.client_id).await?.is_some();
            all.push((application(&slug, &c.client_id), there));
        }
    }
    Ok(all)
}

/// What is new in the configuration file, apart from [`entries`], and doesn't count until
/// the operators have approved it: where consoles are, and systems that say who works
/// there.
pub async fn waiting(to: Target<'_>, cfg: &Config) -> Result<Vec<String>, BootstrapError> {
    let mut all = Vec::new();
    if !to.has_operators {
        return Ok(all);
    }
    for seed in &cfg.tenants {
        if let Some((_, uris)) = moved_console(to, seed).await?
            && !uris.is_empty()
        {
            all.push(console_at(&seed.slug, &uris));
        }
    }
    for (entry, _) in configured_sources(to.store, cfg).await? {
        if !to.authority.was_created(entry.clone())? {
            all.push(entry);
        }
    }
    Ok(all)
}

/// Apply every `[[tenants]]` entry.
pub async fn apply(to: Target<'_>, cfg: &Config, now: u64) -> Result<(), BootstrapError> {
    for (entry, is_there) in entries(to.raw, cfg).await? {
        if is_there {
            to.authority.note_created(entry)?;
        }
    }
    for seed in &cfg.tenants {
        apply_tenant(to, seed, now).await?;
        move_console(to, seed, now).await?;
    }
    Ok(())
}

/// Send people to the console where it is now, and nowhere if there is none any
/// more. Somebody else may have the old address by then.
async fn move_console(to: Target<'_>, seed: &TenantSeed, now: u64) -> Result<(), BootstrapError> {
    let Some((before, redirect_uris)) = moved_console(to, seed).await? else {
        return Ok(());
    };
    let id = before.client_id.clone();
    let entry = console_at(&seed.slug, &redirect_uris);
    // Nowhere is always safe.
    if !redirect_uris.is_empty() && !to.may_add(&entry, now)? {
        return Ok(());
    }
    let at = redirect_uris.join(" ");
    let after = OAuthClient {
        redirect_uris,
        ..before.clone()
    };
    let tenant = before.tenant_id;
    let after = match to
        .authority
        .change_client(Some(before), after, Proof::Setup)
    {
        Err(Refusal::Outdated) => {
            tracing::error!(
                client = %id,
                "IAMS hasn't signed this application as the store has it, so nobody can use it, and \
                 it doesn't get its new address; `iams sign-records` shows it"
            );
            return Ok(());
        }
        after => after?,
    };
    let event = Event::new("system", "system.console_moved", Outcome::Success);
    let event = event.tenant(tenant).target(&id).detail("to", at);
    to.audit.record(now, event)?;
    to.store.update_client(after).await?;
    Ok(())
}

/// The console of this organisation, and where it is now, if that is somewhere else.
async fn moved_console(
    to: Target<'_>,
    seed: &TenantSeed,
) -> Result<Option<(OAuthClient, Vec<String>)>, BootstrapError> {
    let id = console::client_id(&seed.slug);
    let Some(before) = to.store.client(&id).await? else {
        return Ok(None);
    };
    let wanted = seed.clients.iter().find(|c| c.client_id == id);
    let redirect_uris = wanted.map_or_else(Vec::new, |c| c.redirect_uris.clone());
    Ok((before.redirect_uris != redirect_uris).then_some((before, redirect_uris)))
}

/// The systems that say who works there. The authority learns of them now or never.
pub async fn sources(
    to: Target<'_>,
    cfg: &Config,
    now: u64,
) -> Result<Vec<Source>, BootstrapError> {
    let mut all = Vec::new();
    for (entry, source) in configured_sources(to.store, cfg).await? {
        if !to.authority.was_created(entry.clone())? {
            if !to.may_add(&entry, now)? {
                continue;
            }
            to.authority.note_created(entry)?;
        }
        to.authority.add_source(source.clone())?;
        all.push(source);
    }
    Ok(all)
}

async fn configured_sources(
    store: &dyn Store,
    cfg: &Config,
) -> Result<Vec<(String, Source)>, BootstrapError> {
    let mut all = Vec::new();
    for seed in &cfg.tenants {
        let slug = validate::slug(&seed.slug)?;
        for p in &seed.provisioning {
            let Some(tenant) = store.tenant_by_slug(&slug).await? else {
                tracing::warn!(source = %p.name, "there is no organisation {slug}");
                continue;
            };
            let expires = p.expires_at();
            let expires =
                expires.ok_or_else(|| BootstrapError(format!("{}: no such day", p.name)))?;
            let source = Source {
                name: p.name.clone(),
                tenant: tenant.id,
                token_hash: p.token_hash.clone(),
                expires,
                networks: validate::networks(&p.networks)?,
                email_domains: p.email_domains.clone(),
                most_disabled: p.most_disabled_per_hour,
                changes_addresses: p.change_addresses,
            };
            all.push((source_entry(&slug, &source), source));
        }
    }
    Ok(all)
}

async fn apply_tenant(to: Target<'_>, seed: &TenantSeed, now: u64) -> Result<(), BootstrapError> {
    let Target {
        raw,
        store,
        authority,
        ..
    } = to;
    // Asked first, `store` reports what is there but not genuine. That must not
    // be created again.
    let slug = validate::slug(&seed.slug)?;
    let tenant = match store.tenant_by_slug(&slug).await? {
        Some(t) => t,
        None => {
            let entry = organisation(&slug);
            if !to.may_create(&entry, now)? {
                return Ok(());
            }
            let t = Tenant {
                id: TenantId::generate(),
                slug: slug.clone(),
                name: validate::display_text("tenant name", &seed.name)?,
                created_at: now,
            };
            to.record(&entry, t.id, now)?;
            store.create_tenant(t.clone()).await?;
            authority.note_created(entry)?;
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
        let entry = role(&slug, &name);
        if !to.may_create(&entry, now)? {
            continue;
        }
        let permissions = r
            .permissions
            .iter()
            .map(|p| Permission::parse(p).map_err(|e| BootstrapError(e.to_string())))
            .collect::<Result<BTreeSet<_>, _>>()?;
        let new = Role {
            id: RoleId::generate(),
            tenant_id: tenant.id,
            name: name.clone(),
            description: r.description.clone(),
            permissions,
            created_at: now,
            card: Card::default(),
        };
        let new = authority.sign_role(new, Proof::Setup)?;
        to.record(&entry, tenant.id, now)?;
        store.create_role(new).await?;
        authority.note_created(entry)?;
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
        let entry = account(&slug, name);
        if !to.may_create(&entry, now)? {
            continue;
        }
        let Some(roles) = roles_of(to, tenant.id, seed, u).await? else {
            tracing::warn!(entry, "not created, because one of its roles is missing");
            continue;
        };
        let mut user = User::new(tenant.id, username.clone(), now);
        user.email = u.email.as_deref().map(validate::email).transpose()?;
        user.display_name = u
            .display_name
            .as_deref()
            .map(|d| validate::display_text("display_name", d))
            .transpose()?;
        if let Some(hash) = &u.password_hash {
            usable("password_hash", &entry, hash, "hash-password")?;
        }
        user.password_hash = u.password_hash.clone();
        if u.password_hash.as_deref().is_some_and(is_weak) {
            tracing::warn!(tenant = %slug, user = %username,
                "the password hash in the configuration file is a weak one; it gets replaced when \
                 this user signs in, but not in the file");
        }
        user.for_emergencies = u.for_emergencies;
        user.roles = roles;
        let user = authority.change_user(None, Box::new(user), Proof::Setup)?;
        to.record(&entry, tenant.id, now)?;
        store.create_user(*user).await?;
        authority.note_created(entry)?;
        tracing::info!(tenant = %slug, user = %username, "created user");
    }

    for c in &seed.clients {
        if store.client(&c.client_id).await?.is_some() || raw.client(&c.client_id).await?.is_some()
        {
            continue;
        }
        let entry = application(&slug, &c.client_id);
        if !to.may_create(&entry, now)? {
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
        let only = [SCOPE_OPENID.to_string()];
        let scopes = if c.saml.is_some() {
            &only[..]
        } else {
            c.scopes.as_deref().unwrap_or_default()
        };
        let allowed_scopes = scopes
            .iter()
            .map(|s| validate::scope(s))
            .collect::<Result<BTreeSet<_>, _>>()?;
        let kind = match (&c.saml, &c.secret_hash) {
            (Some(saml), _) => ClientKind::Saml(saml.clone()),
            (None, Some(h)) => {
                usable("secret_hash", &entry, h, "new-client-secret")?;
                ClientKind::Confidential {
                    secret_hash: h.clone(),
                }
            }
            (None, None) if c.keys.is_empty() => ClientKind::Public,
            (None, None) => {
                let keys = ClientKey::all(&c.keys)
                    .map_err(|e| BootstrapError(format!("client {}: {e}", c.client_id)))?;
                ClientKind::Keys {
                    keys: keys.iter().map(|k| k.jwk().to_string()).collect(),
                }
            }
        };
        let client = OAuthClient {
            client_id: c.client_id.clone(),
            tenant_id: tenant.id,
            name: validate::display_text("client name", &c.name)?,
            kind,
            redirect_uris,
            allowed_scopes,
            backchannel_logout_uri: match &c.backchannel_logout_uri {
                Some(uri) => Some(validate::backchannel_logout_uri(uri, &c.redirect_uris)?),
                None => None,
            },
            networks: validate::networks(&c.networks)?,
            post_logout_redirect_uris: validate::post_logout_redirect_uris(
                &c.post_logout_redirect_uris,
            )?,
            own_sign_in: c.own_sign_in,
            created_at: now,
            card: Card::default(),
        };
        let client = authority.change_client(None, client, Proof::Setup)?;
        to.record(&entry, tenant.id, now)?;
        store.create_client(client).await?;
        authority.note_created(entry)?;
        tracing::info!(tenant = %slug, client = %c.client_id, "registered client");
    }
    Ok(())
}

/// The roles that the configuration file gives to a new account. Nothing if one
/// of them should be there and isn't, or not as IAMS has written it. Whoever
/// has done that to it must not be able to keep IAMS from starting.
async fn roles_of(
    to: Target<'_>,
    tenant: TenantId,
    seed: &TenantSeed,
    user: &UserSeed,
) -> Result<Option<BTreeSet<RoleId>>, BootstrapError> {
    let mut ids = BTreeSet::new();
    for role_name in &user.roles {
        let name = validate::slug(role_name)?;
        if let Some(role) = to.store.role_by_name(tenant, &name).await? {
            ids.insert(role.id);
            continue;
        }
        let is_configured = |r: &RoleSeed| validate::slug(&r.name).as_ref() == Ok(&name);
        if seed.roles.iter().any(is_configured) {
            return Ok(None);
        }
        return Err(BootstrapError(format!(
            "user {}: unknown role {role_name}",
            user.username
        )));
    }
    Ok(Some(ids))
}
