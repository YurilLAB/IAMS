//! Tenant administration API (`/admin/v1`).
//!
//! Every call needs an access token with the `iams:admin` scope *and* the
//! caller must hold the specific permission, evaluated live against their
//! current roles. Admins can never hand out permissions they do not hold.

use std::collections::BTreeSet;

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use iams_audit::{Event, Outcome};
use iams_core::model::{ClientKind, OAuthClient, Role, User, UserStatus};
use iams_core::permission::builtin;
use iams_core::{Permission, RoleId, UserId, rbac, validate};
use iams_crypto::{b64, random};
use iams_oidc::SCOPE_ADMIN;
use iams_oidc::bearer::Authenticated;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::app::Shared;
use crate::http::{ApiError, ClientIp, authorization};
use crate::routes::UserView;

/// Admin routes.
pub fn router() -> Router<Shared> {
    Router::new()
        .route("/users", get(list_users).post(create_user))
        .route("/users/{id}", get(get_user))
        .route("/users/{id}/disable", post(disable_user))
        .route("/users/{id}/enable", post(enable_user))
        .route("/users/{id}/unlock", post(unlock_user))
        .route("/users/{id}/mfa/reset", post(reset_mfa))
        .route("/users/{id}/roles", post(assign_role))
        .route("/users/{id}/roles/{role}", delete(remove_role))
        .route("/roles", get(list_roles).post(create_role))
        .route("/clients", get(list_clients).post(create_client))
        .route("/clients/{id}/rotate-secret", post(rotate_client_secret))
}

struct Admin {
    auth: Authenticated,
    roles: Vec<Role>,
    ip: Option<String>,
}

impl Admin {
    async fn load(s: &Shared, headers: &HeaderMap, ip: Option<String>) -> Result<Self, ApiError> {
        let auth = s
            .provider
            .authenticate_bearer(authorization(headers), SCOPE_ADMIN)
            .await?
            .map_err(ApiError::bearer)?;
        let roles = s.provider.store.list_roles(auth.user.tenant_id).await?;
        Ok(Self { auth, roles, ip })
    }

    fn tenant(&self) -> iams_core::TenantId {
        self.auth.user.tenant_id
    }

    fn event(&self, action: &str, outcome: Outcome) -> Event {
        Event::new(self.auth.user.id.to_string(), action, outcome)
            .tenant(self.tenant())
            .ip(self.ip.clone())
            .detail("client_id", &self.auth.claims.client_id)
    }

    /// Require a built-in permission; audit denials.
    fn require(&self, s: &Shared, permission: &str) -> Result<(), ApiError> {
        let p = Permission::parse(permission).map_err(|e| ApiError::internal(&e))?;
        match rbac::authorize(&self.auth.user, &self.roles, self.tenant(), &p) {
            rbac::Decision::Allow(_) => Ok(()),
            rbac::Decision::Deny(reason) => {
                s.provider.record(
                    self.event("authz.denied", Outcome::Denied)
                        .detail("permission", permission)
                        .detail("reason", format!("{reason:?}")),
                )?;
                Err(ApiError::forbidden())
            }
        }
    }

    /// Escalation guard: the caller must already hold everything in `wanted`.
    fn require_covers<'a>(
        &self,
        s: &Shared,
        wanted: impl IntoIterator<Item = &'a Permission>,
    ) -> Result<(), ApiError> {
        if let Some(p) = rbac::first_uncovered(&self.auth.user, &self.roles, self.tenant(), wanted)
        {
            s.provider.record(
                self.event("authz.escalation_blocked", Outcome::Denied)
                    .detail("permission", p),
            )?;
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden",
                format!("you cannot grant {p}, which you do not hold yourself"),
            ));
        }
        Ok(())
    }

    /// Privilege boundary for actions *on* another account (disable, enable,
    /// MFA reset): the caller must already hold every permission the target
    /// holds, so a helpdesk role cannot lock out or re-enable its superiors.
    fn require_authority_over(&self, s: &Shared, target: &User) -> Result<(), ApiError> {
        let target_perms: Vec<&Permission> =
            rbac::effective_roles(target, &self.roles, self.tenant())
                .flat_map(|r| r.permissions.iter())
                .collect();
        if let Some(p) =
            rbac::first_uncovered(&self.auth.user, &self.roles, self.tenant(), target_perms)
        {
            s.provider.record(
                self.event("authz.target_out_of_reach", Outcome::Denied)
                    .target(target.id)
                    .detail("permission", p),
            )?;
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden",
                "you cannot manage an account that holds permissions you do not",
            ));
        }
        Ok(())
    }

    async fn user_in_tenant(&self, s: &Shared, id: &str) -> Result<User, ApiError> {
        let id: UserId = id.parse().map_err(|_| ApiError::not_found("user"))?;
        s.provider
            .store
            .user(id)
            .await?
            .filter(|u| u.tenant_id == self.tenant())
            .ok_or_else(|| ApiError::not_found("user"))
    }
}

fn body<T>(json: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    json.map(|Json(v)| v)
        .map_err(|e| ApiError::bad_request(e.body_text()))
}

async fn list_users(
    State(s): State<Shared>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &headers, ip).await?;
    admin.require(&s, builtin::USERS_READ)?;
    let now = s.provider.now();
    let users: Vec<UserView> = s
        .provider
        .store
        .list_users(admin.tenant())
        .await?
        .iter()
        .map(|u| UserView::new(u, now))
        .collect();
    Ok(Json(users).into_response())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateUser {
    username: String,
    email: Option<String>,
    display_name: Option<String>,
    password: Option<String>,
    #[serde(default)]
    roles: Vec<String>,
}

async fn create_user(
    State(s): State<Shared>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    json: Result<Json<CreateUser>, JsonRejection>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &headers, ip).await?;
    admin.require(&s, builtin::USERS_WRITE)?;
    let req = body(json)?;
    let now = s.provider.now();

    let username =
        validate::username(&req.username).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let mut user = User::new(admin.tenant(), username, now);
    user.email = req
        .email
        .as_deref()
        .map(validate::email)
        .transpose()
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    user.display_name = req
        .display_name
        .as_deref()
        .map(|d| validate::display_text("display_name", d))
        .transpose()
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    if let Some(pw) = &req.password {
        s.password_policy
            .check(pw, &user.username)
            .map_err(|e| ApiError::bad_request(e.to_string()))?;
        user.password_hash = Some(s.provider.hash_secret(pw).await?);
    }
    if !req.roles.is_empty() {
        admin.require(&s, builtin::ROLES_ASSIGN)?;
        for name in &req.roles {
            let role = admin
                .roles
                .iter()
                .find(|r| &r.name == name)
                .ok_or_else(|| ApiError::not_found("role"))?;
            admin.require_covers(&s, role.permissions.iter())?;
            user.roles.insert(role.id);
        }
    }
    s.provider.store.create_user(user.clone()).await?;
    s.provider.record(
        admin
            .event("admin.user_created", Outcome::Success)
            .target(user.id),
    )?;
    Ok((StatusCode::CREATED, Json(UserView::new(&user, now))).into_response())
}

async fn set_status(
    s: Shared,
    ip: Option<String>,
    headers: HeaderMap,
    id: String,
    status: UserStatus,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &headers, ip).await?;
    admin.require(&s, builtin::USERS_WRITE)?;
    let mut user = admin.user_in_tenant(&s, &id).await?;
    if user.id == admin.auth.user.id && status == UserStatus::Disabled {
        return Err(ApiError::bad_request("you cannot disable your own account"));
    }
    admin.require_authority_over(&s, &user)?;
    user.status = status;
    user.updated_at = s.provider.now();
    if status == UserStatus::Disabled {
        user.revoke_access_tokens(s.provider.now());
    }
    s.provider.store.update_user(user.clone()).await?;
    let mut revoked = 0;
    if status == UserStatus::Disabled {
        revoked = s.provider.store.revoke_user_tokens(user.id).await?;
    }
    let action = match status {
        UserStatus::Disabled => "admin.user_disabled",
        UserStatus::Active => "admin.user_enabled",
    };
    s.provider.record(
        admin
            .event(action, Outcome::Success)
            .target(user.id)
            .detail("revoked_refresh_tokens", revoked),
    )?;
    let user = s
        .provider
        .store
        .user(user.id)
        .await?
        .ok_or_else(|| ApiError::not_found("user"))?;
    Ok(Json(UserView::new(&user, s.provider.now())).into_response())
}

async fn disable_user(
    State(s): State<Shared>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    set_status(s, ip, headers, id, UserStatus::Disabled).await
}

async fn enable_user(
    State(s): State<Shared>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    set_status(s, ip, headers, id, UserStatus::Active).await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssignRole {
    role: String,
}

async fn assign_role(
    State(s): State<Shared>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Path(id): Path<String>,
    json: Result<Json<AssignRole>, JsonRejection>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &headers, ip).await?;
    admin.require(&s, builtin::ROLES_ASSIGN)?;
    let req = body(json)?;
    let role = admin
        .roles
        .iter()
        .find(|r| r.name == req.role)
        .ok_or_else(|| ApiError::not_found("role"))?;
    admin.require_covers(&s, role.permissions.iter())?;
    let mut user = admin.user_in_tenant(&s, &id).await?;
    user.roles.insert(role.id);
    user.updated_at = s.provider.now();
    s.provider.store.update_user(user.clone()).await?;
    s.provider.record(
        admin
            .event("admin.role_assigned", Outcome::Success)
            .target(user.id)
            .detail("role", &role.name),
    )?;
    Ok(Json(UserView::new(&user, s.provider.now())).into_response())
}

#[derive(Debug, Serialize)]
struct RoleView {
    id: String,
    name: String,
    description: Option<String>,
    permissions: Vec<String>,
}

impl From<&Role> for RoleView {
    fn from(r: &Role) -> Self {
        Self {
            id: r.id.to_string(),
            name: r.name.clone(),
            description: r.description.clone(),
            permissions: r.permissions.iter().map(ToString::to_string).collect(),
        }
    }
}

async fn list_roles(
    State(s): State<Shared>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &headers, ip).await?;
    admin.require(&s, builtin::ROLES_READ)?;
    let roles: Vec<RoleView> = admin.roles.iter().map(RoleView::from).collect();
    Ok(Json(roles).into_response())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateRole {
    name: String,
    description: Option<String>,
    permissions: Vec<String>,
}

async fn create_role(
    State(s): State<Shared>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    json: Result<Json<CreateRole>, JsonRejection>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &headers, ip).await?;
    admin.require(&s, builtin::ROLES_WRITE)?;
    let req = body(json)?;
    let name = validate::slug(&req.name).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let permissions = req
        .permissions
        .iter()
        .map(|p| Permission::parse(p).map_err(|e| ApiError::bad_request(e.to_string())))
        .collect::<Result<BTreeSet<_>, _>>()?;
    admin.require_covers(&s, permissions.iter())?;
    let role = Role {
        id: RoleId::generate(),
        tenant_id: admin.tenant(),
        name,
        description: req
            .description
            .as_deref()
            .map(|d| validate::display_text("description", d))
            .transpose()
            .map_err(|e| ApiError::bad_request(e.to_string()))?,
        permissions,
        created_at: s.provider.now(),
    };
    s.provider.store.create_role(role.clone()).await?;
    s.provider.record(
        admin
            .event("admin.role_created", Outcome::Success)
            .target(role.id)
            .detail("name", &role.name),
    )?;
    Ok((StatusCode::CREATED, Json(RoleView::from(&role))).into_response())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateClient {
    name: String,
    #[serde(default)]
    public: bool,
    redirect_uris: Vec<String>,
    scopes: Vec<String>,
}

async fn create_client(
    State(s): State<Shared>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    json: Result<Json<CreateClient>, JsonRejection>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &headers, ip).await?;
    admin.require(&s, builtin::CLIENTS_WRITE)?;
    let req = body(json)?;
    let bad = |e: validate::InvalidInput| ApiError::bad_request(e.to_string());
    if req.redirect_uris.is_empty() || req.redirect_uris.len() > 20 {
        return Err(ApiError::bad_request(
            "between 1 and 20 redirect_uris are required",
        ));
    }
    let redirect_uris = req
        .redirect_uris
        .iter()
        .map(|u| validate::redirect_uri(u))
        .collect::<Result<Vec<_>, _>>()
        .map_err(bad)?;
    let allowed_scopes = req
        .scopes
        .iter()
        .map(|sc| validate::scope(sc))
        .collect::<Result<BTreeSet<_>, _>>()
        .map_err(bad)?;
    let client_id = format!("c_{}", b64::encode(*random::bytes::<16>()));
    let (kind, secret) = if req.public {
        (ClientKind::Public, None)
    } else {
        let secret = random::token();
        (
            ClientKind::Confidential {
                secret_hash: s.provider.hash_secret(&secret).await?,
            },
            Some(secret),
        )
    };
    s.provider
        .store
        .create_client(OAuthClient {
            client_id: client_id.clone(),
            tenant_id: admin.tenant(),
            name: validate::display_text("name", &req.name).map_err(bad)?,
            kind,
            redirect_uris,
            allowed_scopes,
            created_at: s.provider.now(),
        })
        .await?;
    s.provider.record(
        admin
            .event("admin.client_created", Outcome::Success)
            .target(&client_id)
            .detail("public", req.public),
    )?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "client_id": client_id,
            "client_secret": secret,
            "note": "the client secret is shown only once; store it securely",
        })),
    )
        .into_response())
}

async fn get_user(
    State(s): State<Shared>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &headers, ip).await?;
    admin.require(&s, builtin::USERS_READ)?;
    let user = admin.user_in_tenant(&s, &id).await?;
    Ok(Json(UserView::new(&user, s.provider.now())).into_response())
}

async fn unlock_user(
    State(s): State<Shared>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &headers, ip).await?;
    admin.require(&s, builtin::USERS_WRITE)?;
    let mut user = admin.user_in_tenant(&s, &id).await?;
    admin.require_authority_over(&s, &user)?;
    user.unlock(s.provider.now());
    s.provider.store.update_user(user.clone()).await?;
    s.provider.record(
        admin
            .event("admin.user_unlocked", Outcome::Success)
            .target(user.id),
    )?;
    let user = s
        .provider
        .store
        .user(user.id)
        .await?
        .ok_or_else(|| ApiError::not_found("user"))?;
    Ok(Json(UserView::new(&user, s.provider.now())).into_response())
}

/// Helpdesk MFA reset. Sensitive (a classic social-engineering target), so it
/// needs its own permission, authority over the target, a recent sign-in by
/// the admin, and it is never allowed on yourself (use the account API).
async fn reset_mfa(
    State(s): State<Shared>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &headers, ip).await?;
    admin.require(&s, builtin::USERS_MFA_RESET)?;
    let now = s.provider.now();
    if !admin
        .auth
        .signed_in_recently(now, s.provider.config.step_up_max_age)
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "login_required",
            "sign in again to reset another user's MFA (recent authentication required)",
        ));
    }
    let mut user = admin.user_in_tenant(&s, &id).await?;
    if user.id == admin.auth.user.id {
        return Err(ApiError::bad_request(
            "use the account API to change your own MFA",
        ));
    }
    admin.require_authority_over(&s, &user)?;
    user.mfa = iams_core::model::MfaState::default();
    user.revoke_access_tokens(now);
    s.provider.store.update_user(user.clone()).await?;
    let revoked = s.provider.store.revoke_user_tokens(user.id).await?;
    s.provider.record(
        admin
            .event("admin.mfa_reset", Outcome::Success)
            .target(user.id)
            .detail("revoked_refresh_tokens", revoked),
    )?;
    let user = s
        .provider
        .store
        .user(user.id)
        .await?
        .ok_or_else(|| ApiError::not_found("user"))?;
    Ok(Json(UserView::new(&user, now)).into_response())
}

async fn remove_role(
    State(s): State<Shared>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Path((id, role_name)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &headers, ip).await?;
    admin.require(&s, builtin::ROLES_ASSIGN)?;
    let role = admin
        .roles
        .iter()
        .find(|r| r.name == role_name)
        .ok_or_else(|| ApiError::not_found("role"))?;
    admin.require_covers(&s, role.permissions.iter())?;
    let mut user = admin.user_in_tenant(&s, &id).await?;
    admin.require_authority_over(&s, &user)?;
    if !user.roles.remove(&role.id) {
        return Err(ApiError::not_found("role assignment"));
    }
    user.updated_at = s.provider.now();
    s.provider.store.update_user(user.clone()).await?;
    s.provider.record(
        admin
            .event("admin.role_removed", Outcome::Success)
            .target(user.id)
            .detail("role", &role.name),
    )?;
    Ok(Json(UserView::new(&user, s.provider.now())).into_response())
}

#[derive(Debug, Serialize)]
struct ClientView {
    client_id: String,
    name: String,
    public: bool,
    redirect_uris: Vec<String>,
    scopes: Vec<String>,
    created_at: u64,
}

async fn list_clients(
    State(s): State<Shared>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &headers, ip).await?;
    admin.require(&s, builtin::CLIENTS_READ)?;
    let clients: Vec<ClientView> = s
        .provider
        .store
        .list_clients(admin.tenant())
        .await?
        .into_iter()
        .map(|c| ClientView {
            public: c.is_public(),
            client_id: c.client_id,
            name: c.name,
            redirect_uris: c.redirect_uris,
            scopes: c.allowed_scopes.into_iter().collect(),
            created_at: c.created_at,
        })
        .collect();
    Ok(Json(clients).into_response())
}

async fn rotate_client_secret(
    State(s): State<Shared>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &headers, ip).await?;
    admin.require(&s, builtin::CLIENTS_WRITE)?;
    let mut client = s
        .provider
        .store
        .client(&id)
        .await?
        .filter(|c| c.tenant_id == admin.tenant())
        .ok_or_else(|| ApiError::not_found("client"))?;
    if client.is_public() {
        return Err(ApiError::bad_request("public clients have no secret"));
    }
    let secret = random::token();
    client.kind = ClientKind::Confidential {
        secret_hash: s.provider.hash_secret(&secret).await?,
    };
    s.provider.store.update_client(client.clone()).await?;
    s.provider.record(
        admin
            .event("admin.client_secret_rotated", Outcome::Success)
            .target(&client.client_id),
    )?;
    Ok(Json(json!({
        "client_id": client.client_id,
        "client_secret": secret,
        "note": "the previous secret stopped working immediately; this one is shown only once",
    }))
    .into_response())
}
