//! Tenant administration API (`/admin/v1`).
//!
//! The API is split into areas that a break-in has to get through one by one:
//!
//! | Area | Scope | Opens |
//! | --- | --- | --- |
//! | users | `iams:admin:users` | accounts: create, disable, unlock, e-mail, hand over |
//! | recovery | `iams:admin:recovery` | resetting someone's second factors |
//! | roles | `iams:admin:roles` | defining and assigning roles |
//! | clients | `iams:admin:clients` | registering applications |
//!
//! Every call has to pass all of these:
//!
//! 1. a token for **this area**; no token opens two, and none works for
//!    somebody who doesn't have the application's key (if it has one), or who
//!    is in another network;
//! 2. a sign-in with a **second factor**, no more than a few hours ago;
//! 3. the specific **permission**, checked live against the caller's roles.
//!
//! and every change, in addition:
//!
//! 4. a **recent** sign-in, so a stolen or refreshed token can only read;
//! 5. room in the administrator's hourly **budget** of changes;
//! 6. authority: nobody hands out permissions they don't hold, or touches an
//!    account that holds more than they do;
//! 7. if so configured, the **approval** of a second administrator for changes
//!    that grant access (see `security.admin_require_approval`), or of operators on other
//!    computers for whatever makes an administrator (see `operators.administrators`).
//!
//! Changes that could be a foothold are also reported to the administrator
//! whose account made them.

#[cfg(target_os = "linux")]
pub mod grant;

use std::collections::BTreeSet;

use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use iams_audit::{Event, Outcome};
use iams_core::model::{
    Card, ClientKind, OAuthClient, Opening, Provisioned, Role, User, UserStatus,
};
use iams_core::permission::builtin;
use iams_core::saml::Saml;
use iams_core::{Permission, RoleId, StoreError, UserId, rbac, validate};
use iams_crypto::Secret;
use iams_crypto::client_key::ClientKey;
use iams_crypto::issued::Kind;
use iams_oidc::alert::{AlertKind, Visitor};
use iams_oidc::authority::Proof;
use iams_oidc::bearer::Authenticated;
use iams_oidc::defence::ADMINISTRATOR_NOT_APPROVED;
use iams_oidc::discovery::{SAML_METADATA_PATH, SAML_SSO_PATH, path_of};
use iams_oidc::{
    ProviderError, SCOPE_ADMIN_CLIENTS, SCOPE_ADMIN_RECOVERY, SCOPE_ADMIN_ROLES, SCOPE_ADMIN_USERS,
    SCOPE_OPENID,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::app::Shared;
use crate::http::{ApiError, Credentials, Who};
use crate::logout;
use crate::routes::UserView;

/// Admin routes.
pub fn router() -> Router<Shared> {
    Router::new()
        .route("/users", get(list_users).post(create_user))
        .route("/users/{id}", get(get_user))
        .route("/users/{id}/disable", post(disable_user))
        .route("/users/{id}/enable", post(enable_user))
        .route("/users/{id}/for-emergencies", put(keep_for_emergencies))
        .route(
            "/users/{id}/provisioned-by",
            put(hand_over).delete(take_back),
        )
        .route("/users/{id}/unlock", post(unlock_user))
        .route("/users/{id}/email", put(set_email))
        .route("/users/{id}/invite", post(invite_user))
        .route("/users/{id}/mfa/reset", post(reset_mfa))
        .route("/users/{id}/roles", post(assign_role))
        .route("/users/{id}/roles/{role}", delete(remove_role))
        .route("/roles", get(list_roles).post(create_role))
        .route("/clients", get(list_clients).post(create_client))
        .route("/clients/{id}/rotate-secret", post(rotate_client_secret))
        .route("/clients/{id}/jwks", put(change_client_keys))
        .route(
            "/clients/{id}/backchannel-logout-uri",
            put(change_logout_uri),
        )
        .route("/clients/{id}/networks", put(change_networks))
        .route(
            "/clients/{id}/post-logout-redirect-uris",
            put(change_ways_back),
        )
        .route("/clients/{id}/own-sign-in", put(change_own_sign_in))
        .route("/clients/{id}/saml", get(show_saml).put(change_saml))
        .route("/policies", get(list_policies))
        .merge(super::approvals::router())
}

pub(super) struct Admin {
    pub(super) auth: Authenticated,
    /// Their account with the roles that count: without those for administrators that
    /// operators should have approved, and haven't.
    pub(super) acting: User,
    pub(super) roles: Vec<Role>,
    pub(super) visitor: Visitor,
}

impl Admin {
    /// Authenticate a call with a token for any area, and say which one it is.
    pub(super) async fn load_any(
        s: &Shared,
        credentials: &Credentials,
        visitor: Visitor,
    ) -> Result<(Self, &'static str), ApiError> {
        let area = s
            .provider
            .admin_area(credentials.presented().authorization)
            .unwrap_or(SCOPE_ADMIN_USERS);
        let admin = Self::load(s, credentials, visitor, area).await?;
        Ok((admin, area))
    }

    /// Authenticate a call to the area opened by `scope`.
    async fn load(
        s: &Shared,
        credentials: &Credentials,
        visitor: Visitor,
        scope: &'static str,
    ) -> Result<Self, ApiError> {
        let auth = s
            .provider
            .authenticate_bearer(credentials.presented(), scope)
            .await?
            .map_err(ApiError::bearer)?;
        let config = &s.provider.config;
        if config.admin_requires_mfa && !auth.used_mfa() {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "mfa_required",
                "sign in with a passkey, or with a second factor, to use the admin API",
            ));
        }
        if config.admin_requires_passkey && !auth.claims.used_passkey() {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "passkey_required",
                "sign in with a passkey to use the admin API",
            ));
        }
        if config.admin_requires_dpop && auth.claims.cnf.is_none() {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "dpop_required",
                "the admin API takes an application that uses DPoP",
            ));
        }
        if !auth.signed_in_recently(s.provider.now(), config.admin_session_max_age) {
            return Err(ApiError::login_required());
        }
        let is_at_work = s.show_at_work(&auth.token).await;
        let roles = s.provider.store.list_roles(auth.user.tenant_id).await?;
        let admin = Self {
            acting: approved(s, &auth.user, &roles),
            auth,
            roles,
            visitor,
        };
        if admin.acting.roles != admin.auth.user.roles && !admin.has_any(s.provider.now()) {
            return Err(admin.not_approved(s)?);
        }
        if !is_at_work && admin.has_any(s.provider.now()) {
            // They have just lost their role, or the database is in trouble. The
            // porter would take what comes next for something else.
            return Err(StoreError::Conflict("administrator".into()).into());
        }
        Ok(admin)
    }

    /// Whether they may do anything here.
    fn has_any(&self, now: u64) -> bool {
        let (user, roles) = (&self.acting, &self.roles);
        let is_allowed = |permission: &&str| {
            let permission = Permission::parse(permission).ok();
            permission
                .is_some_and(|p| rbac::authorize(user, roles, self.tenant(), &p, now).is_allowed())
        };
        builtin::ALL.iter().any(is_allowed)
    }

    /// They have a role for administrators, and nobody has approved it who has to.
    fn not_approved(&self, s: &Shared) -> Result<ApiError, ApiError> {
        let missing = self
            .roles
            .iter()
            .filter(|r| self.auth.user.roles.contains(&r.id) && !self.acting.roles.contains(&r.id));
        let missing: Vec<_> = missing.map(|r| r.name.as_str()).collect();
        s.provider.record(
            self.event(ADMINISTRATOR_NOT_APPROVED, Outcome::Denied)
                .target(self.auth.user.id)
                .detail("username", &self.auth.user.username)
                .detail("roles", missing.join(" ")),
        )?;
        Ok(ApiError::new(
            StatusCode::FORBIDDEN,
            "operators_required",
            "the operators haven't approved that you are an administrator; `iams administrators` \
             on the machine that IAMS runs on says what is missing",
        ))
    }

    /// What they get to see of an account.
    pub(super) fn view(&self, s: &Shared, user: &User) -> UserView {
        UserView::for_admin(user, &self.roles, s.provider.now())
    }

    pub(super) fn tenant(&self) -> iams_core::TenantId {
        self.auth.user.tenant_id
    }

    pub(super) fn event(&self, action: &str, outcome: Outcome) -> Event {
        Event::new(self.auth.user.id.to_string(), action, outcome)
            .tenant(self.tenant())
            .ip(self.visitor.ip.clone())
            .detail("client_id", &self.auth.claims.client_id)
    }

    /// Require a built-in permission; audit denials.
    pub(super) fn require(&self, s: &Shared, permission: &str) -> Result<(), ApiError> {
        let p = Permission::parse(permission).map_err(|e| ApiError::internal(&e))?;
        let now = s.provider.now();
        match rbac::authorize(&self.acting, &self.roles, self.tenant(), &p, now) {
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

    /// Everything a change needs on top of reading: the permission, a recent
    /// sign-in, and room in the hourly budget.
    pub(super) async fn require_change(
        &self,
        s: &Shared,
        permission: &str,
    ) -> Result<(), ApiError> {
        self.require(s, permission)?;
        let p = &s.provider;
        if !self
            .auth
            .signed_in_recently(p.now(), p.config.step_up_max_age)
        {
            return Err(ApiError::login_required());
        }
        // One for all instances, and it is still there after a restart.
        let budget = format!("changes of {}", self.auth.user.id);
        if let Some(most) = s.admin_budget
            && let Some(wait) = p.store.spend(&budget, most, 3600, p.now()).await?
        {
            p.record(
                self.event("authz.change_budget_spent", Outcome::Denied)
                    .detail("permission", permission),
            )?;
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "too_many_changes",
                format!("this account has made too many changes; try again in {wait} s"),
            ));
        }
        Ok(())
    }

    /// For the authority, which decides by the same rules once more. It wants
    /// to know what the roles of an account stand for before that is touched.
    pub(super) fn proof(&self, target: Option<&User>, given: Option<RoleId>) -> Proof {
        let theirs = target.iter().flat_map(|t| &t.roles).copied().chain(given);
        let matter: BTreeSet<RoleId> = theirs.chain(self.auth.user.roles.clone()).collect();
        let roles = self.roles.iter().filter(|r| matter.contains(&r.id));
        self.auth.proof(roles.cloned().collect(), None)
    }

    /// Tell the administrator what their account just did. If it wasn't them,
    /// the link in the message throws the intruder out.
    pub(super) async fn report(&self, s: &Shared, what: String) {
        s.provider
            .alert(
                &self.auth.user,
                AlertKind::AdminAction { what },
                &self.visitor,
            )
            .await;
    }

    /// Escalation guard: the caller must already hold everything in `wanted`, and
    /// still at that Unix time.
    pub(super) fn require_covers<'a>(
        &self,
        s: &Shared,
        wanted: impl IntoIterator<Item = &'a Permission>,
        at: u64,
    ) -> Result<(), ApiError> {
        let (user, roles, tenant) = (&self.acting, &self.roles, self.tenant());
        let wanted: Vec<_> = wanted.into_iter().collect();
        let missing = |at| rbac::first_uncovered(user, roles, tenant, wanted.clone(), at);
        if let Some(p) = missing(at) {
            s.provider.record(
                self.event("authz.escalation_blocked", Outcome::Denied)
                    .detail("permission", p),
            )?;
            let why = if missing(s.provider.now()).is_none() {
                format!("you cannot grant {p} for longer than you hold it yourself")
            } else {
                format!("you cannot grant {p}, which you do not hold yourself")
            };
            return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden", why));
        }
        Ok(())
    }

    /// Privilege boundary for actions *on* another account (disable, enable,
    /// MFA reset): the caller must already hold every permission the target
    /// holds, so a helpdesk role cannot lock out or re-enable its superiors.
    /// See [`rbac::out_of_reach`] for changes that open a door.
    pub(super) fn require_authority_over(
        &self,
        s: &Shared,
        target: &User,
        opens_a_door: bool,
    ) -> Result<(), ApiError> {
        let (me, now) = (&self.acting, s.provider.now());
        let is_known = |id: &&RoleId| self.roles.iter().any(|r| r.id == **id);
        if !target.roles.iter().all(|id| is_known(&id)) {
            // It may be a second old. The key keeper would ask what is being hidden.
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "unknown_role",
                "this account has a role that IAMS can't find; if it isn't one that somebody has \
                 just created, see the audit log",
            ));
        }
        if let Some(p) = rbac::out_of_reach(me, &self.roles, target, opens_a_door, now) {
            s.provider.record(
                self.event("authz.target_out_of_reach", Outcome::Denied)
                    .target(target.id)
                    .detail("permission", p),
            )?;
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden",
                "you cannot manage an account that holds permissions you do not, or let anybody \
                 into that of an administrator who stays one for longer than you",
            ));
        }
        Ok(())
    }

    /// Which system looks after this account.
    async fn set_source(
        &self,
        s: &Shared,
        before: User,
        source: Option<Provisioned>,
    ) -> Result<Response, ApiError> {
        self.require_authority_over(s, &before, false)?;
        let mut user = before.clone();
        user.provisioned = source;
        if user.provisioned == before.provisioned {
            return Ok(Json(self.view(s, &user)).into_response());
        }
        user.updated_at = s.provider.now();
        let proof = self.proof(Some(&before), None);
        let user = s.provider.save_user(&before, user, proof).await?;
        let source = user.provisioned.as_ref().map(|p| p.source.clone());
        let event = self.event("admin.source_changed", Outcome::Success);
        let event = event.target(user.id);
        s.provider.record(match &source {
            Some(source) => event.detail("source", source),
            None => event,
        })?;
        let what = match &source {
            Some(source) => format!("let {source} say whether {} works there", user.username),
            None => format!("took {} away from the system that said so", user.username),
        };
        self.report(s, what).await;
        Ok(Json(self.view(s, &user)).into_response())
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

/// `user` without the roles for administrators that take the approval of operators and don't
/// have it. Nobody has signed this one: it is only good for seeing what they may do.
pub(super) fn approved(s: &Shared, user: &User, roles: &[Role]) -> User {
    let mut acting = user.clone();
    if let Some(appointers) = &s.provider.config.appointers {
        // Since when they count is something that only the key keeper knows.
        for role in appointers.not_approved(user, roles, |_| 0) {
            acting.take_role(role.id);
        }
    }
    acting
}

fn body<T>(json: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    json.map(|Json(v)| v)
        .map_err(|e| ApiError::bad_request(e.body_text()))
}

/// Whom to list. With one of these, the answer says whether there are more.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wanted {
    /// Part of the name, the e-mail address or the display name.
    search: Option<String>,
    /// Begin after this username.
    after: Option<String>,
    /// At most so many.
    limit: Option<usize>,
}

/// So many accounts come at once, if the caller doesn't say.
const USUAL_PAGE: usize = 50;
/// So many can.
const LONGEST_PAGE: usize = 500;

/// Some of the accounts.
#[derive(Debug, Serialize)]
struct UserPage {
    users: Vec<UserView>,
    /// For `after`, if there are more.
    more_after: Option<String>,
}

async fn list_users(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
    wanted: Result<Query<Wanted>, QueryRejection>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &credentials, visitor, SCOPE_ADMIN_USERS).await?;
    admin.require(&s, builtin::USERS_READ)?;
    let Query(wanted) = wanted.map_err(|e| ApiError::bad_request(e.body_text()))?;
    let store = &s.provider.store;
    let view = |u: &User| admin.view(&s, u);
    if matches!(
        wanted,
        Wanted {
            search: None,
            after: None,
            limit: None
        }
    ) {
        let all = store.list_users(admin.tenant()).await?;
        let all = s.provider.as_they_are(all)?;
        return Ok(Json(all.iter().map(view).collect::<Vec<_>>()).into_response());
    }
    let most = wanted.limit.unwrap_or(USUAL_PAGE);
    if !(1..=LONGEST_PAGE).contains(&most) {
        return Err(ApiError::bad_request(format!(
            "limit must be between 1 and {LONGEST_PAGE}"
        )));
    }
    let words = [&wanted.search, &wanted.after].map(|w| w.as_deref().unwrap_or_default().trim());
    if words
        .iter()
        .any(|w| w.len() > 254 || w.chars().any(char::is_control))
    {
        return Err(ApiError::bad_request(
            "search and after must be at most 254 printable characters",
        ));
    }
    let after = wanted.after.as_ref().map(|_| words[1]);
    let found = store.find_users(admin.tenant(), words[0], after, most);
    let found = found.await?;
    let users = s.provider.as_they_are(found.users)?;
    let page = UserPage {
        users: users.iter().map(view).collect(),
        more_after: found.more_after,
    };
    Ok(Json(page).into_response())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateUser {
    username: String,
    email: Option<String>,
    display_name: Option<String>,
    password: Option<Secret>,
    #[serde(default)]
    roles: Vec<String>,
    /// Nobody is going to use it, so an attempt to sign in raises an alarm.
    #[serde(default)]
    decoy: bool,
    /// See [`keep_for_emergencies`].
    #[serde(default)]
    for_emergencies: bool,
}

async fn create_user(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
    json: Result<Json<CreateUser>, JsonRejection>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &credentials, visitor, SCOPE_ADMIN_USERS).await?;
    admin.require_change(&s, builtin::USERS_WRITE).await?;
    let req = body(json)?;
    if !req.roles.is_empty() {
        // Would let a token for one area reach into another.
        return Err(ApiError::bad_request(
            "create the user first, then assign roles with POST /users/{id}/roles and an \
             iams:admin:roles token",
        ));
    }
    let now = s.provider.now();

    let username =
        validate::username(&req.username).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let mut user = User::new(admin.tenant(), username, now);
    if req.decoy {
        // Nothing else gives it away, here or in the store.
        let id = s.provider.authority.decoy_account();
        user.id = id.map_err(ProviderError::from)?;
    }
    user.for_emergencies = req.for_emergencies;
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
        s.check_new_password(pw, &user.username).await?;
        user.password_hash = Some(s.provider.hash_secret(pw).await?);
    }
    let user = s
        .provider
        .authority
        .change_user(None, Box::new(user), admin.proof(None, None))
        .map_err(ProviderError::from)?;
    s.provider.create_signed_user(&user).await?;
    s.provider.record(
        admin
            .event("admin.user_created", Outcome::Success)
            .target(user.id),
    )?;
    let told = &s.new_accounts;
    told.add(&s.provider, &admin.auth.user, &admin.visitor, &user)
        .await;
    // Nobody is going to come for a decoy.
    let invited = !req.decoy
        && s.provider
            .invite(&user, Some(admin.auth.user.id), &admin.visitor)
            .await?;
    let created = Created {
        user: admin.view(&s, &user),
        invited,
    };
    Ok((StatusCode::CREATED, Json(created)).into_response())
}

#[derive(Debug, Serialize)]
struct Created {
    #[serde(flatten)]
    user: UserView,
    /// Its owner gets mail with a link, and chooses a password.
    invited: bool,
}

/// Send somebody another link to choose their first password with.
async fn invite_user(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &credentials, visitor, SCOPE_ADMIN_USERS).await?;
    admin.require_change(&s, builtin::USERS_WRITE).await?;
    let user = admin.user_in_tenant(&s, &id).await?;
    admin.require_authority_over(&s, &user, false)?;
    if !user.is_waiting_for_owner() {
        return Err(ApiError::bad_request(
            "this account isn't waiting for its owner: it has a way to sign in already, or is \
             switched off",
        ));
    }
    if user.email.is_none() || s.provider.alerts.is_none() {
        return Err(ApiError::bad_request(
            "there is no way to write to them: the account needs an e-mail address, and IAMS an \
             [email] section",
        ));
    }
    let by = Some(admin.auth.user.id);
    if !s.provider.invite(&user, by, &admin.visitor).await? {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_requests",
            "they have got enough mail in this hour",
        ));
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn disable_user(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &credentials, visitor, SCOPE_ADMIN_USERS).await?;
    admin.require_change(&s, builtin::USERS_WRITE).await?;
    let before = admin.user_in_tenant(&s, &id).await?;
    if before.id == admin.auth.user.id {
        return Err(ApiError::bad_request("you cannot disable your own account"));
    }
    admin.require_authority_over(&s, &before, false)?;
    let mut user = before.clone();
    user.status = UserStatus::Disabled;
    user.revoke_access_tokens(s.provider.now());
    if let Some(theirs) = &mut user.provisioned {
        // It stays so, even if the other system says that this person is back.
        theirs.switched_off = false;
    }
    let proof = admin.proof(Some(&before), None);
    let user = s.provider.save_user(&before, user, proof).await?;
    let revoked = s.provider.store.revoke_user_tokens(user.id).await?;
    s.provider.record(
        admin
            .event("admin.user_disabled", Outcome::Success)
            .target(user.id)
            .detail("revoked_refresh_tokens", revoked),
    )?;
    // Also a way to lock out whoever could stop an intruder.
    admin
        .report(&s, format!("disabled the account {}", user.username))
        .await;
    Ok(Json(admin.view(&s, &user)).into_response())
}

async fn enable_user(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &credentials, visitor, SCOPE_ADMIN_USERS).await?;
    admin.require_change(&s, builtin::USERS_WRITE).await?;
    let user = admin.user_in_tenant(&s, &id).await?;
    admin.require_authority_over(&s, &user, true)?;
    if let Some(theirs) = user.provisioned.as_ref().filter(|p| p.has_left) {
        return Err(ApiError::conflict(format!(
            "{} says that this person is not there any more. If that is wrong, put it right there. \
             If {} is not to decide this, take the account back first: DELETE \
             /admin/v1/users/{}/provisioned-by",
            theirs.source, theirs.source, user.id
        )));
    }
    admin.open_door(&s, &user, Opening::Enable).await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HandOver {
    source: String,
    external_id: Option<String>,
}

/// From now on, another system says whether this person is still there.
async fn hand_over(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
    Path(id): Path<String>,
    json: Result<Json<HandOver>, JsonRejection>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &credentials, visitor, SCOPE_ADMIN_USERS).await?;
    admin.require_change(&s, builtin::USERS_WRITE).await?;
    let HandOver {
        source,
        external_id,
    } = body(json)?;
    let tenant = admin.tenant();
    if !s
        .sources
        .iter()
        .any(|known| known.name == source && known.tenant == tenant)
    {
        return Err(ApiError::bad_request(
            "there is no [[tenants.provisioning]] of this name in the configuration file",
        ));
    }
    let external_id = external_id
        .map(|id| validate::display_text("external_id", &id))
        .transpose()
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let before = admin.user_in_tenant(&s, &id).await?;
    if before.for_emergencies {
        return Err(ApiError::bad_request(
            "this account is kept for emergencies: it must not depend on another system",
        ));
    }
    let new = Some(Provisioned::by(source, external_id));
    admin.set_source(&s, before, new).await
}

/// The other system has nothing to do with this account any more.
async fn take_back(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &credentials, visitor, SCOPE_ADMIN_USERS).await?;
    admin.require_change(&s, builtin::USERS_WRITE).await?;
    let before = admin.user_in_tenant(&s, &id).await?;
    admin.set_source(&s, before, None).await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ForEmergencies {
    for_emergencies: bool,
}

/// An account for the day when no administrator can sign in as usual. Nobody
/// uses it until then, and it has to work all the same. Administrators hear of
/// each time that somebody does use it.
async fn keep_for_emergencies(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
    Path(id): Path<String>,
    json: Result<Json<ForEmergencies>, JsonRejection>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &credentials, visitor, SCOPE_ADMIN_USERS).await?;
    admin.require_change(&s, builtin::USERS_WRITE).await?;
    let ForEmergencies { for_emergencies } = body(json)?;
    let before = admin.user_in_tenant(&s, &id).await?;
    admin.require_authority_over(&s, &before, false)?;
    if before.for_emergencies == for_emergencies {
        return Ok(Json(admin.view(&s, &before)).into_response());
    }
    if for_emergencies && before.provisioned.is_some() {
        return Err(ApiError::bad_request(
            "another system says whether this person is still there, and an account for \
             emergencies must not depend on one: DELETE /admin/v1/users/{id}/provisioned-by first",
        ));
    }
    let mut user = before.clone();
    user.for_emergencies = for_emergencies;
    user.updated_at = s.provider.now();
    let proof = admin.proof(Some(&before), None);
    let user = s.provider.save_user(&before, user, proof).await?;
    s.provider.record(
        admin
            .event("admin.user_for_emergencies", Outcome::Success)
            .target(user.id)
            .detail("for_emergencies", for_emergencies),
    )?;
    let what = if for_emergencies {
        "marked as kept for emergencies, so that it stays on when nobody uses it, the account"
    } else {
        "stopped keeping for emergencies the account"
    };
    admin.report(&s, format!("{what} {}", user.username)).await;
    Ok(Json(admin.view(&s, &user)).into_response())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssignRole {
    role: String,
    /// For how long. It ends by itself.
    #[serde(default)]
    hours: Option<u32>,
}

/// Ten years.
const MOST_HOURS: u32 = 10 * 366 * 24;

async fn assign_role(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
    Path(id): Path<String>,
    json: Result<Json<AssignRole>, JsonRejection>,
) -> Result<Response, ApiError> {
    let (admin, user, change) = prepare_role(&s, visitor, credentials, id, json).await?;
    admin.open_door(&s, &user, change).await
}

async fn prepare_role(
    s: &Shared,
    visitor: Visitor,
    credentials: Credentials,
    id: String,
    json: Result<Json<AssignRole>, JsonRejection>,
) -> Result<(Admin, User, Opening), ApiError> {
    let admin = Admin::load(s, &credentials, visitor, SCOPE_ADMIN_ROLES).await?;
    admin.require_change(s, builtin::ROLES_ASSIGN).await?;
    let req = body(json)?;
    let role = admin
        .roles
        .iter()
        .find(|r| r.name == req.role)
        .ok_or_else(|| ApiError::not_found("role"))?;
    let now = s.provider.now();
    let until = match req.hours {
        None => None,
        Some(hours @ 1..=MOST_HOURS) => Some(now + u64::from(hours) * 3600),
        Some(_) => {
            return Err(ApiError::bad_request(format!(
                "hours must be between 1 and {MOST_HOURS}"
            )));
        }
    };
    let most = s.provider.config.admin_role_max;
    if most > 0 && rbac::is_for_admins(role) && until.is_none_or(|end| end > now + most) {
        return Err(ApiError::bad_request(format!(
            "this role makes an administrator; here, it can only be given for up to {} hours, for \
             example with \"hours\": 8",
            most / 3600
        )));
    }
    admin.require_covers(s, &role.permissions, rbac::last_second(until))?;
    let user = admin.user_in_tenant(s, &id).await?;
    if user.has_role(role.id, now) && user.role_ends.get(&role.id) != until.as_ref() {
        // In a version from before that, it would still end at another time.
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "has_role",
            "the account has this role already; to change when it ends, take it away first",
        ));
    }
    let change = Opening::Role {
        role: role.id,
        until,
    };
    Ok((admin, user, change))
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
    Who(visitor): Who,
    credentials: Credentials,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &credentials, visitor, SCOPE_ADMIN_ROLES).await?;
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
    Who(visitor): Who,
    credentials: Credentials,
    json: Result<Json<CreateRole>, JsonRejection>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &credentials, visitor, SCOPE_ADMIN_ROLES).await?;
    admin.require_change(&s, builtin::ROLES_WRITE).await?;
    let req = body(json)?;
    let name = validate::slug(&req.name).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let permissions = req
        .permissions
        .iter()
        .map(|p| Permission::parse(p).map_err(|e| ApiError::bad_request(e.to_string())))
        .collect::<Result<BTreeSet<_>, _>>()?;
    admin.require_covers(&s, &permissions, s.provider.now())?;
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
        card: Card::default(),
    };
    let role = s
        .provider
        .authority
        .sign_role(role, admin.proof(None, None))
        .map_err(ProviderError::from)?;
    s.provider.store.create_role(role.clone()).await?;
    s.provider.record(
        admin
            .event("admin.role_created", Outcome::Success)
            .target(role.id)
            .detail("name", &role.name),
    )?;
    admin
        .report(&s, format!("created the role {}", role.name))
        .await;
    Ok((StatusCode::CREATED, Json(RoleView::from(&role))).into_response())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateClient {
    name: String,
    #[serde(default)]
    public: bool,
    redirect_uris: Vec<String>,
    /// There may be none, for one that only checks tokens, but it has to say so.
    #[serde(default)]
    scopes: Option<Vec<String>>,
    #[serde(default)]
    backchannel_logout_uri: Option<String>,
    /// Where a browser may go after signing out.
    #[serde(default)]
    post_logout_redirect_uris: Vec<String>,
    /// People have to sign in for this one, whatever others they have open.
    #[serde(default)]
    own_sign_in: bool,
    /// The only networks that its secret or keys are good in.
    #[serde(default)]
    networks: Vec<String>,
    /// Public keys that it signs in with instead of a secret.
    #[serde(default)]
    jwks: Option<Jwks>,
    /// It only knows SAML. Then there are only `redirect_uris`, where it wants its
    /// answers, and `own_sign_in`.
    #[serde(default)]
    saml: Option<Saml>,
}

impl CreateClient {
    /// Whether there is something that an application has no use for that only knows
    /// SAML.
    fn has_more_than_saml(&self) -> bool {
        let mut scopes = self.scopes.iter().flatten();
        self.public
            || self.jwks.is_some()
            || self.backchannel_logout_uri.is_some()
            || !self.post_logout_redirect_uris.is_empty()
            || !self.networks.is_empty()
            || scopes.any(|s| s != SCOPE_OPENID)
    }
}

/// Such an application has nothing to do with most of what others have.
fn unless_saml(client: &OAuthClient, what: &str) -> Result<(), ApiError> {
    let why = || {
        let why = format!("this application only knows SAML, and has no {what} here");
        ApiError::bad_request(why)
    };
    client.saml().is_none().then_some(()).ok_or_else(why)
}

/// A JWK set (RFC 7517).
#[derive(Debug, Deserialize)]
struct Jwks {
    keys: Vec<Value>,
}

impl Jwks {
    /// What IAMS keeps of them, and what the application calls them.
    fn read(&self) -> Result<(ClientKind, String), ApiError> {
        let keys = ClientKey::all(&self.keys).map_err(|e| ApiError::bad_request(e.to_string()))?;
        let name = |k: &ClientKey| {
            k.kid()
                .unwrap_or("without a name")
                .chars()
                .take(64)
                .collect()
        };
        let names = keys.iter().map(name).collect::<Vec<String>>().join(", ");
        let keys = keys.iter().map(|k| k.jwk().to_string()).collect();
        Ok((ClientKind::Keys { keys }, names))
    }
}

/// Where an application hears of sign-outs, if IAMS can get there.
fn logout_uri(
    s: &Shared,
    uri: Option<&String>,
    redirect_uris: &[String],
) -> Result<Option<String>, ApiError> {
    let checked = uri.map(|uri| {
        let uri = validate::backchannel_logout_uri(uri, redirect_uris);
        logout::at_known_port(
            uri.map_err(|e| e.to_string())?,
            &s.provider.config.app_ports,
        )
    });
    checked.transpose().map_err(ApiError::bad_request)
}

/// The networks of an application, unless there is nothing that they protect.
fn networks(networks: &[String], is_public: bool) -> Result<Vec<String>, ApiError> {
    if is_public && !networks.is_empty() {
        return Err(ApiError::bad_request(
            "networks: public clients are used from wherever people are",
        ));
    }
    validate::networks(networks).map_err(|e| ApiError::bad_request(e.to_string()))
}

async fn create_client(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
    json: Result<Json<CreateClient>, JsonRejection>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &credentials, visitor, SCOPE_ADMIN_CLIENTS).await?;
    admin.require_change(&s, builtin::CLIENTS_WRITE).await?;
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
    if let Some(saml) = &req.saml {
        saml.check().map_err(bad)?;
        if req.has_more_than_saml() {
            return Err(ApiError::bad_request(
                "an application that only knows SAML has redirect_uris and own_sign_in, and \
                 nothing else",
            ));
        }
    } else if req.scopes.is_none() {
        return Err(ApiError::bad_request("scopes are required"));
    }
    let only = [SCOPE_OPENID.to_string()];
    let scopes = if req.saml.is_some() {
        &only[..]
    } else {
        req.scopes.as_deref().unwrap_or_default()
    };
    let allowed_scopes = scopes
        .iter()
        .map(|sc| validate::scope(sc))
        .collect::<Result<BTreeSet<_>, _>>()
        .map_err(bad)?;
    let backchannel_logout_uri =
        logout_uri(&s, req.backchannel_logout_uri.as_ref(), &redirect_uris)?;
    let networks = networks(&req.networks, req.public)?;
    let ways_back = validate::post_logout_redirect_uris(&req.post_logout_redirect_uris);
    let ways_back = ways_back.map_err(bad)?;
    if allowed_scopes.iter().any(|sc| sc.starts_with("iams:")) {
        // Such an application collects tokens for IAMS itself from whoever
        // can be talked into signing in to it. Creating one takes access to
        // the server, whatever permissions the caller holds.
        s.provider.record(
            admin
                .event("authz.trusted_client_blocked", Outcome::Denied)
                .detail("name", req.name.chars().take(128).collect::<String>()),
        )?;
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "applications with iams: scopes can only be added in the server's configuration file",
        ));
    }
    let name = validate::display_text("name", &req.name).map_err(bad)?;
    let (kind, secret) = match (&req.saml, &req.jwks, req.public) {
        (Some(saml), ..) => (ClientKind::Saml(saml.clone()), None),
        (None, Some(_), true) => {
            return Err(ApiError::bad_request("public clients have no keys"));
        }
        (None, Some(jwks), false) => (jwks.read()?.0, None),
        (None, None, true) => (ClientKind::Public, None),
        (None, None, false) => {
            let secret = Kind::ClientSecret.generate();
            let secret_hash = s.provider.hash_secret(&secret).await?;
            (ClientKind::Confidential { secret_hash }, Some(secret))
        }
    };
    let client = OAuthClient {
        // The authority finds one.
        client_id: String::new(),
        tenant_id: admin.tenant(),
        name: name.clone(),
        kind,
        redirect_uris,
        allowed_scopes,
        backchannel_logout_uri,
        networks,
        post_logout_redirect_uris: ways_back,
        own_sign_in: req.own_sign_in,
        created_at: s.provider.now(),
        card: Card::default(),
    };
    let client = s
        .provider
        .authority
        .change_client(None, client, admin.proof(None, None))
        .map_err(ProviderError::from)?;
    let client_id = client.client_id.clone();
    s.provider.store.create_client(client).await?;
    s.provider.record(
        admin
            .event("admin.client_created", Outcome::Success)
            .target(&client_id)
            .detail("public", req.public)
            .detail("keys", req.jwks.is_some())
            .detail("saml", req.saml.is_some()),
    )?;
    admin
        .report(&s, format!("registered the application {name}"))
        .await;
    let answer = match secret {
        Some(secret) => json!({
            "client_id": client_id,
            "client_secret": secret,
            "note": "the client secret is shown only once; store it securely",
        }),
        None => json!({ "client_id": client_id }),
    };
    Ok((StatusCode::CREATED, Json(answer)).into_response())
}

async fn get_user(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &credentials, visitor, SCOPE_ADMIN_USERS).await?;
    admin.require(&s, builtin::USERS_READ)?;
    let user = admin.user_in_tenant(&s, &id).await?;
    let user = s.provider.as_it_is(user)?;
    Ok(Json(admin.view(&s, &user)).into_response())
}

async fn unlock_user(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &credentials, visitor, SCOPE_ADMIN_USERS).await?;
    admin.require_change(&s, builtin::USERS_WRITE).await?;
    let user = admin.user_in_tenant(&s, &id).await?;
    admin.require_authority_over(&s, &user, false)?;
    let user = s.provider.unlock(user.id).await?;
    s.provider.record(
        admin
            .event("admin.user_unlocked", Outcome::Success)
            .target(user.id),
    )?;
    Ok(Json(admin.view(&s, &user)).into_response())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetEmail {
    email: String,
}

/// Change where a user's alerts and codes go. The old address is told, because whoever
/// controls the address controls who gets warned.
async fn set_email(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
    Path(id): Path<String>,
    json: Result<Json<SetEmail>, JsonRejection>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &credentials, visitor, SCOPE_ADMIN_USERS).await?;
    admin.require_change(&s, builtin::USERS_WRITE).await?;
    let req = body(json)?;
    let email = validate::email(&req.email).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let user = admin.user_in_tenant(&s, &id).await?;
    admin.require_authority_over(&s, &user, true)?;
    let change = Opening::Email { email };
    if !change.matters_to(&user) {
        return Ok(Json(admin.view(&s, &user)).into_response());
    }
    admin.open_door(&s, &user, change).await
}

/// Helpdesk MFA reset. Sensitive (a classic social-engineering target), so it
/// has an area and a permission of its own, needs authority over the target,
/// and is never allowed on yourself (use the account API).
async fn reset_mfa(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &credentials, visitor, SCOPE_ADMIN_RECOVERY).await?;
    admin.require_change(&s, builtin::USERS_MFA_RESET).await?;
    let user = admin.user_in_tenant(&s, &id).await?;
    if user.id == admin.auth.user.id {
        return Err(ApiError::bad_request(
            "use the account API to change your own MFA",
        ));
    }
    admin.require_authority_over(&s, &user, true)?;
    admin.open_door(&s, &user, Opening::MfaReset).await
}

async fn remove_role(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
    Path((id, role_name)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &credentials, visitor, SCOPE_ADMIN_ROLES).await?;
    admin.require_change(&s, builtin::ROLES_ASSIGN).await?;
    let role = admin
        .roles
        .iter()
        .find(|r| r.name == role_name)
        .ok_or_else(|| ApiError::not_found("role"))?;
    admin.require_covers(&s, &role.permissions, s.provider.now())?;
    let before = admin.user_in_tenant(&s, &id).await?;
    let mut user = before.clone();
    admin.require_authority_over(&s, &user, false)?;
    if !user.take_role(role.id) {
        return Err(ApiError::not_found("role assignment"));
    }
    user.updated_at = s.provider.now();
    let proof = admin.proof(Some(&before), None);
    let user = s.provider.save_user(&before, user, proof).await?;
    s.provider.record(
        admin
            .event("admin.role_removed", Outcome::Success)
            .target(user.id)
            .detail("role", &role.name),
    )?;
    admin
        .report(
            &s,
            format!("removed the role {} from {}", role.name, user.username),
        )
        .await;
    Ok(Json(admin.view(&s, &user)).into_response())
}

#[derive(Debug, Serialize)]
struct ClientView {
    client_id: String,
    name: String,
    public: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    token_endpoint_auth_method: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    saml: Option<Saml>,
    #[serde(skip_serializing_if = "Option::is_none")]
    jwks: Option<Value>,
    redirect_uris: Vec<String>,
    scopes: Vec<String>,
    backchannel_logout_uri: Option<String>,
    post_logout_redirect_uris: Vec<String>,
    own_sign_in: bool,
    networks: Vec<String>,
    created_at: u64,
}

async fn list_policies(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &credentials, visitor, SCOPE_ADMIN_CLIENTS).await?;
    admin.require(&s, builtin::CLIENTS_READ)?;
    let of_theirs = s.policies.iter().filter(|(t, _)| *t == admin.tenant());
    let policies: Vec<_> = of_theirs.map(|(_, policy)| policy).collect();
    Ok(Json(policies).into_response())
}

async fn list_clients(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &credentials, visitor, SCOPE_ADMIN_CLIENTS).await?;
    admin.require(&s, builtin::CLIENTS_READ)?;
    let clients: Vec<ClientView> = s
        .provider
        .store
        .list_clients(admin.tenant())
        .await?
        .into_iter()
        .map(|c| ClientView {
            public: c.is_public(),
            token_endpoint_auth_method: match &c.kind {
                ClientKind::Public => Some("none"),
                ClientKind::Confidential { .. } => Some("client_secret_basic"),
                ClientKind::Keys { .. } => Some("private_key_jwt"),
                ClientKind::Saml(_) => None,
            },
            saml: c.saml().cloned(),
            jwks: match &c.kind {
                ClientKind::Keys { keys } => {
                    let keys = keys.iter().flat_map(|k| serde_json::from_str::<Value>(k));
                    Some(json!({ "keys": keys.collect::<Vec<_>>() }))
                }
                _ => None,
            },
            client_id: c.client_id,
            name: c.name,
            redirect_uris: c.redirect_uris,
            scopes: c.allowed_scopes.into_iter().collect(),
            backchannel_logout_uri: c.backchannel_logout_uri,
            post_logout_redirect_uris: c.post_logout_redirect_uris,
            own_sign_in: c.own_sign_in,
            networks: c.networks,
            created_at: c.created_at,
        })
        .collect();
    Ok(Json(clients).into_response())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LogoutUri {
    /// `null` if it doesn't want to hear any more. Whoever forgets it means
    /// something else.
    #[serde(deserialize_with = "Option::deserialize")]
    uri: Option<String>,
}

async fn change_logout_uri(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
    Path(id): Path<String>,
    json: Result<Json<LogoutUri>, JsonRejection>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &credentials, visitor, SCOPE_ADMIN_CLIENTS).await?;
    admin.require_change(&s, builtin::CLIENTS_WRITE).await?;
    let req = body(json)?;
    let before = s
        .provider
        .store
        .client(&id)
        .await?
        .filter(|c| c.tenant_id == admin.tenant())
        .ok_or_else(|| ApiError::not_found("client"))?;
    if before.is_trusted() {
        admin.require(&s, builtin::TRUSTED_CLIENTS_WRITE)?;
    }
    unless_saml(&before, "address for sign-outs")?;
    let uri = logout_uri(&s, req.uri.as_ref(), &before.redirect_uris)?;
    let after = OAuthClient {
        backchannel_logout_uri: uri.clone(),
        ..before.clone()
    };
    let client = s
        .provider
        .authority
        .change_client(Some(before), after, admin.proof(None, None))
        .map_err(ProviderError::from)?;
    s.provider.store.update_client(client.clone()).await?;
    let told = uri.as_deref().unwrap_or("nobody");
    s.provider.record(
        admin
            .event("admin.client_logout_uri_changed", Outcome::Success)
            .target(&client.client_id)
            .detail("uri", told),
    )?;
    admin
        .report(
            &s,
            format!(
                "changed where the application {} hears of sign-outs: {told}",
                client.name
            ),
        )
        .await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Networks {
    networks: Vec<String>,
}

/// From then on, its secret or keys are only good in these networks.
async fn change_networks(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
    Path(id): Path<String>,
    json: Result<Json<Networks>, JsonRejection>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &credentials, visitor, SCOPE_ADMIN_CLIENTS).await?;
    admin.require_change(&s, builtin::CLIENTS_WRITE).await?;
    let req = body(json)?;
    let before = s
        .provider
        .store
        .client(&id)
        .await?
        .filter(|c| c.tenant_id == admin.tenant())
        .ok_or_else(|| ApiError::not_found("client"))?;
    if before.is_trusted() {
        admin.require(&s, builtin::TRUSTED_CLIENTS_WRITE)?;
    }
    unless_saml(&before, "secret or key")?;
    let after = OAuthClient {
        networks: networks(&req.networks, before.is_public())?,
        ..before.clone()
    };
    let client = s
        .provider
        .authority
        .change_client(Some(before), after, admin.proof(None, None))
        .map_err(ProviderError::from)?;
    s.provider.store.update_client(client.clone()).await?;
    let now = match client.networks.as_slice() {
        [] => "everywhere".to_string(),
        some => some.join(", "),
    };
    s.provider.record(
        admin
            .event("admin.client_networks_changed", Outcome::Success)
            .target(&client.client_id)
            .detail("networks", &now),
    )?;
    admin
        .report(
            &s,
            format!(
                "changed where the secret or keys of the application {} are good: {now}",
                client.name
            ),
        )
        .await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Change one thing about an application, and say `what` it is now.
async fn change_application(
    s: &Shared,
    admin: &Admin,
    id: &str,
    change: impl FnOnce(OAuthClient) -> Result<OAuthClient, ApiError>,
    action: &str,
    what: String,
) -> Result<Response, ApiError> {
    let before = s.provider.store.client(id).await?;
    let before = before.filter(|c| c.tenant_id == admin.tenant());
    let before = before.ok_or_else(|| ApiError::not_found("client"))?;
    if before.is_trusted() {
        admin.require(s, builtin::TRUSTED_CLIENTS_WRITE)?;
    }
    let after = change(before.clone())?;
    let client = s
        .provider
        .authority
        .change_client(Some(before), after, admin.proof(None, None))
        .map_err(ProviderError::from)?;
    s.provider.store.update_client(client.clone()).await?;
    s.provider.record(
        admin
            .event(action, Outcome::Success)
            .target(&client.client_id)
            .detail("now", &what),
    )?;
    let said = format!("changed the application {}: {what}", client.name);
    admin.report(s, said).await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WaysBack {
    uris: Vec<String>,
}

/// Where a browser may go from now on, once somebody has signed out there.
async fn change_ways_back(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
    Path(id): Path<String>,
    json: Result<Json<WaysBack>, JsonRejection>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &credentials, visitor, SCOPE_ADMIN_CLIENTS).await?;
    admin.require_change(&s, builtin::CLIENTS_WRITE).await?;
    let uris = validate::post_logout_redirect_uris(&body(json)?.uris);
    let uris = uris.map_err(|e| ApiError::bad_request(e.to_string()))?;
    let what = match uris.as_slice() {
        [] => "after signing out, nobody is sent back".to_string(),
        some => format!("after signing out, people may go to {}", some.join(", ")),
    };
    let change = |c| {
        unless_saml(&c, "way to sign out")?;
        Ok(OAuthClient {
            post_logout_redirect_uris: uris,
            ..c
        })
    };
    let action = "admin.client_post_logout_redirect_uris_changed";
    change_application(&s, &admin, &id, change, action, what).await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnSignIn {
    required: bool,
}

/// Whether people have to sign in for this application, whatever others they have
/// open.
async fn change_own_sign_in(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
    Path(id): Path<String>,
    json: Result<Json<OwnSignIn>, JsonRejection>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &credentials, visitor, SCOPE_ADMIN_CLIENTS).await?;
    admin.require_change(&s, builtin::CLIENTS_WRITE).await?;
    let own_sign_in = body(json)?.required;
    let what = if own_sign_in {
        "it takes a sign-in of its own"
    } else {
        "whoever has signed in to another application gets in"
    };
    let change = |c| Ok(OAuthClient { own_sign_in, ..c });
    let action = "admin.client_own_sign_in_changed";
    change_application(&s, &admin, &id, change, action, what.into()).await
}

/// What an application that only knows SAML hears from now on, and how.
async fn change_saml(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
    Path(id): Path<String>,
    json: Result<Json<Saml>, JsonRejection>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &credentials, visitor, SCOPE_ADMIN_CLIENTS).await?;
    admin.require_change(&s, builtin::CLIENTS_WRITE).await?;
    let saml = body(json)?;
    saml.check()
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    // It may be long, and is in the list of applications.
    let what = format!(
        "SAML for {}, {} attributes, certificate {}",
        saml.entity_id,
        saml.attributes.len(),
        saml.certificate
    );
    let change = |c: OAuthClient| {
        if c.saml().is_none() {
            return Err(ApiError::bad_request("this application doesn't use SAML"));
        }
        Ok(OAuthClient {
            kind: ClientKind::Saml(saml),
            ..c
        })
    };
    change_application(&s, &admin, &id, change, "admin.client_saml_changed", what).await
}

/// What to tell such an application about IAMS, if it can't read the metadata.
async fn show_saml(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &credentials, visitor, SCOPE_ADMIN_CLIENTS).await?;
    admin.require(&s, builtin::CLIENTS_READ)?;
    let client = s.provider.store.client(&id).await?;
    let client = client.filter(|c| c.tenant_id == admin.tenant() && c.saml().is_some());
    let client = client.ok_or_else(|| ApiError::not_found("client"))?;
    let certificate = |next: bool| {
        let der = s.provider.authority.certificate(client.clone(), next);
        let der = der.map_err(ProviderError::from)?;
        let lines = der.as_bytes().chunks(64).map(String::from_utf8_lossy);
        let lines = lines.collect::<Vec<_>>().join("\n");
        Ok::<_, ApiError>(format!(
            "-----BEGIN CERTIFICATE-----\n{lines}\n-----END CERTIFICATE-----\n"
        ))
    };
    let issuer = &s.provider.config.issuer;
    let address = |path: &str| format!("{issuer}{}", path_of(path, &client.client_id));
    let answer = json!({
        "entity_id": iams_oidc::saml::name_of(issuer, &client.client_id),
        "metadata": address(SAML_METADATA_PATH),
        "sso": address(SAML_SSO_PATH),
        "certificate": certificate(false)?,
        "next_certificate": certificate(true)?,
    });
    Ok(Json(answer).into_response())
}

/// From then on, only these keys count, and a secret no longer does.
async fn change_client_keys(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
    Path(id): Path<String>,
    json: Result<Json<Jwks>, JsonRejection>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &credentials, visitor, SCOPE_ADMIN_CLIENTS).await?;
    admin.require_change(&s, builtin::CLIENTS_WRITE).await?;
    let (kind, names) = body(json)?.read()?;
    let before = s
        .provider
        .store
        .client(&id)
        .await?
        .filter(|c| c.tenant_id == admin.tenant())
        .ok_or_else(|| ApiError::not_found("client"))?;
    if before.is_public() {
        return Err(ApiError::bad_request("public clients have no keys"));
    }
    unless_saml(&before, "secret or key")?;
    if before.is_trusted() {
        admin.require(&s, builtin::TRUSTED_CLIENTS_WRITE)?;
    }
    let after = OAuthClient {
        kind,
        ..before.clone()
    };
    let client = s
        .provider
        .authority
        .change_client(Some(before), after, admin.proof(None, None))
        .map_err(ProviderError::from)?;
    s.provider.store.update_client(client.clone()).await?;
    s.provider.record(
        admin
            .event("admin.client_keys_replaced", Outcome::Success)
            .target(&client.client_id)
            .detail("keys", &names),
    )?;
    admin
        .report(
            &s,
            format!("replaced the keys of the application {}", client.name),
        )
        .await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn rotate_client_secret(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let admin = Admin::load(&s, &credentials, visitor, SCOPE_ADMIN_CLIENTS).await?;
    admin.require_change(&s, builtin::CLIENTS_WRITE).await?;
    let mut client = s
        .provider
        .store
        .client(&id)
        .await?
        .filter(|c| c.tenant_id == admin.tenant())
        .ok_or_else(|| ApiError::not_found("client"))?;
    match client.kind {
        ClientKind::Confidential { .. } => {}
        ClientKind::Public => {
            return Err(ApiError::bad_request("public clients have no secret"));
        }
        ClientKind::Keys { .. } => {
            return Err(ApiError::bad_request(
                "this application has keys instead of a secret, see /jwks",
            ));
        }
        ClientKind::Saml(_) => unless_saml(&client, "secret or key")?,
    }
    if client.is_trusted() {
        admin.require(&s, builtin::TRUSTED_CLIENTS_WRITE)?;
    }
    let secret = Kind::ClientSecret.generate();
    let before = client.clone();
    client.kind = ClientKind::Confidential {
        secret_hash: s.provider.hash_secret(&secret).await?,
    };
    let client = s
        .provider
        .authority
        .change_client(Some(before), client, admin.proof(None, None))
        .map_err(ProviderError::from)?;
    s.provider.store.update_client(client.clone()).await?;
    s.provider.record(
        admin
            .event("admin.client_secret_rotated", Outcome::Success)
            .target(&client.client_id),
    )?;
    admin
        .report(
            &s,
            format!("replaced the secret of the application {}", client.name),
        )
        .await;
    Ok(Json(json!({
        "client_id": client.client_id,
        "client_secret": secret,
        "note": "the previous secret stopped working immediately; this one is shown only once",
    }))
    .into_response())
}
