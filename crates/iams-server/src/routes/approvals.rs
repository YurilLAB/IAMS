//! Changes that open a door, and those that take two administrators for it
//! (`security.admin_require_approval`), or operators (`operators.administrators`).
//!
//! Whoever wants to get into an organisation calls its help desk, with a voice
//! that sounds like a colleague's, or takes over the account of one
//! administrator. Then they have somebody's second factor reset or their e-mail
//! address changed. With two administrators, both have to fall for it:
//!
//! 1. The first one uses the same endpoint as always. Nothing changes, but the
//!    answer is `202` and says what waits for approval.
//! 2. The owner of the account hears of it, and can stop it with one button.
//!    So do the administrators who could approve it.
//! 3. One of them does, or refuses. After a day it is forgotten.
//!
//! The authority goes by the same rules. It seals what was asked for, and only
//! signs the change if somebody else approves exactly that.
//!
//! With `operators.administrators`, no number of administrators is enough for a role that
//! makes another one, or for getting into the account of one. The first two steps are the
//! same, but the answer has a text in it that operators sign on computers of their own. Any
//! administrator who could make the change hands in what they send back, all at once. The
//! authority checks the signatures, and they stay with the account
//! (see [`appointed`](iams_oidc::authority::appointed)).

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use iams_audit::Outcome;
use iams_core::model::{ChangeRequest, Opening, Role, User};
use iams_core::permission::builtin;
use iams_core::{Permission, rbac};
use iams_oidc::alert::AlertKind;
use iams_oidc::authority::Proof;
use iams_oidc::authority::appointed::Appointers;
use iams_oidc::bearer::BearerError;
use iams_oidc::{SCOPE_ADMIN_RECOVERY, SCOPE_ADMIN_ROLES, SCOPE_ADMIN_USERS};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::admin::{Admin, approved};
use crate::app::Shared;
use crate::http::{ApiError, Credentials, Who};
use crate::operators;

/// So many administrators get mail about a request. The others see it in the
/// list.
const MOST_TOLD: usize = 20;
/// There are never more operators than ten. Some may have sent theirs twice.
const MOST_APPROVALS: usize = 20;

pub fn router() -> Router<Shared> {
    Router::new()
        .route("/approvals", get(list))
        .route("/approvals/{id}/approve", post(approve))
        .route("/approvals/{id}/refuse", post(refuse))
}

/// The area a change belongs to, and what it takes to make or approve it.
fn area(change: &Opening) -> (&'static str, &'static str) {
    match change {
        Opening::MfaReset => (SCOPE_ADMIN_RECOVERY, builtin::USERS_MFA_RESET),
        Opening::Role { .. } => (SCOPE_ADMIN_ROLES, builtin::ROLES_ASSIGN),
        Opening::Email { .. } | Opening::Enable => (SCOPE_ADMIN_USERS, builtin::USERS_WRITE),
    }
}

/// A change in words: to do it, and having done it.
fn words(change: &Opening, user: &User, roles: &[Role], now: u64) -> (String, String) {
    let name = &user.username;
    match change {
        Opening::MfaReset => {
            let what = format!("reset two-step verification for {name}");
            (what.clone(), what)
        }
        Opening::Email { email } => (
            format!("change the e-mail address of {name} to {email}"),
            format!("changed the e-mail address of {name}"),
        ),
        Opening::Role { until, .. } => {
            let role = given(change, roles).map_or("?", |r| &r.name);
            let how_long = until.map_or(String::new(), |end| {
                match end.saturating_sub(now).div_ceil(3600) {
                    1 => " for up to an hour".into(),
                    hours => format!(" for up to {hours} hours"),
                }
            });
            (
                format!("give {name} the role {role}{how_long}"),
                format!("gave {name} the role {role}{how_long}"),
            )
        }
        Opening::Enable => (
            format!("enable the account {name}"),
            format!("enabled the account {name}"),
        ),
    }
}

/// The role that comes with a change.
fn given<'a>(change: &Opening, roles: &'a [Role]) -> Option<&'a Role> {
    match change {
        Opening::Role { role, .. } => roles.iter().find(|r| r.id == *role),
        _ => None,
    }
}

/// Whether `who` could make or approve this change: the rules of the endpoints
/// themselves, without a record of it.
fn is_up_to(who: &User, roles: &[Role], change: &Opening, target: &User, now: u64) -> bool {
    let tenant = target.tenant_id;
    let Ok(permission) = Permission::parse(area(change).1) else {
        return false;
    };
    let missing = match change {
        Opening::Role { until, .. } => {
            let Some(role) = given(change, roles) else {
                return false;
            };
            let last = rbac::last_second(*until);
            rbac::first_uncovered(who, roles, tenant, &role.permissions, last)
        }
        _ => rbac::out_of_reach(who, roles, target, true, now),
    };
    who.is_active()
        && !(*change == Opening::MfaReset && who.id == target.id)
        && rbac::authorize(who, roles, tenant, &permission, now).is_allowed()
        && missing.is_none()
}

#[derive(Debug, Serialize)]
struct RequestView {
    id: String,
    #[serde(flatten)]
    change: Opening,
    /// In words.
    description: String,
    user_id: String,
    username: String,
    asked_by: String,
    asked_at: u64,
    expires_at: u64,
    /// Somebody else has to approve it.
    yours: bool,
    /// Or operators, if this is there.
    #[serde(skip_serializing_if = "Option::is_none")]
    for_operators: Option<ForOperators>,
}

/// What operators have to do about it.
#[derive(Debug, Serialize)]
struct ForOperators {
    /// What they approve with `iams operator approve`.
    request: String,
    /// So many of them.
    needed: usize,
    /// The names of their keys.
    operators: Vec<String>,
}

impl RequestView {
    fn new(
        s: &Shared,
        request: &ChangeRequest,
        user: &User,
        asked_by: &User,
        admin: &Admin,
    ) -> Self {
        let now = s.provider.now();
        let text = request.for_operators.clone();
        let appointers = s.provider.config.appointers.as_ref();
        Self {
            id: request.id.clone(),
            change: request.change.clone(),
            description: words(&request.change, user, &admin.roles, now).0,
            user_id: user.id.to_string(),
            username: user.username.clone(),
            asked_by: asked_by.username.clone(),
            asked_at: request.asked_at,
            expires_at: request.expires_at,
            yours: asked_by.id == admin.auth.user.id,
            for_operators: text.map(|request| ForOperators {
                request,
                needed: appointers.map_or(0, Appointers::needed),
                operators: appointers.map(Appointers::names).unwrap_or_default(),
            }),
        }
    }
}

impl Admin {
    /// Make this change, or ask for it if that takes two.
    pub(super) async fn open_door(
        &self,
        s: &Shared,
        user: &User,
        change: Opening,
    ) -> Result<Response, ApiError> {
        let config = &s.provider.config;
        if !change.matters_to(user) {
            // There is nothing to approve.
        } else if config.appointers.is_some()
            && self.is_about_admin(user, &change, s.provider.now())
        {
            if matches!(change, Opening::Role { .. }) && user.has_no_owner_yet() {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "no_owner_yet",
                    "nobody has signed in to this account yet, and whoever gets hold of the \
                     invitation would be an administrator; invite its owner, and ask again when \
                     they have chosen a password",
                ));
            }
            return self.ask_operators(s, user, change).await;
        } else if config.admin_requires_approval {
            return self.ask(s, user, change).await;
        }
        let proof = self.proof(Some(user), given(&change, &self.roles).map(|r| r.id));
        let user = self.make(s, user, &change, proof, None).await?;
        Ok(Json(self.view(s, &user)).into_response())
    }

    /// Whether this makes an administrator, or lets somebody into the account of one.
    fn is_about_admin(&self, user: &User, change: &Opening, now: u64) -> bool {
        match change {
            Opening::Role { .. } => given(change, &self.roles).is_some_and(rbac::is_for_admins),
            _ => {
                let mut theirs = user.roles_at(now);
                theirs.any(|id| {
                    let known = self.roles.iter().find(|r| r.id == *id);
                    known.is_none_or(rbac::is_for_admins)
                })
            }
        }
    }

    async fn make(
        &self,
        s: &Shared,
        before: &User,
        change: &Opening,
        proof: Proof,
        asked_by: Option<&User>,
    ) -> Result<User, ApiError> {
        let p = &s.provider;
        let mut after = before.clone();
        change.apply(&mut after, p.now());
        let by_operators = match &proof {
            Proof::Approval { signatures, .. } => signatures.len(),
            _ => 0,
        };
        let user = p.save_user(before, after, proof).await?;
        let action = match change {
            Opening::MfaReset => "admin.mfa_reset",
            Opening::Email { .. } => "admin.email_changed",
            Opening::Role { .. } => "admin.role_assigned",
            Opening::Enable => "admin.user_enabled",
        };
        let mut event = self.event(action, Outcome::Success).target(user.id);
        if *change == Opening::MfaReset {
            let revoked = p.store.revoke_user_tokens(user.id).await?;
            event = event.detail("revoked_refresh_tokens", revoked);
        }
        if let Some(role) = given(change, &self.roles) {
            event = event.detail("role", &role.name);
        }
        if let Opening::Role {
            until: Some(end), ..
        } = change
        {
            event = event.detail("until", end);
        }
        if let Some(first) = asked_by {
            event = event.detail("asked_by", first.id);
        }
        if by_operators > 0 {
            event = event.detail("operators", by_operators);
        }
        p.record(event)?;
        match change {
            Opening::MfaReset => p.alert(&user, AlertKind::MfaReset, &self.visitor).await,
            Opening::Email { .. } => {
                p.alert(before, AlertKind::EmailChanged, &self.visitor)
                    .await;
            }
            _ => {}
        }
        let (what, mut done) = words(change, before, &self.roles, p.now());
        if by_operators > 0 {
            done = format!("{done}, which {by_operators} operators have approved");
        }
        if let Some(first) = asked_by.filter(|first| first.id != self.auth.user.id) {
            done = format!("{done}, which {} had asked for", first.username);
            let approved = &self.auth.user.username;
            let what = format!("asked to {what}, which {approved} has approved");
            let what = AlertKind::AdminAction { what };
            p.alert(first, what, &self.visitor).await;
        }
        self.report(s, done).await;
        Ok(user)
    }

    /// Leave it to the operators.
    async fn ask_operators(
        &self,
        s: &Shared,
        user: &User,
        change: Opening,
    ) -> Result<Response, ApiError> {
        let (request, _) = self.put_down(s, user, change).await?;
        let answer = json!({
            "approval_required": true,
            "request": RequestView::new(s, &request, user, &self.auth.user, self),
            "note": "nothing has changed yet; send for_operators.request to the operators, who \
                     approve it on their own computers with `iams operator approve`, and hand in \
                     what enough of them send back, all at once",
        });
        Ok((StatusCode::ACCEPTED, Json(answer)).into_response())
    }

    /// Put down what has to be approved, and tell the owner of the account and whoever has
    /// asked. Returns what it is about in words, too.
    async fn put_down(
        &self,
        s: &Shared,
        user: &User,
        change: Opening,
    ) -> Result<(ChangeRequest, String), ApiError> {
        let p = &s.provider;
        let proof = self.proof(Some(user), given(&change, &self.roles).map(|r| r.id));
        let request = p.ask_for_change(user, change, proof).await?;
        let (what, _) = words(&request.change, user, &self.roles, p.now());
        p.record(
            self.event("admin.approval_asked", Outcome::Success)
                .target(user.id)
                .detail("request", &request.id)
                .detail("action", kind(&request.change)),
        )?;

        // The first one to notice that somebody pretends to be them.
        let to_owner = match &request.change {
            Opening::MfaReset => Some(AlertKind::MfaResetAsked),
            Opening::Email { email } => Some(AlertKind::EmailChangeAsked { to: email.clone() }),
            _ => None,
        };
        if let Some(kind) = to_owner {
            p.alert(user, kind, &self.visitor).await;
        }
        self.report(s, format!("asked to {what}")).await;
        Ok((request, what))
    }

    /// Leave it to another administrator.
    async fn ask(&self, s: &Shared, user: &User, change: Opening) -> Result<Response, ApiError> {
        let (request, what) = self.put_down(s, user, change).await?;
        let (p, me) = (&s.provider, &self.auth.user);
        let all = p.store.list_users(self.tenant()).await?;
        let others: Vec<&User> = all
            .iter()
            .filter(|u| {
                let acting = approved(s, u, &self.roles);
                u.id != me.id && is_up_to(&acting, &self.roles, &request.change, user, p.now())
            })
            .collect();
        for other in others.iter().take(MOST_TOLD) {
            let wanted = AlertKind::ApprovalWanted {
                what: what.clone(),
                by: me.username.clone(),
                until: request.expires_at,
            };
            p.alert(other, wanted, &self.visitor).await;
        }
        let answer = json!({
            "approval_required": true,
            "request": RequestView::new(s, &request, user, me, self),
            "approvers": others.len(),
            "note": if others.is_empty() {
                "nobody else is able to approve this; another administrator needs the same permissions"
            } else {
                "nothing has changed yet; another administrator has to approve it"
            },
        });
        Ok((StatusCode::ACCEPTED, Json(answer)).into_response())
    }

    /// The accounts a request is about: the one to be changed, and that of
    /// whoever asked. If the request can't be approved any more, it is removed.
    async fn accounts(
        &self,
        s: &Shared,
        request: &ChangeRequest,
    ) -> Result<Option<(User, User)>, ApiError> {
        let p = &s.provider;
        let user = p.store.user(request.user_id).await?;
        let asked_by = p.store.user(request.asked_by).await?;
        if let (Some(user), Some(asked_by)) = (user, asked_by)
            && request.expires_at > p.now()
            && request.is_up_to_date(&user, &asked_by, p.now())
        {
            return Ok(Some((user, asked_by)));
        }
        p.store.delete_change_request(&request.id).await?;
        Ok(None)
    }

    /// The request to decide on, if this administrator has any say in it.
    async fn request(
        &self,
        s: &Shared,
        scope: &str,
        id: &str,
    ) -> Result<(ChangeRequest, User, User), ApiError> {
        let request = s.provider.store.change_request(id).await?;
        let request = request
            .filter(|r| r.tenant_id == self.tenant())
            .ok_or_else(|| ApiError::not_found("request"))?;
        let (needed, permission) = area(&request.change);
        if scope != needed {
            return Err(ApiError::bearer(BearerError::InsufficientScope(needed)));
        }
        self.require(s, permission)?;
        let accounts = self.accounts(s, &request).await?;
        let (user, asked_by) = accounts.ok_or_else(|| {
            ApiError::new(
                StatusCode::CONFLICT,
                "outdated",
                "one of the accounts has changed since this was asked for; ask again if it is \
                 still wanted",
            )
        })?;
        Ok((request, user, asked_by))
    }
}

/// Approving something that is over already would only look as if it did
/// anything.
fn still_to_come(s: &Shared, until: Option<u64>) -> Result<(), ApiError> {
    if until.is_some_and(|end| end <= s.provider.now()) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "outdated",
            "the role would have ended by now; ask again if it is still wanted",
        ));
    }
    Ok(())
}

/// Stable identifier, for the audit log.
fn kind(change: &Opening) -> &'static str {
    match change {
        Opening::MfaReset => "mfa_reset",
        Opening::Email { .. } => "email",
        Opening::Role { .. } => "role",
        Opening::Enable => "enable",
    }
}

/// What waits for approval in the area of the token.
async fn list(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
) -> Result<Response, ApiError> {
    let (admin, scope) = Admin::load_any(&s, &credentials, visitor).await?;
    let mut views = Vec::new();
    for request in s
        .provider
        .store
        .list_change_requests(admin.tenant())
        .await?
        .iter()
        .filter(|r| area(&r.change).0 == scope)
    {
        admin.require(&s, area(&request.change).1)?;
        if let Some((user, asked_by)) = admin.accounts(&s, request).await? {
            views.push(RequestView::new(&s, request, &user, &asked_by, &admin));
        }
    }
    Ok(Json(views).into_response())
}

/// What comes with an approval. Another administrator has nothing to say but yes.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Approve {
    /// What the operators have sent back.
    #[serde(default)]
    approvals: Vec<String>,
}

/// The signatures of the operators, if `request` takes them and there are enough.
fn signatures(
    s: &Shared,
    request: &ChangeRequest,
    approvals: &[String],
) -> Result<Vec<String>, ApiError> {
    let wrong = |why: String| ApiError::new(StatusCode::BAD_REQUEST, "operators_required", why);
    let Some(text) = &request.for_operators else {
        return match approvals {
            [] => Ok(Vec::new()),
            _ => Err(ApiError::bad_request(
                "this takes another administrator, and no operators",
            )),
        };
    };
    let Some(appointers) = &s.provider.config.appointers else {
        return Err(outdated());
    };
    if approvals.len() > MOST_APPROVALS {
        return Err(wrong("there aren't so many operators".into()));
    }
    let mut signed = operators::by_request(approvals).map_err(wrong)?;
    let signatures = signed.remove(text).unwrap_or_default();
    if !signed.is_empty() {
        return Err(wrong(
            "some of these are approvals of another request; send the operators the text of this \
             one"
            .into(),
        ));
    }
    let approved = appointers.have_approved(text, &signatures);
    approved.map_err(|why| wrong(format!("{why}; hand in all approvals at once")))?;
    Ok(signatures)
}

fn outdated() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "outdated",
        "this was asked for when other people had to approve it; ask again if it is still wanted",
    )
}

async fn approve(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
    Path(id): Path<String>,
    sent: Result<Option<Json<Approve>>, JsonRejection>,
) -> Result<Response, ApiError> {
    let (admin, scope) = Admin::load_any(&s, &credentials, visitor).await?;
    let (request, user, asked_by) = admin.request(&s, scope, &id).await?;
    let change = &request.change;
    let sent = sent.map_err(|e| ApiError::bad_request(e.body_text()))?;
    let signatures = signatures(&s, &request, &sent.unwrap_or_default().0.approvals)?;
    if asked_by.id == admin.auth.user.id && signatures.is_empty() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "another_administrator_required",
            "you asked for this yourself; somebody else has to approve it",
        ));
    }
    admin.require_change(&s, area(change).1).await?;
    match (change, given(change, &admin.roles)) {
        (Opening::Role { until, .. }, Some(role)) => {
            still_to_come(&s, *until)?;
            admin.require_covers(&s, &role.permissions, rbac::last_second(*until))?;
        }
        _ => admin.require_authority_over(&s, &user, true)?,
    }
    if !is_up_to(&admin.acting, &admin.roles, change, &user, s.provider.now()) {
        return Err(ApiError::bad_request(
            "use the account API to change your own MFA",
        ));
    }
    let role = given(change, &admin.roles).map(|r| r.id);
    let Proof::Token(caller) = admin.proof(Some(&user), role) else {
        return Err(ApiError::forbidden());
    };
    let proof = Proof::Approval {
        request: request.sealed.clone(),
        asked_by: Box::new(asked_by.clone()),
        approved_by: caller,
        signatures,
    };
    let user = admin
        .make(&s, &user, change, proof, Some(&asked_by))
        .await?;
    s.provider.store.delete_change_request(&request.id).await?;
    Ok(Json(admin.view(&s, &user)).into_response())
}

/// Say no, or withdraw one's own request.
async fn refuse(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let (admin, scope) = Admin::load_any(&s, &credentials, visitor).await?;
    let (request, user, asked_by) = admin.request(&s, scope, &id).await?;
    if !s.provider.store.delete_change_request(&request.id).await? {
        return Err(ApiError::not_found("request"));
    }
    let (action, outcome) = if asked_by.id == admin.auth.user.id {
        ("admin.approval_withdrawn", Outcome::Success)
    } else {
        ("admin.approval_refused", Outcome::Denied)
    };
    s.provider.record(
        admin
            .event(action, outcome)
            .target(user.id)
            .detail("request", &request.id)
            .detail("action", kind(&request.change))
            .detail("asked_by", asked_by.id),
    )?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
