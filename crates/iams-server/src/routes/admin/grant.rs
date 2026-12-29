//! Experimental, single-purpose router. `serve` does not install this route.
//! Pre-authorized evidence arrives independently. The request still needs
//! the admin token, current permissions, MFA and a new body-bound DPoP proof.
use super::*;
use crate::{
    errands::Client,
    operators::quorum::{Request, View},
};
use axum::Extension;
use iams_core::Store;

#[derive(Debug, Clone)]
struct Plan {
    porter: Client,
    view: View,
    request: Request,
}

/// Only this exact role grant can be submitted. No ordinary writer, generic
/// administrative router, session issuance or setup endpoint is mounted.
pub fn router(state: Shared, porter: Client, view: View, request: Request) -> Router {
    let plan = Plan {
        porter,
        view,
        request,
    };
    let admin = Router::new()
        .route("/users/{id}/roles", post(assign))
        .layer(Extension(plan))
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            crate::sites::console,
        ));
    crate::app::finish(Router::new().nest("/admin/v1", admin), state)
}

async fn assign(
    State(s): State<Shared>,
    Extension(plan): Extension<Plan>,
    Who(visitor): Who,
    credentials: Credentials,
    Path(id): Path<String>,
    json: Result<Json<AssignRole>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    // A separate human approval is a distinct flow. Never convert it to an
    // immediate grant, even when all five keepers sign.
    if !plan.porter.screened() || s.provider.config.admin_requires_approval {
        return Err(ApiError::forbidden());
    }
    let (admin, mut user, change) = prepare_role(&s, visitor, credentials, id, json).await?;
    let Opening::Role { role, until: None } = change else {
        return Err(ApiError::forbidden());
    };
    admin.require_authority_over(&s, &user, true)?;
    let proposed = &plan.request.proposal.grant;
    if proposed.role != role
        || proposed.target != user.id
        || !plan
            .view
            .matches_admin(&s.provider, &admin.auth, &admin.roles, &plan.request)
    {
        return Err(ApiError::forbidden());
    }
    user.give_role(role, None);
    if !plan.view.exact(&user) {
        return Err(ApiError::forbidden());
    }
    plan.porter
        .update_user(user)
        .await
        .map_err(|_| ApiError::forbidden())?;
    Ok(StatusCode::NO_CONTENT)
}
