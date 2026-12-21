//! Self-service account API (`/account/v1`): profile, password change and
//! TOTP enrolment. Requires an access token with the `iams:account` scope.

use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use iams_audit::{Event, Outcome};
use iams_core::model::{MfaState, TotpEnrollment, User};
use iams_mfa::{recovery, totp};
use iams_oidc::bearer::Authenticated;
use iams_oidc::{Provider, SCOPE_ACCOUNT};
use serde::Deserialize;
use serde_json::json;

use crate::app::Shared;
use crate::http::{ApiError, ClientIp, authorization};
use crate::routes::UserView;

/// Number of recovery codes issued at enrolment.
pub const RECOVERY_CODES: usize = 10;

/// Account routes.
pub fn router() -> Router<Shared> {
    Router::new()
        .route("/me", get(me))
        .route("/password", post(change_password))
        .route("/mfa/totp/enroll", post(totp_enroll))
        .route("/mfa/totp/confirm", post(totp_confirm))
        .route("/mfa/totp/disable", post(totp_disable))
}

async fn caller(s: &Shared, headers: &HeaderMap) -> Result<Authenticated, ApiError> {
    s.provider
        .authenticate_bearer(authorization(headers), SCOPE_ACCOUNT)
        .await?
        .map_err(ApiError::bearer)
}

fn event(user: &User, action: &str, outcome: Outcome, ip: Option<String>) -> Event {
    Event::new(user.id.to_string(), action, outcome)
        .tenant(user.tenant_id)
        .ip(ip)
}

fn body<T>(json: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    json.map(|Json(v)| v)
        .map_err(|e| ApiError::bad_request(e.body_text()))
}

async fn me(State(s): State<Shared>, headers: HeaderMap) -> Result<Response, ApiError> {
    let auth = caller(&s, &headers).await?;
    Ok(Json(UserView::new(&auth.user, s.provider.now())).into_response())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangePassword {
    current_password: String,
    new_password: String,
}

/// Count a failed proof (wrong password / code) toward lockout so a stolen
/// access token cannot be used to brute-force the user's other secrets.
async fn failed_proof(
    s: &Shared,
    user: &User,
    action: &str,
    ip: Option<String>,
) -> Result<(), ApiError> {
    let now = s.provider.now();
    s.provider
        .store
        .record_login_failure(user.id, now, &s.provider.config.lockout)
        .await?;
    s.provider
        .record(event(user, action, Outcome::Failure, ip))?;
    Ok(())
}

async fn change_password(
    State(s): State<Shared>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    json: Result<Json<ChangePassword>, JsonRejection>,
) -> Result<Response, ApiError> {
    let mut user = caller(&s, &headers).await?.user;
    let req = body(json)?;
    let now = s.provider.now();
    if user.is_locked(now) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "locked",
            "account is temporarily locked",
        ));
    }
    if !s
        .provider
        .verify_secret(&req.current_password, user.password_hash.as_deref())
        .await
    {
        failed_proof(&s, &user, "account.password_change", ip).await?;
        return Err(ApiError::bad_request("current password is incorrect"));
    }
    s.password_policy
        .check(&req.new_password, &user.username)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    user.password_hash = Some(s.provider.hash_secret(&req.new_password).await?);
    user.updated_at = now;
    s.provider.store.update_user(user.clone()).await?;
    // Sign out every other session.
    let revoked = s.provider.store.revoke_user_tokens(user.id).await?;
    s.provider.record(
        event(&user, "account.password_change", Outcome::Success, ip)
            .detail("revoked_refresh_tokens", revoked),
    )?;
    Ok(
        Json(json!({ "status": "password changed", "revoked_refresh_tokens": revoked }))
            .into_response(),
    )
}

async fn totp_enroll(
    State(s): State<Shared>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut user = caller(&s, &headers).await?.user;
    if user.mfa.enabled() {
        return Err(ApiError::conflict(
            "TOTP is already enabled; disable it first",
        ));
    }
    let tenant = s
        .provider
        .store
        .tenant(user.tenant_id)
        .await?
        .ok_or_else(|| ApiError::not_found("tenant"))?;
    let secret = totp::generate_secret();
    user.mfa.pending_totp = Some(
        s.provider
            .seal
            .seal(&Provider::totp_context(user.id), &secret),
    );
    user.updated_at = s.provider.now();
    s.provider.store.update_user(user.clone()).await?;
    s.provider.record(event(
        &user,
        "mfa.totp_enrollment_started",
        Outcome::Success,
        ip,
    ))?;
    let cfg = &s.provider.config.totp;
    Ok(Json(json!({
        "secret": totp::encode_secret(&secret),
        "otpauth_uri": totp::provisioning_uri(&tenant.name, &user.username, &secret, cfg),
        "digits": cfg.digits,
        "period": cfg.period,
        "next": "POST /account/v1/mfa/totp/confirm with {\"code\": \"<current code>\"}",
    }))
    .into_response())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CodeBody {
    code: String,
}

async fn totp_confirm(
    State(s): State<Shared>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    json: Result<Json<CodeBody>, JsonRejection>,
) -> Result<Response, ApiError> {
    let mut user = caller(&s, &headers).await?.user;
    let req = body(json)?;
    let Some(sealed) = user.mfa.pending_totp.clone() else {
        return Err(ApiError::bad_request("no TOTP enrolment in progress"));
    };
    let ctx = Provider::totp_context(user.id);
    let secret = s
        .provider
        .seal
        .open(&ctx, &sealed)
        .map_err(|e| ApiError::internal(&e))?;
    let now = s.provider.now();
    let Some(step) = totp::verify(&secret, &req.code, now, &s.provider.config.totp, None) else {
        failed_proof(&s, &user, "mfa.totp_enrollment_confirm", ip).await?;
        return Err(ApiError::bad_request("code is not valid"));
    };
    let codes = recovery::generate(RECOVERY_CODES);
    user.mfa = MfaState {
        totp: Some(TotpEnrollment {
            sealed_secret: sealed,
            last_used_step: Some(step),
            enrolled_at: now,
        }),
        pending_totp: None,
        recovery_hashes: codes.hashes,
    };
    user.updated_at = now;
    s.provider.store.update_user(user.clone()).await?;
    s.provider
        .record(event(&user, "mfa.totp_enrolled", Outcome::Success, ip))?;
    Ok(Json(json!({
        "status": "TOTP enabled",
        "recovery_codes": codes.plaintext,
        "note": "each recovery code works once; store them somewhere safe - they will not be shown again",
    }))
    .into_response())
}

async fn totp_disable(
    State(s): State<Shared>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    json: Result<Json<CodeBody>, JsonRejection>,
) -> Result<Response, ApiError> {
    let mut user = caller(&s, &headers).await?.user;
    let req = body(json)?;
    let now = s.provider.now();
    if user.is_locked(now) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "locked",
            "account is temporarily locked",
        ));
    }
    let Some(enrollment) = user.mfa.totp.clone() else {
        return Err(ApiError::bad_request("TOTP is not enabled"));
    };
    let secret = s
        .provider
        .seal
        .open(&Provider::totp_context(user.id), &enrollment.sealed_secret)
        .map_err(|e| ApiError::internal(&e))?;
    if totp::verify(
        &secret,
        &req.code,
        now,
        &s.provider.config.totp,
        enrollment.last_used_step,
    )
    .is_none()
    {
        failed_proof(&s, &user, "mfa.totp_disable", ip).await?;
        return Err(ApiError::bad_request("code is not valid"));
    }
    user.mfa = MfaState::default();
    user.updated_at = now;
    s.provider.store.update_user(user.clone()).await?;
    s.provider
        .record(event(&user, "mfa.totp_disabled", Outcome::Success, ip))?;
    Ok(Json(json!({ "status": "TOTP disabled" })).into_response())
}
