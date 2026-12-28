//! Self-service account API (`/account/v1`): profile, password change, TOTP
//! enrolment, passkeys and recovery codes. Requires an access token with the
//! `iams:account` scope.
//!
//! Every proof a caller presents here (current password, TOTP code) goes
//! through the same reserve-then-verify lockout budget as the sign-in page,
//! so a stolen access token cannot be used to guess the user's other
//! secrets. MFA changes additionally require a *recent* sign-in.

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use iams_audit::{Event, Outcome};
use iams_core::LoginGate;
use iams_core::model::{Browser, MAX_PASSKEYS, TotpEnrollment, User, Wrong};
use iams_crypto::{Secret, b64, hash};
use iams_mfa::{recovery, totp};
use iams_oidc::alert::{AlertKind, Visitor};
use iams_oidc::authority::{
    Passwords, Proof, Refusal, Shown, TYPED_PASSWORD, TotpAccepted, Typed, UNREADABLE,
};
use iams_oidc::bearer::Authenticated;
use iams_oidc::{PasskeyPolicy, ProviderError, Replacement, SCOPE_ACCOUNT};
use serde::Deserialize;
use serde_json::json;

use crate::app::Shared;
use crate::http::{ApiError, ClientIp, Credentials, Who};
use crate::routes::UserView;

/// Account routes.
pub fn router() -> Router<Shared> {
    Router::new()
        .route("/me", get(me))
        .route("/password", get(password_key).post(change_password))
        .route("/mfa/totp/enroll", post(totp_enroll))
        .route("/mfa/totp/confirm", post(totp_confirm))
        .route("/mfa/totp/disable", post(totp_disable))
        .route("/mfa/recovery-codes", post(regenerate_recovery_codes))
        .route("/mfa/passkeys", get(list_passkeys).post(request_passkey))
        .route("/mfa/passkeys/{id}", delete(remove_passkey))
        .route("/sessions/revoke", post(sign_out_everywhere))
}

async fn caller(s: &Shared, credentials: &Credentials) -> Result<Authenticated, ApiError> {
    s.provider
        .authenticate_bearer(credentials.presented(), SCOPE_ACCOUNT)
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

/// Sensitive changes need a recent interactive sign-in, not merely a valid
/// (possibly refreshed, possibly stolen) access token.
fn require_recent_sign_in(s: &Shared, auth: &Authenticated) -> Result<(), ApiError> {
    let p = &s.provider;
    if auth.signed_in_recently(p.now(), p.config.step_up_max_age) {
        Ok(())
    } else {
        Err(ApiError::login_required())
    }
}

/// Whoever has a token has signed in before, so strangers can't use up the tries
/// that count here.
const OWNER: Browser = Browser::Known;

/// Reserve an attempt from the lockout budget before checking a proof, then
/// reload the user so the later version-checked write sees the reservation.
async fn reserve_proof(s: &Shared, user: &User) -> Result<User, ApiError> {
    let p = &s.provider;
    match p
        .store
        .reserve_login_attempt(user.id, OWNER, p.now(), &p.config.lockout)
        .await?
    {
        LoginGate::Reserved => {}
        LoginGate::Locked => {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "locked",
                "account is temporarily locked",
            ));
        }
        LoginGate::NoSuchUser => return Err(ApiError::not_found("user")),
    }
    p.store
        .user(user.id)
        .await?
        .ok_or_else(|| ApiError::not_found("user"))
}

/// The proof was wrong: keep the attempt counted (possibly locking) and audit.
async fn failed_proof(
    s: &Shared,
    user: &User,
    action: &str,
    wrong: Wrong,
    visitor: &Visitor,
) -> Result<(), ApiError> {
    let (p, now) = (&s.provider, s.provider.now());
    let after = p
        .store
        .fail_login_attempt(user.id, OWNER, wrong, now, &p.config.lockout)
        .await?;
    p.record(event(user, action, Outcome::Failure, visitor.ip.clone()))?;
    if after.is_some_and(|u| u.is_locked(OWNER, now)) {
        // Whoever this is has a sign-in of the owner, or is the owner.
        p.alert(user, AlertKind::ProofLockout, visitor).await;
    }
    Ok(())
}

/// Nothing if the code or password was wrong.
fn right<T>(answer: Result<T, Refusal>) -> Result<Option<T>, ApiError> {
    match answer {
        Ok(yes) => Ok(Some(yes)),
        Err(Refusal::Wrong(_) | Refusal::Forbidden(_)) => Ok(None),
        Err(e) => Err(ProviderError::from(e).into()),
    }
}

/// Check a TOTP code against the user's enrolled factor. The answer is good for
/// changes with this access token.
fn check_totp(
    s: &Shared,
    auth: &Authenticated,
    user: &User,
    code: &str,
) -> Result<Option<TotpAccepted>, ApiError> {
    let (account, code) = (Box::new(user.clone()), code.to_string());
    let with = hash::fingerprint(&auth.token);
    let authority = &s.provider.authority;
    let shown = Shown::Token(auth.token.to_string());
    right(authority.check_totp(account, code, None, with, shown))
}

async fn me(State(s): State<Shared>, credentials: Credentials) -> Result<Response, ApiError> {
    let auth = caller(&s, &credentials).await?;
    Ok(Json(UserView::new(&auth.user, s.provider.now())).into_response())
}

/// What an application needs to encrypt passwords for the key keeper.
async fn password_key(
    State(s): State<Shared>,
    credentials: Credentials,
) -> Result<Response, ApiError> {
    caller(&s, &credentials).await?;
    let typing = s.provider.new_typing()?;
    Ok(Json(json!({
        "suite": "DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM",
        "public_key": typing.key,
        "info": String::from_utf8_lossy(TYPED_PASSWORD),
        "challenge": typing.challenge,
    }))
    .into_response())
}

/// Either both passwords, or both encrypted.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ChangePassword {
    Readable(ReadablePasswords),
    Encrypted(EncryptedPasswords),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadablePasswords {
    current_password: Secret,
    new_password: Secret,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EncryptedPasswords {
    challenge: String,
    sealed: String,
}

async fn change_password(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
    json: Result<Json<ChangePassword>, JsonRejection>,
) -> Result<Response, ApiError> {
    let ip = visitor.ip.clone();
    let auth = caller(&s, &credentials).await?;
    let typed = match body(json)? {
        ChangePassword::Readable(r) => Typed::Readable(Passwords {
            password: r.current_password,
            new_password: Some(r.new_password),
        }),
        ChangePassword::Encrypted(e) => Typed::Encrypted {
            challenge: e.challenge,
            message: e.sealed,
        },
    };
    let before = reserve_proof(&s, &auth.user).await?;
    let mut user = before.clone();
    let sent = typed.sent();
    let action = "account.password_change";
    let with = hash::fingerprint(&auth.token);
    let shown = Shown::Token(auth.token.to_string());
    let checked = s
        .provider
        .check_new_password(&user, false, typed, &with, shown);
    let Replacement { ticket, hash } = match checked.await? {
        Ok(replacement) => replacement,
        Err(why) if why == UNREADABLE => {
            s.provider
                .store
                .release_login_attempt(user.id, OWNER)
                .await?;
            let event = event(&user, action, Outcome::Failure, ip);
            s.provider.record(event.detail("reason", why))?;
            return Err(ApiError::bad_request(
                "the passwords could not be decrypted; get a new challenge",
            ));
        }
        Err(_) => {
            failed_proof(&s, &user, action, Wrong::Password, &visitor).await?;
            return Err(ApiError::bad_request("current password is incorrect"));
        }
    };
    let hash = match hash {
        Ok(hash) => hash,
        Err(problem) => {
            s.provider
                .store
                .release_login_attempt(user.id, OWNER)
                .await?;
            return Err(ApiError::bad_request(problem.to_string()));
        }
    };
    let now = s.provider.now();
    user.release_attempt(OWNER);
    // The old one only matters to someone with an alert's link.
    user.change_password(hash, now, s.provider.alerts.is_some());
    user.revoke_access_tokens(now);
    let proof = Proof::Ticket { ticket, flow: with };
    let user = s.provider.save_user(&before, user, proof).await?;
    // Sign out every other session.
    let revoked = s.provider.store.revoke_user_tokens(user.id).await?;
    s.provider.record(
        event(&user, action, Outcome::Success, ip)
            .detail("sent", sent)
            .detail("revoked_refresh_tokens", revoked),
    )?;
    s.provider
        .alert(&user, AlertKind::PasswordChanged, &visitor)
        .await;
    Ok(
        Json(json!({ "status": "password changed", "revoked_refresh_tokens": revoked }))
            .into_response(),
    )
}

async fn totp_enroll(
    State(s): State<Shared>,
    ClientIp(ip): ClientIp,
    credentials: Credentials,
) -> Result<Response, ApiError> {
    let auth = caller(&s, &credentials).await?;
    require_recent_sign_in(&s, &auth)?;
    let mut user = auth.user;
    if user.mfa.totp.is_some() {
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
    let sealed = s
        .provider
        .authority
        .seal_totp(user.id, b64::encode(&*secret))
        .map_err(ProviderError::from)?;
    user.mfa.pending_totp = Some(sealed);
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
    code: Secret,
}

async fn totp_confirm(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
    json: Result<Json<CodeBody>, JsonRejection>,
) -> Result<Response, ApiError> {
    let ip = visitor.ip.clone();
    let auth = caller(&s, &credentials).await?;
    require_recent_sign_in(&s, &auth)?;
    let req = body(json)?;
    if auth.user.mfa.pending_totp.is_none() {
        return Err(ApiError::bad_request("no TOTP enrolment in progress"));
    }
    let mut user = reserve_proof(&s, &auth.user).await?;
    let Some(sealed) = user.mfa.pending_totp.clone() else {
        s.provider
            .store
            .release_login_attempt(user.id, OWNER)
            .await?;
        return Err(ApiError::bad_request("no TOTP enrolment in progress"));
    };
    let now = s.provider.now();
    let step = s.provider.authority.check_new_totp(
        Box::new(user.clone()),
        sealed.clone(),
        req.code.to_string(),
        Shown::Token(auth.token.to_string()),
    );
    let Some(step) = right(step)? else {
        let action = "mfa.totp_enrollment_confirm";
        failed_proof(&s, &user, action, Wrong::Code, &visitor).await?;
        return Err(ApiError::bad_request("code is not valid"));
    };
    let codes = recovery::generate(recovery::COUNT);
    let before = user.clone();
    user.release_attempt(OWNER);
    // Field by field: any passkeys must survive.
    user.mfa.totp = Some(TotpEnrollment {
        sealed_secret: sealed,
        last_used_step: Some(step),
        enrolled_at: now,
        // For the authority to say.
        counts_from: 0,
    });
    user.mfa.pending_totp = None;
    user.mfa.recovery_hashes = codes.hashes;
    user.updated_at = now;
    let proof = auth.proof(Vec::new(), None);
    let user = s.provider.save_user(&before, user, proof).await?;
    let counts_from = user.mfa.totp.as_ref().map(|t| t.counts_from);
    let counts_from = counts_from.filter(|from| *from > now);
    let enrolled = event(&user, "mfa.totp_enrolled", Outcome::Success, ip);
    s.provider
        .record(enrolled.detail("counts_from", counts_from.unwrap_or(now)))?;
    s.provider
        .alert(&user, AlertKind::TotpEnabled { counts_from }, &visitor)
        .await;
    let status = if counts_from.is_some() {
        "TOTP added; it doesn't count yet, because it was added in a browser that is new to the \
         account or after an alarm"
    } else {
        "TOTP enabled"
    };
    Ok(Json(json!({
        "status": status,
        "counts_from": counts_from.unwrap_or(now),
        "recovery_codes": codes.plaintext,
        "note": "each recovery code works once; store them somewhere safe - they will not be shown again",
    }))
    .into_response())
}

async fn totp_disable(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
    json: Result<Json<CodeBody>, JsonRejection>,
) -> Result<Response, ApiError> {
    let ip = visitor.ip.clone();
    let auth = caller(&s, &credentials).await?;
    require_recent_sign_in(&s, &auth)?;
    let req = body(json)?;
    if auth.user.mfa.totp.is_none() {
        return Err(ApiError::bad_request("TOTP is not enabled"));
    }
    let before = reserve_proof(&s, &auth.user).await?;
    let mut user = before.clone();
    // Whoever finds one that somebody else has added has no code from it, and
    // needs none as long as nobody can sign in with it.
    let ticket = if user.mfa.totp_enabled(s.provider.now()) {
        let Some(accepted) = check_totp(&s, &auth, &user, &req.code)? else {
            failed_proof(&s, &user, "mfa.totp_disable", Wrong::Code, &visitor).await?;
            return Err(ApiError::bad_request("code is not valid"));
        };
        Some(accepted.ticket)
    } else {
        None
    };
    user.release_attempt(OWNER);
    user.mfa.totp = None;
    user.mfa.pending_totp = None;
    user.mfa.drop_orphaned_recovery_codes();
    user.updated_at = s.provider.now();
    let proof = auth.proof(Vec::new(), ticket);
    let user = s.provider.save_user(&before, user, proof).await?;
    s.provider
        .record(event(&user, "mfa.totp_disabled", Outcome::Success, ip))?;
    s.provider
        .alert(&user, AlertKind::TotpDisabled, &visitor)
        .await;
    Ok(Json(json!({ "status": "TOTP disabled" })).into_response())
}

async fn regenerate_recovery_codes(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
    json: Result<Json<CodeBody>, JsonRejection>,
) -> Result<Response, ApiError> {
    let ip = visitor.ip.clone();
    let auth = caller(&s, &credentials).await?;
    require_recent_sign_in(&s, &auth)?;
    let req = body(json)?;
    if !auth.user.mfa.totp_enabled(s.provider.now()) {
        return Err(ApiError::bad_request("TOTP is not enabled"));
    }
    let before = reserve_proof(&s, &auth.user).await?;
    let mut user = before.clone();
    let Some(accepted) = check_totp(&s, &auth, &user, &req.code)? else {
        let action = "mfa.recovery_codes_regenerated";
        failed_proof(&s, &user, action, Wrong::Code, &visitor).await?;
        return Err(ApiError::bad_request("code is not valid"));
    };
    let codes = recovery::generate(recovery::COUNT);
    user.release_attempt(OWNER);
    user.mfa.recovery_hashes = codes.hashes;
    if let Some(enrollment) = user.mfa.totp.as_mut() {
        // The code was used: it must not work again at sign-in.
        enrollment.last_used_step = Some(accepted.step);
    }
    user.updated_at = s.provider.now();
    let proof = auth.proof(Vec::new(), Some(accepted.ticket));
    let user = s.provider.save_user(&before, user, proof).await?;
    let now = s.provider.now();
    let counts_from = Some(user.mfa.codes_count_from).filter(|from| *from > now);
    let done = event(
        &user,
        "mfa.recovery_codes_regenerated",
        Outcome::Success,
        ip,
    );
    s.provider
        .record(done.detail("counts_from", counts_from.unwrap_or(now)))?;
    let kind = AlertKind::RecoveryCodesReplaced { counts_from };
    s.provider.alert(&user, kind, &visitor).await;
    Ok(Json(json!({
        "recovery_codes": codes.plaintext,
        "counts_from": counts_from.unwrap_or(now),
        "note": "all previous recovery codes are now invalid",
    }))
    .into_response())
}

async fn list_passkeys(
    State(s): State<Shared>,
    credentials: Credentials,
) -> Result<Response, ApiError> {
    let user = caller(&s, &credentials).await?.user;
    let list: Vec<_> = user
        .mfa
        .passkeys
        .iter()
        .map(|p| {
            json!({
                "id": p.credential_id,
                "name": p.name,
                "synced": p.synced,
                "created_at": p.created_at,
                "counts_from": p.counts_from.max(p.created_at),
                "last_used_at": p.last_used_at,
            })
        })
        .collect();
    Ok(Json(list).into_response())
}

/// Offer passkey registration at the next sign-in. Browsers only create
/// passkeys for a page on the identity provider's own origin, so this cannot
/// be done from the application calling the API. Tying it to a complete
/// sign-in also means a stolen access token cannot add a passkey.
async fn request_passkey(
    State(s): State<Shared>,
    ClientIp(ip): ClientIp,
    credentials: Credentials,
) -> Result<Response, ApiError> {
    let mut user = caller(&s, &credentials).await?.user;
    let p = &s.provider;
    if p.config.passkeys == PasskeyPolicy::Off || p.relying_party().is_none() {
        return Err(ApiError::conflict("passkeys are not enabled"));
    }
    if user.mfa.passkeys.len() >= MAX_PASSKEYS {
        return Err(ApiError::conflict("remove a passkey before adding another"));
    }
    user.mfa.passkey_requested = true;
    user.updated_at = p.now();
    p.store.update_user(user.clone()).await?;
    p.record(event(&user, "mfa.passkey_requested", Outcome::Success, ip))?;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "status": "sign in again to add a passkey",
            "next": "send the user through /authorize",
        })),
    )
        .into_response())
}

async fn remove_passkey(
    State(s): State<Shared>,
    Who(visitor): Who,
    credentials: Credentials,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let ip = visitor.ip.clone();
    let auth = caller(&s, &credentials).await?;
    require_recent_sign_in(&s, &auth)?;
    let mut user = auth.user.clone();
    let Some(at) = user.mfa.passkeys.iter().position(|p| p.credential_id == id) else {
        return Err(ApiError::not_found("passkey"));
    };
    if s.provider.config.passkeys == PasskeyPolicy::Require && user.mfa.passkeys.len() == 1 {
        return Err(ApiError::conflict(
            "a passkey is required; add another before removing this one",
        ));
    }
    let removed = user.mfa.passkeys.remove(at);
    user.mfa.drop_orphaned_recovery_codes();
    user.updated_at = s.provider.now();
    let proof = auth.proof(Vec::new(), None);
    let user = s.provider.save_user(&auth.user, user, proof).await?;
    s.provider.record(
        event(&user, "mfa.passkey_removed", Outcome::Success, ip)
            .detail("name", &removed.name)
            .detail("remaining", user.mfa.passkeys.len()),
    )?;
    s.provider
        .alert(
            &user,
            AlertKind::PasskeyRemoved {
                name: removed.name.clone(),
            },
            &visitor,
        )
        .await;
    Ok(
        Json(json!({ "status": "passkey removed", "remaining": user.mfa.passkeys.len() }))
            .into_response(),
    )
}

/// Sign out everywhere: revoke every refresh token and every access token
/// issued so far (including the one making this call).
async fn sign_out_everywhere(
    State(s): State<Shared>,
    ClientIp(ip): ClientIp,
    credentials: Credentials,
) -> Result<Response, ApiError> {
    let auth = caller(&s, &credentials).await?;
    let mut user = auth.user.clone();
    let now = s.provider.now();
    user.revoke_access_tokens(now.saturating_add(1));
    let proof = auth.proof(Vec::new(), None);
    let user = s.provider.save_user(&auth.user, user, proof).await?;
    let revoked = s.provider.store.revoke_user_tokens(user.id).await?;
    s.provider.record(
        event(&user, "account.sessions_revoked", Outcome::Success, ip)
            .detail("revoked_refresh_tokens", revoked),
    )?;
    Ok(
        Json(json!({ "status": "signed out everywhere", "revoked_refresh_tokens": revoked }))
            .into_response(),
    )
}
