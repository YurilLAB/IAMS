//! Re-read revocation and delegation state in the transaction that will
//! reserve, sign, commit, return or deliver. The session projection is owned
//! by the independent verifier. It has no password, token or factor material.
use super::*;
use iams_core::{Permission, permission::builtin, rbac};

pub(super) async fn current(
    tx: &mut Transaction<'_, Postgres>,
    view: &View,
    p: &Proposal,
) -> Result<bool, Error> {
    let a = &view.access;
    let g = &p.grant;
    if p.domain != view.domain || g != &view.grant {
        return Ok(false);
    }
    let Some(row) = query(
        "SELECT actor.data AS administrator, target.data AS account
         FROM authorizations s JOIN users actor ON actor.id=s.actor AND actor.tenant_id=s.tenant
         JOIN users target ON target.id=$1 AND target.tenant_id=s.tenant
         WHERE s.session=$2 AND s.tenant=$3 AND s.actor=$4 AND s.device=$5 AND s.scope=$6
          AND s.mfa=$7 AND actor.version=$8 AND s.origin=$9 AND NOT s.revoked
          AND s.expires>=to_timestamp($10) AND clock_timestamp()<s.expires
         FOR SHARE OF s,actor FOR UPDATE OF target",
    )
    .bind(g.target.0)
    .bind(a.session.as_slice())
    .bind(g.tenant.0)
    .bind(g.actor.0)
    .bind(&a.device)
    .bind(&a.scope)
    .bind(a.verified_mfa_at as i64)
    .bind(a.actor_revision as i64)
    .bind(&a.origin)
    .bind(p.expires as f64)
    .fetch_optional(&mut **tx)
    .await?
    else {
        return Ok(false);
    };
    let actor = row.try_get::<Json<User>, _>("administrator")?.0;
    let target = row.try_get::<Json<User>, _>("account")?.0;
    if actor.id != g.actor
        || actor.tenant_id != g.tenant
        || actor.version != a.actor_revision
        || !actor.accepts_token_issued_at(a.verified_mfa_at)
        || actor
            .ended_sessions
            .iter()
            .any(|s| sha256(s.id.as_bytes()) == a.session)
        || target.id != g.target
        || target.tenant_id != g.tenant
        || !target.is_active()
        || actor.roles.len() + target.roles.len() > 512
    {
        return Ok(false);
    }
    // Recheck every role the administrator and target rely on. A missing
    // role cannot be treated as an empty permission set.
    let ids: Vec<_> = actor.roles.union(&target.roles).map(|k| k.0).collect();
    let rows = query("SELECT id,data FROM roles WHERE tenant_id=$1 AND id=ANY($2) FOR SHARE")
        .bind(g.tenant.0)
        .bind(&ids)
        .fetch_all(&mut **tx)
        .await?;
    if rows.len() != ids.len() {
        return Ok(false);
    }
    let mut roles = Vec::with_capacity(rows.len());
    for row in rows {
        let role = row.try_get::<Json<Role>, _>("data")?.0;
        if role.tenant_id != g.tenant
            || role.id.0 != row.try_get::<sqlx_core::types::Uuid, _>("id")?
        {
            return Ok(false);
        }
        roles.push(role);
    }
    let now = SystemClock.now();
    let Some(required) = Permission::parse(builtin::ROLES_ASSIGN).ok() else {
        return Ok(false);
    };
    Ok(
        rbac::authorize(&actor, &roles, g.tenant, &required, now).is_allowed()
            && rbac::first_uncovered(
                &actor,
                &roles,
                g.tenant,
                &a.permissions,
                rbac::last_second(None),
            )
            .is_none()
            && rbac::out_of_reach(&actor, &roles, &target, true, now).is_none(),
    )
}
