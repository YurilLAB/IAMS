use super::*;
use iams_core::model::LoginStage;

#[cfg(test)]
mod tests;

impl Reader {
    /// Rebuild the entire allowed change from the current row. Never trust a
    /// supplied diff, a valid signature alone, or a caller-selected category.
    pub(super) fn watermark(mut before: User, after: &User, now: u64) -> bool {
        let (Some(old), Some(new)) = (&mut before.mfa.totp, &after.mfa.totp) else {
            return false;
        };
        let Some(step) = new.last_used_step else {
            return false;
        };
        // The verifier uses the default personal policy. Allow for the
        // short IPC interval either side of a TOTP time-step boundary.
        let cfg = iams_mfa::totp::TotpConfig::default();
        let first = cfg
            .step_at(now.saturating_sub(5))
            .saturating_sub(cfg.skew_steps);
        let last = cfg.step_at(now.saturating_add(5)) + cfg.skew_steps;
        if !(first..=last).contains(&step)
            || new.last_used_step <= old.last_used_step
            || before.attempts.pending_attempts != 1
            || before.attempts.pending_since.is_none_or(|since| {
                since > after.updated_at
                    || after.updated_at - since > iams_core::model::PENDING_ATTEMPT_TTL
            })
            || before.attempts.locked_until.is_some()
            || after.updated_at < before.updated_at
            || after.updated_at.abs_diff(now) > 5
        {
            return false;
        }
        old.last_used_step = new.last_used_step;
        // Match the ordinary authority's transition after a valid code.
        // In particular it forgives failures from this browser only.
        before.record_successful_login(Browser::New, after.updated_at);
        before == *after
    }
    /// Neither the evidence role nor the credential writer can replace the
    /// subject, client or tenant of an existing credential. A missing row
    /// is treated as a refusal before the one-way consumption operation.
    pub(super) async fn credential(&self, name: &str, hash: &str) -> bool {
        if !Policy::token(hash) {
            return false;
        }
        let sql = match name {
            "redeem_code" => "SELECT FROM auth_codes WHERE code_hash=$1",
            "consume_refresh" => "SELECT FROM refresh_tokens WHERE token_hash=$1",
            _ => return false,
        };
        let sql = format!(
            "{sql} AND data->>'user_id'=$2 AND data->>'tenant_id'=$3 AND data->>'client_id'=$4"
        );
        query(&sql)
            .bind(hash)
            .bind(self.subject.to_string())
            .bind(self.view.policy.tenant.to_string())
            .bind(&self.view.policy.client)
            .fetch_optional(&self.pool)
            .await
            .is_ok_and(|row| row.is_some())
    }
}

impl Policy {
    pub(super) fn pending(&self, p: &PendingAuthorization, now: u64) -> bool {
        p.tenant_id == self.tenant
            && p.client_id == self.client
            && self.request(
                &p.redirect_uri,
                &p.scopes,
                &p.code_challenge,
                &p.flow_fingerprint,
            )
            && Self::token(&p.id)
            && !p.request.is_empty()
            && p.expires_at > now
            && p.expires_at <= now.saturating_add(900)
            && match &p.stage {
                LoginStage::Password => true,
                LoginStage::SecondFactor {
                    user_id,
                    password_at,
                    ticket,
                } => {
                    *user_id == self.subject
                        && !ticket.is_empty()
                        && (1..=now).contains(password_at)
                        && p.expires_at - password_at <= 900
                }
                _ => false,
            }
    }
    pub(super) fn attempt(&self, name: &str, json: &[u8], now: u64) -> bool {
        let fresh = |at: u64| at.abs_diff(now) <= 5;
        let valid = |id, from, at, policy: LockoutPolicy| {
            id == self.subject
                && from == Browser::New
                && fresh(at)
                && policy == LockoutPolicy::default()
        };
        match name {
            "reserve_login_attempt" => arguments::<(UserId, Browser, u64, LockoutPolicy)>(json)
                .is_some_and(|(id, from, at, rule)| valid(id, from, at, rule)),
            "fail_login_attempt" => arguments::<(UserId, Browser, Wrong, u64, LockoutPolicy)>(json)
                .is_some_and(|(id, from, _, at, rule)| valid(id, from, at, rule)),
            "release_login_attempt" => {
                arguments::<(UserId, Browser)>(json) == Some((self.subject, Browser::New))
            }
            "hold_back" => arguments::<(UserId, u64)>(json)
                .is_some_and(|(id, at)| id == self.subject && fresh(at)),
            "count_for_nobody" => arguments::<(u64,)>(json).is_some_and(|(at,)| fresh(at)),
            _ => false,
        }
    }
}
