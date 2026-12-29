use super::*;
use iams_core::model::LoginStage;

impl Reader {
    /// Rebuild the entire allowed change from the current row. Never trust a
    /// supplied diff, a valid signature alone, or a caller-selected category.
    pub(super) fn watermark(mut before: User, after: &User) -> bool {
        let (Some(old), Some(new)) = (&mut before.mfa.totp, &after.mfa.totp) else {
            return false;
        };
        if new.last_used_step <= old.last_used_step
            || before.attempts.pending_attempts != 1
            || after.updated_at < before.updated_at
            || after.card.serial < before.card.serial
            || after.last_use.as_ref().map(|r| r.at) < before.last_use.as_ref().map(|r| r.at)
        {
            return false;
        }
        old.last_used_step = new.last_used_step;
        // Match the ordinary authority's transition after a valid code.
        // In particular it forgives failures from this browser only.
        before.record_successful_login(Browser::New, after.updated_at);
        before.card = after.card.clone();
        before.last_use = after.last_use.clone();
        before == *after
    }
    pub(super) fn pending(&self, p: &PendingAuthorization) -> bool {
        let policy = &self.view.policy;
        p.tenant_id == policy.tenant
            && p.client_id == policy.client
            && sha256(p.redirect_uri.as_bytes()) == policy.redirect
            && (p.scopes == ["openid", "offline_access"]
                || p.scopes == ["offline_access", "openid"])
            && p.code_challenge.len() == 43
            && !p.request.is_empty()
            && p.expires_at <= SystemClock.now().saturating_add(900)
            && match &p.stage {
                LoginStage::Password => true,
                LoginStage::SecondFactor {
                    user_id, ticket, ..
                } => *user_id == self.subject && !ticket.is_empty(),
                _ => false,
            }
    }
    pub(super) fn attempt(&self, name: &str, json: &[u8]) -> bool {
        let valid = |id, from, policy: LockoutPolicy| {
            id == self.subject && from == Browser::New && policy == LockoutPolicy::default()
        };
        match name {
            "reserve_login_attempt" => arguments::<(UserId, Browser, u64, LockoutPolicy)>(json)
                .is_some_and(|(id, from, _, rule)| valid(id, from, rule)),
            "fail_login_attempt" => arguments::<(UserId, Browser, Wrong, u64, LockoutPolicy)>(json)
                .is_some_and(|(id, from, _, _, rule)| valid(id, from, rule)),
            "release_login_attempt" => {
                arguments::<(UserId, Browser)>(json) == Some((self.subject, Browser::New))
            }
            "hold_back" => {
                arguments::<(UserId, u64)>(json).is_some_and(|(id, _)| id == self.subject)
            }
            "count_for_nobody" => {
                arguments::<(u64,)>(json).is_some_and(|(at,)| at.abs_diff(SystemClock.now()) <= 5)
            }
            _ => false,
        }
    }
    /// Neither the evidence role nor the credential writer can replace the
    /// subject, client or tenant of an existing credential. A missing row
    /// is treated as a refusal before the one-way consumption operation.
    pub(super) async fn credential(&self, name: &str, hash: &str) -> bool {
        if hash.len() != 43 || !b64::decode(hash).is_some_and(|b| b.len() == 32) {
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
