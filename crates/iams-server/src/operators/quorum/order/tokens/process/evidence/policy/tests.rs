//! Check the evidence Porter's policy directly as well as in the
//! confined process. Use a fixed clock, including at the exact boundaries.
#![allow(clippy::unwrap_used)]
use super::*;
use iams_core::{
    RoleId,
    model::{LastUse, TotpEnrollment},
};

const NOW: u64 = 3015;
const CALLBACK: &str = "https://portal.example/complete";

fn policy() -> Policy {
    Policy {
        tenant: TenantId::generate(),
        subject: UserId::generate(),
        issuer: "https://id.example".into(),
        client: "private".into(),
        client_digest: [1; 32],
        redirect: sha256(CALLBACK),
        verifier: [2; 32],
        records: [3; 32],
        run: [4; 32],
    }
}

fn pending(policy: &Policy) -> PendingAuthorization {
    PendingAuthorization {
        id: b64::encode([1; 32]),
        flow_fingerprint: b64::encode([2; 32]),
        client_id: policy.client.clone(),
        tenant_id: policy.tenant,
        redirect_uri: CALLBACK.into(),
        scopes: vec!["openid".into(), "offline_access".into()],
        state: None,
        nonce: None,
        code_challenge: b64::encode([3; 32]),
        stage: LoginStage::Password,
        attempts: 0,
        webauthn_challenge: String::new(),
        request: "sealed".into(),
        expires_at: NOW + 900,
        version: 0,
    }
}

#[test]
fn only_the_pinned_login_with_canonical_proofs_can_be_pending() {
    let policy = policy();
    let mut request = pending(&policy);
    assert!(policy.pending(&request, NOW));
    request.scopes.reverse();
    assert!(policy.pending(&request, NOW));
    for field in 0..13 {
        let mut p = request.clone();
        match field {
            0 => p.tenant_id = TenantId::generate(),
            1 => p.client_id.push('x'),
            2 => p.redirect_uri.push('/'),
            3 => p.scopes.push("iams:admin".into()),
            4 => p.scopes[1] = p.scopes[0].clone(),
            5 => p.code_challenge = "x".repeat(43), // noncanonical tail bits
            6 => p.code_challenge = b64::encode([1; 31]),
            7 => p.flow_fingerprint = " ".repeat(43),
            8 => p.request.clear(),
            9 => p.expires_at = NOW,
            10 => p.expires_at += 1,
            11 => p.id.clear(),
            _ => {
                p.stage = LoginStage::EmailCode {
                    user_id: policy.subject,
                    password_at: NOW,
                    ticket: "sealed".into(),
                }
            }
        }
        assert!(!policy.pending(&p, NOW), "field {field}");
        // Only one of these is what becomes of every page that is left open.
        assert_eq!(
            policy.was_pending(&p),
            matches!(field, 9 | 10),
            "field {field}"
        );
    }
    request.stage = LoginStage::SecondFactor {
        user_id: policy.subject,
        password_at: NOW,
        ticket: "sealed".into(),
    };
    assert!(policy.pending(&request, NOW));
    for (user_id, password_at, ticket) in [
        (UserId::generate(), NOW, "sealed"),
        (policy.subject, NOW, ""),
        (policy.subject, NOW + 1, "sealed"),
        (policy.subject, NOW - 1, "sealed"), // older than this request
        (policy.subject, 0, "sealed"),
    ] {
        request.stage = LoginStage::SecondFactor {
            user_id,
            password_at,
            ticket: ticket.into(),
        };
        assert!(!policy.pending(&request, NOW));
    }
}

#[test]
fn attempt_accounting_is_bound_to_subject_browser_policy_and_time() {
    let p = policy();
    let accepts =
        |name, args: serde_json::Value| p.attempt(name, &serde_json::to_vec(&args).unwrap(), NOW);
    use serde_json::json;
    let rule = LockoutPolicy::default();
    let new = Browser::New;
    let changed = LockoutPolicy {
        max_failures: rule.max_failures + 1,
        ..rule
    };
    let other = UserId::generate();
    for (id, from, time, lockout, ok) in [
        (p.subject, new, NOW - 5, rule, true),
        (p.subject, new, NOW + 5, rule, true),
        (p.subject, new, NOW - 6, rule, false),
        (p.subject, new, NOW + 6, rule, false),
        (other, new, NOW, rule, false),
        (p.subject, Browser::Known, NOW, rule, false),
        (p.subject, new, NOW, changed, false),
    ] {
        assert_eq!(
            accepts("reserve_login_attempt", json!([id, from, time, lockout])),
            ok
        );
        for wrong in [Wrong::Password, Wrong::Code] {
            assert_eq!(
                accepts(
                    "fail_login_attempt",
                    json!([id, from, wrong, time, lockout])
                ),
                ok
            );
        }
    }
    assert!(accepts("release_login_attempt", json!([p.subject, new])));
    assert!(!accepts("release_login_attempt", json!([other, new])));
    assert!(!accepts(
        "release_login_attempt",
        json!([p.subject, Browser::Known])
    ));
    assert!(accepts("hold_back", json!([p.subject, NOW])));
    assert!(!accepts("hold_back", json!([other, NOW])));
    assert!(!accepts("hold_back", json!([p.subject, NOW - 6])));
    assert!(accepts("count_for_nobody", json!([NOW])));
    assert!(!accepts("count_for_nobody", json!([NOW + 6])));
    assert!(!accepts(
        "record_login_success",
        json!([p.subject, new, NOW])
    ));
    assert!(!accepts("unknown", json!([])));
    assert!(!accepts("fail_login_attempt", json!([p.subject])));
}

#[test]
fn a_watermark_update_can_only_finish_the_reserved_new_browser_attempt() {
    let mut user = User::new(TenantId::generate(), "alex".into(), NOW - 100);
    user.mfa.totp = Some(TotpEnrollment {
        sealed_secret: "opaque".into(),
        last_used_step: Some(98),
        enrolled_at: NOW - 90,
        counts_from: 0,
    });
    user.known_attempts.failed_logins = 1;
    user.attempts.failed_logins = 2;
    user.version = 6;
    user.card.serial = 20;
    assert!(user.reserve_attempt(Browser::New, NOW - 1, &LockoutPolicy::default()));
    let mut saved = user.clone();
    saved.record_successful_login(Browser::New, NOW);
    saved.mfa.totp.as_mut().unwrap().last_used_step = Some(100);
    let valid = |after: &User| Reader::watermark(user.clone(), after, NOW);
    assert!(valid(&saved));
    for step in [99, 101] {
        let mut after = saved.clone();
        after.mfa.totp.as_mut().unwrap().last_used_step = Some(step);
        assert!(valid(&after));
    }
    for field in 0..16 {
        let mut next = saved.clone();
        match field {
            0 => next.mfa.totp = None,
            1 => next.mfa.totp.as_mut().unwrap().last_used_step = None,
            2 => next.mfa.totp.as_mut().unwrap().last_used_step = Some(98),
            3 => next.mfa.totp.as_mut().unwrap().last_used_step = Some(102),
            4 => next.mfa.totp.as_mut().unwrap().sealed_secret.push('x'),
            5 => next.updated_at = NOW - 2,
            6 => next.updated_at = NOW + 6,
            7 => next.version += 1,
            8 => next.card.serial += 1,
            9 => next.known_attempts.failed_logins = 0,
            10 => next.attempts.pending_attempts = 1,
            11 => next.email = Some("alex@example.org".into()),
            12 => {
                next.roles.insert(RoleId::generate());
            }
            13 => {
                next.last_use = Some(LastUse {
                    at: NOW,
                    signature: "changed".into(),
                })
            }
            14 => next.id = UserId::generate(),
            _ => next.tenant_id = TenantId::generate(),
        }
        assert!(!valid(&next), "field {field}");
    }
    user.attempts.pending_attempts = 0;
    assert!(!Reader::watermark(user.clone(), &saved, NOW));
    // Somebody else tries at the same moment. Theirs has to go on counting.
    user.attempts.pending_attempts = 2;
    assert!(!Reader::watermark(user.clone(), &saved, NOW));
    let mut beside = user.clone();
    beside.record_successful_login(Browser::New, NOW);
    beside.mfa.totp.as_mut().unwrap().last_used_step = Some(100);
    assert_eq!(beside.attempts.pending_attempts, 1);
    assert!(Reader::watermark(user.clone(), &beside, NOW));
    user.attempts.pending_attempts = 1;
    for since in [None, Some(NOW - 61), Some(NOW + 1)] {
        user.attempts.pending_since = since;
        assert!(!Reader::watermark(user.clone(), &saved, NOW));
    }
    user.attempts.pending_since = Some(NOW - 1);
    user.attempts.locked_until = Some(NOW + 10);
    assert!(!Reader::watermark(user.clone(), &saved, NOW));
    user.attempts.locked_until = None;
    user.mfa.totp = None;
    assert!(!Reader::watermark(user, &saved, NOW));
}
