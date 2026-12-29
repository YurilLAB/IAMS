//! A signed record alone does not establish eligibility. Exercise the
//! actual authority filter and the two IPC channels separately.
#![allow(clippy::unwrap_used)]
use super::super::tests::{CALLBACK, Personal};
use super::*;
use iams_core::{RoleId, model::UserStatus};
use iams_oidc::authority::{Possession, Sender, Shown, Typed, Wish};

fn sender() -> Sender {
    Sender {
        ip: None,
        by_other_site: false,
        possession: Some(Possession {
            proof: "opaque".into(),
            method: "POST".into(),
            path: "/token".into(),
        }),
    }
}

#[test]
fn eligibility_requires_the_current_signed_personal_account_and_client() {
    let c = Personal::new();
    let saved = |user| {
        allowed(
            &c.view,
            &Ask::Saved {
                user: Box::new(user),
            },
        )
    };
    assert!(saved(c.user.clone()));
    for change in 0..7 {
        let mut user = c.user.clone();
        match change {
            0 => user.id = UserId::generate(),
            1 => user.tenant_id = TenantId::generate(),
            2 => user.status = UserStatus::Disabled,
            3 => user.for_emergencies = true,
            4 => {
                user.roles.insert(RoleId::generate());
            }
            5 => user.mfa.totp = None,
            _ => user.username.push('x'),
        }
        if change != 6 {
            c.sign(&mut user);
        }
        assert!(!saved(user), "change {change}");
    }
    let credential = |client| {
        allowed(
            &c.view,
            &Ask::ClientSecret {
                client,
                derived: "opaque".into(),
            },
        )
    };
    assert!(credential(c.client.clone()));
    for change in 0..7 {
        let mut app = c.client.clone();
        match change {
            0 => app.tenant_id = TenantId::generate(),
            1 => app.client_id.push('x'),
            2 => app.kind = iams_core::model::ClientKind::Public,
            3 => app.redirect_uris.push("https://elsewhere.example/".into()),
            4 => app.allowed_scopes.clear(),
            5 => app.name.push('x'),
            _ => app.card.signature.clear(),
        }
        if change != 6 {
            c.sign(&mut app);
        }
        assert!(!credential(app), "change {change}");
    }
}

#[test]
fn only_scoped_questions_reach_the_factor_verifier() {
    let c = Personal::new();
    let admits = |q| allowed(&c.view, &q);
    let user = Box::new(c.user);
    let scopes = vec!["openid".to_string(), "offline_access".to_string()];
    let request = |uri: &str| Ask::Request {
        client: c.client.clone(),
        redirect_uri: uri.into(),
        scopes: scopes.clone(),
        nonce: None,
        code_challenge: b64::encode([1; 32]),
        flow: b64::encode([2; 32]),
        wish: Wish {
            fresh: true,
            select: false,
            max_age: None,
            passkey: false,
        },
    };
    assert!(admits(request(CALLBACK)));
    assert!(!admits(request("https://other.example")));
    assert!(admits(Ask::Challenge {}));
    let decoy = |secret| Ask::Decoy {
        secret,
        from: None,
        by_other_site: false,
    };
    use iams_crypto::issued::Kind;
    assert!(admits(decoy(Kind::RefreshToken.generate())));
    assert!(!admits(decoy(Kind::ClientSecret.generate())));
    assert!(!admits(decoy("untyped".into())));
    assert!(admits(Ask::TypingKey {
        challenge: "challenge".into()
    }));
    assert!(admits(Ask::Stranger {
        typed: "opaque".into()
    }));
    let password = |which, user| Ask::Password {
        user,
        which,
        typed: Typed::Encrypted {
            challenge: "challenge".into(),
            message: "opaque".into(),
        },
        flow: "pending".into(),
        from: None,
        shown: Shown::Nothing,
    };
    assert!(admits(password(Which::Current, None)));
    assert!(admits(password(Which::Current, Some(user.clone()))));
    assert!(!admits(password(Which::Previous, Some(user.clone()))));
    let mfa = |ticket| Ask::Totp {
        user: user.clone(),
        code: "opaque".into(),
        ticket,
        flow: "pending".into(),
        shown: Shown::Nothing,
    };
    assert!(admits(mfa(Some("ticket".into()))));
    assert!(!admits(mfa(None)));
    let finish = |managed, session| Ask::Finish {
        request: "request".into(),
        ticket: "ticket".into(),
        flow: "pending".into(),
        user: user.clone(),
        code_hash: "hash".into(),
        ip: None,
        managed,
        session,
    };
    assert!(admits(finish(false, None)));
    assert!(!admits(finish(true, None)));
    assert!(!admits(finish(false, Some("session".into()))));
    let redeem = |uri: &str, sender| Ask::Redeem {
        grant: "grant".into(),
        code: "code".into(),
        verifier: "verifier".into(),
        redirect_uri: uri.into(),
        user: user.clone(),
        client: c.client.clone(),
        sender,
    };
    assert!(admits(redeem(CALLBACK, sender())));
    assert!(!admits(redeem("https://other.example", sender())));
    assert!(!admits(redeem(CALLBACK, None.into())));
    let renew = |scopes, sender| Ask::Refresh {
        grant: "grant".into(),
        token: "refresh".into(),
        scopes,
        user: user.clone(),
        client: c.client.clone(),
        sender,
    };
    assert!(admits(renew(scopes.clone(), sender())));
    assert!(admits(renew(Vec::new(), sender())));
    assert!(!admits(renew(vec!["iams:admin".into()], sender())));
    assert!(!admits(renew(scopes, None.into())));
    assert!(!admits(Ask::SessionOf {
        session: "session".into()
    }));
    assert!(!admits(Ask::SealTotp {
        user: user.id,
        seed: "not-a-seed".into()
    }));
    iams_core::conformance::observed("issuer-authority");
}

#[test]
fn audit_reports_retain_only_a_fixed_action_and_outcome() {
    let c = Personal::new();
    let (http, server) = UnixStream::pair().unwrap();
    let log = AuditLog::new([7; 32], Box::<iams_audit::MemorySink>::default(), None);
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| record(Wire::new(server).unwrap(), &c.plan, &log));
        let channel = Channel::new(http).unwrap();
        for action in [
            "auth.password",
            "auth.mfa",
            "auth.lockout",
            "auth.held_back",
            "oauth.client_auth",
            "oauth.code_replay",
            "oauth.refresh_reuse",
            "oauth.refresh_wrong_client",
            "system.start",
            "admin.role_assigned",
            "private",
        ] {
            let event = Event::new("private", action, Outcome::Failure)
                .detail("value", "private")
                .target("private")
                .tenant(TenantId::generate());
            let record = channel.record(event).unwrap();
            let expected = if action.starts_with("auth.") || action.starts_with("oauth.") {
                action
            } else {
                "other"
            };
            assert_eq!(record.action, format!("http.{expected}"));
            assert_eq!(record.actor, "issuer-http");
            assert_eq!(record.tenant, Some(c.plan.policy.tenant.to_string()));
            assert_eq!(record.outcome, Outcome::Failure);
            assert!(record.target.is_none() && record.source_ip.is_none());
            if record.seq == 0 {
                // The trusted audit sink adds one random chain identifier.
                assert_eq!(record.details.len(), 1);
                assert_eq!(record.details["log_id"].len(), 16);
            } else {
                assert!(record.details.is_empty());
            }
            assert!(!serde_json::to_string(&record).unwrap().contains("private"));
        }
        drop(channel);
        worker.join().unwrap().unwrap();
    });
    let (http, server) = UnixStream::pair().unwrap();
    Wire::new(http)
        .unwrap()
        .send(&("admin.role_assigned", Outcome::Success), 128)
        .unwrap();
    assert!(record(Wire::new(server).unwrap(), &c.plan, &log).is_err());
    assert_eq!(log.tally().records, 11);
}

#[test]
fn a_broken_verifier_channel_stays_closed_and_has_no_local_fallback() {
    let (http, server) = UnixStream::pair().unwrap();
    let channel = Channel::new(http).unwrap();
    let mut remote = Wire::new(server).unwrap();
    let busy = channel.0.lock().unwrap();
    assert!(channel.ask(Ask::Challenge {}).is_err());
    drop(busy);
    std::thread::scope(|scope| {
        let task = scope.spawn(move || {
            assert!(matches!(
                remote.accept::<Ask>(MAX).unwrap(),
                Some(Ask::Challenge {})
            ));
            remote
                .send(&Ok::<_, Refusal>(Reply::Challenge("test".into())), MAX)
                .unwrap();
            let _ = remote.accept::<Ask>(MAX).unwrap().unwrap();
            remote.send(&("not", "a reply"), MAX).unwrap();
        });
        assert!(matches!(channel.ask(Ask::Challenge{}),Ok(Reply::Challenge(s)) if s=="test"));
        assert!(channel.ask(Ask::Challenge {}).is_err());
        task.join().unwrap();
    });
    assert!(channel.0.lock().unwrap().is_none());
    assert!(channel.ask(Ask::Challenge {}).is_err());
}
