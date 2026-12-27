//! Alerts from end to end: a sign-in, the message a mail server receives,
//! and the pages its link leads to.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::*;
use iams_audit::{AuditLog, MemorySink, Outcome};
use iams_core::{ManualClock, TenantId, UserId};
use iams_crypto::issued::Kind;
use iams_crypto::{b64, hpke};
use iams_oidc::alert::{Alert, AlertKind, AlertSink};
use iams_oidc::authority::TYPED_PASSWORD;
use iams_oidc::authority::decoy::{Decoys, Place};
use iams_oidc::defence::NewBrowserCode;
use iams_server::anchor::Anchor;
use iams_server::config::{EmailConfig, SmtpSecurity};
use iams_server::mail::Mailer;
use iams_server::notices::Notices;
use parking_lot::Mutex;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

/// A mail server that keeps what it is sent. `refuse` answers RCPT. It takes
/// its time for addresses that begin with "slow".
struct MailServer {
    port: u16,
    received: Arc<Mutex<Vec<String>>>,
    commands: Arc<Mutex<Vec<String>>>,
}

async fn mail_server(refuse: Option<&'static str>) -> MailServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = MailServer {
        port: listener.local_addr().unwrap().port(),
        received: Arc::default(),
        commands: Arc::default(),
    };
    let (received, commands) = (server.received.clone(), server.commands.clone());
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let (received, commands) = (received.clone(), commands.clone());
            tokio::spawn(async move {
                let (read, mut write) = stream.into_split();
                let mut lines = BufReader::new(read).lines();
                write.write_all(b"220 test\r\n").await.unwrap();
                while let Ok(Some(line)) = lines.next_line().await {
                    commands.lock().push(line.clone());
                    if line.starts_with("RCPT TO:<slow") {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                    }
                    let reply = match line.split([' ', ':']).next().unwrap() {
                        "EHLO" => "250-test\r\n250 8BITMIME",
                        "RCPT" => refuse.unwrap_or("250 ok"),
                        "DATA" => {
                            write.write_all(b"354 go\r\n").await.unwrap();
                            let mut mail = String::new();
                            while let Ok(Some(l)) = lines.next_line().await {
                                if l == "." {
                                    break;
                                }
                                mail += &l;
                                mail += "\r\n";
                            }
                            received.lock().push(mail);
                            "250 stored"
                        }
                        "QUIT" => "221 bye",
                        _ => "250 ok",
                    };
                    if write
                        .write_all(format!("{reply}\r\n").as_bytes())
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            });
        }
    });
    server
}

fn email_config(port: u16) -> EmailConfig {
    EmailConfig {
        security_contacts: Vec::new(),
        audit_log_mail_days: 7,
        smtp_host: "127.0.0.1".into(),
        smtp_port: Some(port),
        security: SmtpSecurity::None,
        username: None,
        password_env: "IAMS_SMTP_PASSWORD".into(),
        from: "Acme Security <security@acme.example>".into(),
        sign_in_alerts: iams_oidc::SignInAlerts::NewDevice,
        time_zone: "Australia/Sydney".into(),
    }
}

/// Undo quoted-printable. Anything else, such as a MIME boundary, stays.
fn decode(mail: &str) -> String {
    let mail = mail.replace("=\r\n", "");
    let mut out = Vec::new();
    let mut rest = mail.as_bytes();
    while let [first, tail @ ..] = rest {
        let escaped = tail
            .first_chunk::<2>()
            .filter(|_| *first == b'=')
            .and_then(|hex| std::str::from_utf8(hex).ok())
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        (out, rest) = match escaped {
            Some(b) => ([out, vec![b]].concat(), &tail[2..]),
            None => ([out, vec![*first]].concat(), tail),
        };
    }
    String::from_utf8(out).unwrap()
}

/// A server whose alerts go to `mail`.
async fn setup_mail(mail: &MailServer) -> (T, Mailer) {
    let cfg = email_config(mail.port);
    let mut mailer = None;
    let t = setup_with(|mut s| {
        let (audit, clock) = (s.provider.audit.clone(), s.provider.clock.clone());
        let m = Mailer::new(&cfg, ISSUER, audit, clock).unwrap();
        s.provider.alerts = Some(Arc::new(m.clone()));
        mailer = Some(m);
        s
    })
    .await;
    (t, mailer.unwrap())
}

async fn page(t: &T, uri: &str) -> Resp {
    send(t, Request::get(uri).body(Body::empty()).unwrap()).await
}

fn link_in(mail: &str) -> String {
    let start = mail
        .find("http://localhost:8080/security/alert?t=")
        .unwrap();
    let url: String = mail[start..].split_whitespace().next().unwrap().into();
    url.strip_prefix(ISSUER).unwrap().to_string()
}

#[tokio::test]
async fn from_a_strange_sign_in_to_a_secured_account() {
    let mail = mail_server(None).await;
    let (t, mailer) = setup_mail(&mail).await;
    let thief = sign_in(&t, "bob", "openid iams:account offline_access").await;
    mailer.drain(Duration::from_secs(5)).await;

    // The message.
    let received = mail.received.lock().clone();
    assert_eq!(received.len(), 1);
    let raw = &received[0];
    for header in [
        "To: bob@acme.example",
        "From: \"Acme Security\" <security@acme.example>",
        "Subject: New sign-in to your Acme account",
        "Auto-Submitted: auto-generated",
    ] {
        assert!(raw.contains(header), "{header}\n{raw}");
    }
    assert!(
        raw.lines().all(|l| l.len() <= 998),
        "over-long lines get cut"
    );
    let text = decode(raw);
    assert!(text.contains("15 January 2027 at 7:00 pm AEDT"), "{text}");
    let link = link_in(&text);
    let commands = mail.commands.lock().clone();
    assert!(
        commands.contains(&"EHLO localhost".to_string()),
        "{commands:?}"
    );

    // Looking at the link, as mail scanners do, changes nothing.
    t.clock.advance(60);
    let bearer = access(&thief);
    for _ in 0..3 {
        let r = page(&t, &link).await;
        assert_eq!(r.status, StatusCode::OK);
        assert!(r.body.contains("Was this you?"));
        assert!(!r.body.contains("<script"));
        assert_eq!(r.header(header::REFERRER_POLICY), "no-referrer");
        assert_eq!(r.header(header::CACHE_CONTROL), "no-store");
    }
    let me = || api(Method::GET, "/account/v1/me", &bearer, None);
    assert_eq!(send(&t, me()).await.status, StatusCode::OK);

    // One button throws everyone out.
    let token = link.split_once("?t=").unwrap().1.to_string();
    let body = form(&[("t", &token)]);
    let r = send(&t, post_form("/security/alert/sign-out", body, &[])).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("Everyone is signed out"));
    assert_eq!(send(&t, me()).await.status, StatusCode::UNAUTHORIZED);

    // Then a new password, which has to follow the rules.
    let change = |old: &str, new: &str| {
        let body = form(&[("t", &token), ("password", old), ("new_password", new)]);
        post_form("/security/alert/secure", body, &[])
    };
    for (old, new, status, says) in [
        (
            PASSWORD,
            "short",
            StatusCode::BAD_REQUEST,
            "Password must be at least 12",
        ),
        (PASSWORD, PASSWORD, StatusCode::BAD_REQUEST, "been using"),
        (
            "not it at all",
            "a brand new passphrase",
            StatusCode::UNAUTHORIZED,
            "not your password",
        ),
    ] {
        let r = send(&t, change(old, new)).await;
        assert_eq!(r.status, status, "{}", r.body);
        assert!(r.body.contains(says), "{says}: {}", r.body);
        assert!(r.body.contains("name=\"new_password\""), "can try again");
        assert!(!r.body.contains(old), "never echo a password");
    }
    // Browsers encrypt both of them, for this very page.
    let r = send(&t, change("not it at all", "a brand new passphrase")).await;
    let field = |start: &str| {
        let rest = r.body.split_once(start).expect(&r.body).1;
        rest.split_once('"').unwrap().0.to_string()
    };
    let (key, challenge) = (field("data-key=\""), field("data-for=\""));
    assert_eq!(challenge, field("name=\"challenge\" value=\""));
    let sealed = hpke::testing::seal(
        &b64::decode(&key).unwrap(),
        TYPED_PASSWORD,
        challenge.as_bytes(),
        json!({ "password": PASSWORD, "new_password": "a brand new passphrase" })
            .to_string()
            .as_bytes(),
    );
    let sealed = b64::encode(sealed);
    let send_sealed = |challenge: &str| {
        let body = form(&[("t", &token), ("sealed", &sealed), ("challenge", challenge)]);
        post_form("/security/alert/secure", body, &[])
    };
    let r = send(&t, send_sealed("AAAA")).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("out of date"), "{}", r.body);
    let r = send(&t, send_sealed(&challenge)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("Your account is secure"));
    // Nothing from the same second counts.
    t.clock.advance(1);
    let f = start_flow(&t, "openid").await;
    let r = submit_password(&t, &f, "bob", "a brand new passphrase").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);

    // The link is spent, and the change was reported too.
    assert_eq!(page(&t, &link).await.status, StatusCode::GONE);
    mailer.drain(Duration::from_secs(5)).await;
    let subjects = mail.received.lock().join("");
    assert!(subjects.contains("Subject: The password was changed on your Acme account"));

    let records = t.audit.records();
    let count = |a: &str| records.iter().filter(|r| r.action == a).count();
    assert_eq!(count("account.alert_sign_out"), 1);
    assert_eq!(count("account.secured"), 4, "three refused, one done");
    assert_eq!(count("alert.email"), 3);
    let log = format!("{records:?}");
    assert!(!log.contains(&token), "links must not reach the audit log");
    assert!(!log.contains("bob@acme.example"));
    assert!(iams_audit::verify(&AUDIT_KEY, &records).is_ok());
}

#[tokio::test]
async fn the_page_offers_to_remove_what_was_added() {
    let mail = mail_server(None).await;
    let (t, mailer) = setup_mail(&mail).await;
    let tok = access(&sign_in(&t, "bob", "openid iams:account").await);
    mailer.drain(Duration::from_secs(5)).await;
    let link = link_in(&decode(&mail.received.lock()[0]));
    let token = link.split_once("?t=").unwrap().1;

    let e = send(
        &t,
        api(Method::POST, "/account/v1/mfa/totp/enroll", &tok, None),
    )
    .await;
    let secret = iams_mfa::totp::decode_secret(e.json()["secret"].as_str().unwrap()).unwrap();
    let code = iams_mfa::totp::code_at(&secret, START, &iams_mfa::TotpConfig::default());
    let body = Some(json!({ "code": code }));
    send(
        &t,
        api(Method::POST, "/account/v1/mfa/totp/confirm", &tok, body),
    )
    .await;
    t.clock.advance(5);

    let body = form(&[("t", token)]);
    let r = send(&t, post_form("/security/alert/sign-out", body, &[])).await;
    assert!(
        r.body
            .contains("name=\"remove_added\" value=\"yes\" checked")
    );
    assert!(r.body.contains("Authenticator app"));
    let body = form(&[
        ("t", token),
        ("password", PASSWORD),
        ("new_password", "a brand new passphrase"),
        ("remove_added", "yes"),
    ]);
    let r = send(&t, post_form("/security/alert/secure", body, &[])).await;
    assert!(
        r.body
            .contains("Removed: Authenticator app (added 15 January 2027"),
        "{}",
        r.body
    );
    let bob = t
        .store
        .user_by_username(t.tenant, "bob")
        .await
        .unwrap()
        .unwrap();
    assert!(bob.mfa.is_empty() && bob.mfa.recovery_hashes.is_empty());
}

#[tokio::test]
async fn alert_pages_refuse_rubbish_and_are_rate_limited() {
    let t = setup_with(|s| s.with_rate_limit(60, 100)).await;
    for (path, body) in [
        ("/security/alert/sign-out", form(&[("t", "x")])),
        ("/security/alert/sign-out", String::new()),
        ("/security/alert/secure", form(&[("t", "x")])),
        (
            "/security/alert/secure",
            form(&[("t", "x"), ("password", "a"), ("new_password", "b")]),
        ),
    ] {
        let r = send(&t, post_form(path, body, &[])).await;
        assert_eq!(r.status, StatusCode::GONE, "{path}");
    }
    for uri in [
        "/security/alert",
        "/security/alert?t=",
        "/security/alert?t=v1.AAAA",
    ] {
        assert_eq!(page(&t, uri).await.status, StatusCode::GONE, "{uri}");
    }
    for (method, path) in [
        (Method::GET, "/security/alert"),
        (Method::POST, "/security/alert/sign-out"),
        (Method::POST, "/security/alert/secure"),
    ] {
        let t = setup_with(|s| s.with_rate_limit(60, 3)).await;
        let mut last = StatusCode::OK;
        for _ in 0..4 {
            let req = Request::builder().method(method.clone()).uri(path);
            let req = from_peer(req.body(Body::empty()).unwrap(), "203.0.113.5");
            last = send(&t, req).await.status;
        }
        assert_eq!(last, StatusCode::TOO_MANY_REQUESTS, "{path}");
    }
}

#[tokio::test]
async fn a_browser_is_recognised_the_second_time() {
    let mail = mail_server(None).await;
    let (t, mailer) = setup_mail(&mail).await;
    let authorize = async |cookies: &str| {
        let query = form(&[
            ("response_type", "code"),
            ("client_id", "portal"),
            ("redirect_uri", REDIRECT),
            ("scope", "openid"),
            ("code_challenge", &iams_crypto::hash::pkce_s256("v")),
            ("code_challenge_method", "S256"),
        ]);
        let req = Request::get(format!("/authorize?{query}")).header(header::COOKIE, cookies);
        send(&t, req.body(Body::empty()).unwrap()).await
    };
    let set_cookies = |r: &Resp| -> Vec<String> {
        let all = r.headers.get_all(header::SET_COOKIE).iter();
        all.map(|v| v.to_str().unwrap().to_string()).collect()
    };
    let first = authorize("").await;
    let device = set_cookies(&first)[1].clone();
    // Lax: it has to survive the trip from an application on another site.
    assert!(
        device.starts_with("iams_device=") && device.contains("SameSite=Lax"),
        "{device}"
    );
    assert!(device.contains("HttpOnly") && device.contains("Max-Age=34560000"));
    let device = device.split(';').next().unwrap().to_string();

    let mut page = first;
    for _ in 0..3 {
        let cookies = format!("{}; {device}", flow_cookie(&page));
        let body = form(&[
            ("pending", &hidden_pending(&page.body)),
            ("username", "bob"),
            ("password", PASSWORD),
        ]);
        let r = send(&t, post_form("/login", body, &[(header::COOKIE, cookies)])).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER);
        page = authorize(&device).await;
        assert!(
            set_cookies(&page)[1].starts_with(&format!("{device};")),
            "renewed, not replaced"
        );
    }
    mailer.drain(Duration::from_secs(5)).await;
    assert_eq!(mail.received.lock().len(), 1);
    // A cookie IAMS never handed out is replaced.
    let r = authorize("iams_device=<oops>").await;
    assert!(!set_cookies(&r)[1].contains("oops"));

    let off = setup().await;
    let req = Request::get("/authorize?client_id=portal")
        .body(Body::empty())
        .unwrap();
    assert!(!format!("{:?}", send(&off, req).await.headers).contains("iams_device"));
}

#[tokio::test]
async fn account_changes_are_reported() {
    let mail = mail_server(None).await;
    let (t, mailer) = setup_mail(&mail).await;
    let tok = access(&sign_in(&t, "bob", "openid iams:account").await);
    let call = async |path: &str, body| {
        let r = send(
            &t,
            api(Method::POST, &format!("/account/v1{path}"), &tok, body),
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.body);
        r.json()
    };
    let e = call("/mfa/totp/enroll", None).await;
    let secret = iams_mfa::totp::decode_secret(e["secret"].as_str().unwrap()).unwrap();
    let cfg = iams_mfa::TotpConfig::default();
    for (i, path) in [
        "/mfa/totp/confirm",
        "/mfa/recovery-codes",
        "/mfa/totp/disable",
    ]
    .iter()
    .enumerate()
    {
        let code = iams_mfa::totp::code_at(&secret, START + 30 * i as u64, &cfg);
        call(path, Some(json!({ "code": code }))).await;
        t.clock.advance(30);
    }
    let new = "a brand new passphrase";
    call(
        "/password",
        Some(json!({"current_password": PASSWORD, "new_password": new})),
    )
    .await;
    mailer.drain(Duration::from_secs(5)).await;
    let all = mail.received.lock().join("");
    for subject in [
        "An authenticator app was added to your Acme account",
        "New recovery codes for your Acme account",
        "The authenticator app was removed from your Acme account",
        "The password was changed on your Acme account",
    ] {
        assert!(all.contains(subject), "{subject}");
    }
    // Kept as proof for the owner, in case that wasn't them.
    let bob = t
        .store
        .user_by_username(t.tenant, "bob")
        .await
        .unwrap()
        .unwrap();
    assert!(bob.previous_password.is_some());
}

fn lone_mailer(cfg: &EmailConfig) -> (Mailer, Arc<MemorySink>, Arc<ManualClock>) {
    let (sink, clock) = (
        Arc::new(MemorySink::default()),
        Arc::new(ManualClock::new(START)),
    );
    let audit = Arc::new(AuditLog::new(AUDIT_KEY, Box::new(sink.clone()), None));
    (
        Mailer::new(cfg, ISSUER, audit, clock.clone()).unwrap(),
        sink,
        clock,
    )
}

fn some_alert(user: UserId, kind: AlertKind) -> Alert {
    Alert {
        to: "bob@acme.example".into(),
        user,
        tenant: TenantId::generate(),
        username: "bob".into(),
        organisation: "Acme".into(),
        kind,
        at: START,
        ip: None,
        from_known_network: false,
        user_agent: None,
        link: format!("{ISSUER}/security/alert?t=v1.x"),
    }
}

#[tokio::test]
async fn mail_that_cannot_be_delivered_is_audited() {
    let mail = mail_server(Some("550 no such mailbox")).await;
    let (mailer, audit, _) = lone_mailer(&email_config(mail.port));
    mailer.deliver(some_alert(UserId::generate(), AlertKind::PasswordChanged));
    mailer.drain(Duration::from_secs(5)).await;
    let r = audit.records();
    assert_eq!((r.len(), r[0].outcome), (1, Outcome::Failure));
    let detail = format!("{:?}", r[0]);
    assert!(detail.contains("no such mailbox"), "{detail}");
    assert!(mailer.send_test("bob@acme.example").await.is_err());
}

#[tokio::test]
async fn links_are_never_sent_in_the_clear() {
    // This server does not offer STARTTLS.
    let mail = mail_server(None).await;
    let cfg = EmailConfig {
        security: SmtpSecurity::StartTls,
        ..email_config(mail.port)
    };
    let (mailer, ..) = lone_mailer(&cfg);
    assert!(mailer.send_test("bob@acme.example").await.is_err());
    assert!(mail.received.lock().is_empty());
    assert!(!mail.commands.lock().iter().any(|c| c.starts_with("MAIL")));
}

#[tokio::test]
async fn repeated_sign_ins_cannot_flood_a_mailbox_or_hide_what_matters() {
    let mail = mail_server(None).await;
    let (mailer, audit, clock) = lone_mailer(&email_config(mail.port));
    let bob = UserId::generate();
    for _ in 0..30 {
        mailer.deliver(some_alert(bob, AlertKind::NewSignIn));
    }
    mailer.deliver(some_alert(bob, AlertKind::PasswordChanged));
    let what = "gave mallory the role iam-admin".into();
    mailer.deliver(some_alert(bob, AlertKind::AdminAction { what }));
    mailer.deliver(some_alert(UserId::generate(), AlertKind::NewSignIn));
    mailer.drain(Duration::from_secs(10)).await;
    assert_eq!(mail.received.lock().len(), 23);
    let skipped = audit
        .records()
        .iter()
        .filter(|r| r.outcome == Outcome::Denied)
        .count();
    assert_eq!(skipped, 10, "every one that was held back is on record");
    clock.advance(3600);
    mailer.deliver(some_alert(bob, AlertKind::NewSignIn));
    mailer.drain(Duration::from_secs(5)).await;
    assert_eq!(mail.received.lock().len(), 24);
}

#[tokio::test]
async fn instances_count_together_what_an_account_gets() {
    let mail = mail_server(None).await;
    let config = email_config(mail.port);
    let ((one, _, clock), (two, ..)) = (lone_mailer(&config), lone_mailer(&config));
    let bob = UserId::generate();
    let (sign_in, code) = (
        || AlertKind::NewSignIn,
        || AlertKind::SignInCode {
            code: "123456".to_string().into(),
        },
    );
    let send = |mailer: &Mailer, times, kind: &dyn Fn() -> AlertKind| {
        let sent = (0..times).filter(|_| mailer.take(some_alert(bob, kind())));
        sent.count()
    };
    assert_eq!(send(&one, 15, &sign_in), 15);
    assert_eq!(send(&one, 10, &code), 10);
    let told = one.swap_counts(Vec::new(), 500);
    assert_eq!(told.len(), 2);
    assert!(one.swap_counts(Vec::new(), 500).is_empty(), "only once");
    assert!(two.swap_counts(told.clone(), 500).is_empty(), "not its own");
    // Together they send as many as one would, and keep some codes for networks
    // that the owner has signed in from.
    assert_eq!(send(&two, 30, &sign_in), 5);
    assert_eq!(send(&two, 30, &code), 5);
    let at_home = Alert {
        from_known_network: true,
        ..some_alert(bob, code())
    };
    assert!(two.take(at_home));
    // A little at a time, if there is much of it.
    let parts = [(); 3].map(|()| two.swap_counts(Vec::new(), 1).len());
    assert_eq!(parts, [1, 1, 0]);

    // What was sent in another hour doesn't matter.
    clock.advance(3600);
    one.swap_counts(told, 500);
    assert_eq!(send(&one, 30, &sign_in), 20);
    for mailer in [&one, &two] {
        mailer.drain(Duration::from_secs(10)).await;
    }
}

// ---------------------------------------------------------------------------
// Too many messages
// ---------------------------------------------------------------------------

const HOME: &str = "203.0.113.9";

/// Whoever has a stolen password gets most of the codes of an hour sent, to
/// the owner. The last ones are for networks that the owner has used.
#[tokio::test]
async fn some_codes_are_kept_for_networks_that_the_owner_knows() {
    let mail = mail_server(None).await;
    let (mailer, audit, clock) = lone_mailer(&email_config(mail.port));
    let bob = UserId::generate();
    let send = |user, from_known_network| {
        let code = AlertKind::SignInCode {
            code: "01234567".into(),
        };
        mailer.take(Alert {
            from_known_network,
            ..some_alert(user, code)
        })
    };
    let count = |known| (0..100).filter(|_| send(bob, known)).count();
    assert_eq!(count(false), 15);
    // However often they are refused.
    assert_eq!(count(true), 5);
    assert_eq!(count(false), 0);
    assert!(send(UserId::generate(), false), "others have their own");
    assert!(mailer.take(some_alert(bob, AlertKind::PasswordChanged)));
    clock.advance(3600);
    // The other way round, nobody gets more either.
    assert_eq!(count(true), 20);
    assert_eq!(count(false), 0);
    mailer.drain(Duration::from_secs(10)).await;
    assert_eq!(mail.received.lock().len(), 42);
    let refused = |r: &&iams_audit::Record| r.outcome == Outcome::Denied;
    assert_eq!(audit.records().iter().filter(refused).count(), 460);
}

/// Whoever can make IAMS send a lot must not keep people from getting the code
/// that they are waiting for.
#[tokio::test]
async fn slow_messages_do_not_hold_up_codes() {
    let mail = mail_server(None).await;
    let (mailer, audit, _) = lone_mailer(&email_config(mail.port));
    let slow = |kind| {
        mailer.take(Alert {
            to: "slow@acme.example".into(),
            ..some_alert(UserId::generate(), kind)
        })
    };
    let code = || AlertKind::SignInCode {
        code: "01234567".into(),
    };
    let taken = (0..1100).filter(|_| slow(AlertKind::StoppedAfterPassword));
    assert_eq!(taken.count(), 1000, "there is an end to it");
    let bob = UserId::generate();
    assert!(mailer.take(some_alert(bob, code())));
    let is_sent = |r: &iams_audit::Record| r.outcome == Outcome::Success;
    for _ in 0..100 {
        if audit.records().iter().any(is_sent) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(decode(&mail.received.lock().concat()).contains("Code: 01234567"));

    // Codes that wait are not without end either. Those that are refused for
    // that don't count as sent.
    assert_eq!((0..1100).filter(|_| slow(code())).count(), 1000);
    for _ in 0..100 {
        assert!(!mailer.take(some_alert(bob, code())));
    }
    let records = audit.records();
    let last = records.last().unwrap();
    assert_eq!(last.details["problem"], "too many alerts waiting");
}

/// From end to end, with somebody who knows Bob's password and never stops.
/// During an attack, no page tells them how that is going.
#[tokio::test]
async fn a_thief_cannot_use_up_the_codes() {
    for is_attacked in [false, true] {
        use_up_the_codes(is_attacked).await;
    }
}

async fn use_up_the_codes(is_attacked: bool) {
    let mail = mail_server(None).await;
    let cfg = email_config(mail.port);
    let mut mailer = None;
    let t = setup_with(|mut s| {
        let (audit, clock) = (s.provider.audit.clone(), s.provider.clock.clone());
        let m = Mailer::new(&cfg, ISSUER, audit, clock).unwrap();
        s.provider.alerts = Some(Arc::new(m.clone()));
        s.provider.config.new_browser_code = NewBrowserCode::Always;
        mailer = Some(m);
        s
    })
    .await;
    let mailer = mailer.unwrap();
    // Encrypted, as browsers do it: nothing else is taken during an attack.
    let try_it = async |name: &str, password: &str, ip: &str, device: Option<&str>| {
        let f = start_flow(&t, "openid").await;
        let field = |start: &str| {
            let rest = f.page.split_once(start).unwrap().1;
            rest.split_once('"').unwrap().0
        };
        let sealed = hpke::testing::seal(
            &b64::decode(field("data-key=\"")).unwrap(),
            TYPED_PASSWORD,
            field("data-for=\"").as_bytes(),
            json!({ "password": password }).to_string().as_bytes(),
        );
        let fields = form(&[
            ("pending", &f.pending),
            ("username", name),
            ("sealed", &b64::encode(sealed)),
        ]);
        let mut cookies = f.cookie.clone();
        if let Some(device) = device {
            cookies += &format!("; iams_device={device}");
        }
        let request = post_form("/login", fields, &[(header::COOKIE, cookies)]);
        (send(&t, from_peer(request, ip)).await, f)
    };
    let enter = async |ip: &str, device: Option<&str>| try_it("bob", PASSWORD, ip, device).await;
    let asks_for_code = |page: &Resp, is_attacked: bool| {
        let says = match is_attacked {
            true => "One more step",
            false => "on its way",
        };
        page.status == StatusCode::OK && page.body.contains(says)
    };
    let latest_code = async || {
        mailer.drain(Duration::from_secs(5)).await;
        let text = decode(mail.received.lock().last().unwrap());
        let at = text.find("Code: ").unwrap() + 6;
        text[at..at + 8].to_string()
    };
    let laptop = b64::encode([7; 32]);
    let sign_in = async |device: &str, is_attacked: bool| {
        let (page, f) = enter(HOME, Some(device)).await;
        assert!(asks_for_code(&page, is_attacked), "{}", page.body);
        let fields = form(&[("pending", &f.pending), ("code", &latest_code().await)]);
        let cookies = format!("{}; iams_device={device}", f.cookie);
        let request = post_form("/login/code", fields, &[(header::COOKIE, cookies)]);
        let done = send(&t, from_peer(request, HOME)).await;
        assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.body);
    };
    sign_in(&laptop, false).await;
    if is_attacked {
        for n in 0..30 {
            try_it(&format!("user{n}"), "wrong", &format!("192.0.{n}.7"), None).await;
        }
    }
    let started = t.audit.records().into_iter();
    let started = started.filter(|r| r.action == "attack.started").count();
    assert_eq!(started, usize::from(is_attacked));

    // Each time from another network, for hours.
    let mut promised = 0;
    for n in 0..60 {
        let (page, _) = enter(&format!("198.51.{n}.7"), None).await;
        if asks_for_code(&page, is_attacked) {
            promised += 1;
        } else {
            assert!(!is_attacked, "{}", page.body);
            assert_eq!(page.status, StatusCode::BAD_REQUEST);
            assert!(page.body.contains("no code was sent"), "{}", page.body);
            assert!(!page.body.contains("name=\"code\""));
        }
    }
    mailer.drain(Duration::from_secs(10)).await;
    let sent = mail.received.lock().len() - 1;
    assert_eq!((sent, promised), (14, if is_attacked { 60 } else { 14 }));

    // Bob goes on with his laptop, anywhere, and can start using his phone.
    let (page, _) = enter("192.0.2.4", Some(&laptop)).await;
    assert_eq!(page.status, StatusCode::SEE_OTHER, "{}", page.body);
    sign_in(&b64::encode([8; 32]), is_attacked).await;
}

#[tokio::test]
async fn administrators_hear_of_accounts_created_in_their_name() {
    let mail = mail_server(None).await;
    let (mut mailer, mut state) = (None, None);
    let cfg = email_config(mail.port);
    let t = setup_with(|mut s| {
        let (audit, clock) = (s.provider.audit.clone(), s.provider.clock.clone());
        let m = Mailer::new(&cfg, ISSUER, audit, clock).unwrap();
        s.provider.alerts = Some(Arc::new(m.clone()));
        s.provider.config.sign_in_alerts = iams_oidc::SignInAlerts::Off;
        state = Some(s.provider.clone());
        mailer = Some(m);
        s
    })
    .await;
    let (mailer, provider) = (mailer.unwrap(), state.unwrap());
    let state = iams_server::AppState::new(provider);
    let state = Arc::new(state);
    let app = iams_server::router(state.clone());
    let t = T { app, ..t };
    let helen = async || access(&sign_in(&t, "helen", "iams:admin:users").await);
    let create = async |helen: &str, name: &str, more: serde_json::Value| {
        let mut new = json!({ "username": name, "password": "chosen by whoever that is" });
        new.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        let r = send(&t, api(Method::POST, "/admin/v1/users", helen, Some(new))).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    };
    let mails = async || {
        mailer.drain(Duration::from_secs(5)).await;
        let new = std::mem::take(&mut *mail.received.lock());
        new.iter()
            .map(|m| decode(m).replace("\r\n", "\n"))
            .collect::<Vec<_>>()
    };

    // The first one at once, also that somebody wants it to last.
    let token = helen().await;
    create(&token, "svc-backup", json!({ "for_emergencies": true })).await;
    let first = mails().await;
    assert_eq!(first.len(), 1);
    assert!(first[0].contains("To: helen@acme.example"));
    let what = "created the account svc-backup (kept for emergencies).";
    assert!(first[0].contains(what), "{}", first[0]);
    assert!(first[0].contains("This wasn't me:"));

    // A whole company moves in: one message, and later nothing.
    for n in 0..25 {
        // Whoever reads this mail must not learn which one is a decoy.
        create(&token, &format!("new{n}"), json!({ "decoy": n == 3 })).await;
    }
    state.new_accounts.tell(&state.provider, false).await;
    assert!(mails().await.is_empty(), "they come together");
    t.clock.advance(600);
    state.new_accounts.tell(&state.provider, false).await;
    let more = mails().await;
    assert_eq!(more.len(), 1);
    let what = "created 25 more accounts within ten minutes: new0, new1, new2, new3,";
    assert!(more[0].contains(what), "{}", more[0]);
    assert!(more[0].contains("new19 and 5 others."), "{}", more[0]);
    assert!(!more[0].contains("decoy"));
    t.clock.advance(600);
    state.new_accounts.tell(&state.provider, false).await;
    assert!(mails().await.is_empty(), "nothing new");

    // Whoever stops the server doesn't stop the message.
    let token = helen().await;
    create(&token, "one", json!({})).await;
    create(&token, "two", json!({})).await;
    assert_eq!(mails().await.len(), 1);
    state.new_accounts.tell(&state.provider, true).await;
    let last = mails().await;
    assert!(last[0].contains("created another account, two."));
}

/// The secret in /.env is for anybody. Using it many times must not keep the
/// use of a decoy that was left inside from the people who wait for that.
#[tokio::test]
async fn using_the_bait_does_not_hide_the_use_of_another_decoy() {
    let mail = mail_server(None).await;
    let cfg = EmailConfig {
        security_contacts: vec!["it@acme.example".into()],
        ..email_config(mail.port)
    };
    let (mut mailer, mut provider) = (None, None);
    let t = setup_with(|s| {
        let p = s.provider.clone();
        mailer = Some(Mailer::new(&cfg, ISSUER, p.audit.clone(), p.clock.clone()).unwrap());
        provider = Some(p);
        s
    })
    .await;
    let (mailer, provider) = (mailer.unwrap(), provider.unwrap());
    let mut notices = Notices::default();
    let mut tell = || notices.pass_on(provider.authority.notices(), Some(&mailer), None);
    let decoys = Decoys::new(DECOYS.into());
    let handed_to = |ip: &str| {
        let ip = ip.parse::<std::net::Ipv4Addr>().unwrap();
        decoys.secret(Kind::ClientSecret, &Place::Given(ip.to_ipv6_mapped()))
    };
    let bait = handed_to("192.0.2.1");
    let left = decoys.secret(Kind::ClientSecret, &Place::named("old-wiki").unwrap());
    let try_it = async |secret: &str, ip: &str| {
        let fields = [
            ("grant_type", "refresh_token"),
            ("client_id", "backup-service"),
            ("client_secret", secret),
        ];
        send(&t, from_peer(post_form("/token", form(&fields), &[]), ip)).await;
    };
    let mails = async || {
        mailer.drain(Duration::from_secs(5)).await;
        let new = std::mem::take(&mut *mail.received.lock());
        new.iter().map(|m| decode(m)).collect::<Vec<_>>()
    };

    try_it(&bait, "192.0.2.2").await;
    tell();
    let first = mails().await;
    assert_eq!(first.len(), 1);
    assert!(first[0].contains("Subject: IAMS: somebody has taken the bait"));
    assert!(first[0].contains("handed out to 192.0.2.1"), "{}", first[0]);
    for n in 0..25 {
        try_it(&bait, &format!("192.0.2.{}", n + 3)).await;
    }
    // Each address gets another one.
    try_it(&handed_to("192.0.2.77"), "192.0.2.77").await;
    tell();
    assert!(mails().await.is_empty(), "more of the same can wait");
    try_it(&left, "192.0.2.99").await;
    tell();
    let second = mails().await;
    assert_eq!(second.len(), 1, "this can't");
    let text = &second[0];
    assert!(text.contains("Subject: IAMS: somebody has used a decoy"));
    let (left, bait) = (text.find("old-wiki"), text.find("handed out to"));
    assert!(left.unwrap() < bait.unwrap(), "{text}");
    assert!(text.contains("25 times"), "{text}");
    assert!(text.contains("from 25 addresses"), "{text}");
}

/// Somebody who removes something from the audit log can't remove it from there.
#[tokio::test]
async fn security_contacts_know_where_the_audit_log_ended() {
    const DAY: u64 = 24 * 60 * 60;
    let mail = mail_server(None).await;
    let cfg = EmailConfig {
        security_contacts: vec!["it@acme.example".into()],
        ..email_config(mail.port)
    };
    let (mailer, ..) = lone_mailer(&cfg);
    let t = setup_with(|s| s).await;
    let flow = start_flow(&t, "openid").await;
    submit_password(&t, &flow, "bob", "not the right one").await;
    let authority = &t.state.provider.authority;
    let mut anchor = Anchor::default();
    let mut later = async |days: u64, every: u64| {
        let now = START + days * DAY;
        let end = authority.audit_end();
        let store = t.store.as_ref();
        let passed_on = anchor.pass_on(end, store, Some(&mailer), every * DAY, now);
        passed_on.await;
        mailer.drain(Duration::from_secs(5)).await;
        let new = std::mem::take(&mut *mail.received.lock());
        new.iter().map(|m| decode(m)).collect::<Vec<_>>()
    };
    // There is a first time, and then a week without anything to tell.
    for days in 0..7 {
        assert!(later(days, 7).await.is_empty(), "{days}");
    }
    let mails = later(7, 7).await;
    assert_eq!(mails.len(), 1);
    let end = authority.audit_end().unwrap().unwrap().end;
    let records = t.audit.records().len();
    let subject = format!("Subject: IAMS: the audit log has {records} records");
    assert!(mails[0].contains(&subject), "{}", mails[0]);
    assert!(mails[0].contains(&format!("--end {end}")), "{}", mails[0]);
    assert!(later(8, 7).await.is_empty() && later(13, 7).await.is_empty());
    assert_eq!(later(14, 7).await.len(), 1);
    assert!(later(400, 0).await.is_empty(), "nobody wants it");

    // The store has it as well, and can't tell what it is.
    let kept = t.raw.audit_ends().await.unwrap();
    assert_eq!(kept.len(), 1);
    assert!(!kept[0].contains(&end.to_string()));
}

/// Anybody with an account can make IAMS send messages. The people who are to
/// hear of an attack must not have to wait for all of them.
#[tokio::test]
async fn slow_messages_do_not_hold_up_the_security_contacts() {
    let mail = mail_server(None).await;
    let cfg = EmailConfig {
        security_contacts: vec!["it@acme.example".into()],
        ..email_config(mail.port)
    };
    let (mailer, ..) = lone_mailer(&cfg);
    for _ in 0..20 {
        mailer.deliver(Alert {
            to: "slow@acme.example".into(),
            ..some_alert(UserId::generate(), AlertKind::PasswordChanged)
        });
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    mailer.tell_contacts("IAMS: something is going on", "Look at it.");
    for _ in 0..100 {
        if !mail.received.lock().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let received = mail.received.lock();
    assert_eq!(received.len(), 1, "it is still waiting");
    assert!(received[0].contains("something is going on"));
}
