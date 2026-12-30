//! Run the launch and audit protocol without changing confinement or
//! forwarding any coverage file descriptors to an actual worker.
#![allow(clippy::unwrap_used)]
use super::super::tests::Personal;
use super::*;
use crate::operators::quorum::issuer::Evidence;
use iams_audit::{Event, Outcome, Recorder};
use iams_oidc::authority::{
    Ask, Refusal, Reply,
    release::{Attestation, Flow, Service, Statement},
};

fn channels() -> (Wire, Wire) {
    let (left, right) = UnixStream::pair().unwrap();
    (Wire::new(left).unwrap(), Wire::new(right).unwrap())
}

fn start(c: &Personal, path: &Path, pin: &str) -> io::Result<(Pending, Digest)> {
    let (mut client, mut verifier) = channels();
    client.send(&(&c.enrollment, &c.material), MAX)?;
    let pending = prepare(&mut verifier, path, pin)?;
    Ok((pending, client.receive(256)?))
}

#[test]
fn launch_requires_the_exact_pinned_material_exclusive_log_and_last_head() {
    let mut c = Personal::new();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("events");
    let pin = c.enrollment.pin(&c.material).unwrap();
    assert!(start(&c, &path, &pin).is_err());
    assert!(!path.exists());
    crate::keystore::write_private(&path, b"").unwrap();
    assert!(start(&c, &path, "wrong").is_err());
    let (pending, run) = start(&c, &path, &pin).unwrap();
    assert!(start(&c, &path, &pin).is_err());
    assert_eq!(pending.policy.run, run);
    assert_eq!(pending.policy.verifier, public(&pending.evidence).unwrap());
    assert_eq!(
        pending.policy.records,
        public(&signing(&c.material.records).unwrap()).unwrap()
    );
    assert_ne!(run, pending.policy.verifier);
    let log = &pending.log;
    assert!(log.end().is_none());
    let event = Event::new("system", "system.start", Outcome::Success);
    log.record(SystemClock.now(), event).unwrap();
    let head = log.end().unwrap();
    std::thread::scope(|scope| {
        let (mut client, mut control) = channels();
        let task = scope.spawn(move || {
            let result = supervise(&mut control, log);
            say_head(&mut control, log, true).unwrap();
            // It has refused the last message before it has read all of it. Whoever sends that
            // isn't to find the line closed.
            (result, control)
        });
        client.send(&(), 4).unwrap();
        let said: Head = client.receive(192).unwrap();
        assert_eq!((said.end, said.is_last), (Some(head), false));
        client.send(&false, 16).unwrap();
        // Whatever it ends with, it says where the log does.
        let said: Head = client.receive(192).unwrap();
        assert_eq!((said.end, said.is_last), (Some(head), true));
        assert!(task.join().unwrap().0.is_err());
    });
    drop(pending);
    assert!(start(&c, &path, &pin).is_err());
    c.enrollment.audit_head = Some(head);
    let updated = c.enrollment.pin(&c.material).unwrap();
    assert_ne!(updated, pin);
    assert!(start(&c, &path, &pin).is_err());
    let (resumed, second) = start(&c, &path, &updated).unwrap();
    assert_eq!(resumed.log.end(), Some(head));
    assert_ne!(run, second);
    iams_core::conformance::observed("issuer-audit");
}

#[test]
fn an_unsupported_authority_question_and_a_private_http_report_stay_separate() {
    let c = Personal::new();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("events");
    crate::keystore::write_private(&path, b"").unwrap();
    let (pending, _) = start(&c, &path, &c.enrollment.pin(&c.material).unwrap()).unwrap();
    // Exercise only the read-only challenge and refusal branch here.
    // A live login requires a new plan binding the run key in the process suite.
    std::thread::scope(|scope| {
        let (front, remote) = UnixStream::pair().unwrap();
        let questions = authority::Channel::new(front, || {}).unwrap();
        let (front, recorder) = UnixStream::pair().unwrap();
        let reports = authority::Channel::new(front, || {}).unwrap();
        let verifier = &pending.verifier;
        let log = &pending.log;
        let plan = &c.plan;
        let view = &c.view;
        let answers = scope.spawn(move || {
            let line = Wire::new(remote).unwrap();
            authority::answer(line, plan, view, verifier, || true)
        });
        let events =
            scope.spawn(move || authority::record(Wire::new(recorder).unwrap(), plan, log));
        assert!(matches!(questions.ask(Ask::Challenge{}),Ok(Reply::Challenge(s)) if !s.is_empty()));
        let note = reports
            .record(Event::new("hidden", "private", Outcome::Denied).detail("input", "hidden"))
            .unwrap();
        assert_eq!(note.action, "http.other");
        let result = questions.ask(Ask::SessionOf {
            session: "hidden".into(),
        });
        assert!(matches!(result, Err(Refusal::Forbidden(_))));
        drop((questions, reports));
        answers.join().unwrap().unwrap();
        events.join().unwrap().unwrap();
        // The orderer or the voters are gone. This answer is the last one.
        let (front, remote) = UnixStream::pair().unwrap();
        let questions = authority::Channel::new(front, || {}).unwrap();
        let line = Wire::new(remote).unwrap();
        let answers = scope.spawn(move || authority::answer(line, plan, view, verifier, || false));
        assert!(questions.ask(Ask::Challenge {}).is_ok());
        assert!(answers.join().unwrap().is_err());
        assert!(questions.ask(Ask::Challenge {}).is_err());
    });
    let (records, _) = iams_audit::verify_jsonl(&c.material.audit, &path).unwrap();
    let bytes = serde_json::to_string(&records).unwrap();
    assert!(!bytes.contains("hidden") && !bytes.contains("private"));
    assert!(
        records
            .iter()
            .any(|r| r.actor == "issuer-http" && r.action == "http.other")
    );
    assert!(!records.iter().any(|r| r.action == "oauth.token"));
}

/// Without one of the two, nothing can be approved any more. The verifier has to know.
#[test]
fn the_gate_is_open_only_with_the_orderer_and_the_voters() {
    let c = Personal::new();
    let now = SystemClock.now();
    let statement = Statement {
        domain: c.view.domain.clone(),
        id: [1; 16],
        tenant: c.enrollment.tenant,
        subject: c.user.id,
        revision: 7,
        card: [4; 32],
        issuer: sha256(c.enrollment.issuer.as_bytes()),
        client: sha256(c.enrollment.client.as_bytes()),
        methods: vec!["pwd".into(), "otp".into(), "mfa".into()],
        scopes: vec!["openid".into(), "offline_access".into()],
        authenticated: now,
        issued: now,
        expires: now + 30,
        input: [1; 32],
        output: [2; 32],
        sealed: [3; 32],
        valid_until: now + 60,
        flow: Flow::Login {
            redirect: c.enrollment.redirect,
            pkce: [4; 32],
            nonce: None,
        },
    };
    let purpose = b"iams credential verifier v1\0".as_slice();
    let signed = [purpose, &statement.ballot().digest].concat();
    let factors = Attestation {
        statement,
        signature: signing(&c.material.evidence).unwrap().sign(&signed),
    };
    let evidence = Evidence::certify(factors.clone(), now, &c.ordering).unwrap();
    assert!(c.view.accepts(&evidence, now));
    #[derive(Serialize, serde::Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum Asked {
        Prepare(Box<Attestation>),
    }
    for is_orderer_there in [true, false] {
        let (order, theirs) = UnixStream::pair().unwrap();
        let (collector, voters) = UnixStream::pair().unwrap();
        let gate = Gate::new(
            c.plan.root,
            &c.plan.lease,
            c.view.clone(),
            verification_only(&c.plan.signer).unwrap(),
            Arc::new(Client::new(order).unwrap()),
            collector,
        )
        .unwrap();
        assert!(gate.is_open());
        std::thread::scope(|scope| {
            let (mut order, mut voters) = (Wire::new(theirs).unwrap(), Wire::new(voters).unwrap());
            let evidence = &evidence;
            scope.spawn(move || {
                if is_orderer_there {
                    // It answers, and the voters get the question. Then they are gone.
                    let Asked::Prepare(_) = order.accept(MAX).unwrap().unwrap();
                    order.send(&Some(evidence), MAX).unwrap();
                    voters.start();
                    voters.receive::<Evidence>(MAX).unwrap();
                }
            });
            assert!(gate.authorize(&factors, None).is_none());
        });
        assert!(!gate.is_open());
    }
}
