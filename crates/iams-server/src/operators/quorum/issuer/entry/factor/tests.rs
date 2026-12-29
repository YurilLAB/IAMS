//! Run the launch and audit protocol without changing confinement or
//! forwarding any coverage file descriptors to an actual worker.
#![allow(clippy::unwrap_used)]
use super::super::tests::Personal;
use super::*;
use iams_audit::{End, Event, Outcome, Recorder};
use iams_oidc::authority::{Ask, Refusal, Reply};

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
        let (mut client, control) = channels();
        let task = scope.spawn(move || supervise(control, log));
        client.send(&(), 4).unwrap();
        assert_eq!(client.receive::<Option<End>>(128).unwrap(), Some(head));
        client.send(&false, 16).unwrap();
        assert!(task.join().unwrap().is_err());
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
        let questions = authority::Channel::new(front).unwrap();
        let (front, recorder) = UnixStream::pair().unwrap();
        let reports = authority::Channel::new(front).unwrap();
        let verifier = &pending.verifier;
        let log = &pending.log;
        let plan = &c.plan;
        let view = &c.view;
        let answers = scope
            .spawn(move || authority::answer(Wire::new(remote).unwrap(), plan, view, verifier));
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
