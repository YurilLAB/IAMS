//! A local refusal is independent of membership, PostgreSQL, the signer
//! and the vote network. The evidence Porter can only add refusals.
//! Each executor has its own read-only connection to the locked journal.
mod incident;
use super::{Digest, Holds, Session, invalid, io, sha256};
use crate::operators::quorum::issuer::family;
use crate::{
    confine::{self, Needs},
    operators::quorum::{
        Operators, fingerprint,
        issuer::{Issuance, Policy, end},
        private::journal,
        wire::{Wire, channels},
    },
};
use iams_core::{Clock, SystemClock};
use iams_crypto::{b64, random};
use iams_oidc::authority::release::Statement;
pub(crate) use incident::Reporter;
use serde::{Deserialize, Serialize};
use std::{
    net::Shutdown,
    os::{fd::OwnedFd, unix::net::UnixStream},
    path::Path,
    process::{Child, Command},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

/// Session identifiers survive voter replacement, key rotation and role
/// changes. A new authorization code begins a different family.
fn scope(view: &Issuance) -> Digest {
    sha256(
        [
            b"iams local oidc families v1\0".as_slice(),
            &view.domain.cluster,
            view.policy.tenant.as_bytes(),
            &sha256(view.policy.issuer.as_bytes()),
            &sha256(view.policy.client.as_bytes()),
        ]
        .concat(),
    )
}
fn session(scope: Digest, family: Digest) -> Session {
    Session(sha256(
        [b"iams local oidc session v1\0".as_slice(), &scope, &family].concat(),
    ))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    domain: Digest,
    scope: Digest,
    head: Digest,
}
impl Start {
    fn pin(&self) -> io::Result<String> {
        Ok(b64::encode(
            fingerprint(&("iams family journal v1", self)).ok_or_else(invalid)?,
        ))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Control {
    Pending,
    Checkpoint,
    /// The incident after this one.
    After(Digest),
    Hold(Digest),
    Confirm(Box<Confirmation>),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirmation {
    operators: Operators,
    policy: Policy,
    receipt: end::Receipt,
}

impl Confirmation {
    fn verified(self, start: &Start) -> Option<(Session, Digest)> {
        let c = &self.receipt.request.draft.change;
        if fingerprint(&c.domain)? != start.domain {
            return None;
        }
        let view = Issuance::new(c.domain.clone(), self.operators, self.policy)?;
        if scope(&view) != start.scope || !self.receipt.authentic(&view, SystemClock.now()) {
            return None;
        }
        Some((session(start.scope, c.family), c.ballot().digest))
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Check {
    scope: Digest,
    family: Option<Digest>,
    live: bool,
    nonce: [u8; 16],
}

/// No application errands or mutations on this connection. A broken
/// connection is terminal. Even a previously checked credential is refused.
pub(crate) struct Gate {
    scope: Digest,
    line: Mutex<Option<Wire>>,
}
impl Gate {
    pub(crate) fn open(socket: UnixStream, view: &Issuance) -> io::Result<Self> {
        let gate = Self {
            scope: scope(view),
            line: Mutex::new(Some(Wire::new(socket)?)),
        };
        gate.query(None)?.then_some(gate).ok_or_else(invalid)
    }
    pub(crate) fn ready(&self) -> bool {
        self.probe(None, true).unwrap_or(false)
    }

    fn query(&self, family: Option<Digest>) -> io::Result<bool> {
        self.probe(family, false)
    }

    fn probe(&self, family: Option<Digest>, live: bool) -> io::Result<bool> {
        if family == Some([0; 32]) {
            return Ok(false);
        }
        let mut slot = self.line.try_lock().map_err(|_| invalid())?;
        let mut line = slot.take().ok_or_else(invalid)?;
        let nonce = *random::bytes::<16>();
        line.start();
        line.send(
            &Check {
                scope: self.scope,
                family,
                live,
                nonce,
            },
            512,
        )?;
        let (echo, permitted): ([u8; 16], bool) = line.receive(96)?;
        if echo != nonce {
            return Err(invalid());
        }
        *slot = Some(line);
        Ok(permitted)
    }
}
impl super::FamilyCheck for Gate {
    fn clear(&self, p: &Statement) -> bool {
        self.query(Some(family(p))).unwrap_or(false)
    }
}

/// This view is private to the recovery supervisor. Never expose the
/// outstanding family or the head in diagnostics, metrics or HTTP.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub head: Digest,
    pub first: Option<Digest>,
    pub pending: usize,
    pub reporter_ready: bool,
}
impl std::fmt::Debug for Checkpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Checkpoint")
            .field("pending", &self.pending)
            .field("reporter_ready", &self.reporter_ready)
            .finish_non_exhaustive()
    }
}

pub struct Supervisor {
    child: Child,
    control: Option<Wire>,
    report: Option<UnixStream>,
}
impl std::fmt::Debug for Supervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Supervisor").finish_non_exhaustive()
    }
}
impl Supervisor {
    pub fn launch(
        binary: &Path,
        path: &Path,
        head: Digest,
        view: &Issuance,
    ) -> io::Result<(Self, UnixStream, UnixStream)> {
        Self::start(
            binary,
            path,
            Start {
                domain: fingerprint(&view.domain).ok_or_else(invalid)?,
                scope: scope(view),
                head,
            },
        )
    }
    fn start(
        binary: &Path,
        path: &Path,
        start: Start,
    ) -> io::Result<(Self, UnixStream, UnixStream)> {
        let (ordering, first) = UnixStream::pair()?;
        let (storage, second) = UnixStream::pair()?;
        let (ours, theirs) = UnixStream::pair()?;
        let (report, channel) = UnixStream::pair()?;
        let mut line = Wire::new(ours)?;
        let child = Command::new(binary)
            .env_clear()
            .args(["family-holds", "--journal"])
            .arg(path)
            .arg(format!("--pin={}", start.pin()?))
            .stdin(OwnedFd::from(first))
            .stdout(OwnedFd::from(second))
            .stderr(OwnedFd::from(theirs))
            .spawn()?;
        let mut service = Self {
            child,
            control: None,
            report: Some(report),
        };
        // Whatever goes wrong from here on, the line has to be closed before anybody waits for
        // the other end.
        let begin = move || {
            line.pass(&[channel.into()])?;
            line.send(&start, 512)?;
            line.receive::<bool>(5)?.then_some(line).ok_or_else(invalid)
        };
        service.control = Some(begin()?);
        Ok((service, ordering, storage))
    }
    /// Hand this endpoint to the evidence Porter only, after it starts
    /// the scanner. The read-only executors stay closed until the handshake.
    pub fn take_reporter(&mut self) -> io::Result<UnixStream> {
        self.report.take().ok_or_else(invalid)
    }
    pub fn checkpoint(&mut self) -> io::Result<Checkpoint> {
        self.ask(Control::Checkpoint)
    }
    /// The checkpoint has the first of those that are pending. This is the one after `family`,
    /// so that one which can't be settled doesn't hide the others.
    pub fn incident_after(&mut self, family: Digest) -> io::Result<Option<Digest>> {
        self.ask(Control::After(family))
    }
    pub fn pid(&self) -> u32 {
        self.child.id()
    }
    fn ask<T: Serialize + serde::de::DeserializeOwned>(&mut self, c: Control) -> io::Result<T> {
        let mut line = self.control.take().ok_or_else(invalid)?;
        line.start();
        line.send(&c, 32 * 1024)?;
        let result = line.receive(512)?;
        self.control = Some(line);
        Ok(result)
    }
    /// Only a committed end under this launch's independently pinned
    /// policy can confirm an existing refusal. It never reopens the family.
    pub fn reconcile(
        &mut self,
        view: &Issuance,
        receipt: &end::Receipt,
    ) -> io::Result<Option<Digest>> {
        self.ask(Control::Confirm(Box::new(Confirmation {
            operators: view.operators.clone(),
            policy: view.policy.clone(),
            receipt: receipt.clone(),
        })))
    }
    pub fn pending(&mut self) -> io::Result<usize> {
        self.ask(Control::Pending)
    }
    /// Supply the fingerprint of the login code, never the raw code.
    /// Persist the returned journal head independently before restart.
    pub fn hold(&mut self, family: Digest) -> io::Result<Digest> {
        if family == [0; 32] {
            return Err(invalid());
        }
        self.ask(Control::Hold(family))
    }
    pub fn stop(&mut self) -> io::Result<()> {
        drop(self.control.take());
        if !self.child.wait()?.success() {
            return Err(invalid());
        }
        Ok(())
    }
}
/// It ends when its line is closed, and what is in the journal is there. If it doesn't, it must
/// not keep everybody else waiting.
const ENDS_WITHIN: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 10 });
impl Drop for Supervisor {
    fn drop(&mut self) {
        drop(self.control.take());
        let until = Instant::now() + ENDS_WITHIN;
        while matches!(self.child.try_wait(), Ok(None)) {
            if Instant::now() >= until {
                let _ = self.child.kill();
                let _ = self.child.wait();
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

fn deny(log: &Holds, scope: Digest, family: Digest) -> io::Result<Digest> {
    if family == [0; 32] {
        return Err(invalid());
    }
    log.0
        .lock()
        .record(session(scope, family), super::DENY_FAMILY, family)
}

fn check(mut wire: Wire, log: &Holds, scope: Digest, connected: &AtomicBool) -> io::Result<()> {
    while let Some(req) = wire.accept::<Check>(512)? {
        if req.scope != scope || req.family == Some([0; 32]) || (req.live && req.family.is_some()) {
            return Err(invalid());
        }
        let clear = match req.family {
            Some(f) => connected.load(Ordering::Acquire) && !log.refuses(session(scope, f)),
            // The writer connects before the incident reporter. A launch
            // handshake alone must never attest that the reporter is ready.
            None if req.live => connected.load(Ordering::Acquire) && log.0.lock().healthy,
            None => true,
        };
        wire.send(&(req.nonce, clear), 96)?;
    }
    Ok(())
}
fn checkpoint(log: &Holds, connected: &AtomicBool) -> io::Result<Checkpoint> {
    let state = log.0.lock();
    if !state.healthy {
        return Err(invalid());
    }
    Ok(Checkpoint {
        head: state.head,
        first: state.incidents.values().next().copied(),
        pending: state.sessions.values().filter(|v| v.is_none()).count(),
        reporter_ready: connected.load(Ordering::Acquire),
    })
}
fn manage(mut line: Wire, log: &Holds, start: &Start, connected: &AtomicBool) -> io::Result<()> {
    let scope = start.scope;
    line.send(&true, 5)?;
    while let Some(command) = line.accept(32 * 1024)? {
        match command {
            Control::Confirm(c) => {
                let mut result = None;
                if let Some((s, digest)) = c.verified(start) {
                    let mut state = log.0.lock();
                    if state.sessions.contains_key(&s) {
                        result = Some(state.append(s, Some(digest))?);
                    }
                }
                line.send(&result, 160)?;
            }
            Control::Pending => line.send(&checkpoint(log, connected)?.pending, 160)?,
            Control::Checkpoint => line.send(&checkpoint(log, connected)?, 512)?,
            Control::After(family) => {
                let id = session(scope, family);
                line.send(&log.0.lock().incident_after(id)?, 160)?;
            }
            Control::Hold(family) => line.send(&deny(log, scope, family)?, 160)?,
        }
    }
    Ok(())
}
pub fn run(path: &Path, pin: &str) -> io::Result<()> {
    let _ = rustix::thread::set_name(c"iams-q-holds");
    // Service managers signal the entire group. Whoever started this one says when it ends.
    crate::keeper::ignore_signals().map_err(|_| invalid())?;
    let (one, two, control) = channels()?;
    let (first, second) = (Wire::new(one.try_clone()?)?, Wire::new(two.try_clone()?)?);
    let mut line = Wire::new(control)?;
    let [channel] = line.take()?;
    let reports = UnixStream::from(channel);
    let reporter = Wire::new(reports.try_clone()?)?;
    let start: Start = line.receive(512)?;
    if start.pin()? != pin {
        return Err(invalid());
    }
    let log = Holds::open(journal(path)?, start.head)?;
    if log
        .0
        .lock()
        .incidents
        .iter()
        .any(|(id, family)| session(start.scope, *family) != *id)
    {
        return Err(invalid());
    }
    let connected = AtomicBool::new(false);
    let protected = confine::confine(&Needs::of_keeper()).map_err(|_| invalid())?;
    if !protected.gaps().is_empty() {
        return Err(invalid());
    }
    // A stalled query must never prevent a simultaneous emergency refusal.
    std::thread::scope(|threads| {
        let a = threads.spawn(|| check(first, &log, start.scope, &connected));
        let b = threads.spawn(|| check(second, &log, start.scope, &connected));
        let c = threads.spawn(|| incident::accept(reporter, &log, start.scope, &connected));
        let result = manage(line, &log, &start, &connected);
        let _ = one.shutdown(Shutdown::Both);
        let _ = two.shutdown(Shutdown::Both);
        let _ = reports.shutdown(Shutdown::Both);
        c.join().map_err(|_| invalid())??;
        a.join().map_err(|_| invalid())??;
        b.join().map_err(|_| invalid())??;
        result
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_stale_reply_or_a_lost_channel_can_never_clear_a_family() {
        for reply in [false, true] {
            let (local, remote) = UnixStream::pair().unwrap();
            let gate = Gate {
                scope: [1; 32],
                line: Mutex::new(Some(Wire::new(local).unwrap())),
            };
            let peer = std::thread::spawn(move || {
                let mut wire = Wire::new(remote).unwrap();
                let first = wire.accept::<Check>(512).unwrap().unwrap();
                assert_eq!(first.family, Some([5; 32]));
                wire.send(&(first.nonce, true), 96).unwrap();
                let second = wire.accept::<Check>(512).unwrap().unwrap();
                assert_ne!(first.nonce, second.nonce);
                if reply {
                    wire.send(&(first.nonce, true), 96).unwrap();
                }
            });
            assert!(gate.query(Some([5; 32])).unwrap());
            assert!(gate.query(Some([5; 32])).is_err());
            assert!(gate.query(Some([5; 32])).is_err());
            peer.join().unwrap();
        }
    }
    #[test]
    fn one_incident_does_not_hide_the_others() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let log = Holds::open(file.reopen().unwrap(), [0; 32]).unwrap();
        let scope = [9; 32];
        for n in 1..=5 {
            deny(&log, scope, [n; 32]).unwrap();
        }
        // This one is not from the evidence Porter, and has no family that could be named.
        log.deny(session(scope, [7; 32])).unwrap();
        let settled = session(scope, [3; 32]);
        log.0.lock().append(settled, Some([8; 32])).unwrap();
        let (ours, theirs) = UnixStream::pair().unwrap();
        let start = Start {
            domain: [1; 32],
            scope,
            head: [0; 32],
        };
        std::thread::scope(|threads| {
            let (log, start) = (&log, &start);
            let connected = AtomicBool::new(true);
            threads.spawn(move || {
                manage(Wire::new(theirs).unwrap(), log, start, &connected).unwrap();
            });
            let mut line = Wire::new(ours).unwrap();
            assert!(line.receive::<bool>(5).unwrap());
            let mut found = Vec::new();
            let mut next = checkpoint(log, &AtomicBool::new(true)).unwrap().first;
            while let Some(family) = next {
                found.push(family[0]);
                line.send(&Control::After(family), 512).unwrap();
                next = line.receive(160).unwrap();
            }
            found.sort_unstable();
            assert_eq!(found, [1, 2, 4, 5]);
        });
        log.0.lock().healthy = false;
        assert!(log.0.lock().incident_after(settled).is_err());
    }

    /// Whoever starts it gets an error, and doesn't wait for something that doesn't end.
    #[test]
    fn a_launch_that_fails_is_over_soon() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        // The first one goes when its line is closed, the other one never does.
        for (what, at_least) in [("read -r x <&2", 0), ("exec sleep 60", 1)] {
            let program = dir.path().join(at_least.to_string());
            std::fs::write(&program, format!("#!/bin/sh\n{what}\n")).unwrap();
            let mode = std::fs::Permissions::from_mode(0o700);
            std::fs::set_permissions(&program, mode).unwrap();
            let start = Start {
                domain: [1; 32],
                scope: [2; 32],
                head: [0; 32],
            };
            let began = Instant::now();
            let turn = crate::turns::programs_start();
            assert!(Supervisor::start(&program, Path::new("/none"), start).is_err());
            drop(turn);
            // The answer has four seconds.
            let took = began.elapsed().as_secs();
            assert!((at_least..=9).contains(&took), "{what}: {took}");
        }
    }

    #[test]
    fn open_is_distinct_from_a_live_journal_with_a_reporter() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let log = Holds::open(file.reopen().unwrap(), [0; 32]).unwrap();
        let connected = AtomicBool::new(false);
        let (local, remote) = UnixStream::pair().unwrap();
        let gate = Gate {
            scope: [9; 32],
            line: Mutex::new(Some(Wire::new(local).unwrap())),
        };
        std::thread::scope(|scope| {
            let listener =
                scope.spawn(|| check(Wire::new(remote).unwrap(), &log, [9; 32], &connected));
            assert!(gate.query(None).unwrap());
            assert!(!gate.ready());
            connected.store(true, Ordering::Release);
            assert!(gate.ready());
            log.0.lock().healthy = false;
            assert!(!gate.ready());
            drop(gate);
            listener.join().unwrap().unwrap();
        });
    }

    #[test]
    fn read_channels_cannot_request_a_hold_or_switch_installations() {
        let dir = tempfile::NamedTempFile::new().unwrap();
        let log = Holds::open(dir.reopen().unwrap(), [0; 32]).unwrap();
        for wrong_scope in [false, true] {
            let (local, remote) = UnixStream::pair().unwrap();
            let mut caller = Wire::new(local).unwrap();
            if wrong_scope {
                caller
                    .send(
                        &Check {
                            scope: [2; 32],
                            nonce: [3; 16],
                            family: Some([4; 32]),
                            live: false,
                        },
                        512,
                    )
                    .unwrap();
            } else {
                caller.send(&Control::Hold([4; 32]), 512).unwrap();
            }
            assert!(
                check(
                    Wire::new(remote).unwrap(),
                    &log,
                    [1; 32],
                    &AtomicBool::new(true)
                )
                .is_err()
            );
        }
        assert!(log.pending().is_empty());
        assert_eq!(dir.as_file().metadata().unwrap().len(), 0);
    }
}
