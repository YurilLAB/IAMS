//! A local refusal is independent of membership, PostgreSQL, the signer
//! and the vote network. Only a trusted supervisor can request a hold.
//! Each executor has its own read-only connection to the locked journal.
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
use serde::{Deserialize, Serialize};
use std::{
    net::Shutdown,
    os::{fd::OwnedFd, unix::net::UnixStream},
    path::Path,
    process::{Child, Command},
    sync::Mutex,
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
    fn query(&self, family: Option<Digest>) -> io::Result<bool> {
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

pub struct Supervisor {
    child: Child,
    control: Option<Wire>,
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
        };
        line.send(&start, 512)?;
        if !line.receive::<bool>(5)? {
            return Err(invalid());
        }
        service.control = Some(line);
        Ok((service, ordering, storage))
    }
    pub fn pid(&self) -> u32 {
        self.child.id()
    }
    fn ask<T: Serialize + serde::de::DeserializeOwned>(&mut self, c: Control) -> io::Result<T> {
        let mut line = self.control.take().ok_or_else(invalid)?;
        line.start();
        line.send(&c, 32 * 1024)?;
        let result = line.receive(160)?;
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
impl Drop for Supervisor {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn check(mut wire: Wire, log: &Holds, scope: Digest) -> io::Result<()> {
    while let Some(req) = wire.accept::<Check>(512)? {
        if req.scope != scope || req.family == Some([0; 32]) {
            return Err(invalid());
        }
        let clear = req.family.is_none_or(|f| !log.refuses(session(scope, f)));
        wire.send(&(req.nonce, clear), 96)?;
    }
    Ok(())
}
fn manage(mut line: Wire, log: &Holds, start: &Start) -> io::Result<()> {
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
            Control::Pending => line.send(&log.pending().len(), 160)?,
            Control::Hold(family) if family == [0; 32] => return Err(invalid()),
            Control::Hold(family) => line.send(&log.deny(session(scope, family))?, 160)?,
        }
    }
    Ok(())
}
pub fn run(path: &Path, pin: &str) -> io::Result<()> {
    let _ = rustix::thread::set_name(c"iams-q-holds");
    let (one, two, control) = channels()?;
    let (first, second) = (Wire::new(one.try_clone()?)?, Wire::new(two.try_clone()?)?);
    let mut line = Wire::new(control)?;
    let start: Start = line.receive(512)?;
    if start.pin()? != pin {
        return Err(invalid());
    }
    let log = Holds::open(journal(path)?, start.head)?;
    let protected = confine::confine(&Needs::of_keeper()).map_err(|_| invalid())?;
    if !protected.gaps().is_empty() {
        return Err(invalid());
    }
    // A stalled query must never prevent a simultaneous emergency refusal.
    std::thread::scope(|threads| {
        let a = threads.spawn(|| check(first, &log, start.scope));
        let b = threads.spawn(|| check(second, &log, start.scope));
        let result = manage(line, &log, &start);
        let _ = one.shutdown(Shutdown::Both);
        let _ = two.shutdown(Shutdown::Both);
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
                        },
                        512,
                    )
                    .unwrap();
            } else {
                caller.send(&Control::Hold([4; 32]), 512).unwrap();
            }
            assert!(check(Wire::new(remote).unwrap(), &log, [1; 32]).is_err());
        }
        assert!(log.pending().is_empty());
        assert_eq!(dir.as_file().metadata().unwrap().len(), 0);
    }
}
