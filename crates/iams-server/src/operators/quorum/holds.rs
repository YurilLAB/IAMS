//! A refusal never needs a vote. This journal contains only fingerprints.
//! A confirmed hold stops being pending but can never release that session.
//! Restore requires the independently retained head, even for an empty log.
#[cfg(target_os = "linux")]
pub mod family;

/// Every issuer executor must check local denial independently of the
/// signature bundle. Loss of this check must fail closed.
pub trait FamilyCheck: Send + Sync {
    fn clear(&self, statement: &iams_oidc::authority::release::Statement) -> bool;
}
use super::{Digest, File, MAX_LOG, Read, Seek, View, Write, io, sha256};
use parking_lot::Mutex;
use std::collections::BTreeMap;
#[cfg(target_os = "linux")]
use std::ops::Bound;

const DENY: u8 = 1;
const CONFIRM: u8 = 2;
const DENY_FAMILY: u8 = 3;
const ENTRY: usize = 1 + 32 + 32;

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize)]
pub struct Session(pub(super) Digest);
impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session").finish_non_exhaustive()
    }
}
impl Session {
    /// Independent of revision and epoch, so membership replacement or an
    /// account edit cannot release the same session.
    pub fn of(view: &View) -> Self {
        let a = &view.access;
        Self(sha256(
            [
                b"iams local admin session v1\0".as_slice(),
                &view.domain.cluster,
                a.tenant.as_bytes(),
                a.actor.as_bytes(),
                &a.session,
            ]
            .concat(),
        ))
    }
}

struct Log {
    file: File,
    head: Digest,
    sessions: BTreeMap<Session, Option<Digest>>,
    // For automatic replay holds the supervisor may not know the
    // incident yet. Persist only the login fingerprint needed to find it.
    incidents: BTreeMap<Session, Digest>,
    healthy: bool,
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

impl Log {
    fn apply(&mut self, bytes: &[u8]) -> io::Result<()> {
        if bytes.len() != ENTRY {
            return Err(invalid());
        }
        let session = Session(bytes[1..33].try_into().map_err(|_| invalid())?);
        let proof: Digest = bytes[33..].try_into().map_err(|_| invalid())?;
        match (bytes[0], self.sessions.get(&session)) {
            (DENY, None) if proof == [0; 32] => {
                self.sessions.insert(session, None);
            }
            (DENY_FAMILY, None) if proof != [0; 32] => {
                self.sessions.insert(session, None);
                self.incidents.insert(session, proof);
            }
            (CONFIRM, Some(None)) if proof != [0; 32] => {
                self.sessions.insert(session, Some(proof));
                self.incidents.remove(&session);
            }
            _ => return Err(invalid()),
        }
        self.head = sha256([b"iams local hold v1\0".as_slice(), &self.head, bytes].concat());
        Ok(())
    }
    /// Pending ones that came by themselves, in the order of their sessions.
    #[cfg(target_os = "linux")]
    fn incident_after(&self, s: Session) -> io::Result<Option<Digest>> {
        if !self.healthy {
            return Err(invalid());
        }
        let after = (Bound::Excluded(s), Bound::Unbounded);
        Ok(self.incidents.range(after).next().map(|(_, f)| *f))
    }
    fn append(&mut self, s: Session, proof: Option<Digest>) -> io::Result<Digest> {
        match proof {
            Some(p) => self.record(s, CONFIRM, p),
            None => self.record(s, DENY, [0; 32]),
        }
    }
    fn record(&mut self, s: Session, kind: u8, value: Digest) -> io::Result<Digest> {
        if !self.healthy {
            return Err(invalid());
        }
        match (self.sessions.get(&s), kind) {
            (Some(_), DENY | DENY_FAMILY) => return Ok(self.head),
            (Some(Some(old)), CONFIRM) if *old == value => return Ok(self.head),
            (None, DENY) if value == [0; 32] => (),
            (None, DENY_FAMILY) | (Some(None), CONFIRM) if value != [0; 32] => (),
            _ => return Err(invalid()),
        }
        self.healthy = false;
        let mut entry = [0; ENTRY];
        entry[0] = kind;
        entry[1..33].copy_from_slice(&s.0);
        entry[33..].copy_from_slice(&value);
        if self.file.stream_position()? + ENTRY as u64 > MAX_LOG {
            return Err(io::ErrorKind::StorageFull.into());
        }
        self.file.write_all(&entry)?;
        self.file.sync_all()?;
        self.apply(&entry)?;
        self.healthy = true;
        Ok(self.head)
    }
}

pub struct Holds(Mutex<Log>);
impl std::fmt::Debug for Holds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Holds").finish_non_exhaustive()
    }
}
impl Holds {
    /// An exclusively owned, pre-opened file. Never create a replacement on
    /// open failure. A missing or inconsistent checkpoint stops service.
    pub fn open(mut file: File, expected: Digest) -> io::Result<Self> {
        file.try_lock().map_err(io::Error::from)?;
        file.rewind()?;
        let mut data = Vec::new();
        (&mut file).take(MAX_LOG + 1).read_to_end(&mut data)?;
        if data.len() as u64 > MAX_LOG {
            return Err(invalid());
        }
        let mut log = Log {
            file,
            head: [0; 32],
            sessions: BTreeMap::new(),
            incidents: BTreeMap::new(),
            healthy: true,
        };
        for record in data.chunks(ENTRY) {
            log.apply(record)?;
        }
        if log.head != expected {
            return Err(invalid());
        }
        Ok(Self(Mutex::new(log)))
    }

    /// Retain the resulting head outside this host. A failed durable write
    /// poisons this instance and blocks every session until recovery.
    pub fn deny(&self, session: Session) -> io::Result<Digest> {
        self.0.lock().append(session, None)
    }

    pub fn refuses(&self, session: Session) -> bool {
        let log = self.0.lock();
        !log.healthy || log.sessions.contains_key(&session)
    }

    /// Only a separately verifiable committed revocation can retire pending
    /// work. A stale or replayed receipt can never release a local refusal.
    pub fn reconcile(
        &self,
        view: &View,
        r: &super::revoke::EndSession,
        votes: &[super::Vote],
        receipt: &super::revoke::Revoked,
    ) -> io::Result<Digest> {
        if !receipt.authentic(view, r, votes) {
            return Err(invalid());
        }
        self.0
            .lock()
            .append(Session::of(view), Some(receipt.digest))
    }

    pub fn pending(&self) -> Vec<Session> {
        self.0
            .lock()
            .sessions
            .iter()
            .filter_map(|(s, done)| done.is_none().then_some(*s))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    #[test]
    fn a_local_block_needs_no_peer_and_cannot_be_lost_on_restart() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let open = |head| Holds::open(file.reopen().unwrap(), head);
        let holds = open([0; 32]).unwrap();
        let s = Session([7; 32]);
        let other = Session([8; 32]);
        let head = holds.deny(s).unwrap();
        assert_eq!(holds.deny(s).unwrap(), head);
        assert!(holds.refuses(s) && !holds.refuses(other));
        assert!(open(head).is_err());
        drop(holds);
        assert!(open([0; 32]).is_err());
        let holds = open(head).unwrap();
        assert!(holds.refuses(s) && holds.pending() == [s]);
        let next = holds.0.lock().append(s, Some([3; 32])).unwrap();
        assert!(holds.refuses(s) && holds.pending().is_empty());
        drop(holds);
        assert!(open(head).is_err());
        assert!(open(next).unwrap().refuses(s));
        file.as_file().set_len(ENTRY as u64).unwrap();
        assert!(open(next).is_err());
        file.as_file().set_len(1).unwrap();
        assert!(open(head).is_err());
    }

    #[test]
    fn storage_failure_blocks_even_unrelated_sessions() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let holds = Holds::open(File::open(file.path()).unwrap(), [0; 32]).unwrap();
        assert!(holds.deny(Session([7; 32])).is_err());
        assert!(holds.refuses(Session([8; 32])));
    }
}
