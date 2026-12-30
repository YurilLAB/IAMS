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
#[cfg(target_os = "linux")]
use super::journal::Refused;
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
    fn new(file: File) -> Self {
        Self {
            file,
            head: [0; 32],
            sessions: BTreeMap::new(),
            incidents: BTreeMap::new(),
            healthy: true,
        }
    }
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
        let mut log = Log::new(file);
        for record in data.chunks(ENTRY) {
            log.apply(record)?;
        }
        if log.head != expected {
            return Err(invalid());
        }
        Ok(Self(Mutex::new(log)))
    }

    /// After a crash, the journal can be ahead of the head that was kept elsewhere, and end in the
    /// middle of an entry. Nobody has heard of that one. Returns the head that it has now, and how
    /// many entries nobody had made a note of. None of them can release anything.
    #[cfg(target_os = "linux")]
    pub fn repair(path: &std::path::Path, expected: Digest) -> Result<(Digest, usize), Refused> {
        let mut file = super::private::journal(path)?;
        super::private::lock(&file).map_err(|_| Refused::InUse)?;
        let data = super::journal::content(&mut file)?;
        let mut log = Log::new(file);
        let mut known = (log.head == expected).then_some(0);
        let mut entries = 0;
        for record in data.chunks(ENTRY) {
            if log.apply(record).is_err() {
                // Every entry is on the disk before the next one begins.
                if data.len() - entries * ENTRY > ENTRY {
                    return Err(Refused::Damaged);
                }
                break;
            }
            entries += 1;
            if log.head == expected {
                known = Some(entries);
            }
        }
        let known = known.ok_or(Refused::Older)?;
        log.file.set_len((entries * ENTRY) as u64)?;
        log.file.sync_all()?;
        Ok((log.head, entries - known))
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
        let _turn = crate::turns::locks_of_files_count();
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

    #[cfg(target_os = "linux")]
    #[test]
    fn after_a_crash_no_refusal_is_lost_and_an_old_journal_is_noticed() {
        let _turn = crate::turns::locks_of_files_count();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("holds");
        crate::keystore::write_private(&path, b"").unwrap();
        let open = |head| Holds::open(super::super::private::journal(&path).unwrap(), head);
        let holds = open([0; 32]).unwrap();
        let [first, second, third] =
            [1, 2, 3].map(|n| [n, holds.deny(Session([n; 32])).unwrap()[0]]);
        assert_ne!(first, second);
        assert!(matches!(Holds::repair(&path, [0; 32]), Err(Refused::InUse)));
        let log = |n: usize| {
            let data = std::fs::read(&path).unwrap();
            let mut all = Log::new(tempfile::tempfile().unwrap());
            data.chunks(ENTRY)
                .take(n)
                .for_each(|e| all.apply(e).unwrap());
            all.head
        };
        let [one, three] = [log(1), log(3)];
        assert_eq!(three[0], third[1]);
        drop(holds);
        let whole = std::fs::read(&path).unwrap();
        // The last one was only begun, or is something else.
        for rest in [&[][..], &[DENY; 64], &[0; ENTRY]] {
            std::fs::write(&path, [&whole, rest].concat()).unwrap();
            assert_eq!(open(three).is_ok(), rest.is_empty());
            assert_eq!(Holds::repair(&path, one).unwrap(), (three, 2));
            assert_eq!(std::fs::read(&path).unwrap(), whole);
            assert_eq!(Holds::repair(&path, three).unwrap(), (three, 0));
            assert_eq!(open(three).unwrap().pending().len(), 3);
        }
        // From a backup, or damaged in between.
        std::fs::write(&path, &whole[..ENTRY]).unwrap();
        assert!(matches!(Holds::repair(&path, three), Err(Refused::Older)));
        assert_eq!(Holds::repair(&path, [0; 32]).unwrap(), (one, 1));
        let mut bad = whole.clone();
        bad[ENTRY] = 9;
        std::fs::write(&path, &bad).unwrap();
        assert!(matches!(Holds::repair(&path, one), Err(Refused::Damaged)));
        assert_eq!(std::fs::read(&path).unwrap(), bad);
    }

    #[test]
    fn storage_failure_blocks_even_unrelated_sessions() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let holds = Holds::open(File::open(file.path()).unwrap(), [0; 32]).unwrap();
        assert!(holds.deny(Session([7; 32])).is_err());
        assert!(holds.refuses(Session([8; 32])));
    }
}
