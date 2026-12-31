//! Tamper-evident audit log.
//!
//! Every record carries the MAC of the record before it, and its own MAC is
//! `HMAC-SHA256(audit_key, "iams-audit-v1\n" || canonical_json(record))`.
//! Anyone holding the audit key can verify that no record was edited,
//! inserted, deleted or reordered. Someone with write access to the log file
//! but *not* the key cannot repair the chain after tampering.
//!
//! Cutting off the *tail* of the log leaves a chain that is fine. It takes an
//! [`End`] that was kept somewhere else to notice that, or to notice that somebody
//! who has stolen the audit key has forged a whole new chain.
//!
//! When the disk is full or the power fails, a record may be written only in
//! part. The action it was about has not happened then, and the next record
//! begins on a new line. Such leftovers are counted and otherwise left alone.

use std::collections::{BTreeMap, VecDeque};
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use iams_crypto::hash::{ct_eq, hmac_sha256};
use iams_crypto::{Shielded, random};
use iams_fault::Mutex;
use serde::{Deserialize, Serialize};

mod end;
mod notable;
pub mod outside;

pub use end::{End, Fit, NotAnEnd, Outline};
use notable::Notable;
pub use notable::{Bundle, Happened, MOST_ADDRESSES, MOST_DIFFERENT};

/// MAC value that the first record links to.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// A detail of the first record, so that no two logs begin alike.
const LOG_ID: &str = "log_id";
const DOMAIN: &[u8] = b"iams-audit-v1\n";

/// Result of the audited action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    /// The action happened.
    Success,
    /// The action was attempted and failed (bad credentials, invalid input).
    Failure,
    /// The action was refused by policy (missing permission, replay detected).
    Denied,
}

/// An event to record, before it is sequenced and MACed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// Tenant the event belongs to, if any.
    pub tenant: Option<String>,
    /// Who acted: a user ID, a client ID, an attempted username or `system`.
    pub actor: String,
    /// Dotted action name, e.g. `auth.login`.
    pub action: String,
    /// What was acted on.
    pub target: Option<String>,
    /// Result.
    pub outcome: Outcome,
    /// Client IP address, when known.
    pub source_ip: Option<String>,
    /// Extra string key/values. Never put secrets here.
    pub details: BTreeMap<String, String>,
}

impl Event {
    /// Start an event with the required fields.
    pub fn new(actor: impl Into<String>, action: impl Into<String>, outcome: Outcome) -> Self {
        Self {
            tenant: None,
            actor: actor.into(),
            action: action.into(),
            target: None,
            outcome,
            source_ip: None,
            details: BTreeMap::new(),
        }
    }

    /// Set the tenant.
    pub fn tenant(mut self, tenant: impl ToString) -> Self {
        self.tenant = Some(tenant.to_string());
        self
    }

    /// Set the target.
    pub fn target(mut self, target: impl ToString) -> Self {
        self.target = Some(target.to_string());
        self
    }

    /// Set the source IP.
    pub fn ip(mut self, ip: Option<String>) -> Self {
        self.source_ip = ip;
        self
    }

    /// Add a detail.
    pub fn detail(mut self, key: impl Into<String>, value: impl ToString) -> Self {
        self.details.insert(key.into(), value.to_string());
        self
    }
}

/// A sequenced, chained and MACed audit record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    /// Position in the log, starting at 0.
    pub seq: u64,
    /// Unix time in seconds.
    pub ts: u64,
    /// Tenant.
    pub tenant: Option<String>,
    /// Actor.
    pub actor: String,
    /// Action.
    pub action: String,
    /// Target.
    pub target: Option<String>,
    /// Outcome.
    pub outcome: Outcome,
    /// Source IP.
    pub source_ip: Option<String>,
    /// Details.
    pub details: BTreeMap<String, String>,
    /// MAC of the previous record (or [`GENESIS`]).
    pub prev: String,
    /// MAC of this record.
    pub mac: String,
}

/// The MACed portion of a record. Field order here is the canonical order.
#[derive(Serialize)]
struct Unsigned<'a> {
    seq: u64,
    ts: u64,
    tenant: &'a Option<String>,
    actor: &'a str,
    action: &'a str,
    target: &'a Option<String>,
    outcome: Outcome,
    source_ip: &'a Option<String>,
    details: &'a BTreeMap<String, String>,
    prev: &'a str,
}

impl Record {
    fn compute_mac(&self, key: &[u8]) -> String {
        let unsigned = Unsigned {
            seq: self.seq,
            ts: self.ts,
            tenant: &self.tenant,
            actor: &self.actor,
            action: &self.action,
            target: &self.target,
            outcome: self.outcome,
            source_ip: &self.source_ip,
            details: &self.details,
            prev: &self.prev,
        };
        let mut msg = DOMAIN.to_vec();
        msg.extend(serde_json::to_vec(&unsigned).expect("audit record serializes"));
        hex(&hmac_sha256(key, &msg))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Audit errors.
#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    /// The sink could not persist the record.
    #[error("audit sink write failed: {0}")]
    Io(#[from] io::Error),
    /// A stored log failed verification.
    #[error("audit chain broken at record index {index} (seq {seq:?}): {reason}")]
    Broken {
        /// Zero-based index in the input.
        index: usize,
        /// Sequence number found there, if any.
        seq: Option<u64>,
        /// What was wrong.
        reason: &'static str,
    },
}

/// Where records go.
pub trait Sink: Send + Sync {
    /// Persist one record. Must not return until the record is durable
    /// enough for the deployment's needs.
    fn write(&self, record: &Record) -> io::Result<()>;

    /// Whether everything that was written is still there, as far as that is
    /// easy to tell. If it isn't, says so once.
    fn is_all_there(&self) -> io::Result<bool> {
        Ok(true)
    }
}

/// Append-only JSON Lines file. Created with mode 0600 on Unix.
#[derive(Debug)]
pub struct JsonlFileSink {
    appending: Mutex<Appending>,
    fsync: bool,
}

#[derive(Debug)]
struct Appending {
    file: File,
    /// The last record may be there only in part, so that the next one has to
    /// begin on a new line.
    cut_off: bool,
    /// How long the file should be.
    len: u64,
    /// Whether it is known that somebody has removed it.
    is_gone: bool,
}

/// How long an open file is, and whether it still has a name.
#[cfg(target_os = "linux")]
fn look_at(file: &File) -> io::Result<(u64, bool)> {
    // The standard library asks another way, by which one can look at every file
    // there is. So a process that is confined may not have that.
    let stat = rustix::fs::fstat(file)?;
    let len = u64::try_from(stat.st_size).unwrap_or_default();
    Ok((len, stat.st_nlink > 0))
}

#[cfg(not(target_os = "linux"))]
fn look_at(file: &File) -> io::Result<(u64, bool)> {
    let now = file.metadata()?;
    #[cfg(unix)]
    let has_name = std::os::unix::fs::MetadataExt::nlink(&now) > 0;
    #[cfg(not(unix))]
    let has_name = true;
    Ok((now.len(), has_name))
}

/// Whether the last line of `file` has no end.
fn is_cut_off(file: &mut File) -> io::Result<bool> {
    if file.seek(SeekFrom::End(0))? == 0 {
        return Ok(false);
    }
    let mut last = [0];
    file.seek(SeekFrom::End(-1))?;
    file.read_exact(&mut last)?;
    Ok(last != *b"\n")
}

impl JsonlFileSink {
    /// Open (or create) `path` for appending. With `fsync`, every record is
    /// flushed to stable storage before the action is acknowledged.
    pub fn open(path: &Path, fsync: bool) -> io::Result<Self> {
        let mut opts = OpenOptions::new();
        opts.create(true).append(true).read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        Self::appending(opts.open(path)?, fsync)
    }

    /// Resume a pre-existing, private Linux log at an independent checkpoint.
    /// Fail closed if exclusive locking is unavailable, or if any record is
    /// unfinished. Verify and append through the same file description.
    /// This stricter policy is for isolated supervised services.
    #[cfg(target_os = "linux")]
    pub fn resume_strict(
        path: &Path,
        key: &[u8; 32],
        expected: Option<End>,
        max_bytes: u64,
    ) -> Result<(Self, Vec<Record>), AuditError> {
        use rustix::fs::OFlags;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "unavailable audit checkpoint");
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .custom_flags((OFlags::NONBLOCK | OFlags::NOFOLLOW).bits() as i32)
            .open(path)?;
        file.try_lock().map_err(|_| invalid())?;
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.nlink() != 1
            || meta.mode() & 0o077 != 0
            || meta.len() > max_bytes
            || is_cut_off(&mut file)?
        {
            return Err(invalid().into());
        }
        file.rewind()?;
        let (log, broken) = parse_jsonl(BufReader::new(Read::by_ref(&mut file).take(meta.len())))?;
        let verified = verify(key, &log)?;
        if broken != 0
            || verified.unfinished != 0
            || expected != Outline::of(&log).end()
            || log.is_empty() && meta.len() != 0
            || look_at(&file)? != (meta.len(), true)
        {
            return Err(invalid().into());
        }
        Ok((Self::appending(file, true)?, log))
    }

    fn appending(mut file: File, fsync: bool) -> io::Result<Self> {
        let cut_off = is_cut_off(&mut file)?;
        let (len, _) = look_at(&file)?;
        Ok(Self {
            appending: Mutex::new(Appending {
                file,
                cut_off,
                len,
                is_gone: false,
            }),
            fsync,
        })
    }

    /// Make sure that nobody else appends to this file, for as long as this
    /// sink exists: two chains in one file look like tampering. Waits up to
    /// `patience` for another program to finish with it.
    pub fn reserve(&self, patience: Duration) -> io::Result<()> {
        let started = Instant::now();
        let appending = self.appending.lock();
        loop {
            match appending.file.try_lock() {
                Ok(()) => return Ok(()),
                Err(TryLockError::WouldBlock) if started.elapsed() < patience => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(TryLockError::WouldBlock) => {
                    return Err(io::Error::new(
                        io::ErrorKind::ResourceBusy,
                        "another IAMS is using it",
                    ));
                }
                // Some network file systems don't have locks.
                Err(TryLockError::Error(_)) => return Ok(()),
            }
        }
    }
}

impl Sink for JsonlFileSink {
    fn write(&self, record: &Record) -> io::Result<()> {
        let mut appending = self.appending.lock();
        let mut line = Vec::new();
        if appending.cut_off {
            line.push(b'\n');
        }
        serde_json::to_writer(&mut line, record).map_err(io::Error::other)?;
        line.push(b'\n');
        // Until all of it is there.
        appending.cut_off = true;
        let written = appending.file.write_all(&line);
        if written.is_err() {
            // Nobody knows how much of it is there.
            appending.len = look_at(&appending.file)?.0;
        }
        written?;
        appending.len += line.len() as u64;
        if self.fsync {
            appending.file.sync_data()?;
        }
        appending.cut_off = false;
        Ok(())
    }

    fn is_all_there(&self) -> io::Result<bool> {
        let mut appending = self.appending.lock();
        let (len, has_name) = look_at(&appending.file)?;
        let is_as_it_was = len == appending.len && (has_name || appending.is_gone);
        (appending.len, appending.is_gone) = (len, !has_name);
        Ok(is_as_it_was)
    }
}

/// In-memory sink, for tests and embedding.
#[derive(Debug, Default)]
pub struct MemorySink {
    records: Mutex<Vec<Record>>,
}

impl MemorySink {
    /// Snapshot of everything written so far.
    pub fn records(&self) -> Vec<Record> {
        self.records.lock().clone()
    }
}

impl Sink for MemorySink {
    fn write(&self, record: &Record) -> io::Result<()> {
        self.records.lock().push(record.clone());
        Ok(())
    }
}

impl<S: Sink + ?Sized> Sink for std::sync::Arc<S> {
    fn write(&self, record: &Record) -> io::Result<()> {
        (**self).write(record)
    }
    fn is_all_there(&self) -> io::Result<bool> {
        (**self).is_all_there()
    }
}

/// Appends to an audit log that this process can't touch itself.
pub trait Recorder: std::fmt::Debug + Send + Sync {
    /// Append an event, or fail without having done so.
    fn record(&self, event: Event) -> Result<Record, AuditError>;
}

struct ChainState {
    /// The MAC of the first record, by which the log is known.
    first_mac: Option<String>,
    next_seq: u64,
    last_mac: String,
    sink: Box<dyn Sink>,
}

/// Records for other instances that are kept until somebody asks for them.
const MOST_TO_SHARE: usize = 1_000;

/// More than there are, unless somebody makes them up. The rest counts as
/// [`OTHER`].
const MOST_COUNTED: usize = 500;
/// What actions are counted as that there is no more room for.
pub const OTHER: &str = "other";

/// For some time, nothing could be recorded, and so nothing came of what it was about.
pub const UNRECORDED: &str = "system.unrecorded";

/// How many records there are.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tally {
    /// In the whole log.
    pub records: u64,
    /// Since this process has started, by action and outcome.
    pub since_start: Vec<(String, Outcome, u64)>,
}

enum Log {
    Here(Box<Here>),
    Elsewhere(Box<dyn Recorder>),
}

struct Here {
    key: Shielded,
    state: Mutex<ChainState>,
    /// What somebody should be told about soon.
    notable: Mutex<Notable>,
    /// Which actions that is.
    watched: &'static [&'static str],
    /// The latest records that other instances should know of.
    to_share: Mutex<VecDeque<Record>>,
    /// Which actions that is.
    shared: &'static [&'static str],
    /// How often everything has happened since the start.
    counted: Mutex<BTreeMap<(String, Outcome), u64>>,
    /// Since when something could not be recorded, and how often that was.
    unrecorded: Mutex<Option<(u64, u64)>>,
}

impl Here {
    fn record(&self, ts: u64, event: Event) -> Result<Record, AuditError> {
        let done = self.append(ts, event);
        if done.is_err() {
            let mut unrecorded = self.unrecorded.lock();
            unrecorded.get_or_insert((ts, 0)).1 += 1;
        }
        done
    }

    fn can_record(&self, now: u64) -> bool {
        // Whoever holds this lock doesn't wait for that of the log.
        let unrecorded = *self.unrecorded.lock();
        let Some((since, before)) = unrecorded else {
            return true;
        };
        let event = Event::new("system", UNRECORDED, Outcome::Failure)
            .detail("since", since)
            .detail("times", before);
        if self.append(now, event).is_err() {
            return false;
        }
        let mut unrecorded = self.unrecorded.lock();
        // Something else may have gone wrong in between.
        *unrecorded = unrecorded
            .filter(|(_, times)| *times > before)
            .map(|(_, times)| (now, times - before));
        unrecorded.is_none()
    }

    fn append(&self, ts: u64, event: Event) -> Result<Record, AuditError> {
        let mut state = self.state.lock();
        let mut record = Record {
            seq: state.next_seq,
            ts,
            tenant: event.tenant,
            actor: event.actor,
            action: event.action,
            target: event.target,
            outcome: event.outcome,
            source_ip: event.source_ip,
            details: event.details,
            prev: state.last_mac.clone(),
            mac: String::new(),
        };
        if record.seq == 0 {
            // Another instance may begin its log in the same second, with the same key.
            let id = || hex(&*random::bytes::<8>());
            record.details.entry(LOG_ID.into()).or_insert_with(id);
        }
        record.mac = self.key.with(|key| record.compute_mac(key));
        state.sink.write(&record)?;
        state.next_seq += 1;
        state.last_mac.clone_from(&record.mac);
        if record.seq == 0 {
            state.first_mac = Some(record.mac.clone());
        }
        self.count(&record);
        if self.watched.contains(&record.action.as_str()) {
            self.notable.lock().add(record.clone());
        }
        if self.shared.contains(&record.action.as_str()) {
            let to_share = &mut *self.to_share.lock();
            if to_share.len() >= MOST_TO_SHARE {
                to_share.pop_front();
            }
            to_share.push_back(record.clone());
        }
        Ok(record)
    }

    fn count(&self, record: &Record) {
        let counted = &mut *self.counted.lock();
        let mut what = (record.action.clone(), record.outcome);
        if counted.len() >= MOST_COUNTED && !counted.contains_key(&what) {
            what.0 = OTHER.into();
        }
        *counted.entry(what).or_default() += 1;
    }

    fn tally(&self) -> Tally {
        // Not both at once: whoever records something takes them in this order.
        let records = self.state.lock().next_seq;
        let counted = self.counted.lock();
        let each = counted.iter();
        let each = each.map(|((action, outcome), n)| (action.clone(), *outcome, *n));
        Tally {
            records,
            since_start: each.collect(),
        }
    }
}

/// The audit log: sequences events, chains MACs and writes to a sink.
pub struct AuditLog(Log);

impl std::fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut out = f.debug_struct("AuditLog");
        match &self.0 {
            Log::Here(here) => out.field("next_seq", &here.state.lock().next_seq),
            Log::Elsewhere(recorder) => out.field("recorder", recorder),
        };
        out.finish_non_exhaustive()
    }
}

impl AuditLog {
    /// Start a new chain, or continue after `last` (the final verified
    /// record of an existing log).
    pub fn new(key: impl Into<Shielded>, sink: Box<dyn Sink>, last: Option<&Record>) -> Self {
        let (next_seq, last_mac) = match last {
            Some(r) => (r.seq + 1, r.mac.clone()),
            None => (0, GENESIS.to_string()),
        };
        // Whoever only knows the last record can't say which log it is.
        let first_mac = last.filter(|r| r.seq == 0).map(|r| r.mac.clone());
        Self(Log::Here(Box::new(Here {
            key: key.into(),
            state: Mutex::new(ChainState {
                first_mac,
                next_seq,
                last_mac,
                sink,
            }),
            notable: Mutex::default(),
            watched: &[],
            to_share: Mutex::default(),
            shared: &[],
            counted: Mutex::default(),
            unrecorded: Mutex::default(),
        })))
    }

    /// This is the first record of the log that goes on here.
    #[must_use]
    pub fn begun_with(self, first: Option<&Record>) -> Self {
        if let Log::Here(here) = &self.0 {
            let first = first.filter(|r| r.seq == 0).map(|r| r.mac.clone());
            here.state.lock().first_mac = first;
        }
        self
    }

    /// Where the log ends now. Nothing if it is empty, or if another process
    /// writes it.
    pub fn end(&self) -> Option<End> {
        let Log::Here(here) = &self.0 else {
            return None;
        };
        let state = here.state.lock();
        let first = state.first_mac.as_ref()?;
        Some(End::new(first, state.next_seq, &state.last_mac))
    }

    /// Whether everything that was written is still there, as far as that is
    /// easy to tell. If it isn't, says so once.
    pub fn is_all_there(&self) -> io::Result<bool> {
        match &self.0 {
            Log::Here(here) => here.state.lock().sink.is_all_there(),
            Log::Elsewhere(_) => Ok(true),
        }
    }

    /// Keep a copy of records with these actions for [`Self::take_bundles`].
    #[must_use]
    pub fn watching(mut self, actions: &'static [&'static str]) -> Self {
        if let Log::Here(here) = &mut self.0 {
            here.watched = actions;
        }
        self
    }

    /// Keep a copy of records with these actions for [`Self::take_shared`].
    #[must_use]
    pub fn sharing(mut self, actions: &'static [&'static str]) -> Self {
        if let Log::Here(here) = &mut self.0 {
            here.shared = actions;
        }
        self
    }

    /// Up to so many records that other instances should know of, the earliest
    /// first. If nobody asks for them, only the latest are kept.
    pub fn take_shared(&self, most: usize) -> Vec<Record> {
        match &self.0 {
            Log::Here(here) => {
                let to_share = &mut *here.to_share.lock();
                let most = most.min(to_share.len());
                to_share.drain(..most).collect()
            }
            Log::Elsewhere(_) => Vec::new(),
        }
    }

    /// How many records there are. Nothing where another process writes the log.
    pub fn tally(&self) -> Tally {
        match &self.0 {
            Log::Here(here) => here.tally(),
            Log::Elsewhere(_) => Tally::default(),
        }
    }

    /// What is of the same kind, if that is not the same as the action. Many of
    /// one kind must not hide another, so what somebody can do as often as they
    /// like should have a kind of its own.
    #[must_use]
    pub fn sorted_by(self, kind_of: fn(&Record) -> String) -> Self {
        if let Log::Here(here) = &self.0 {
            here.notable.lock().kind_of = kind_of;
        }
        self
    }

    /// What has happened since the last time, of the actions that are watched.
    /// If that is a lot, some of it comes the next time. Empty where another
    /// process writes the log.
    pub fn take_bundles(&self) -> Vec<Bundle> {
        match &self.0 {
            Log::Here(here) => here.notable.lock().take(),
            Log::Elsewhere(_) => Vec::new(),
        }
    }

    /// These are in the log already, and nobody has been told: a command has written
    /// them while the server was off. Only those that are watched count.
    pub fn catch_up(&self, records: &[Record]) {
        if let Log::Here(here) = &self.0 {
            let mut notable = here.notable.lock();
            for record in records {
                if here.watched.contains(&record.action.as_str()) {
                    notable.add(record.clone());
                }
            }
        }
    }

    /// The same, but only the first record of each.
    pub fn take_notable(&self) -> Vec<Record> {
        let things = self.take_bundles().into_iter().flat_map(|b| b.things);
        things.map(|thing| thing.record).collect()
    }

    /// A log that another process writes. That process decides the time of
    /// each record, so that events can't be dated back.
    pub fn held_elsewhere(recorder: Box<dyn Recorder>) -> Self {
        Self(Log::Elsewhere(recorder))
    }

    /// Whether events can be recorded, or true where another process writes the log. If the last
    /// one couldn't be, because the disk was full for example, this tries it with a record that
    /// says so.
    pub fn can_record(&self, now: u64) -> bool {
        match &self.0 {
            Log::Here(here) => here.can_record(now),
            Log::Elsewhere(_) => true,
        }
    }

    /// Append an event. The chain only advances if the sink accepted it.
    pub fn record(&self, ts: u64, event: Event) -> Result<Record, AuditError> {
        match &self.0 {
            Log::Here(here) => here.record(ts, event),
            Log::Elsewhere(recorder) => recorder.record(event),
        }
    }
}

/// Summary of a successful verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// Number of records in the chain.
    pub count: usize,
    /// The last record, to resume the chain from.
    pub last: Option<Record>,
    /// How many could not be written completely, because the disk was full for
    /// example. Nothing came of what they were about.
    pub unfinished: usize,
}

/// Verify a complete log from its first record.
pub fn verify(key: &[u8; 32], records: &[Record]) -> Result<Verified, AuditError> {
    let mut last: Option<&Record> = None;
    let mut unfinished = 0;
    for (index, r) in records.iter().enumerate() {
        let broken = |reason| AuditError::Broken {
            index,
            seq: Some(r.seq),
            reason,
        };
        // Whether the disk failed on the end of the line, or on the way to it,
        // is not for the reader to see. The next record took its place.
        let in_its_place = last.is_some_and(|l| l.seq == r.seq && l.prev == r.prev);
        if in_its_place {
            unfinished += 1;
        } else {
            let (seq, prev) = last.map_or((0, GENESIS), |l| (l.seq + 1, &l.mac));
            if r.seq != seq {
                return Err(broken("sequence gap, reorder or truncated head"));
            }
            if !ct_eq(r.prev.as_bytes(), prev.as_bytes()) {
                return Err(broken("previous-MAC link does not match"));
            }
        }
        if !ct_eq(r.compute_mac(key).as_bytes(), r.mac.as_bytes()) {
            return Err(broken("record MAC does not match its contents"));
        }
        last = Some(r);
    }
    Ok(Verified {
        count: records.len() - unfinished,
        last: last.cloned(),
        unfinished,
    })
}

/// Verify a JSON Lines audit file. A missing file is an empty log.
pub fn verify_jsonl(key: &[u8; 32], path: &Path) -> Result<(Vec<Record>, Verified), AuditError> {
    let (records, cut_off) = read_jsonl(path)?;
    let mut verified = verify(key, &records)?;
    verified.unfinished += cut_off;
    Ok((records, verified))
}

/// Read a JSON Lines audit file, and count the lines that are not a whole
/// record. A missing file is an empty log.
///
/// Whoever damages a line that was whole breaks the chain, or cuts off its end,
/// which takes an anchor elsewhere to notice anyway.
pub fn read_jsonl(path: &Path) -> Result<(Vec<Record>, usize), AuditError> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((Vec::new(), 0)),
        Err(e) => return Err(e.into()),
    };
    Ok(parse_jsonl(BufReader::new(file))?)
}

/// The same for a log that is somewhere else than in a file.
pub fn parse_jsonl(log: impl BufRead) -> io::Result<(Vec<Record>, usize)> {
    let (mut records, mut cut_off) = (Vec::new(), 0);
    // Not as text: it may end in the middle of a letter.
    for line in log.split(b'\n') {
        let line = line?;
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        match serde_json::from_slice(&line) {
            Ok(record) => records.push(record),
            Err(_) => cut_off += 1,
        }
    }
    Ok((records, cut_off))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    const KEY: [u8; 32] = [42; 32];

    #[cfg(target_os = "linux")]
    #[test]
    fn strict_resume_requires_the_named_private_complete_log_and_exact_end() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("private");
        let alias = dir.path().join("link");
        let open = |mac| JsonlFileSink::resume_strict(&path, &KEY, mac, 2048);
        assert!(open(None).is_err());
        let log = AuditLog::new(
            KEY,
            Box::new(JsonlFileSink::open(&path, true).unwrap()),
            None,
        );
        let record = log
            .record(30, Event::new("issuer", "start", Outcome::Success))
            .unwrap();
        let first = log.end();
        drop(log);
        assert!(open(None).is_err());
        assert!(JsonlFileSink::resume_strict(&path, &KEY, first, 4).is_err());
        let (sink, verified) = open(first).unwrap();
        assert_eq!(verified, std::slice::from_ref(&record));
        assert!(open(first).is_err());
        let log = AuditLog::new(KEY, Box::new(sink), verified.last());
        log.record(31, Event::new("issuer", "stop", Outcome::Success))
            .unwrap();
        let end = log.end();
        drop(log);
        assert!(open(first).is_err());
        assert_eq!(open(end).unwrap().1.len(), 2);
        symlink(&path, &alias).unwrap();
        assert!(JsonlFileSink::resume_strict(&alias, &KEY, end, 2048).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(open(end).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut partial = OpenOptions::new().append(true).open(&path).unwrap();
        partial.write_all(b"{").unwrap();
        assert!(open(end).is_err());
        partial.write_all(b"\n").unwrap();
        assert!(open(end).is_err());
    }

    fn sample_log(n: u64) -> Vec<Record> {
        let sink = Arc::new(MemorySink::default());
        let log = AuditLog::new(KEY, Box::new(sink.clone()), None);
        for i in 0..n {
            log.record(
                1_700_000_000 + i,
                Event::new(format!("user-{i}"), "auth.login", Outcome::Success)
                    .tenant("acme")
                    .ip(Some("203.0.113.7".into()))
                    .detail("method", "pwd"),
            )
            .unwrap();
        }
        sink.records()
    }

    fn broken_at(result: Result<Verified, AuditError>) -> usize {
        match result {
            Err(AuditError::Broken { index, .. }) => index,
            other => panic!("expected broken chain, got {other:?}"),
        }
    }

    /// Two instances with the same `master.key` may start in the same second.
    #[test]
    fn logs_that_begin_alike_are_not_the_same() {
        let begin = || {
            let log = AuditLog::new([1; 32], Box::new(Arc::new(MemorySink::default())), None);
            log.record(1, Event::new("system", "system.start", Outcome::Success))
                .unwrap();
            log.end().unwrap().log()
        };
        assert_ne!(begin(), begin());
    }

    #[test]
    fn records_for_other_instances_are_kept_until_somebody_asks() {
        let log = AuditLog::new(KEY, Box::new(MemorySink::default()), None).sharing(&["fire"]);
        let record = |action: &str, times: usize| {
            for n in 0..times {
                let event = Event::new("system", action, Outcome::Failure).target(n);
                log.record(1, event).unwrap();
            }
        };
        record("fire", 3);
        record("knock", 3);
        let targets = |most| {
            let shared = log.take_shared(most).into_iter();
            shared.map(|r| r.target.unwrap()).collect::<Vec<_>>()
        };
        assert_eq!(targets(2), ["0", "1"]);
        assert_eq!(targets(2), ["2"]);
        assert!(targets(2).is_empty());
        // Nobody may ever ask. The latest count.
        record("fire", MOST_TO_SHARE + 5);
        let kept = targets(usize::MAX);
        assert_eq!((kept.len(), kept[0].as_str()), (MOST_TO_SHARE, "5"));
    }

    #[test]
    fn everything_is_counted_even_what_somebody_makes_up() {
        let sink = std::sync::Arc::new(MemorySink::default());
        let log = AuditLog::new(KEY, Box::new(sink.clone()), None);
        assert_eq!(log.tally(), Tally::default());
        let record = |log: &AuditLog, action: &str, outcome| {
            let event = Event::new("somebody", action, outcome);
            log.record(1000, event).unwrap();
        };
        for outcome in [Outcome::Failure, Outcome::Success, Outcome::Failure] {
            record(&log, "auth.login", outcome);
        }
        let logins = |failed| {
            [(Outcome::Success, 1), (Outcome::Failure, failed)].map(|(o, n)| {
                let action: String = "auth.login".into();
                (action, o, n)
            })
        };
        let tally = log.tally();
        assert_eq!((tally.records, &tally.since_start[..]), (3, &logins(2)[..]));

        // The log goes on, and counting begins anew.
        let last = sink.records().pop();
        let log = AuditLog::new(KEY, Box::new(sink), last.as_ref());
        assert_eq!(log.tally().records, 3);
        assert!(log.tally().since_start.is_empty());
        record(&log, "auth.login", Outcome::Success);
        for n in 0..2 * MOST_COUNTED {
            record(&log, &format!("made.up.{n}"), Outcome::Denied);
        }
        record(&log, "auth.login", Outcome::Failure);
        record(&log, "auth.login", Outcome::Success);
        let all = log.tally().since_start;
        assert!(all.len() <= MOST_COUNTED + 2, "{}", all.len());
        assert_eq!(all.iter().map(|(_, _, n)| n).sum::<u64>(), 2 * 500 + 3);
        let known = |action: &str, outcome| {
            let one = all.iter().find(|(a, o, _)| a == action && *o == outcome);
            one.map(|(_, _, n)| *n)
        };
        assert_eq!(known("auth.login", Outcome::Success), Some(2));
        assert_eq!(known(OTHER, Outcome::Denied), Some(501));
        assert_eq!(known(OTHER, Outcome::Failure), Some(1));
    }

    #[test]
    fn whoever_knows_where_it_ended_notices_what_is_missing() {
        let sink = std::sync::Arc::new(MemorySink::default());
        let log = AuditLog::new(KEY, Box::new(sink.clone()), None);
        assert_eq!(log.end(), None);
        let add = |log: &AuditLog| {
            let event = Event::new("somebody", "did.something", Outcome::Success);
            log.record(1000, event).unwrap();
            log.end().unwrap()
        };
        let ends: Vec<_> = (0..5).map(|_| add(&log)).collect();
        assert_eq!(ends[4].records(), 5);
        let all = sink.records();
        assert!(
            ends.iter()
                .all(|end| Outline::of(&all).fits(end) == Fit::Yes)
        );
        assert_eq!(Outline::of(&all).end(), Some(ends[4]));
        assert_eq!(Outline::default().end(), None);
        // The chain is as good as ever.
        verify(&KEY, &all[..3]).unwrap();
        let cut = Outline::of(&all[..3]);
        assert_eq!(
            (cut.fits(&ends[2]), cut.fits(&ends[3])),
            (Fit::Yes, Fit::CutOff(3))
        );

        // The log goes on from there, as if nothing had happened.
        let sink = std::sync::Arc::new(MemorySink::default());
        let on = AuditLog::new(KEY, Box::new(sink.clone()), Some(&all[2]));
        assert_eq!(on.end(), None, "nobody knows which one it is");
        let on = on.begun_with(all.first());
        assert_eq!(on.end(), Some(ends[2]));
        let event = Event::new("somebody", "did.nothing", Outcome::Success);
        for _ in 0..3 {
            on.record(1000, event.clone()).unwrap();
        }
        let rewritten = [&all[..3], &sink.records()].concat();
        verify(&KEY, &rewritten).unwrap();
        let rewritten = Outline::of(&rewritten);
        assert_eq!(rewritten.fits(&ends[2]), Fit::Yes);
        assert_eq!(rewritten.fits(&ends[3]), Fit::Rewritten);
        assert_eq!(rewritten.fits(&on.end().unwrap()), Fit::Yes);

        let other = Outline::of(&sink.records());
        assert_eq!(other.fits(&ends[2]), Fit::AnotherLog);
        assert_eq!(Outline::default().fits(&ends[2]), Fit::AnotherLog);
    }

    /// Has room for so many more records.
    #[derive(Clone)]
    struct Disk(Arc<MemorySink>, Arc<Mutex<usize>>);

    impl Sink for Disk {
        fn write(&self, record: &Record) -> io::Result<()> {
            let room = &mut *self.1.lock();
            *room = room.checked_sub(1).ok_or(io::ErrorKind::StorageFull)?;
            self.0.write(record)
        }
    }

    #[test]
    fn what_could_not_be_recorded_is_on_record_afterwards() {
        let disk = Disk(Arc::default(), Arc::new(Mutex::new(1)));
        let log = AuditLog::new(KEY, Box::new(disk.clone()), None).watching(&[UNRECORDED]);
        let add = |ts| {
            log.record(
                ts,
                Event::new("somebody", "did.something", Outcome::Success),
            )
        };
        add(1000).unwrap();
        assert!(log.can_record(1001));
        assert_eq!(disk.0.records().len(), 1, "nobody writes only to try");
        for ts in 1010..1013 {
            assert!(matches!(add(ts), Err(AuditError::Io(_))));
        }
        for _ in 0..3 {
            assert!(!log.can_record(1020));
        }
        *disk.1.lock() = 10;
        // Even if something else comes first.
        add(1030).unwrap();
        assert!(log.can_record(1031) && log.can_record(1032));
        let records = disk.0.records();
        verify(&KEY, &records).unwrap();
        assert_eq!(records.len(), 3);
        let said = &records[2];
        assert_eq!((said.action.as_str(), said.ts), (UNRECORDED, 1031));
        assert_eq!(
            (&*said.details["since"], &*said.details["times"]),
            ("1010", "3")
        );
        assert_eq!(log.take_notable().len(), 1);
    }

    #[test]
    fn a_file_that_gets_shorter_or_is_gone_is_noticed_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::new(
            KEY,
            Box::new(JsonlFileSink::open(&path, true).unwrap()),
            None,
        );
        let add = || {
            let event = Event::new("somebody", "did.something", Outcome::Success);
            log.record(1000, event).unwrap();
        };
        assert!(log.is_all_there().unwrap());
        add();
        add();
        assert!(log.is_all_there().unwrap());

        let len = std::fs::metadata(&path).unwrap().len();
        let file = OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(len / 2).unwrap();
        assert!(!log.is_all_there().unwrap());
        // Said once. What is left goes on.
        assert!(log.is_all_there().unwrap());
        add();
        assert!(log.is_all_there().unwrap());
        // Somebody adds something.
        std::fs::write(&path, "{}\n").unwrap();
        assert!(!log.is_all_there().unwrap());
        #[cfg(unix)]
        {
            std::fs::remove_file(&path).unwrap();
            assert!(!log.is_all_there().unwrap());
            add();
            assert!(log.is_all_there().unwrap());
        }
    }

    #[test]
    fn intact_chain_verifies() {
        let records = sample_log(5);
        assert_eq!(records[0].prev, GENESIS);
        assert_eq!(records[1].prev, records[0].mac);
        let v = verify(&KEY, &records).unwrap();
        assert_eq!(v.count, 5);
        assert_eq!(v.last.unwrap().seq, 4);
    }

    #[test]
    fn edits_are_detected() {
        let mut records = sample_log(5);
        records[2].outcome = Outcome::Failure;
        assert_eq!(broken_at(verify(&KEY, &records)), 2);

        let mut records = sample_log(5);
        records[3]
            .details
            .insert("note".into(), "added later".into());
        assert_eq!(broken_at(verify(&KEY, &records)), 3);
    }

    #[test]
    fn recomputing_a_mac_without_the_key_does_not_help() {
        let mut records = sample_log(4);
        records[1].actor = "attacker".into();
        records[1].mac = records[1].compute_mac(&[0; 32]);
        assert_eq!(broken_at(verify(&KEY, &records)), 1);
    }

    #[test]
    fn deletion_reordering_and_head_truncation_are_detected() {
        let mut records = sample_log(5);
        records.remove(2);
        assert_eq!(broken_at(verify(&KEY, &records)), 2);

        let mut records = sample_log(5);
        records.swap(1, 3);
        assert_eq!(broken_at(verify(&KEY, &records)), 1);

        let records = sample_log(5);
        assert_eq!(broken_at(verify(&KEY, &records[1..])), 0);
    }

    #[test]
    fn wrong_key_fails() {
        let records = sample_log(2);
        assert_eq!(broken_at(verify(&[1; 32], &records)), 0);
    }

    #[test]
    fn file_sink_round_trip_and_resume() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        {
            let log = AuditLog::new(
                KEY,
                Box::new(JsonlFileSink::open(&path, true).unwrap()),
                None,
            );
            log.record(1, Event::new("a", "x", Outcome::Success))
                .unwrap();
            log.record(2, Event::new("b", "y", Outcome::Denied))
                .unwrap();
        }
        let (_, first) = verify_jsonl(&KEY, &path).unwrap();
        assert_eq!(first.count, 2);
        {
            let log = AuditLog::new(
                KEY,
                Box::new(JsonlFileSink::open(&path, true).unwrap()),
                first.last.as_ref(),
            );
            log.record(3, Event::new("c", "z", Outcome::Failure))
                .unwrap();
        }
        let (all, verified) = verify_jsonl(&KEY, &path).unwrap();
        assert_eq!((verified.count, verified.unfinished), (3, 0));
        assert_eq!(all[2].seq, 2);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    /// An audit log in a file, as a program finds it when it starts.
    fn start(path: &Path) -> (AuditLog, Verified) {
        let (_, verified) = verify_jsonl(&KEY, path).unwrap();
        let sink = JsonlFileSink::open(path, false).unwrap();
        let log = AuditLog::new(KEY, Box::new(sink), verified.last.as_ref());
        (log, verified)
    }

    /// The power fails at any point while a record is being written.
    #[test]
    fn a_line_that_was_cut_off_does_not_end_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let event = || Event::new("é", "x", Outcome::Success);
        let (log, _) = start(&path);
        log.record(1, event()).unwrap();
        let before = std::fs::read(&path).unwrap();
        log.record(2, event()).unwrap();
        let whole = std::fs::read(&path).unwrap();
        for end in before.len()..=whole.len() {
            std::fs::write(&path, &whole[..end]).unwrap();
            let (log, found) = start(&path);
            // All of it is there, but for the end of the line at most.
            let is_there = end >= whole.len() - 1;
            assert_eq!(found.count, 1 + usize::from(is_there), "{end}");
            let cut_off = end > before.len() && !is_there;
            assert_eq!(found.unfinished, usize::from(cut_off), "{end}");
            log.record(3, event()).unwrap();
            log.record(4, event()).unwrap();
            let (_, after) = start(&path);
            assert_eq!(after.count, found.count + 2, "{end}");
            assert_eq!(after.unfinished, found.unfinished, "{end}");
        }
        assert_eq!(start(&dir.path().join("missing")).1.count, 0);
    }

    /// The same without a restart in between: the disk is full, and then there
    /// is space again.
    #[test]
    fn a_log_goes_on_when_there_is_space_again() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let first = sample_log(1).remove(0);
        let second = |actor: &str| {
            let sink = Arc::new(MemorySink::default());
            let log = AuditLog::new(KEY, Box::new(sink), Some(&first));
            log.record(9, Event::new(actor, "x", Outcome::Success))
                .unwrap()
        };
        let (failed, next) = (second("a"), second("b"));
        let mut line = serde_json::to_vec(&failed).unwrap();
        line.push(b'\n');
        for end in 1..=line.len() {
            let sink = JsonlFileSink::open(&path, false).unwrap();
            sink.write(&first).unwrap();
            {
                let mut appending = sink.appending.lock();
                appending.file.write_all(&line[..end]).unwrap();
                appending.cut_off = true;
            }
            sink.write(&next).unwrap();
            let (_, verified) = verify_jsonl(&KEY, &path).unwrap();
            assert_eq!((verified.count, verified.unfinished), (2, 1), "{end}");
            assert_eq!(verified.last.as_ref(), Some(&next), "{end}");
            std::fs::remove_file(&path).unwrap();
        }
    }

    #[test]
    fn nobody_can_remove_a_record_by_damaging_its_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let lines = sample_log(5).into_iter().map(|r| serde_json::to_string(&r));
        let mut lines: Vec<String> = lines.map(Result::unwrap).collect();
        lines[2].truncate(40);
        std::fs::write(&path, lines.join("\n")).unwrap();
        let found = verify_jsonl(&KEY, &path).map(|(_, verified)| verified);
        assert_eq!(broken_at(found), 2);
        // Nor by saying that it was not finished.
        let mut records = sample_log(5);
        let mut other = records[2].clone();
        other.actor = "somebody else".into();
        records.insert(3, other);
        assert_eq!(broken_at(verify(&KEY, &records)), 3);
    }

    #[test]
    fn failed_sink_does_not_advance_the_chain() {
        struct Flaky(Mutex<bool>);
        impl Sink for Flaky {
            fn write(&self, _: &Record) -> io::Result<()> {
                let mut fail = self.0.lock();
                if *fail {
                    *fail = false;
                    return Err(io::Error::other("disk full"));
                }
                Ok(())
            }
        }
        let log = AuditLog::new(KEY, Box::new(Flaky(Mutex::new(true))), None);
        assert!(
            log.record(1, Event::new("a", "x", Outcome::Success))
                .is_err()
        );
        let r = log
            .record(2, Event::new("a", "x", Outcome::Success))
            .unwrap();
        assert_eq!(r.seq, 0);
        assert_eq!(r.prev, GENESIS);
    }
}
