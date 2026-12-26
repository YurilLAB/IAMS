//! Tamper-evident audit log.
//!
//! Every record carries the MAC of the record before it, and its own MAC is
//! `HMAC-SHA256(audit_key, "iams-audit-v1\n" || canonical_json(record))`.
//! Anyone holding the audit key can verify that no record was edited,
//! inserted, deleted or reordered. Someone with write access to the log file
//! but *not* the key cannot repair the chain after tampering.
//!
//! Limits (see `docs/THREAT_MODEL.md`): truncating the *tail* of the log is
//! only detectable if the latest MAC is anchored somewhere else, and an
//! attacker who steals the audit key can forge a whole new chain.

use std::collections::{BTreeMap, VecDeque};
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use iams_crypto::hash::{ct_eq, hmac_sha256};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// MAC value that the first record links to.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const DOMAIN: &[u8] = b"iams-audit-v1\n";

/// Result of the audited action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
    /// A line could not be parsed.
    #[error("audit log line {line} is not a valid record")]
    Parse {
        /// One-based line number.
        line: usize,
    },
}

/// Where records go.
pub trait Sink: Send + Sync {
    /// Persist one record. Must not return until the record is durable
    /// enough for the deployment's needs.
    fn write(&self, record: &Record) -> io::Result<()>;
}

/// Append-only JSON Lines file. Created with mode 0600 on Unix.
#[derive(Debug)]
pub struct JsonlFileSink {
    file: Mutex<File>,
    fsync: bool,
}

impl JsonlFileSink {
    /// Open (or create) `path` for appending. With `fsync`, every record is
    /// flushed to stable storage before the action is acknowledged.
    pub fn open(path: &Path, fsync: bool) -> io::Result<Self> {
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        Ok(Self {
            file: Mutex::new(opts.open(path)?),
            fsync,
        })
    }

    /// Make sure that nobody else appends to this file, for as long as this
    /// sink exists: two chains in one file look like tampering. Waits up to
    /// `patience` for another program to finish with it.
    pub fn reserve(&self, patience: Duration) -> io::Result<()> {
        let started = Instant::now();
        let file = self.file.lock();
        loop {
            match file.try_lock() {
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
        let mut line = serde_json::to_vec(record).map_err(io::Error::other)?;
        line.push(b'\n');
        let mut f = self.file.lock();
        f.write_all(&line)?;
        if self.fsync {
            f.sync_data()?;
        }
        Ok(())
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
}

/// Appends to an audit log that this process can't touch itself.
pub trait Recorder: std::fmt::Debug + Send + Sync {
    /// Append an event, or fail without having done so.
    fn record(&self, event: Event) -> Result<Record, AuditError>;
}

/// Records kept for [`AuditLog::take_notable`] at most. The log has all of them.
pub const MOST_NOTABLE: usize = 200;

struct ChainState {
    next_seq: u64,
    last_mac: String,
    sink: Box<dyn Sink>,
}

enum Log {
    Here {
        key: Zeroizing<[u8; 32]>,
        state: Mutex<ChainState>,
        /// What somebody should be told about soon.
        notable: Mutex<VecDeque<Record>>,
        /// Which actions that is.
        watched: &'static [&'static str],
    },
    Elsewhere(Box<dyn Recorder>),
}

/// The audit log: sequences events, chains MACs and writes to a sink.
pub struct AuditLog(Log);

impl std::fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut out = f.debug_struct("AuditLog");
        match &self.0 {
            Log::Here { state, .. } => out.field("next_seq", &state.lock().next_seq),
            Log::Elsewhere(recorder) => out.field("recorder", recorder),
        };
        out.finish_non_exhaustive()
    }
}

impl AuditLog {
    /// Start a new chain, or continue after `last` (the final verified
    /// record of an existing log).
    pub fn new(key: [u8; 32], sink: Box<dyn Sink>, last: Option<&Record>) -> Self {
        let (next_seq, last_mac) = match last {
            Some(r) => (r.seq + 1, r.mac.clone()),
            None => (0, GENESIS.to_string()),
        };
        Self(Log::Here {
            key: Zeroizing::new(key),
            state: Mutex::new(ChainState {
                next_seq,
                last_mac,
                sink,
            }),
            notable: Mutex::default(),
            watched: &[],
        })
    }

    /// Keep a copy of records with these actions for [`Self::take_notable`].
    #[must_use]
    pub fn watching(mut self, actions: &'static [&'static str]) -> Self {
        if let Log::Here { watched, .. } = &mut self.0 {
            *watched = actions;
        }
        self
    }

    /// Records with one of those actions since the last time, the latest
    /// [`MOST_NOTABLE`] at most. Empty where another process writes the log.
    pub fn take_notable(&self) -> Vec<Record> {
        match &self.0 {
            Log::Here { notable, .. } => notable.lock().drain(..).collect(),
            Log::Elsewhere(_) => Vec::new(),
        }
    }

    /// A log that another process writes. That process decides the time of
    /// each record, so that events can't be dated back.
    pub fn held_elsewhere(recorder: Box<dyn Recorder>) -> Self {
        Self(Log::Elsewhere(recorder))
    }

    /// Append an event. The chain only advances if the sink accepted it.
    pub fn record(&self, ts: u64, event: Event) -> Result<Record, AuditError> {
        let (key, state, notable, watched) = match &self.0 {
            Log::Here {
                key,
                state,
                notable,
                watched,
            } => (key, state, notable, watched),
            Log::Elsewhere(recorder) => return recorder.record(event),
        };
        let mut state = state.lock();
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
        record.mac = record.compute_mac(&**key);
        state.sink.write(&record)?;
        state.next_seq += 1;
        state.last_mac.clone_from(&record.mac);
        if watched.contains(&record.action.as_str()) {
            let mut notable = notable.lock();
            if notable.len() >= MOST_NOTABLE {
                notable.pop_front();
            }
            notable.push_back(record.clone());
        }
        Ok(record)
    }
}

/// Summary of a successful verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// Number of records checked.
    pub count: usize,
    /// The last record, to resume the chain from.
    pub last: Option<Record>,
}

/// Verify a complete log from its first record.
pub fn verify(key: &[u8; 32], records: &[Record]) -> Result<Verified, AuditError> {
    let mut prev = GENESIS.to_string();
    for (index, r) in records.iter().enumerate() {
        let broken = |reason| AuditError::Broken {
            index,
            seq: Some(r.seq),
            reason,
        };
        if r.seq != index as u64 {
            return Err(broken("sequence gap, reorder or truncated head"));
        }
        if !ct_eq(r.prev.as_bytes(), prev.as_bytes()) {
            return Err(broken("previous-MAC link does not match"));
        }
        if !ct_eq(r.compute_mac(key).as_bytes(), r.mac.as_bytes()) {
            return Err(broken("record MAC does not match its contents"));
        }
        prev.clone_from(&r.mac);
    }
    Ok(Verified {
        count: records.len(),
        last: records.last().cloned(),
    })
}

/// Read a JSON Lines audit file. A missing file is an empty log.
pub fn read_jsonl(path: &Path) -> Result<Vec<Record>, AuditError> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let mut out = Vec::new();
    for (i, line) in BufReader::new(file).lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        out.push(serde_json::from_str(&line).map_err(|_| AuditError::Parse { line: i + 1 })?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    const KEY: [u8; 32] = [42; 32];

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
        let first = verify(&KEY, &read_jsonl(&path).unwrap()).unwrap();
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
        let all = read_jsonl(&path).unwrap();
        assert_eq!(verify(&KEY, &all).unwrap().count, 3);
        assert_eq!(all[2].seq, 2);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn unparseable_lines_are_reported() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        std::fs::write(&path, "{\"seq\":0}\n").unwrap();
        assert!(matches!(
            read_jsonl(&path),
            Err(AuditError::Parse { line: 1 })
        ));
        assert!(read_jsonl(&dir.path().join("missing")).unwrap().is_empty());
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
