//! Backups that a command has made while the server was running.
//!
//! Only one process writes the audit log, and that is the authority's. So the command
//! leaves a line in a file, and it goes into the log a moment later, or at the next
//! start. From there, others hear which backups there are and what their digests are:
//! whoever takes over the machine can make another one that looks older, but they can't
//! put it into a copy of the log that has left the machine before.

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, Read};

use iams_audit::{Event, Outcome, Record};
use iams_crypto::SealKey;
use serde::{Deserialize, Serialize};

/// In the audit log: a backup was made.
pub const BACKUP_MADE: &str = "system.backup_made";
/// Nobody else can add a line.
const CONTEXT: &[u8] = b"iams/backup-made/v1";
/// Read at once. The rest follows a few seconds later.
const AT_ONCE: u64 = 64 * 1024;

/// A backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupMade {
    /// SHA-256 of the file, as hexadecimal digits.
    pub digest: String,
    /// Unix time.
    pub at: u64,
    /// How long the file is.
    pub bytes: u64,
    /// The names of the recovery keys that open it.
    pub to: Vec<String>,
}

impl BackupMade {
    /// The line for it.
    pub fn line(&self, key: &SealKey) -> String {
        let json = serde_json::to_vec(self).expect("it has only text and numbers");
        // In front as well: the last one may have been cut short.
        format!("\n{}\n", key.seal(CONTEXT, &json))
    }

    fn read(line: &[u8], key: &SealKey) -> Option<Self> {
        let json = key.open(CONTEXT, std::str::from_utf8(line).ok()?).ok()?;
        serde_json::from_slice(&json).ok()
    }

    fn event(&self) -> Event {
        Event::new("system", BACKUP_MADE, Outcome::Success)
            .target(&self.digest)
            .detail("made_at", self.at)
            .detail("bytes", self.bytes)
            .detail("to", self.to.join(", "))
    }
}

/// The file with these lines.
#[derive(Debug, Default)]
pub struct Noted {
    file: Option<File>,
    /// What has been read of a line that isn't finished.
    begun: Vec<u8>,
    /// Those that are in the log.
    on_record: HashSet<String>,
}

impl Noted {
    /// Go on with `file`, which must be open for reading, at its start.
    pub fn new(file: File) -> Self {
        Self {
            file: Some(file),
            ..Self::default()
        }
    }

    /// What is in the log already.
    pub(super) fn learn_from(&mut self, log: &[Record]) {
        let made = log.iter().filter(|r| r.action == BACKUP_MADE);
        self.on_record.extend(made.filter_map(|r| r.target.clone()));
    }

    /// Backups that the log doesn't have yet.
    pub(super) fn new_ones(&mut self, key: &SealKey) -> io::Result<Vec<(String, Event)>> {
        let Some(file) = &mut self.file else {
            return Ok(Vec::new());
        };
        file.take(AT_ONCE).read_to_end(&mut self.begun)?;
        let mut new = Vec::new();
        while let Some(end) = self.begun.iter().position(|b| *b == b'\n') {
            let line: Vec<_> = self.begun.drain(..=end).collect();
            let made = BackupMade::read(&line[..end], key);
            let made = made.filter(|m| !self.on_record.contains(&m.digest));
            new.extend(made.map(|m| (m.digest.clone(), m.event())));
        }
        if self.begun.len() as u64 > AT_ONCE {
            // Nothing that belongs here is that long.
            self.begun.clear();
        }
        Ok(new)
    }

    /// The log has it now.
    pub(super) fn is_on_record(&mut self, digest: String) {
        self.on_record.insert(digest);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iams_audit::{AuditLog, MemorySink};
    use std::io::Write;

    fn made(n: u8) -> BackupMade {
        BackupMade {
            digest: format!("{n:064x}"),
            at: 10 + u64::from(n),
            bytes: 1000,
            to: vec!["one".into(), "two".into()],
        }
    }

    #[test]
    fn each_goes_into_the_log_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("backups.made");
        let key = SealKey::new(&[1; 32]);
        let mut end = File::options();
        let mut end = end.append(true).create(true).open(&path).unwrap();
        let mut noted = Noted::new(File::open(&path).unwrap());
        let digests = |new: Vec<(String, Event)>| -> Vec<String> {
            new.into_iter().map(|(digest, _)| digest).collect()
        };
        assert!(noted.new_ones(&key).unwrap().is_empty());
        end.write_all(made(1).line(&key).as_bytes()).unwrap();
        let new = noted.new_ones(&key).unwrap();
        let event = &new[0].1;
        assert_eq!(event.target, Some(made(1).digest));
        let details = [("bytes", "1000"), ("made_at", "11"), ("to", "one, two")];
        assert!(
            details
                .map(|(k, v)| event.details[k] == v)
                .iter()
                .all(|b| *b)
        );
        // It couldn't be recorded, but is not read again: the next start does that.
        assert!(noted.new_ones(&key).unwrap().is_empty());

        // Written in two parts, or not to the end.
        let line = made(2).line(&key);
        let (a, b) = line.as_bytes().split_at(line.len() / 2);
        end.write_all(a).unwrap();
        assert!(noted.new_ones(&key).unwrap().is_empty());
        end.write_all(b).unwrap();
        assert_eq!(digests(noted.new_ones(&key).unwrap()), [made(2).digest]);
        end.write_all(a).unwrap();
        end.write_all(made(3).line(&key).as_bytes()).unwrap();
        assert_eq!(digests(noted.new_ones(&key).unwrap()), [made(3).digest]);

        // Somebody else writes something.
        let other = SealKey::new(&[2; 32]);
        end.write_all(made(4).line(&other).as_bytes()).unwrap();
        end.write_all(&vec![b'x'; 400_000]).unwrap();
        end.write_all(b"\n\xff\n").unwrap();
        end.write_all(made(5).line(&key).as_bytes()).unwrap();
        let mut found = Vec::new();
        for _ in 0..10 {
            found.extend(digests(noted.new_ones(&key).unwrap()));
            assert!(noted.begun.len() < 3 * 64 * 1024);
        }
        assert_eq!(found, [made(5).digest]);

        // The next start knows which are in the log.
        let log = AuditLog::new([1; 32], Box::new(MemorySink::default()), None);
        let recorded: Vec<_> = [1, 2, 5]
            .iter()
            .map(|n| log.record(20, made(*n).event()).unwrap())
            .collect();
        let mut noted = Noted::new(File::open(&path).unwrap());
        noted.learn_from(&recorded);
        let mut found = Vec::new();
        for _ in 0..10 {
            for (digest, _) in noted.new_ones(&key).unwrap() {
                noted.is_on_record(digest.clone());
                found.push(digest);
            }
        }
        assert_eq!(found, [made(3).digest]);
    }
}
