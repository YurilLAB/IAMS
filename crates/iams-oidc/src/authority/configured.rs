//! What the configuration file has created.
//!
//! An account of the configuration file that isn't in the store can be a new
//! one. But somebody may also have taken it out of the store, to have it back
//! as it was on the first day: with the password and the roles from the file,
//! and without a second factor. So there is a list, out of reach of whoever can
//! only change the store.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};

/// The list. Whatever is in it is not created again.
#[derive(Debug, Default)]
pub struct Configured {
    file: Option<File>,
    entries: HashSet<String>,
    /// What something was the last time.
    notes: HashMap<String, String>,
}

/// A line of the file.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum Line {
    Entry(String),
    Note([String; 2]),
}

impl Configured {
    /// Goes on with the list in `file`, which must be open for reading and
    /// appending, and starts out empty.
    pub fn read(mut file: File) -> io::Result<Self> {
        let mut text = String::new();
        file.read_to_string(&mut text)?;
        let mut all = Self::default();
        // A line that was cut short isn't JSON.
        for line in text.lines().filter_map(|l| serde_json::from_str(l).ok()) {
            match line {
                Line::Entry(entry) => drop(all.entries.insert(entry)),
                Line::Note([what, value]) => drop(all.notes.insert(what, value)),
            }
        }
        all.file = Some(file);
        Ok(all)
    }

    pub(super) fn has(&self, entry: &str) -> bool {
        self.entries.contains(entry)
    }

    pub(super) fn add(&mut self, entry: String) -> io::Result<()> {
        if self.has(&entry) {
            return Ok(());
        }
        self.write(&Line::Entry(entry.clone()))?;
        self.entries.insert(entry);
        Ok(())
    }

    /// What this was the last time.
    pub(super) fn last_of(&self, what: &str) -> Option<&str> {
        self.notes.get(what).map(String::as_str)
    }

    pub(super) fn note(&mut self, what: &str, value: &str) -> io::Result<()> {
        if self.last_of(what) == Some(value) {
            return Ok(());
        }
        self.write(&Line::Note([what.into(), value.into()]))?;
        self.notes.insert(what.into(), value.into());
        Ok(())
    }

    fn write(&mut self, line: &Line) -> io::Result<()> {
        if let Some(file) = &mut self.file {
            let line = serde_json::to_string(line)?;
            // In front as well: the last one may have been cut short.
            write!(file, "\n{line}\n")?;
            file.sync_data()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_remembers_what_was_written_completely() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("list");
        let open = || {
            let mut options = File::options();
            let file = options.read(true).append(true).create(true).open(&path);
            Configured::read(file.unwrap()).unwrap()
        };
        let mut list = open();
        assert!(!list.has("account acme/alice"));
        for _ in 0..2 {
            list.add("account acme/alice".into()).unwrap();
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 2);
        // The disk is full.
        let mut text = std::fs::read(&path).unwrap();
        text.extend_from_slice(b"\n\"account acme/bo");
        std::fs::write(&path, text).unwrap();
        let mut list = open();
        assert!(list.has("account acme/alice") && !list.has("account acme/bo"));
        list.add("account acme/bob".into()).unwrap();
        let list = open();
        assert!(list.has("account acme/alice") && list.has("account acme/bob"));
    }

    #[test]
    fn the_latest_note_counts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("list");
        let open = || {
            let mut options = File::options();
            let file = options.read(true).append(true).create(true).open(&path);
            Configured::read(file.unwrap()).unwrap()
        };
        let mut list = open();
        assert_eq!(list.last_of("policies of acme"), None);
        for value in ["1", "1", "2"] {
            list.note("policies of acme", value).unwrap();
            assert_eq!(list.last_of("policies of acme"), Some(value));
        }
        list.add("account acme/alice".into()).unwrap();
        let list = open();
        assert_eq!(list.last_of("policies of acme"), Some("2"));
        assert!(list.has("account acme/alice") && !list.has("policies of acme"));
        assert_eq!(
            std::fs::read_to_string(&path)
                .unwrap()
                .lines()
                .filter(|l| !l.is_empty())
                .count(),
            3
        );
    }
}
