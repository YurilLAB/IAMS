//! What the configuration file has created.
//!
//! An account of the configuration file that isn't in the store can be a new
//! one. But somebody may also have taken it out of the store, to have it back
//! as it was on the first day: with the password and the roles from the file,
//! and without a second factor. So there is a list, out of reach of whoever can
//! only change the store.

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, Read, Write};

/// The list. Whatever is in it is not created again.
#[derive(Debug, Default)]
pub struct Configured {
    file: Option<File>,
    entries: HashSet<String>,
}

impl Configured {
    /// Goes on with the list in `file`, which must be open for reading and
    /// appending, and starts out empty.
    pub fn read(mut file: File) -> io::Result<Self> {
        let mut text = String::new();
        file.read_to_string(&mut text)?;
        // A line that was cut short isn't JSON.
        let entries = text.lines().filter_map(|l| serde_json::from_str(l).ok());
        Ok(Self {
            entries: entries.collect(),
            file: Some(file),
        })
    }

    pub(super) fn has(&self, entry: &str) -> bool {
        self.entries.contains(entry)
    }

    pub(super) fn add(&mut self, entry: String) -> io::Result<()> {
        if self.has(&entry) {
            return Ok(());
        }
        if let Some(file) = &mut self.file {
            let line = serde_json::to_string(&entry)?;
            // In front as well: the last one may have been cut short.
            write!(file, "\n{line}\n")?;
            file.sync_data()?;
        }
        self.entries.insert(entry);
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
}
