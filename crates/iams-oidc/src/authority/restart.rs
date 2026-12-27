//! What a restart must not bring back.
//!
//! Whoever has taken over the server can end it. The service manager then
//! starts both processes again, and what the authority had in memory is gone:
//! which proofs have been used, and how many wrong passwords there were. They
//! could do that all day. So
//!
//! * **nothing counts that was shown before the start**: open pages, sign-ins
//!   that are half done, and codes for applications. People begin again, which
//!   takes a moment;
//! * **a file has the wrong guesses, and the codes of authenticator apps that
//!   were used**. Nothing waits for the disk: this is about a process that ends,
//!   not about a power failure, which nobody can cause through the server.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};

use iams_core::UserId;
use iams_core::model::Browser;
use iams_crypto::{b64, random};
use serde::{Deserialize, Serialize};

/// The time from one start to the end of the process.
#[derive(Debug)]
pub(super) struct Run {
    id: String,
    since: u64,
}

impl Run {
    pub(super) fn begin(now: u64) -> Self {
        Self {
            id: b64::encode(*random::bytes::<8>()),
            since: now,
        }
    }

    /// Goes into everything that is good for one use only.
    pub(super) fn id(&self) -> &str {
        &self.id
    }

    /// Whether something still counts that was made at the time `at`, in the run
    /// `by`. Other instances make such things, too. But if it may be from before
    /// this start, nobody knows any more whether it was used.
    pub(super) fn counts(&self, by: &str, at: u64) -> bool {
        by == self.id || at > self.since
    }

    /// Whether something is older than this run that others have dated. Their
    /// clocks aren't that exact, so its first second is none too early.
    pub(super) fn began_after(&self, at: u64) -> bool {
        at < self.since
    }
}

/// A line of the file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Line {
    /// Somebody's password or code was wrong: whose, for whom (see
    /// [`Shown`](super::Shown)), since when it is being counted, how often.
    Wrong(UserId, Browser, u64, u32),
    /// The same for what wasn't checked any more after that.
    Refused(UserId, Browser, u64, u32),
    /// The last code of somebody's app that was right, by its time step.
    Used(UserId, u64),
}

/// The file is written anew when it has this many lines, or twice as many as
/// are of any use.
const MOST_LINES: usize = 10_000;
/// What comes after this is from before the file was written anew. Cutting it off
/// takes a right that whoever has the audit log open should not have.
const END: &str = "end\n";

/// Remembers in a file what must not be forgotten when the process ends.
#[derive(Debug, Default)]
pub struct Journal {
    file: Option<File>,
    /// What it said at the start.
    before: Vec<Line>,
    lines: usize,
    /// It has to be written anew then.
    most: usize,
}

impl Journal {
    /// `file` must be open for reading and writing. It starts out empty.
    pub fn read(mut file: File) -> io::Result<Self> {
        let mut text = Vec::new();
        file.read_to_end(&mut text)?;
        let lines = text.split_inclusive(|b| *b == b'\n');
        let lines = lines.take_while(|line| *line != END.as_bytes());
        // A line that was cut short says nothing.
        let before = lines.filter_map(|line| serde_json::from_slice(line).ok());
        Ok(Self {
            before: before.collect(),
            file: Some(file),
            ..Self::default()
        })
    }

    /// What it said at the start. It has to be written again.
    pub(super) fn take(&mut self) -> Vec<Line> {
        std::mem::take(&mut self.before)
    }

    /// Whether it is time to write it anew.
    pub(super) fn is_long(&self) -> bool {
        self.lines >= self.most
    }

    pub(super) fn add(&mut self, line: &Line) -> io::Result<()> {
        self.write(std::slice::from_ref(line))
    }

    /// Replace everything in it with what still matters.
    pub(super) fn rewrite(&mut self, all: &[Line]) -> io::Result<()> {
        if let Some(file) = &mut self.file {
            file.rewind()?;
        }
        (self.lines, self.most) = (0, MOST_LINES.max(2 * all.len()));
        self.write(all)
    }

    fn write(&mut self, lines: &[Line]) -> io::Result<()> {
        let Some(file) = &mut self.file else {
            return Ok(());
        };
        let mut text = Vec::new();
        for line in lines {
            serde_json::to_writer(&mut text, line)?;
            text.push(b'\n');
        }
        text.extend(END.as_bytes());
        self.lines += lines.len();
        let written = file
            .write_all(&text)
            // The next line takes the place of the end.
            .and_then(|()| file.seek(SeekFrom::Current(-(END.len() as i64))));
        if written.is_err() {
            // Nobody knows what is in there now.
            self.most = 0;
        }
        written.map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_this_run_and_what_comes_later_counts() {
        let (before, run) = (Run::begin(90), Run::begin(100));
        assert!(run.counts(run.id(), 100) && run.counts(run.id(), 90));
        assert!(!run.counts(before.id(), 95) && !run.counts(before.id(), 100));
        assert!(run.counts(before.id(), 101), "another instance");
        assert!(!run.counts("", 100));
    }

    fn open(path: &std::path::Path) -> Journal {
        let mut options = File::options();
        let options = options.read(true).write(true).create(true).truncate(false);
        Journal::read(options.open(path).unwrap()).unwrap()
    }

    #[test]
    fn a_line_that_was_cut_short_is_left_out() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("recent");
        let open = || open(&path);
        let id = UserId::generate();
        let [one, two, three] = [
            Line::Wrong(id, Browser::New, 5, 1),
            Line::Used(id, 7),
            Line::Refused(id, Browser::Known, 9, 2),
        ];
        let mut journal = open();
        assert!(
            journal.take().is_empty() && journal.is_long(),
            "nothing yet"
        );
        journal.rewrite(std::slice::from_ref(&one)).unwrap();
        assert!(!journal.is_long());
        journal.add(&two).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let text = text.strip_suffix(END).unwrap();
        std::fs::write(&path, format!("{text}{{\"Wrong\":[\"")).unwrap();

        let mut journal = open();
        let known = journal.take();
        assert_eq!(known, [one.clone(), two.clone()]);
        journal.rewrite(&known).unwrap();
        journal.add(&three).unwrap();
        assert_eq!(open().take(), [one, two.clone(), three]);
        // What was there before is still in the file, after the end.
        journal.rewrite(std::slice::from_ref(&two)).unwrap();
        assert_eq!(open().take(), [two]);
    }

    #[test]
    fn the_file_does_not_grow_for_ever() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("recent");
        let mut journal = open(&path);
        let line = Line::Refused(UserId::generate(), Browser::Known, 1_800_000_000, 1);
        for _ in 0..3 * MOST_LINES {
            if journal.is_long() {
                journal.rewrite(std::slice::from_ref(&line)).unwrap();
            }
            journal.add(&line).unwrap();
        }
        let size = std::fs::metadata(&path).unwrap().len();
        let most = (MOST_LINES as u64 + 1) * 100;
        assert!(size < most, "{size} bytes");
        // Twice as long as what is in use, or it would be written all the time.
        journal.rewrite(&vec![line; MOST_LINES]).unwrap();
        assert!(!journal.is_long());
    }
}
