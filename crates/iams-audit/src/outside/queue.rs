//! What the collector hasn't confirmed yet.
//!
//! The audit log itself is the queue, so nothing gets lost however long the collector is
//! away, and nothing has to be kept twice. The latest lines are in memory as well: whoever
//! changes the file doesn't change those.

use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::sync::Arc;

use parking_lot::Mutex;
use serde::Deserialize;

use super::evolving::Evolving;
use super::merkle::Hash;
use super::parcel::{self, MOST_BYTES, MOST_RECORDS, digest};
use crate::{Record, Sink};
use iams_crypto::b64;

/// Lines in memory, in bytes.
const MOST_IN_MEMORY: usize = 4 * 1024 * 1024;
/// So much of the file at a time. Others are waiting.
const MOST_AT_ONCE: u64 = 8 * 1024 * 1024;
/// Keys that the reader doesn't have yet. Each is from another start that couldn't go on
/// with the one before.
const MOST_KEYS: usize = 100;
/// The file with the tags begins anew when it has so many and nothing is waiting.
const MANY_TAGS: u64 = 10_000;
/// What comes after this is from before the file was written anew. Cutting it off takes a
/// right that whoever has the audit log open should not have.
const END: &str = "end\n";

/// Some lines of the log, one after the other.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Lines {
    pub(super) first: u64,
    pub(super) lines: Vec<String>,
}

/// The files that belong to it.
#[derive(Debug)]
pub struct Files {
    /// The audit log, for reading.
    pub log: File,
    /// The second MACs of records that the collector may not have yet, for reading and
    /// writing.
    pub tags: File,
    /// The key for the next one, and what the reader needs for them, the same.
    pub key: File,
}

struct State {
    log: File,
    tags: Tags,
    key: File,
    evolving: Evolving,
    /// The number of the next record.
    next: u64,
    /// The latest records.
    recent: VecDeque<(u64, String)>,
    bytes: usize,
    /// Where in the file the record with this number may begin, or a later one.
    at: (u64, u64),
    /// From which record on there is a new key, and the key, for the reader.
    keys: BTreeMap<u64, String>,
    /// Something could not be written.
    trouble: Option<String>,
}

/// The records that are still to be sent.
pub struct Queue {
    reader: Vec<u8>,
    state: Mutex<State>,
}

impl std::fmt::Debug for Queue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Queue({})", self.next())
    }
}

/// The file with the second MACs: from which record on, and then a line for each.
#[derive(Debug)]
struct Tags {
    file: File,
    base: u64,
}

impl Tags {
    const HEAD: u64 = 21;
    const LINE: usize = 65;

    /// Go on with it, if it has something for the records before `next`.
    fn open(mut file: File, next: u64) -> io::Result<Self> {
        let mut head = String::new();
        // Whatever is in there.
        let is_text = (&mut file).take(Self::HEAD).read_to_string(&mut head);
        let base = is_text.ok().and_then(|_| head.trim_end().parse().ok());
        let mut tags = Self { file, base: 0 };
        match base.filter(|base| *base <= next) {
            Some(base) => tags.base = base,
            None => tags.begin(next)?,
        }
        Ok(tags)
    }

    fn begin(&mut self, base: u64) -> io::Result<()> {
        self.file.rewind()?;
        self.file.write_all(format!("{base:020}\n").as_bytes())?;
        self.base = base;
        Ok(())
    }

    fn go_to(&mut self, seq: u64) -> io::Result<()> {
        let place = Self::HEAD + (seq - self.base) * Self::LINE as u64;
        self.file.seek(SeekFrom::Start(place)).map(drop)
    }

    fn add(&mut self, seq: u64, tag: &Hash) -> io::Result<()> {
        if seq < self.base {
            return Err(io::Error::other("a record from before all others"));
        }
        self.go_to(seq)?;
        let line = format!("{seq:020} {}\n", b64::encode(tag));
        self.file.write_all(line.as_bytes())
    }

    /// Those of `count` records. Nothing instead of each one that isn't there.
    fn some(&mut self, first: u64, count: usize) -> io::Result<Vec<String>> {
        let known = self.base.max(first);
        self.go_to(known)?;
        let missing = usize::try_from(known - first).map_or(count, |n| n.min(count));
        let mut tags = vec![String::new(); missing];
        let most = (count - missing) * Self::LINE;
        let mut found = Vec::with_capacity(most);
        (&mut self.file).take(most as u64).read_to_end(&mut found)?;
        let mut lines = found.chunks(Self::LINE);
        for seq in (known..).take(count - missing) {
            let line = lines.next().and_then(|l| std::str::from_utf8(l).ok());
            let tag = line.and_then(|l| l.strip_suffix('\n')?.split_once(' '));
            // One that could not be written has something else in its place.
            let tag = tag.filter(|(n, _)| n.parse() == Ok(seq));
            tags.push(tag.map(|(_, tag)| tag.into()).unwrap_or_default());
        }
        Ok(tags)
    }
}

#[derive(Deserialize)]
struct Numbered {
    seq: u64,
}

impl Queue {
    /// Go on with a log that has `next` records. `reader` is the public key of whoever
    /// reads it outside.
    pub fn open(files: Files, reader: &[u8], next: u64) -> io::Result<Self> {
        let Files { log, tags, mut key } = files;
        let mut lines = BufReader::new(&mut key);
        let (mut line, mut keys) = (String::new(), BTreeMap::new());
        lines.read_line(&mut line)?;
        let before = Evolving::kept(&line);
        loop {
            line.clear();
            if lines.read_line(&mut line)? == 0 || line == END {
                break;
            }
            // One that was cut short is no use.
            keys.extend(serde_json::from_str::<(u64, String)>(&line));
        }
        drop(lines);
        // Whoever cuts off records can only begin with another key, which shows.
        let goes_on = before.filter(|key| key.next() <= next);
        let is_new = goes_on.is_none();
        let evolving = goes_on.unwrap_or_else(|| Evolving::begin(next));
        let mut state = State {
            log,
            tags: Tags::open(tags, next)?,
            key,
            next,
            recent: VecDeque::new(),
            bytes: 0,
            at: (0, 0),
            keys,
            evolving,
            trouble: None,
        };
        if is_new {
            state.has_new_key(reader)?;
        }
        state.catch_up()?;
        state.keep_keys()?;
        Ok(Self {
            reader: reader.into(),
            state: Mutex::new(state),
        })
    }

    /// Nobody has the key any more that all of these come from. Begin with another one.
    pub(super) fn begin_anew(&self) -> io::Result<()> {
        let state = &mut *self.state.lock();
        state.keys.clear();
        state.evolving = Evolving::begin(state.next);
        state.has_new_key(&self.reader)?;
        state.keep_keys()
    }

    /// The log has another record.
    fn add(&self, seq: u64, line: &str) {
        let state = &mut *self.state.lock();
        if let Err(e) = state.make_tag(seq, line) {
            state.trouble = Some(e.to_string());
        }
        state.next = seq + 1;
        state.bytes += line.len();
        state.recent.push_back((seq, line.into()));
        while state.bytes > MOST_IN_MEMORY && state.recent.len() > 1 {
            let (_, line) = state.recent.pop_front().expect("there are two");
            state.bytes -= line.len();
        }
    }

    /// The number of the next record.
    pub fn next(&self) -> u64 {
        self.state.lock().next
    }

    /// What went wrong with the files since the last time, if anything did.
    pub(super) fn trouble(&self) -> Option<String> {
        self.state.lock().trouble.take()
    }

    /// Lines from this one on, as many as fit into a parcel. If that one isn't there any
    /// more, those that come after it. Nothing if there is nothing, or if finding it takes
    /// longer: ask again.
    pub(super) fn lines(&self, from: u64) -> io::Result<Lines> {
        let state = &mut *self.state.lock();
        if from >= state.next {
            return Ok(Lines::default());
        }
        let mut from = from;
        if state.recent.front().is_none_or(|(n, _)| from < *n) {
            let (found, is_end) = state.lines_from_file(from)?;
            let first = state.recent.front().map(|(n, _)| *n);
            match first.filter(|_| is_end && found.lines.is_empty()) {
                // Somebody has cut them out of the file.
                Some(first) => from = first,
                None => return Ok(found),
            }
        }
        let from_memory = state.recent.iter().filter(|(n, _)| *n >= from);
        let (mut lines, mut bytes) = (Vec::new(), 0);
        for (_, line) in from_memory.take(MOST_RECORDS) {
            bytes += line.len();
            if !lines.is_empty() && bytes > MOST_BYTES {
                break;
            }
            lines.push(line.clone());
        }
        Ok(Lines { first: from, lines })
    }

    /// What stands for this record, if it is there.
    pub(super) fn digest_of(&self, seq: u64) -> io::Result<Option<Hash>> {
        let state = &mut *self.state.lock();
        loop {
            let (found, is_end) = state.lines_from_file(seq)?;
            if let Some(line) = found.lines.first() {
                return Ok((found.first == seq).then(|| digest(line)));
            }
            if is_end {
                return Ok(None);
            }
        }
    }

    /// The second MACs of these records, and all keys that the collector may not have yet:
    /// it should know at once which records there were before the first of them.
    pub(super) fn tags(&self, first: u64, count: usize) -> io::Result<(Vec<String>, Keys)> {
        let state = &mut *self.state.lock();
        let keys = state.keys.iter().map(|(n, key)| (*n, key.clone()));
        let keys = keys.collect();
        Ok((state.tags.some(first, count)?, keys))
    }

    /// The collector has everything before this record, and the keys for that. It gets the
    /// one for this record once more with it.
    pub(super) fn is_confirmed(&self, next: u64) -> io::Result<()> {
        let state = &mut *self.state.lock();
        if state.keys.range(..next).next().is_some() {
            state.keys = state.keys.split_off(&next);
            state.keep_keys()?;
        }
        if next == state.next && next - state.tags.base > MANY_TAGS {
            state.tags.begin(next)?;
        }
        Ok(())
    }
}

/// New keys, encrypted for whoever reads the log, and the record that each begins with.
type Keys = Vec<(u64, String)>;

/// A sink that has the queue know what is written.
struct Also {
    sink: Box<dyn Sink>,
    queue: Arc<Queue>,
}

impl Sink for Also {
    fn write(&self, record: &Record) -> io::Result<()> {
        self.sink.write(record)?;
        self.queue.add(record.seq, &serde_json::to_string(record)?);
        Ok(())
    }

    fn is_all_there(&self) -> io::Result<bool> {
        self.sink.is_all_there()
    }
}

/// Have everything that goes to `sink` wait in the queue as well.
pub fn also(sink: Box<dyn Sink>, queue: Arc<Queue>) -> Box<dyn Sink> {
    Box::new(Also { sink, queue })
}

impl State {
    fn has_new_key(&mut self, reader: &[u8]) -> io::Result<()> {
        let from = self.evolving.next();
        let sealed = parcel::seal_key(reader, self.evolving.first_key(), from);
        let no_key = || io::Error::new(io::ErrorKind::InvalidInput, "no key of a reader");
        self.keys.split_off(&from);
        self.keys.insert(from, sealed.ok_or_else(no_key)?);
        while self.keys.len() > MOST_KEYS {
            self.keys.pop_first();
        }
        Ok(())
    }

    fn make_tag(&mut self, seq: u64, line: &str) -> io::Result<()> {
        if !self.evolving.go_on_to(seq) {
            return Err(io::Error::other("the second key is for another record"));
        }
        let tag = self.evolving.tag(&digest(line));
        self.tags.add(seq, &tag)?;
        self.key.rewind()?;
        self.key.write_all(self.evolving.keep().as_bytes())
    }

    /// The last records may be in the log and have no tag yet: the power has failed right
    /// after them.
    fn catch_up(&mut self) -> io::Result<()> {
        while self.evolving.next() < self.next {
            let (found, is_end) = self.lines_from_file(self.evolving.next())?;
            for (seq, line) in (found.first..).zip(&found.lines) {
                self.make_tag(seq, line)?;
            }
            if found.lines.is_empty() && is_end {
                // They are not there.
                self.evolving.go_on_to(self.next);
                break;
            }
        }
        Ok(())
    }

    fn keep_keys(&mut self) -> io::Result<()> {
        let mut text = self.evolving.keep();
        for key in &self.keys {
            text.push_str(&serde_json::to_string(&key)?);
            text.push('\n');
        }
        text.push_str(END);
        self.key.rewind()?;
        self.key.write_all(text.as_bytes())
    }

    /// The same as [`Queue::lines`], and whether this was the end of the file.
    fn lines_from_file(&mut self, from: u64) -> io::Result<(Lines, bool)> {
        if from < self.at.0 {
            self.at = (0, 0);
        }
        let begin = self.at.1;
        self.log.seek(SeekFrom::Start(begin))?;
        let mut file = BufReader::new((&self.log).take(MOST_AT_ONCE));
        let (mut found, mut bytes) = (Lines::default(), 0);
        let mut add = |n, line: String| {
            if found.lines.is_empty() {
                found.first = n;
            }
            bytes += line.len();
            found.lines.push(line);
            let is_full = found.lines.len() >= MOST_RECORDS || bytes >= MOST_BYTES;
            (!is_full).then_some(n + 1)
        };
        // A record that could not be written completely has another one in its place after
        // it. So each one waits for the next.
        let mut last: Option<(u64, u64, String)> = None;
        let (mut position, mut line) = (begin, Vec::new());
        loop {
            line.clear();
            let start = position;
            position += file.read_until(b'\n', &mut line)? as u64;
            if line.pop_if(|b| *b == b'\n').is_none() {
                break;
            }
            let record = serde_json::from_slice::<Numbered>(&line).ok();
            let Some(Numbered { seq }) = record.filter(|r| r.seq < self.next) else {
                continue;
            };
            let text = String::from_utf8(line.clone()).map_err(io::Error::other)?;
            let before = last.replace((seq, start, text));
            if let Some((n, _, text)) = before
                && n >= from
                && n != seq
                && add(n, text) != Some(seq)
            {
                self.at = (seq, start);
                return Ok((found, false));
            }
        }
        let is_end = position - begin < MOST_AT_ONCE;
        match last {
            Some((n, start, text)) => {
                self.at = (n, start);
                if n >= from && (is_end || n + 1 == self.next) {
                    add(n, text);
                }
            }
            None if !is_end => self.at.1 = position,
            None => {}
        }
        Ok((found, is_end))
    }
}

/// What stands for each of these lines.
pub(super) fn digests(lines: &[String]) -> Vec<Hash> {
    lines.iter().map(|l| digest(l)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use iams_crypto::hpke::PrivateKey;

    /// A collector that is away for a week must not take all memory along.
    #[test]
    fn only_the_latest_are_in_memory() {
        let file = || tempfile::tempfile().unwrap();
        let files = Files {
            log: file(),
            tags: file(),
            key: file(),
        };
        let queue = Queue::open(files, PrivateKey::derive(&[1; 32]).public(), 0).unwrap();
        let line = "x".repeat(MOST_IN_MEMORY / 100);
        for seq in 0..250 {
            queue.add(seq, &line);
        }
        let state = queue.state.lock();
        let bytes: usize = state.recent.iter().map(|(_, line)| line.len()).sum();
        assert_eq!(bytes, state.bytes);
        assert!(bytes <= MOST_IN_MEMORY && bytes > MOST_IN_MEMORY / 2);
        assert_eq!(state.recent.back().unwrap().0, 249);
    }
}
