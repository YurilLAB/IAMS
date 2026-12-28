//! For whoever reads the log outside, or wants to know whether it is true. A copy of the
//! files is enough, and nobody has to trust the machine that they come from.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::Path;

use iams_crypto::{b64, hpke::PrivateKey};
use serde::{Deserialize, Serialize};

use super::evolving::Evolving;
use super::merkle::{self, Hash, Tree, is_in};
use super::note::{Checkpoint, CollectorKey, NotGenuine, from_hex, hex};
use super::parcel::{
    Contents, Entry, Records, What, decoded, digest, encoded, is_one_line, open_key,
};
use super::shelf::{CHECKPOINT, ENTRIES, SEALED, SIGNED, each_line, is_cut_off};
use crate::{GENESIS, Record};

/// A record can be older than that when it comes, by the clock of the collector, only if
/// there was a reason why it could not come before.
const LATE_SECS: u64 = 60 * 60;
/// Clocks differ, but not by more than that.
const EARLY_SECS: u64 = 5 * 60;

/// Why the files are not what a collector has signed.
#[derive(Debug, thiserror::Error)]
pub enum Wrong {
    /// The disk.
    #[error("{0}")]
    Io(#[from] io::Error),
    /// The state isn't genuine.
    #[error("{0}")]
    Checkpoint(#[from] NotGenuine),
    /// Something else was signed.
    #[error("the entries are not those that the collector has signed: {0}")]
    Entries(String),
    /// It isn't there.
    #[error("there is no such record")]
    NoSuchRecord,
    /// They are those that were signed, but not all of them can be understood.
    #[error("there are entries that this version of IAMS doesn't know: use a later one")]
    TooNew,
}

/// What the collector has written down, checked against what it has signed.
#[derive(Debug)]
pub struct Books {
    /// The state that was signed last.
    pub checkpoint: Checkpoint,
    note: String,
    lines: Vec<String>,
    entries: Vec<Entry>,
    tree: Tree<Vec<Vec<Hash>>>,
    unsigned: usize,
}

impl Books {
    /// Read the files in `dir`. They have to be what `collector` has signed.
    pub fn open(dir: &Path, collector: &CollectorKey) -> Result<Self, Wrong> {
        let note = std::fs::read_to_string(dir.join(SIGNED).join(CHECKPOINT))?;
        let checkpoint = collector.open(&note)?;
        let mut books = Self {
            checkpoint,
            note,
            lines: Vec::new(),
            entries: Vec::new(),
            tree: Tree::new(Vec::new()),
            unsigned: 0,
        };
        let size = books.checkpoint.size;
        let mut is_too_new = false;
        each_line(&File::open(dir.join(ENTRIES))?, |_, line| {
            let entry = serde_json::from_str(line).ok();
            if entry.is_none() && is_cut_off(line) {
                return Ok(());
            }
            // There may be one more that was about to be signed.
            if books.tree.size() == size {
                books.unsigned += 1;
                return Ok(());
            }
            is_too_new |= entry.is_none();
            books.tree.add(merkle::leaf(line.as_bytes()))?;
            books.entries.extend(entry);
            books.lines.push(line.into());
            Ok(())
        })?;
        let there = books.tree.size();
        if there < size {
            return Err(Wrong::Entries(format!(
                "there are {there}, and there were {size}"
            )));
        }
        if books.tree.root(size)? != books.checkpoint.root {
            return Err(Wrong::Entries("something in them was changed".into()));
        }
        if is_too_new {
            return Err(Wrong::TooNew);
        }
        Ok(books)
    }

    /// How many entries there are that nobody has signed.
    pub fn unsigned(&self) -> usize {
        self.unsigned
    }

    /// What there is.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Whether all of that was only added to what there was at the time of `earlier`,
    /// which somebody has kept somewhere else.
    pub fn goes_on_from(&self, earlier: &Checkpoint) -> bool {
        let root = self.tree.root(earlier.size);
        root.is_ok_and(|root| root == earlier.root)
    }

    /// What shows to anybody that a record is in there. If the instance has sent several of
    /// the same number, that is the last one.
    pub fn prove(&self, instance: &str, log: Option<&str>, seq: u64) -> Result<Proof, Wrong> {
        let has_it = |entry: &Entry| match &entry.what {
            What::Records(r) => {
                entry.instance == instance
                    && log.is_none_or(|log| log == r.log)
                    && (r.first..r.next()).contains(&seq)
            }
            _ => false,
        };
        let n = self.entries.iter().rposition(has_it);
        let n = n.ok_or(Wrong::NoSuchRecord)?;
        let path = self.tree.inclusion(n as u64, self.checkpoint.size)?;
        Ok(Proof {
            place: n as u64,
            entry: self.lines[n].clone(),
            path: encoded(&path),
            checkpoint: self.note.clone(),
        })
    }

    /// What shows that the state now goes on from `earlier`.
    pub fn prove_later(&self, earlier: &Checkpoint) -> Result<Vec<String>, Wrong> {
        if !self.goes_on_from(earlier) {
            return Err(Wrong::Entries("they don't begin with those".into()));
        }
        let size = self.checkpoint.size;
        Ok(encoded(&self.tree.consistency(earlier.size, size)?))
    }

    /// Read the records themselves, one after the other as they came, and check that they
    /// are what the instances have sent. What can't be checked is a problem as well. Only
    /// the first MAC of each record is not looked at: nobody has the key for that but the
    /// instances.
    pub fn read(
        &self,
        dir: &Path,
        reader: &PrivateKey,
        mut show: impl FnMut(&Entry, &[String]),
    ) -> Result<Vec<Problem>, Wrong> {
        let mut sealed = BufReader::new(File::open(dir.join(SEALED))?).lines();
        let (mut problems, mut logs) = (Vec::new(), BTreeMap::new());
        let mut times = Times::default();
        for entry in &self.entries {
            times.learn(entry);
            let What::Records(records) = &entry.what else {
                if let What::Forked { log, first, .. }
                | What::Missing {
                    log, until: first, ..
                } = &entry.what
                {
                    let place = (entry.instance.clone(), log.clone());
                    let reading: &mut Reading = logs.entry(place).or_default();
                    reading.begins_anew_at(*first);
                }
                show(entry, &[]);
                continue;
            };
            let problem = |seq, what: &str| Problem {
                instance: entry.instance.clone(),
                log: records.log.clone(),
                seq,
                what: what.into(),
                is_from_before: false,
            };
            let mut report = |seq, what: &str| problems.push(problem(seq, what));
            // One that nobody has got a receipt for may be in between.
            let theirs = loop {
                match sealed.next().transpose()? {
                    Some(line) if Records::sealed(&line) == records.sealed => break Some(line),
                    Some(_) => {}
                    None => break None,
                }
            };
            let is_first = !logs.keys().any(|(name, _)| *name == entry.instance);
            let place = (entry.instance.clone(), records.log.clone());
            let reading = logs.entry(place).or_default();
            let Some(theirs) = theirs else {
                report(records.first, "the records themselves are gone");
                reading.next = None;
                sealed = BufReader::new(File::open(dir.join(SEALED))?).lines();
                show(entry, &[]);
                continue;
            };
            let contents = Contents::open(
                &theirs,
                reader,
                &entry.instance,
                &records.log,
                records.first,
            );
            let Some(mut contents) = contents else {
                report(records.first, "this key can't read them");
                reading.next = None;
                show(entry, &[]);
                continue;
            };
            if is_first && let Some(first) = reading.begins(records, &contents) {
                let what = format!(
                    "this and those up to {} are from before there was a collector, or before the \
                     instance had this name there: nobody can check their second MACs",
                    first - 1
                );
                problems.push(Problem {
                    is_from_before: true,
                    ..problem(0, &what)
                });
            }
            let mut report = |seq, what: &str| problems.push(problem(seq, what));
            reading.check(records, &contents, reader, &mut report);
            times.check(entry, records.first, &contents, &mut report);
            contents.keep_what_can_be_shown(records.digests.len());
            show(entry, &contents.lines);
        }
        Ok(problems)
    }
}

/// Something about a record that isn't as it should be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// Of which instance.
    pub instance: String,
    /// Of which audit log.
    pub log: String,
    /// The number of the record, or of the first of several.
    pub seq: u64,
    /// What is wrong.
    pub what: String,
    /// The instance has said so itself when it came here for the first time: there are records
    /// from before that. Nobody could have protected those.
    pub is_from_before: bool,
}

/// When records could not come, by the clock of the collector.
#[derive(Debug, Default)]
struct Times {
    /// From when until when.
    away: Vec<(u64, u64)>,
    instances: BTreeMap<String, Theirs>,
}

/// The same for one instance.
#[derive(Debug, Default)]
struct Theirs {
    away: Vec<(u64, u64)>,
    /// It has sent too much, and nothing was taken after that.
    full_since: Option<u64>,
    /// That something is wrong with the times has been said.
    is_told: bool,
}

impl Times {
    fn learn(&mut self, entry: &Entry) {
        let theirs = self.instances.entry(entry.instance.clone()).or_default();
        match entry.what {
            What::Away { since } => self.away.push((since, entry.at)),
            What::Back { since } => theirs.away.push((since, entry.at)),
            // All that there was before it had a collector.
            What::Log { before: None, .. } => theirs.away.push((0, entry.at)),
            What::TooMuch => theirs.full_since = Some(entry.at),
            What::Records(_) => {
                let full = theirs.full_since.take();
                theirs.away.extend(full.map(|since| (since, entry.at)));
            }
            What::Log { .. } | What::Forked { .. } | What::Missing { .. } => {}
            What::Silent { .. } | What::Alarm => {}
        }
    }

    /// How long after `ts` it came, without the time in which it could not come.
    fn late(&self, theirs: &Theirs, ts: u64, at: u64) -> u64 {
        if at.saturating_sub(ts) <= LATE_SECS {
            return 0;
        }
        let mut away: Vec<_> = self.away.iter().chain(&theirs.away).copied().collect();
        away.sort_unstable();
        let (mut late, mut from) = (0, ts);
        for (since, until) in away {
            late += since.min(at).saturating_sub(from);
            from = from.max(until);
        }
        late + at.saturating_sub(from)
    }

    /// Whoever has the keys can write today what is supposed to have happened last week, but
    /// can't send it last week.
    fn check(
        &mut self,
        entry: &Entry,
        first: u64,
        contents: &Contents,
        report: &mut impl FnMut(u64, &str),
    ) {
        let theirs = self.instances.get(&entry.instance);
        let is_told = theirs.is_some_and(|t| t.is_told);
        let mut is_wrong = is_told;
        for (seq, line) in (first..).zip(&contents.lines) {
            let Ok(record) = serde_json::from_str::<Record>(line) else {
                continue;
            };
            let early = record.ts.saturating_sub(entry.at);
            let late = theirs.map_or(0, |t| self.late(t, record.ts, entry.at));
            let why = match (early > EARLY_SECS, late > LATE_SECS) {
                (true, _) => format!("its time is {} after the one at which it came", long(early)),
                (_, true) => format!(
                    "it came {} later than it could have: it may have been written only then",
                    long(late)
                ),
                _ => {
                    is_wrong = false;
                    continue;
                }
            };
            // Once for all that follow.
            if !std::mem::replace(&mut is_wrong, true) {
                report(seq, &why);
            }
        }
        if let Some(theirs) = self.instances.get_mut(&entry.instance) {
            theirs.is_told = is_wrong;
        }
    }
}

fn long(secs: u64) -> String {
    match secs {
        0..7200 => format!("{} minutes", secs / 60),
        7200..172_800 => format!("{} hours", secs / 3600),
        _ => format!("{} days", secs / 86400),
    }
}

/// How far somebody has read a log.
#[derive(Debug, Default)]
struct Reading {
    /// The number of the next record, and the MAC that it has to name.
    next: Option<(u64, String)>,
    key: Option<Evolving>,
    /// It has begun with a new key at this record.
    keys: BTreeMap<u64, Evolving>,
    /// It is known that there is no key.
    has_no_key: bool,
    /// The first record with a second MAC, if the instance has said so at the beginning.
    from: u64,
}

impl Reading {
    /// Nothing has come from this instance before. If its log is older, the first key says
    /// from which record on there are second MACs. Whoever breaks in later is too late to say so.
    fn begins(&mut self, records: &Records, contents: &Contents) -> Option<u64> {
        let first = contents.keys.iter().map(|(n, _)| *n).min();
        self.from = first.filter(|n| records.first == 0 && *n > 0)?;
        first
    }

    fn begins_anew_at(&mut self, seq: u64) {
        self.next = None;
        // A record that was sent before can't have the same number and the right MAC.
        self.keys.retain(|n, _| *n < seq);
    }

    fn check(
        &mut self,
        records: &Records,
        contents: &Contents,
        reader: &PrivateKey,
        report: &mut impl FnMut(u64, &str),
    ) {
        for (n, sealed) in &contents.keys {
            match open_key(sealed, reader, *n) {
                Some(key) => {
                    self.keys
                        .entry(*n)
                        .or_insert_with(|| Evolving::from_first(*key, *n));
                }
                None => report(*n, "the key for the second MACs can't be read"),
            }
        }
        let is_whole = contents.lines.len() == records.digests.len();
        if !is_whole {
            report(records.first, "there are not as many as it says");
        }
        let numbered = (records.first..).zip(contents.lines.iter().zip(&records.digests));
        for (n, (seq, (line, there))) in numbered.enumerate() {
            // Whoever leaves them out has to be noticed, or that would be the way around them.
            let tag = contents.tags.get(n).map_or("", String::as_str);
            let is_cut = contents.cut.iter().any(|(cut, _)| *cut == n);
            let hash = if is_cut {
                report(
                    seq,
                    "it was too long to be sent: only the beginning is here",
                );
                self.next = None;
                from_hex(there).unwrap_or_default()
            } else {
                digest(line)
            };
            if hex(&hash) != *there {
                report(seq, "the record is not the one that was announced");
                self.next = None;
                continue;
            }
            if !is_cut {
                self.is_next(seq, line, report);
            }
            self.has_tag(seq, &hash, tag, report);
        }
    }

    /// The chain of the audit log, as far as that can be seen without its key.
    fn is_next(&mut self, seq: u64, line: &str, report: &mut impl FnMut(u64, &str)) {
        let record = serde_json::from_str::<Record>(line).ok();
        let Some(record) = record.filter(|_| is_one_line(line)) else {
            report(seq, "that is no record");
            self.next = None;
            return;
        };
        let expected = match &self.next {
            Some(next) => Some(next.clone()),
            None if seq == 0 => Some((0, GENESIS.into())),
            None => None,
        };
        // Where a branch begins, or after some that are missing or can't be read.
        if expected.is_none() {
            report(seq, "nobody can check what was before it: that isn't here");
        }
        if record.seq != seq || expected.is_some_and(|(n, prev)| n != seq || prev != record.prev) {
            report(seq, "it does not follow the record before it");
        }
        self.next = Some((seq + 1, record.mac));
    }

    fn has_tag(&mut self, seq: u64, digest: &Hash, tag: &str, report: &mut impl FnMut(u64, &str)) {
        if let Some(key) = self.keys.remove(&seq) {
            // The first one is no surprise.
            if self.key.is_some() || seq < self.from {
                report(
                    seq,
                    "the second MACs begin with another key: records before this one may be gone",
                );
            } else if self.has_no_key {
                report(
                    seq,
                    "from here on, the second MACs come from a key that is known",
                );
            }
            self.key = Some(key);
        }
        let Some(key) = &mut self.key else {
            if seq < self.from {
                return;
            }
            if !std::mem::replace(&mut self.has_no_key, true) {
                report(
                    seq,
                    "nobody can check the second MACs: the first key is missing",
                );
            }
            return;
        };
        if !key.go_on_to(seq) {
            let why = match seq < key.next() {
                true => "a record of this number was there before",
                false => "too many are missing before it to check its second MAC",
            };
            report(seq, why);
            return;
        }
        if tag.is_empty() {
            key.go_on_to(seq + 1);
            report(seq, "it has no second MAC");
        } else if b64::decode(tag).as_deref() != Some(&key.tag(digest)) {
            report(seq, "the second MAC is wrong: it was changed afterwards");
        }
    }
}

/// What shows that a record is in the list, to whoever has the published key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    /// The place of the entry in the list.
    pub place: u64,
    /// The entry with the record.
    pub entry: String,
    /// What leads from there to the hash that was signed.
    pub path: Vec<String>,
    /// The state that was signed.
    pub checkpoint: String,
}

impl Proof {
    /// Whether that is so. The answer is the entry, which says when it was there, and what
    /// stands for each record. If `record` is a line of an audit log, it has to be in there.
    pub fn check(&self, collector: &CollectorKey, record: Option<&str>) -> Result<Entry, Wrong> {
        let state = collector.open(&self.checkpoint)?;
        let leaf = merkle::leaf(self.entry.as_bytes());
        let path = decoded(&self.path).unwrap_or_default();
        if !is_in(leaf, self.place, state.size, &state.root, &path) {
            return Err(Wrong::Entries("this one is not among them".into()));
        }
        let entry: Entry = serde_json::from_str(&self.entry)
            .map_err(|_| Wrong::Entries("this is not one".into()))?;
        if let Some(record) = record {
            let hash = hex(&digest(record.trim_end_matches(['\r', '\n'])));
            let has_it = match &entry.what {
                What::Records(records) => records.digests.contains(&hash),
                _ => false,
            };
            if !has_it {
                return Err(Wrong::NoSuchRecord);
            }
        }
        Ok(entry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outside::parcel::seal_key;

    fn key() -> PrivateKey {
        PrivateKey::derive(&[1; 32])
    }

    fn line(seq: u64, prev: &str, action: &str) -> (String, String) {
        let mac = format!("{action} {seq}");
        let line = serde_json::json!({
            "seq": seq, "ts": 1, "tenant": null, "actor": "alice", "action": action,
            "target": null, "outcome": "success", "source_ip": null, "details": {},
            "prev": prev, "mac": mac,
        });
        (line.to_string(), mac)
    }

    /// The records from 0 to 3, as an instance sends them.
    fn four() -> (Records, Contents) {
        with_key().0
    }

    /// The same, and the key for the second MAC of the next one.
    fn with_key() -> ((Records, Contents), Evolving) {
        let mut second = Evolving::begin(0);
        let first = seal_key(key().public(), second.first_key(), 0).unwrap();
        let (mut lines, mut tags, mut prev) = (Vec::new(), Vec::new(), GENESIS.to_string());
        for seq in 0..4 {
            let (line, mac) = line(seq, &prev, "login");
            tags.push(b64::encode(second.tag(&digest(&line))));
            lines.push(line);
            prev = mac;
        }
        let records = Records {
            log: "0123456789abcdef".into(),
            first: 0,
            digests: lines.iter().map(|l| hex(&digest(l))).collect(),
            sealed: String::new(),
        };
        let contents = Contents::new(lines, tags, vec![(0, first)]);
        ((records, contents), second)
    }

    /// Only the first parcel of an instance can say what was there before it.
    #[test]
    fn nobody_says_later_what_was_there_before() {
        // The same four, and the second MACs begin with this one.
        let from = |n: u64| {
            let (records, mut contents) = four();
            let mut second = Evolving::begin(n);
            let sealed = seal_key(key().public(), second.first_key(), n).unwrap();
            let numbered = (0..).zip(contents.tags.iter_mut().zip(&contents.lines));
            for (seq, (tag, line)) in numbered {
                *tag = match seq < n {
                    true => String::new(),
                    false => b64::encode(second.tag(&digest(line))),
                };
            }
            contents.keys = vec![(n, sealed)];
            (records, contents)
        };
        let check = |reading: &mut Reading, (records, contents): &(Records, Contents)| {
            let mut problems = Vec::new();
            reading.check(records, contents, &key(), &mut |seq, what| {
                problems.push((seq, what.to_string()));
            });
            problems
        };
        let (two, three) = (from(2), from(3));
        let mut reading = Reading::default();
        assert_eq!(reading.begins(&two.0, &two.1), Some(2));
        assert_eq!(check(&mut reading, &two), []);
        // It has said 3, and comes with a key for the one before that.
        let mut reading = Reading::default();
        assert_eq!(reading.begins(&three.0, &three.1), Some(3));
        let found = check(&mut reading, &two);
        assert!(found.len() == 1 && found[0].0 == 2, "{found:?}");
        assert!(found[0].1.contains("begin with another key"), "{found:?}");
        // If there are some before the first ones that are here, somebody has them.
        let mut later = two;
        later.0.first = 1;
        for (records, contents) in [&later, &four()] {
            let mut reading = Reading::default();
            assert_eq!(reading.begins(records, contents), None);
            assert_eq!(reading.from, 0);
        }
    }

    /// Put another record in the place of the one with this number.
    fn put(seq: usize, (line, _): (String, String), to: &mut (Records, Contents)) {
        to.0.digests[seq] = hex(&digest(&line));
        to.1.lines[seq] = line;
    }

    #[test]
    fn whatever_is_changed_before_it_is_sent_is_found() {
        type Change<'a> = &'a dyn Fn(&mut (Records, Contents));
        let (no_second, wrong) = ("it has no second MAC", "the second MAC is wrong");
        let (not_next, other) = ("it does not follow", "not the one that was announced");
        let another = || line(2, "login 1", "logout");
        let not_here = "nobody can check what was before it";
        let (no_key, no_first) = ("the key for the second MACs can't be read", "the first key");
        let cases: [(Change, &[(u64, &str)]); 15] = [
            (&|_| {}, &[]),
            (&|all| put(2, another(), all), &[(2, wrong), (3, not_next)]),
            // Whoever can't make the second MAC says nothing about it.
            (
                &|all| {
                    put(2, another(), all);
                    all.1.tags[2].clear();
                },
                &[(2, no_second), (3, not_next)],
            ),
            (
                &|all| {
                    put(2, another(), all);
                    all.1.tags.truncate(2);
                },
                &[(2, no_second), (3, not_next), (3, no_second)],
            ),
            (
                &|all| all.1.tags.clear(),
                &[
                    (0, no_second),
                    (1, no_second),
                    (2, no_second),
                    (3, no_second),
                ],
            ),
            // The collector has written down something else.
            (
                &|all| all.0.digests[1] = "ab".repeat(32),
                &[(1, other), (2, not_here)],
            ),
            (
                &|all| all.1.lines[1] = another().0,
                &[(1, other), (2, not_here)],
            ),
            // Something that is needed for the others was left out.
            (&|all| all.1.lines[2].clear(), &[(2, other), (3, not_here)]),
            (&|all| all.1.keys.clear(), &[(0, no_first)]),
            (
                &|all| all.1.keys[0].1.clear(),
                &[(0, no_key), (0, no_first)],
            ),
            (&|all| all.1.keys[0].0 = 2, &[(2, no_key), (0, no_first)]),
            (
                &|all| {
                    all.0.first = 1;
                    all.0.digests.remove(0);
                    all.1.lines.remove(0);
                    all.1.tags.remove(0);
                },
                &[(1, not_here), (1, no_first)],
            ),
            // Not as many as the collector has written down.
            (
                &|all| all.1.lines.truncate(3),
                &[(0, "there are not as many")],
            ),
            (
                &|all| all.1.lines.push(another().0),
                &[(0, "there are not as many")],
            ),
            (
                &|all| all.1.cut.push((2, 99)),
                &[(2, "only the beginning is here"), (3, not_here)],
            ),
        ];
        for (n, (change, expected)) in cases.iter().enumerate() {
            let mut all = four();
            change(&mut all);
            let mut found = Vec::new();
            let mut reading = Reading::default();
            reading.check(&all.0, &all.1, &key(), &mut |seq, what| {
                found.push((seq, what.to_string()));
            });
            assert_eq!(found.len(), expected.len(), "{n}: {found:?}");
            for ((seq, what), (at, why)) in found.iter().zip(*expected) {
                assert!(seq == at && what.contains(why), "{n}: {found:?}");
            }
        }
    }

    /// Those who have the keys of the machine have the right second MACs as well.
    #[test]
    fn records_have_to_follow_one_another() {
        for (seq, prev, is_right) in [
            (4, "login 3", true),
            (4, "login 2", false),
            (5, "login 3", false),
            (0, GENESIS, false),
        ] {
            let ((records, contents), mut second) = with_key();
            let mut reading = Reading::default();
            reading.check(&records, &contents, &key(), &mut |_, what| panic!("{what}"));
            let (line, _) = line(seq, prev, "login");
            let tag = second.tag(&digest(&line));
            let records = Records {
                first: 4,
                digests: vec![hex(&digest(&line))],
                ..records
            };
            let contents = Contents::new(vec![line], vec![b64::encode(tag)], Vec::new());
            let mut found = Vec::new();
            reading.check(&records, &contents, &key(), &mut |seq, what| {
                found.push((seq, what.to_string()));
            });
            assert_eq!(found.is_empty(), is_right, "{seq} {prev}: {found:?}");
        }
    }

    /// Nor does somebody who reads it wait for years.
    #[test]
    fn a_number_that_is_far_away_is_no_way_around_the_second_mac() {
        for (first, why) in [
            (3, "was there before"),
            ((1 << 60) - 1, "too many are missing"),
        ] {
            let (records, contents) = four();
            let mut reading = Reading::default();
            reading.check(&records, &contents, &key(), &mut |_, what| panic!("{what}"));
            reading.next = None;
            let (line, _) = line(first, "x", "login");
            let records = Records {
                first,
                digests: vec![hex(&digest(&line))],
                ..records
            };
            let contents = Contents::new(vec![line], vec![b64::encode([1; 32])], Vec::new());
            let mut found = Vec::new();
            reading.check(&records, &contents, &key(), &mut |seq, what| {
                found.push((seq, what.to_string()));
            });
            assert!(found.len() == 2 && found[1].0 == first, "{found:?}");
            assert!(found[1].1.contains(why), "{found:?}");
        }
    }

    /// The keys of the machine are enough to write today what is supposed to have happened
    /// last week. But then it comes today.
    #[test]
    fn what_was_written_later_is_noticed() {
        const DAY: u64 = 24 * 60 * 60;
        const NOW: u64 = 1000 * DAY;
        let entry = |instance: &str, at, what| Entry {
            at,
            instance: instance.into(),
            what,
        };
        let log = |at, before: Option<&str>| {
            let (log, before) = ("a".into(), before.map(Into::into));
            entry("one", at, What::Log { log, before })
        };
        let silent = |since: u64| {
            let goodbye = false;
            entry("one", since + 60, What::Silent { since, goodbye })
        };
        let back = |since, at| entry("one", at, What::Back { since });
        let of_two = |since, at| entry("two", at, What::Back { since });
        let away = |since, at| entry("", at, What::Away { since });
        let too_much = |at| entry("one", at, What::TooMuch);
        let forked = |at| {
            let (log, first, had) = ("a".into(), 1, 2);
            entry("one", at, What::Forked { log, first, had })
        };
        let came = |at| entry("one", at, What::Records(four().0));
        let ago = |days| NOW - days * DAY;
        let just_now = NOW - 60;
        // What was there before, which time the record has, and whether that can be.
        let cases = [
            ("at once", vec![], NOW, true),
            ("its clock is wrong", vec![], NOW + EARLY_SECS, true),
            ("too early", vec![], NOW + EARLY_SECS + 1, false),
            ("a little late", vec![], NOW - LATE_SECS, true),
            ("too late", vec![], NOW - LATE_SECS - 1, false),
            ("far too late", vec![], ago(7), false),
            (
                "silent",
                vec![silent(ago(3)), back(ago(3), just_now)],
                ago(2),
                true,
            ),
            (
                "silent only later",
                vec![silent(ago(3)), back(ago(3), just_now)],
                ago(4),
                false,
            ),
            (
                "silent only before",
                vec![silent(ago(3)), back(ago(3), ago(2))],
                ago(2),
                false,
            ),
            (
                "another one was silent",
                vec![of_two(ago(3), just_now)],
                ago(2),
                false,
            ),
            (
                "nobody was there",
                vec![away(ago(3), just_now)],
                ago(2),
                true,
            ),
            (
                "one by one",
                vec![away(ago(3), ago(1)), back(ago(2), just_now)],
                ago(3),
                true,
            ),
            (
                "a gap",
                vec![away(ago(4), ago(3)), back(ago(2), just_now)],
                ago(4),
                false,
            ),
            (
                "one within the other",
                vec![away(ago(4), just_now), back(ago(3), ago(2))],
                ago(4),
                true,
            ),
            ("there was no room", vec![too_much(ago(1))], ago(1), true),
            (
                "there was room again",
                vec![too_much(ago(5)), came(ago(4))],
                ago(3),
                false,
            ),
            ("a branch", vec![forked(just_now)], ago(1), false),
            ("another log", vec![log(just_now, Some("b"))], ago(1), false),
            ("the first log", vec![log(just_now, None)], 1, true),
        ];
        for (what, before, ts, is_fine) in cases {
            let mut times = Times::default();
            before.iter().for_each(|entry| times.learn(entry));
            let mut came = |all: &[u64]| {
                let of = |ts: &u64| {
                    let (line, _) = line(5, "x", "login");
                    let mut record: Record = serde_json::from_str(&line).unwrap();
                    record.ts = *ts;
                    serde_json::to_string(&record).unwrap()
                };
                let contents = Contents::new(all.iter().map(of).collect(), vec![], vec![]);
                let entry = entry("one", NOW, What::Records(four().0));
                times.learn(&entry);
                let mut found = Vec::new();
                times.check(&entry, 5, &contents, &mut |seq, _| found.push(seq));
                found
            };
            let once = |seq: u64| if is_fine { vec![] } else { vec![seq] };
            // One line for all that are like that.
            assert_eq!(came(&[ts, ts]), once(5), "{what}");
            assert_eq!(came(&[ts]), [0; 0], "{what}");
            // And another one after some that are as they should be.
            assert_eq!(came(&[NOW, ts]), once(6), "{what}");
        }
    }

    /// What is read is shown to somebody, in a terminal perhaps, or goes to a file with one
    /// record in each line.
    #[test]
    fn nobody_can_make_two_lines_of_one() {
        let ((mut records, mut contents), _) = with_key();
        for (n, change) in [(1, "\n"), (2, "\u{1b}")] {
            contents.lines[n] = contents.lines[n].replacen(',', &format!(",{change}"), 1);
            records.digests[n] = hex(&digest(&contents.lines[n]));
        }
        contents.lines.push("one more".into());
        let mut found = Vec::new();
        Reading::default().check(&records, &contents, &key(), &mut |seq, what| {
            if what == "that is no record" {
                found.push(seq);
            }
        });
        assert_eq!(found, [1, 2]);
        let all = contents.lines.clone();
        contents.keep_what_can_be_shown(records.digests.len());
        assert_eq!(contents.lines, [&*all[0], "", "", &*all[3]]);
    }
}
