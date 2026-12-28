//! The collector: writes down what instances send, and never changes any of it.
//!
//! It doesn't trust them. An instance can only add something, and what it adds is there for
//! good, with the time at which it came. If it sends something else than before, that is
//! written down next to it. If it says nothing for a while, that is written down as well.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use iams_crypto::{SigningKey, VerifyingKey, hash::sha256};

use super::merkle::{self, Hash, Tree, goes_on};
use super::note::{Checkpoint, CollectorKey, is_name};
use super::parcel::{Answer, Entry, NoParcel, Parcel, Receipt, Records, What, encoded};
use super::shelf::{Shelf, is_cut_off};

/// How often an instance can begin another log in a day, or contradict what is here. That
/// would only happen more often to somebody who wants to fill the disk.
const MOST_OTHERS: u32 = 200;
/// No instance has this name.
const NOBODY: &str = "";
/// A collector that was away for longer than that says so.
const AWAY_SECS: u64 = 60;
const DAY: u64 = 24 * 60 * 60;

/// How a collector is set up.
#[derive(Debug, Clone)]
pub struct Settings {
    /// What it is called. Part of everything that it signs.
    pub name: String,
    /// The instances that send something, and their keys.
    pub instances: BTreeMap<String, VerifyingKey>,
    /// After so many seconds, somebody should look why nothing comes from one of them.
    pub silent_after: u64,
    /// So many bytes from each in a day.
    pub most_per_day: u64,
    /// Have everything on the disk before saying so. Only tests can do without.
    pub fsync: bool,
}

/// Something that somebody should hear of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alarm {
    /// About which instance.
    pub instance: String,
    /// What was written down.
    pub what: What,
}

/// Why something could not be taken.
#[derive(Debug, thiserror::Error)]
pub enum Trouble {
    /// It isn't from an instance that is known here.
    #[error(transparent)]
    Refused(#[from] NoParcel),
    /// The disk.
    #[error("cannot write it down: {0}")]
    Io(#[from] io::Error),
}

/// Why a collector can't go on with the files that it has.
#[derive(Debug, thiserror::Error)]
pub enum Damaged {
    /// The disk.
    #[error("{0}")]
    Io(#[from] io::Error),
    /// The name can't be used.
    #[error("{0:?} can't be the name of a collector: up to 100 letters, digits and signs, no '+'")]
    Name(String),
    /// There was more, or something else, when the last state was signed.
    #[error(
        "the entries are not those that were signed: there were {signed}, and there are {there}{}",
        if signed <= there { ", but others" } else { "" }
    )]
    Changed {
        /// Going by the last checkpoint.
        signed: u64,
        /// Going by the file.
        there: u64,
    },
    /// The state was signed by another key, or for another name.
    #[error("the last checkpoint is not from this collector: its name or its key was changed")]
    Checkpoint,
    /// This version can't go on with them.
    #[error(
        "there is an entry that this version doesn't know: a later one has written it, so go \
         back to that one"
    )]
    TooNew,
}

/// One audit log of an instance.
#[derive(Debug, Default)]
struct Log {
    /// The number of the next record.
    next: u64,
    /// What stands for the one before. Empty if nobody knows.
    last: String,
    /// The first record of each entry, and which entry that is. After a fork, only what
    /// belongs to the new branch.
    entries: Vec<(u64, u64)>,
}

/// What is known about an instance.
#[derive(Debug, Default)]
struct Known {
    number: u64,
    heard_at: u64,
    /// It has said goodbye with its last parcel.
    goodbye: bool,
    silent_since: Option<u64>,
    log: Option<String>,
    logs: BTreeMap<String, Log>,
    /// Since when it is counted how much comes, how many bytes that was and how often it
    /// didn't go on from what there was.
    spent: (u64, u64, u32),
    is_too_much: bool,
}

/// The collector.
#[derive(Debug)]
pub struct Collector {
    settings: Settings,
    key: SigningKey,
    shelf: Shelf,
    tree: Tree<Vec<Vec<Hash>>>,
    checkpoint: String,
    /// How many entries that is about.
    signed: u64,
    known: BTreeMap<String, Known>,
}

impl Known {
    fn learn(&mut self, n: u64, entry: Entry) {
        match entry.what {
            What::Records(records) => {
                let log = self.logs.entry(records.log.clone()).or_default();
                log.entries.push((records.first, n));
                log.next = records.next();
                log.last = records.digests.last().cloned().unwrap_or_default();
            }
            What::Log { log, .. } => {
                self.logs.entry(log.clone()).or_default();
                self.log = Some(log);
            }
            What::Forked { log, first, .. } => {
                let log = self.logs.entry(log).or_default();
                (log.next, log.last) = (first, String::new());
                log.entries.retain(|(begin, _)| *begin < first);
            }
            What::Missing { log, until, .. } => {
                let log = self.logs.entry(log).or_default();
                (log.next, log.last) = (until, String::new());
            }
            What::Silent { since, .. } => self.silent_since = Some(since),
            What::Back { .. } => self.silent_since = None,
            What::TooMuch | What::Alarm | What::Away { .. } => {}
        }
    }
}

impl Collector {
    /// Go on with the files in `dir`, or begin. Reads everything, and checks that it is
    /// what was signed.
    pub fn open(
        dir: &Path,
        settings: Settings,
        key: SigningKey,
        now: u64,
    ) -> Result<Self, Damaged> {
        if !is_name(&settings.name) {
            return Err(Damaged::Name(settings.name));
        }
        let mut tree = Tree::new(Vec::new());
        let mut known: BTreeMap<String, Known> = BTreeMap::new();
        let (mut is_too_new, mut there_at) = (false, 0);
        let shelf = Shelf::open(dir, settings.fsync, |line| {
            let Ok(entry) = serde_json::from_str::<Entry>(line) else {
                is_too_new |= !is_cut_off(line);
                return Ok(false);
            };
            there_at = entry.at;
            let instance = known.entry(entry.instance.clone()).or_default();
            instance.learn(tree.size(), entry);
            tree.add(merkle::leaf(line.as_bytes())).map(|()| true)
        })?;
        if is_too_new {
            return Err(Damaged::TooNew);
        }
        if let Some(note) = shelf.checkpoint()? {
            let signed = CollectorKey::of(&settings.name, &key).open(&note);
            let signed = signed.map_err(|_| Damaged::Checkpoint)?;
            let there = tree.size();
            let is_it = signed.size <= there && tree.root(signed.size)? == signed.root;
            if !is_it {
                let signed = signed.size;
                return Err(Damaged::Changed { signed, there });
            }
        } else if tree.size() > 1 {
            // It is written with the first entry.
            let there = tree.size();
            return Err(Damaged::Changed { signed: 0, there });
        }
        let numbers = shelf.numbers()?;
        there_at = there_at.max(numbers.get(NOBODY).copied().unwrap_or_default());
        let was_away = tree.size() > 0 && now >= there_at.saturating_add(AWAY_SECS);
        for name in settings.instances.keys() {
            let instance = known.entry(name.clone()).or_default();
            instance.number = numbers.get(name).copied().unwrap_or_default();
            // It couldn't send anything while nobody was here.
            instance.heard_at = now;
        }
        let mut collector = Self {
            settings,
            key,
            shelf,
            tree,
            checkpoint: String::new(),
            signed: 0,
            known,
        };
        collector.sign()?;
        if was_away {
            // Records that come now can be from that time, and no other.
            let entry = Entry {
                at: now,
                instance: NOBODY.into(),
                what: What::Away { since: there_at },
            };
            collector.add(entry, None)?;
        }
        Ok(collector)
    }

    /// The key to publish.
    pub fn public_key(&self) -> CollectorKey {
        CollectorKey::of(&self.settings.name, &self.key)
    }

    /// The last state, signed.
    pub fn checkpoint(&self) -> &str {
        &self.checkpoint
    }

    /// What shows that the list in the last state begins with the first `size` entries.
    pub fn goes_on_from(&self, size: u64) -> io::Result<Vec<String>> {
        Ok(encoded(&self.tree.consistency(size, self.signed)?))
    }

    fn sign(&mut self) -> io::Result<()> {
        let size = self.tree.size();
        let root = self.tree.root(size)?;
        let state = Checkpoint {
            origin: self.settings.name.clone(),
            size,
            root,
        };
        let note = state.sign(&self.key);
        self.shelf.keep_checkpoint(&note)?;
        (self.checkpoint, self.signed) = (note, size);
        Ok(())
    }

    /// Write something down.
    fn add(&mut self, entry: Entry, sealed: Option<&str>) -> io::Result<()> {
        let line = serde_json::to_string(&entry)?;
        self.shelf.add(&line, sealed)?;
        let n = self.tree.size();
        self.tree.add(merkle::leaf(line.as_bytes()))?;
        let instance = self.known.entry(entry.instance.clone()).or_default();
        instance.learn(n, entry);
        self.sign()
    }

    fn note(
        &mut self,
        instance: &str,
        what: What,
        now: u64,
        alarms: &mut Vec<Alarm>,
    ) -> io::Result<()> {
        let alarm = Alarm {
            instance: instance.into(),
            what: what.clone(),
        };
        let entry = Entry {
            at: now,
            instance: instance.into(),
            what,
        };
        // Somebody should hear of it even if the disk is full.
        alarms.push(alarm);
        self.add(entry, None)
    }

    fn of(&mut self, instance: &str) -> &mut Known {
        self.known.entry(instance.into()).or_default()
    }

    /// Take a parcel. What `alarms` gets is for somebody to hear, even if this fails.
    pub fn take(
        &mut self,
        packed: &str,
        now: u64,
        alarms: &mut Vec<Alarm>,
    ) -> Result<Answer, Trouble> {
        if self.signed != self.tree.size() {
            // The disk was full after the last one.
            self.sign()?;
        }
        let (name, keys) = (&self.settings.name, &self.settings.instances);
        let parcel = Parcel::open(packed, name, |instance| keys.get(instance))?;
        let instance = parcel.instance.as_str();
        let known = self.of(instance);
        // Somebody has kept an earlier one, and wants it to look alive.
        if parcel.number <= known.number {
            return Ok(Answer::Number(known.number.saturating_add(1)));
        }
        (known.number, known.heard_at) = (parcel.number, now);
        known.goodbye = parcel.goodbye;
        if let Some(since) = known.silent_since {
            self.note(instance, What::Back { since }, now, alarms)?;
        }
        let numbers = self.known.iter().map(|(name, k)| (name.as_str(), k.number));
        let numbers = numbers.chain([(NOBODY, now)]);
        self.shelf.keep_numbers(&numbers.collect())?;
        if parcel.log.is_empty() {
            return Ok(self.receipt(&parcel)?);
        }
        if !self.has_room(&parcel, packed.len() as u64, now) {
            if !std::mem::replace(&mut self.of(instance).is_too_much, true) {
                self.note(instance, What::TooMuch, now, alarms)?;
            }
            if parcel.alarm {
                // Or a flood would be the way to keep it quiet.
                alarms.push(Alarm {
                    instance: instance.into(),
                    what: What::Alarm,
                });
            }
            return Ok(Answer::TooMuch);
        }
        let before = self.of(instance).log.clone();
        if before.as_ref() != Some(&parcel.log) {
            let log = parcel.log.clone();
            self.note(instance, What::Log { log, before }, now, alarms)?;
        }
        if !parcel.digests.is_empty() && self.fits(&parcel, now, alarms)? {
            if parcel.alarm {
                self.note(instance, What::Alarm, now, alarms)?;
            }
            let sealed = parcel.sealed.as_deref().unwrap_or_default();
            let entry = Entry {
                at: now,
                instance: instance.into(),
                what: What::Records(Records {
                    log: parcel.log.clone(),
                    first: parcel.first,
                    digests: parcel.digests.clone(),
                    sealed: Records::sealed(sealed),
                }),
            };
            self.add(entry, Some(sealed))?;
        }
        Ok(self.receipt(&parcel)?)
    }

    /// Whether it may still send as much today.
    fn has_room(&mut self, parcel: &Parcel, bytes: u64, now: u64) -> bool {
        let most = self.settings.most_per_day;
        let known = self.of(&parcel.instance);
        if now >= known.spent.0.saturating_add(DAY) || now < known.spent.0 {
            (known.spent, known.is_too_much) = ((now, 0, 0), false);
        }
        let next = known.log.as_ref().and_then(|log| known.logs.get(log));
        let is_same_log = known.log.as_ref() == Some(&parcel.log);
        let has_records = !parcel.digests.is_empty();
        let is_next = next.is_some_and(|l| l.next == parcel.first && l.last == parcel.after);
        if has_records {
            known.spent.1 += bytes;
        }
        if !is_same_log || (has_records && !is_next) {
            known.spent.2 += 1;
        }
        known.spent.1 <= most && known.spent.2 <= MOST_OTHERS
    }

    /// Whether these records are the next ones. If they contradict what is here, that is
    /// written down first, and they are.
    fn fits(&mut self, parcel: &Parcel, now: u64, alarms: &mut Vec<Alarm>) -> io::Result<bool> {
        let (instance, name) = (parcel.instance.as_str(), parcel.log.clone());
        let log = self.of(instance).logs.entry(name.clone()).or_default();
        let (first, had, last) = (parcel.first, log.next, log.last.clone());
        if first > had {
            if parcel.lost {
                let missing = What::Missing {
                    log: name,
                    first: had,
                    until: first,
                };
                self.note(instance, missing, now, alarms)?;
            }
            return Ok(parcel.lost);
        }
        let goes_on = match first == had {
            // Nobody knows the one before if it is missing.
            true => last.is_empty() || last == parcel.after,
            false => self.has_the_same(parcel)?,
        };
        if goes_on {
            // It hasn't got the last receipt, and goes on after the next one.
            return Ok(first == had);
        }
        let forked = What::Forked {
            log: name,
            first,
            had,
        };
        self.note(instance, forked, now, alarms)?;
        Ok(true)
    }

    /// Whether what is here already of these records is the same.
    fn has_the_same(&mut self, parcel: &Parcel) -> io::Result<bool> {
        let log = &self.known[&parcel.instance].logs[&parcel.log];
        // From the entry on that has the record before the first one.
        let from = parcel.first.saturating_sub(1);
        let begin = log.entries.partition_point(|(first, _)| *first <= from);
        let mut there = BTreeMap::new();
        for (first, n) in &log.entries[begin.saturating_sub(1)..] {
            if *first >= parcel.next() {
                break;
            }
            let entry: Entry = serde_json::from_str(&self.shelf.entry(*n)?)?;
            if let What::Records(records) = entry.what {
                there.extend((*first..).zip(records.digests));
            }
        }
        let is_same = |n: u64, digest: &String| there.get(&n).is_none_or(|d| d == digest);
        let before = parcel.first == 0 || is_same(parcel.first - 1, &parcel.after);
        let mut all = (parcel.first..).zip(&parcel.digests);
        Ok(before && all.all(|(n, digest)| is_same(n, digest)))
    }

    /// What there is of the log that `parcel` is about.
    fn receipt(&self, parcel: &Parcel) -> io::Result<Answer> {
        let size = self.tree.size();
        let log = self.known.get(&parcel.instance);
        let log = log.and_then(|k| k.logs.get(&parcel.log));
        let last = log.and_then(|l| l.entries.last()).map(|(_, n)| *n);
        let consistency = match parcel.since <= size {
            true => encoded(&self.tree.consistency(parcel.since, size)?),
            // It will see that this is less than there was.
            false => Vec::new(),
        };
        Ok(Answer::Receipt(Box::new(Receipt {
            next: log.map_or(0, |l| l.next),
            entry: last
                .map(|n| Ok::<_, io::Error>((n, self.shelf.entry(n)?)))
                .transpose()?,
            checkpoint: self.checkpoint.clone(),
            inclusion: match last {
                Some(n) => encoded(&self.tree.inclusion(n, size)?),
                None => Vec::new(),
            },
            consistency,
        })))
    }

    /// See whether everybody is still there. To be called every few seconds.
    pub fn look_around(&mut self, now: u64, alarms: &mut Vec<Alarm>) -> io::Result<()> {
        let after = self.settings.silent_after;
        let is_silent = |(name, k): (&String, &Known)| {
            let is_known = self.settings.instances.contains_key(name);
            let is_news = is_known && k.silent_since.is_none();
            let what = What::Silent {
                since: k.heard_at,
                goodbye: k.goodbye,
            };
            (is_news && now >= k.heard_at.saturating_add(after)).then(|| (name.clone(), what))
        };
        let silent: Vec<_> = self.known.iter().filter_map(is_silent).collect();
        for (instance, what) in silent {
            self.note(&instance, what, now, alarms)?;
        }
        Ok(())
    }

    /// The disk has failed, and nothing can be added any more. Opening the files again may
    /// help.
    pub fn has_failed(&self) -> bool {
        self.shelf.has_failed()
    }

    /// Write nothing any more. From now on, another one can open the files.
    pub fn close(&mut self) -> io::Result<()> {
        self.shelf.close()
    }

    /// Which instances nothing is heard of.
    pub fn silent(&self) -> impl Iterator<Item = &str> {
        let silent = self.known.iter().filter(|(_, k)| k.silent_since.is_some());
        silent.map(|(name, _)| name.as_str())
    }
}

/// Whether a state is the same as an earlier one, with something added.
pub fn is_later(before: &Checkpoint, after: &Checkpoint, path: &[Hash]) -> bool {
    let empty = sha256([]);
    let before = match before.size {
        0 => (0, &empty),
        size => (size, &before.root),
    };
    goes_on(before, (after.size, &after.root), path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outside::Books;
    use iams_crypto::Algorithm;

    const NOW: u64 = 1_800_000_000;

    fn key(n: u8) -> SigningKey {
        SigningKey::from_secret_bytes(Algorithm::EdDSA, &[n; 32]).unwrap()
    }

    fn collector(dir: &Path) -> Collector {
        let settings = Settings {
            name: "log.example.org".into(),
            instances: [("one".to_string(), key(1).verifying_key().clone())].into(),
            silent_after: 60,
            most_per_day: u64::MAX,
            fsync: false,
        };
        Collector::open(dir, settings, key(100), NOW).unwrap()
    }

    fn parcel(number: u64, first: u64) -> String {
        let digest = |n: u64| crate::outside::note::hex(&sha256(n.to_string()));
        let after = first.checked_sub(1).map(digest).unwrap_or_default();
        let parcel = Parcel {
            to: "log.example.org".into(),
            instance: "one".into(),
            number,
            log: "0123456789abcdef".into(),
            first,
            after,
            digests: vec![digest(first)],
            sealed: Some("sealed".into()),
            ..Parcel::default()
        };
        parcel.pack(&key(1))
    }

    fn receipt(answer: Answer) -> Receipt {
        match answer {
            Answer::Receipt(receipt) => *receipt,
            other => panic!("{other:?}"),
        }
    }

    /// Whatever fits on the disk: what counts is there, a receipt is true, and it goes on when
    /// there is room again.
    #[test]
    fn a_full_disk_is_no_way_to_get_something_wrong_in_there() {
        for in_sealed in [true, false] {
            for room in (0..400).step_by(3) {
                let dir = tempfile::tempdir().unwrap();
                let mut collector = collector(dir.path());
                let public = collector.public_key();
                let alarms = &mut Vec::new();
                receipt(collector.take(&parcel(1, 0), NOW, alarms).unwrap());
                let rooms = |room| match in_sealed {
                    true => (None, room),
                    false => (room, None),
                };
                let (entries, sealed) = rooms(Some(room));
                collector.shelf.has_room_for(entries, sealed);
                let (mut number, mut had) = (1, 0);
                let mut send = |collector: &mut Collector, first| {
                    number += 1;
                    let answer = collector.take(&parcel(number, first), NOW, &mut vec![]);
                    let receipt = receipt(answer.ok()?);
                    let state = public.open(&receipt.checkpoint).unwrap();
                    let (n, line) = receipt.entry.unwrap();
                    let path = super::super::parcel::decoded(&receipt.inclusion).unwrap();
                    let leaf = merkle::leaf(line.as_bytes());
                    assert!(merkle::is_in(leaf, n, state.size, &state.root, &path));
                    assert!(state.size >= had);
                    had = state.size;
                    Some(receipt.next)
                };
                let mut next = 1;
                for _ in 0..3 {
                    if let Some(there) = send(&mut collector, next) {
                        next = there;
                    }
                }
                collector.shelf.has_room_for(None, None);
                while next < 6 {
                    next = send(&mut collector, next).unwrap();
                }
                let kept = collector.checkpoint().to_string();
                drop(collector);
                let books = Books::open(dir.path(), &public).unwrap();
                let records = books.entries().iter().filter_map(|e| match &e.what {
                    What::Records(records) => Some(records.first),
                    _ => None,
                });
                assert_eq!(records.collect::<Vec<_>>(), [0, 1, 2, 3, 4, 5], "{room}");
                let reopened = self::collector(dir.path());
                assert_eq!(reopened.checkpoint(), kept);
            }
        }
    }

    /// The entry was written, but its state could not be signed.
    /// After that, nobody knows what is on the disk, whatever it says the next time.
    #[test]
    fn a_disk_that_has_failed_is_not_asked_again() {
        for restart in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let mut collector = collector(dir.path());
            receipt(collector.take(&parcel(1, 0), NOW, &mut vec![]).unwrap());
            assert!(!collector.has_failed());
            collector.shelf.breaks_once();
            for number in 2..5 {
                let failed = collector.take(&parcel(number, 1), NOW, &mut vec![]);
                assert!(matches!(failed, Err(Trouble::Io(_))), "{failed:?}");
                assert!(collector.has_failed());
            }
            if restart {
                drop(collector);
                let mut collector = self::collector(dir.path());
                let receipt = receipt(collector.take(&parcel(5, 1), NOW, &mut vec![]).unwrap());
                assert_eq!(receipt.next, 2);
            }
        }
    }

    #[test]
    fn a_receipt_is_never_about_another_state() {
        let dir = tempfile::tempdir().unwrap();
        let mut collector = collector(dir.path());
        let public = collector.public_key();
        let mut alarms = Vec::new();
        receipt(collector.take(&parcel(1, 0), NOW, &mut alarms).unwrap());
        // Something is in the way.
        let new = dir.path().join("signed/checkpoint.new");
        std::fs::create_dir(&new).unwrap();
        let failed = collector.take(&parcel(2, 1), NOW, &mut alarms);
        assert!(matches!(failed, Err(Trouble::Io(_))));
        let failed = collector.take(&parcel(3, 1), NOW, &mut alarms);
        assert!(matches!(failed, Err(Trouble::Io(_))));
        // Nor is what anybody gets who asks for the state.
        let state = public.open(collector.checkpoint()).unwrap();
        assert!(state.size < collector.tree.size());
        let path = collector.goes_on_from(1).unwrap();
        let path = super::super::parcel::decoded(&path).unwrap();
        let first = Checkpoint {
            size: 1,
            root: collector.tree.root(1).unwrap(),
            ..state.clone()
        };
        assert!(is_later(&first, &state, &path));
        // Somebody hears of it all the same.
        alarms.clear();
        assert!(collector.look_around(NOW + 60, &mut alarms).is_err());
        assert_eq!(alarms.len(), 1);
        std::fs::remove_dir(new).unwrap();
        let receipt = receipt(collector.take(&parcel(4, 1), NOW, &mut alarms).unwrap());
        assert_eq!(receipt.next, 2);
        let state = public.open(&receipt.checkpoint).unwrap();
        assert_eq!(state.size, collector.tree.size());
        assert_eq!(state.root, collector.tree.root(state.size).unwrap());
    }
}
