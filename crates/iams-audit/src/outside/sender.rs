//! The instance's side: what goes to the collector, and whether what comes back is true.
//!
//! The collector is not trusted either. It may be somebody else's by now, or somebody may
//! answer in its place. So a record only counts as being outside once there is a signed
//! state of the collector's list that has it, and that begins with the state before.

use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::sync::Arc;

use iams_crypto::SigningKey;
use iams_crypto::hash::sha256;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use super::collector::is_later;
use super::merkle::{self, is_in};
use super::note::{Checkpoint, CollectorKey, hex};
use super::parcel::{Answer, Contents, Entry, Parcel, Receipt, What, decoded};
use super::queue::{Queue, digests};
use crate::End;

/// How often the collector hears something, even if nothing happens.
pub const SIGN_OF_LIFE_SECS: u64 = 10;
/// Time between two reports about the same thing.
const AGAIN_AFTER_SECS: u64 = 60 * 60;

/// Something that belongs in the audit log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Said {
    /// Nothing got there since then.
    NotOutside {
        /// Unix time.
        since: u64,
        /// How many records are waiting.
        waiting: u64,
        /// What the last problem was.
        why: String,
    },
    /// Everything is there again.
    OutsideAgain {
        /// Since when it wasn't.
        since: u64,
    },
    /// The collector doesn't have everything any more that it had, or something else, or
    /// somebody else answers in its place.
    CollectorChanged {
        /// What is wrong.
        why: String,
    },
    /// The collector has other records of this log than there are here, or more.
    LogChanged {
        /// How many it has.
        outside: u64,
        /// How many there are here. The same if others are in their place.
        here: u64,
    },
}

/// Whom to send to, and as whom.
#[derive(Debug)]
pub struct Settings {
    /// The published key of the collector.
    pub collector: CollectorKey,
    /// What this instance is called there.
    pub name: String,
    /// What it signs with.
    pub key: SigningKey,
    /// The public key of whoever reads the log there.
    pub reader: Vec<u8>,
    /// After so many seconds, it is on record that nothing gets there.
    pub alarm_after: u64,
    /// The actions of records that the collector should tell somebody of.
    pub alarms: &'static [&'static str],
}

/// What the collector has, going by its receipts. Also for the next start.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Confirmed {
    /// Which collector that is.
    collector: String,
    /// Who reads what is sent: the start of the hash of their key.
    #[serde(default)]
    reader: String,
    /// What this instance was called.
    #[serde(default)]
    instance: String,
    /// Which log.
    log: String,
    /// How many records of it.
    next: u64,
    /// What stands for the last one of them.
    last: String,
    /// The last state of the collector.
    checkpoint: String,
}

#[derive(Debug, Default)]
struct State {
    confirmed: Confirmed,
    file: Option<File>,
    number: u64,
    /// The last parcel, as long as there is no answer to it.
    sent: Option<Parcel>,
    sent_at: u64,
    /// Whether it had everything that there was.
    sent_all: bool,
    /// Why nothing gets there, if nothing does.
    failing: Option<String>,
    /// When something got there for the last time, or there was nothing to send.
    got_there_at: u64,
    /// At that time, everything was there that had happened until then.
    all_there_at: u64,
    has_said: bool,
    /// When these were last reported.
    collector_changed_at: Option<u64>,
    log_changed_at: Option<u64>,
    /// The last record that the collector has is another one here, or isn't here any more:
    /// how many it has, and how many there are.
    is_other: Option<(u64, u64)>,
    /// This instance is about to stop, and whether the collector knows that.
    is_leaving: bool,
    has_said_goodbye: bool,
}

/// Sends the audit log away.
#[derive(Debug)]
pub struct Sender {
    settings: Settings,
    queue: Arc<Queue>,
    state: Mutex<State>,
}

impl Sender {
    /// `file` has what was confirmed before the start, open for reading and writing.
    pub fn open(
        settings: Settings,
        queue: Arc<Queue>,
        mut file: File,
        log: Option<End>,
        now: u64,
    ) -> io::Result<Self> {
        let mut text = Vec::new();
        file.read_to_end(&mut text)?;
        let line = text.split(|b| *b == b'\n').next().unwrap_or_default();
        let collector = settings.collector.to_string();
        let log = log.map(|end| end.log()).unwrap_or_default();
        let mut confirmed = serde_json::from_slice::<Confirmed>(line).unwrap_or_default();
        let reader = hex(&sha256(&settings.reader)[..8]);
        let is_known = !confirmed.collector.is_empty();
        let has_name = confirmed.instance == settings.name;
        let has_all = has_name && confirmed.collector == collector;
        if is_known && !(has_all && confirmed.reader == reader) {
            // They don't have the key that the second MACs come from, or can't read it.
            queue.begin_anew()?;
        }
        if !has_all {
            // Another one has nothing yet, or nothing from somebody of that name.
            confirmed = Confirmed::default();
        }
        if confirmed.log != log {
            (confirmed.next, confirmed.last) = (0, String::new());
        }
        let mut is_other = None;
        if confirmed.next > queue.next() {
            // Records are missing here. What is sent from now on begins a branch there, and
            // the receipt for that is fine. So this has to be said now or never.
            is_other = Some((confirmed.next, queue.next()));
            (confirmed.next, confirmed.last) = (queue.next(), String::new());
        }
        if let Some(last) = confirmed.next.checked_sub(1) {
            // Whoever has the machine has the key of the log, and can write another one.
            let here = queue.digest_of(last)?.map(|d| hex(&d)).unwrap_or_default();
            if !confirmed.last.is_empty() && confirmed.last != here {
                is_other = Some((confirmed.next, confirmed.next));
            }
            confirmed.last = here;
        }
        (confirmed.collector, confirmed.log, confirmed.reader) = (collector, log, reader);
        confirmed.instance.clone_from(&settings.name);
        let mut state = State {
            confirmed,
            file: Some(file),
            got_there_at: now,
            all_there_at: now,
            is_other,
            ..State::default()
        };
        if is_other.is_none() {
            // Whom the keys of the second MACs are for, even if nothing ever gets there. What
            // contradicts the log stays until somebody has heard of it.
            state.keep();
        }
        Ok(Self {
            settings,
            queue,
            state: Mutex::new(state),
        })
    }

    /// The next parcel, if it is time for one. `now_ms` is Unix time in milliseconds, and
    /// `log` where the log ends.
    pub fn parcel(&self, log: Option<End>, now_ms: u64) -> Option<String> {
        let state = &mut *self.state.lock();
        let now = now_ms / 1000;
        if let Some(end) = log
            && state.confirmed.log.is_empty()
        {
            state.confirmed.log = end.log();
        }
        let next = self.queue.next();
        let is_waiting = state.confirmed.next < next;
        let is_goodbye = state.is_leaving && !state.has_said_goodbye;
        if !is_waiting && !is_goodbye && now < state.sent_at + SIGN_OF_LIFE_SECS {
            return None;
        }
        let since = self.known(state).map_or(0, |c| c.size);
        let mut parcel = Parcel {
            to: self.settings.collector.name().into(),
            instance: self.settings.name.clone(),
            since,
            log: state.confirmed.log.clone(),
            first: state.confirmed.next,
            after: state.confirmed.last.clone(),
            goodbye: state.is_leaving,
            ..Parcel::default()
        };
        let found = self.queue.lines(parcel.first);
        let found = found.map_err(|e| state.fail(&format!("cannot read the log: {e}")));
        if let Ok(found) = found
            && !found.lines.is_empty()
        {
            if found.first > parcel.first {
                // Somebody has cut them out of the file.
                (parcel.first, parcel.lost, parcel.after) = (found.first, true, String::new());
            }
            let tags = self.queue.tags(found.first, found.lines.len());
            let (tags, keys) = tags.unwrap_or_else(|e| {
                state.fail(&format!("cannot read what belongs to the log: {e}"));
                (vec![String::new(); found.lines.len()], Vec::new())
            });
            parcel.digests = digests(&found.lines).iter().map(|d| hex(d)).collect();
            parcel.alarm = found.lines.iter().any(|line| self.is_alarm(line));
            let contents = Contents::new(found.lines, tags, keys);
            let (reader, name) = (&self.settings.reader, &self.settings.name);
            parcel.sealed = contents.seal(reader, name, &parcel.log, parcel.first);
        }
        state.sent_all = parcel.next() >= next;
        state.number = now_ms.max(state.number.saturating_add(1));
        parcel.number = state.number;
        state.sent_at = now;
        let packed = parcel.pack(&self.settings.key);
        state.sent = Some(parcel);
        Some(packed)
    }

    /// Going by the text, which takes no time. Within a string, there would be a backslash
    /// before each quotation mark.
    fn is_alarm(&self, line: &str) -> bool {
        let is = |action: &&str| line.contains(&format!("\"action\":\"{action}\""));
        self.settings.alarms.iter().any(is)
    }

    /// The number of the record after the last one that was in a parcel.
    pub fn handed_over(&self) -> u64 {
        let state = self.state.lock();
        let sent = state.sent.as_ref().map_or(0, Parcel::next);
        sent.max(state.confirmed.next)
    }

    fn known(&self, state: &State) -> Option<Checkpoint> {
        let note = &state.confirmed.checkpoint;
        self.settings.collector.open(note).ok()
    }

    /// What the collector has answered, or why there was no answer.
    pub fn heard(&self, answer: Result<&str, &str>, now: u64) -> Vec<Said> {
        let state = &mut *self.state.lock();
        let mut said = Vec::new();
        let sent = state.sent.take();
        match answer.map(serde_json::from_str::<Answer>) {
            Ok(Ok(Answer::Receipt(receipt))) => {
                if let Some(sent) = sent {
                    self.check(state, &sent, &receipt, now, &mut said);
                }
            }
            Ok(Ok(Answer::Number(number))) => {
                // This clock was set back. Nobody else has the key.
                state.number = state.number.max(number);
                state.sent_at = 0;
            }
            Ok(Ok(Answer::TooMuch)) => state.fail("the collector takes no more today"),
            Ok(Err(_)) => state.fail("that was no answer"),
            Err(why) => state.fail(why),
        }
        if let Some(why) = self.queue.trouble() {
            state.fail(&format!("cannot keep what is waiting: {why}"));
        }
        said.extend(self.is_overdue(state, now));
        said
    }

    /// Whether nothing has got there for too long. To be asked now and then: whoever carries
    /// the parcels may have stopped.
    pub fn look_around(&self, now: u64) -> Option<Said> {
        self.is_overdue(&mut self.state.lock(), now)
    }

    fn is_overdue(&self, state: &mut State, now: u64) -> Option<Said> {
        if let Some((outside, here)) = state.is_other.take() {
            state.log_changed_at = Some(now);
            return Some(Said::LogChanged { outside, here });
        }
        let since = state.got_there_at;
        if state.has_said || now < since.saturating_add(self.settings.alarm_after) {
            return None;
        }
        state.has_said = true;
        let why = state.failing.clone();
        Some(Said::NotOutside {
            since,
            waiting: self.queue.next().saturating_sub(state.confirmed.next),
            why: why.unwrap_or_else(|| "nobody has sent anything".into()),
        })
    }

    /// There is a receipt that is fine.
    fn got_there(state: &mut State, sent: &Parcel, now: u64, said: &mut Vec<Said>) {
        state.failing = None;
        state.has_said_goodbye |= sent.goodbye;
        if std::mem::take(&mut state.has_said) {
            let since = state.got_there_at;
            said.push(Said::OutsideAgain { since });
        }
        state.got_there_at = now;
        if state.sent_all {
            state.all_there_at = state.sent_at;
        }
    }

    fn check(
        &self,
        state: &mut State,
        sent: &Parcel,
        receipt: &Receipt,
        now: u64,
        said: &mut Vec<Said>,
    ) {
        let collector = &self.settings.collector;
        let mut is_changed = |state: &mut State, why: &str| {
            if is_time_again(&mut state.collector_changed_at, now) {
                let why = why.to_string();
                said.push(Said::CollectorChanged { why });
            }
            state.fail(why);
        };
        let Ok(there) = collector.open(&receipt.checkpoint) else {
            return is_changed(state, "its key has not signed the answer");
        };
        let path = decoded(&receipt.consistency).unwrap_or_default();
        if let Some(before) = self.known(state)
            && !is_later(&before, &there, &path)
        {
            if (before.size, before.root) == (there.size, there.root) {
                // Whoever carries it may have kept it.
                return is_changed(state, "that was an answer to something else");
            }
            let why = format!(
                "it had {} entries, and now it has {}, which don't begin with those",
                before.size, there.size
            );
            is_changed(state, &why);
            // It is on record. From here on, this state counts, and what it has of the
            // log comes with the next receipt.
            state.confirmed.checkpoint.clone_from(&receipt.checkpoint);
            return state.keep();
        }
        state.confirmed.checkpoint.clone_from(&receipt.checkpoint);
        let entry = match &receipt.entry {
            Some((n, line)) => {
                let leaf = merkle::leaf(line.as_bytes());
                let path = decoded(&receipt.inclusion).unwrap_or_default();
                let entry = serde_json::from_str::<Entry>(line).ok();
                let is_there = is_in(leaf, *n, there.size, &there.root, &path);
                let records = entry.filter(|e| is_there && e.instance == self.settings.name);
                let records = records.and_then(|e| match e.what {
                    What::Records(records) => Some(records),
                    _ => None,
                });
                let Some(records) = records.filter(|r| r.log == sent.log) else {
                    return is_changed(state, "it does not show what it has got");
                };
                Some(records)
            }
            None => None,
        };
        let has = entry.as_ref().map_or(0, |e| e.next());
        if has < state.confirmed.next {
            let why = format!(
                "it had {} records of this instance, and now it has {has}",
                state.confirmed.next
            );
            is_changed(state, &why);
            (state.confirmed.next, state.confirmed.last) = (0, String::new());
            if let Err(e) = self.queue.begin_anew() {
                state.fail(&e.to_string());
            }
            return state.keep();
        }
        let Some(records) = entry.filter(|_| has > state.confirmed.next) else {
            match sent.digests.is_empty() {
                true => Self::got_there(state, sent, now, said),
                false => state.fail("it doesn't take what it gets"),
            }
            state.keep();
            return;
        };
        // What it shows has to be what is here.
        let here = self.queue.next();
        if self.are_ours(sent, &records.digests, records.first) {
            state.confirmed.next = has;
            state.confirmed.last = records.digests.last().cloned().unwrap_or_default();
            Self::got_there(state, sent, now, said);
            if let Err(e) = self.queue.is_confirmed(has) {
                state.fail(&e.to_string());
            }
        } else {
            state.fail("it has other records of this log");
            if is_time_again(&mut state.log_changed_at, now) {
                let (outside, here) = (has, here.min(has));
                // That says it as well.
                state.is_other = None;
                said.push(Said::LogChanged { outside, here });
            }
        }
        state.keep();
    }

    /// Whether these are the records that this instance has, from `first` on.
    fn are_ours(&self, sent: &Parcel, digests_there: &[String], first: u64) -> bool {
        if (sent.first, &*sent.digests) == (first, digests_there) {
            return true;
        }
        // A receipt has got lost, before a restart perhaps.
        let found = self.queue.lines(first).unwrap_or_default();
        let ours = digests(&found.lines);
        let ours: Vec<_> = ours.iter().map(|d| hex(d)).collect();
        found.first == first && ours.starts_with(digests_there)
    }

    /// Say from now on that this instance is about to stop.
    pub fn say_goodbye(&self) {
        self.state.lock().is_leaving = true;
    }

    /// Whether everything was outside at some moment within so many seconds.
    pub fn is_current(&self, within: u64, now: u64) -> bool {
        now <= self.state.lock().all_there_at.saturating_add(within)
    }

    /// How many records are waiting, and since when there is something waiting.
    pub fn waiting(&self) -> (u64, u64) {
        let state = self.state.lock();
        let waiting = self.queue.next().saturating_sub(state.confirmed.next);
        (waiting, state.all_there_at)
    }
}

/// Whether it is time to say something once more that was said `at` that time.
fn is_time_again(at: &mut Option<u64>, now: u64) -> bool {
    let is_time = at.is_none_or(|at| now >= at.saturating_add(AGAIN_AFTER_SECS));
    if is_time {
        *at = Some(now);
    }
    is_time
}

impl State {
    fn fail(&mut self, why: &str) {
        self.failing = Some(why.into());
    }

    /// For the next start. If that fails, the collector says it again.
    fn keep(&mut self) {
        let Some(file) = &mut self.file else { return };
        let mut line = serde_json::to_vec(&self.confirmed).expect("plain structs serialize");
        line.push(b'\n');
        let _ = file.rewind().and_then(|()| file.write_all(&line));
    }
}
