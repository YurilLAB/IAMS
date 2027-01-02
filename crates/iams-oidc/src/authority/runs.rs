//! What shows that something comes from a key keeper, and not from a copy of its keys.
//!
//! Whoever has a copy of the keys, from a backup or the disk of a machine, can sign and
//! seal whatever IAMS does, and it is as good as the real thing. So a key keeper makes
//! one more key when it starts. That one is nowhere but in its memory, and ends with it.
//! With it, the keeper marks what comes back to IAMS from outside: access tokens and links,
//! and the records in the store. The other half goes into the audit log and to the other
//! instances, by which they know the mark.
//!
//! What has a good signature and no such mark was made with a copy of the keys. Nobody
//! else can make one, so there is no other explanation, and nobody can try the copy out
//! without giving it away.
//!
//! Whoever has the copy and can write to the store as well can pass for another instance.
//! Operator-approved membership additionally requires the independent key of a listed keeper.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use iams_audit::{Event, Outcome, Record};
use iams_crypto::{Algorithm, SigningKey, VerifyingKey, b64};
use serde::{Deserialize, Serialize};

use super::compared::{FIRST, RECORDS_FOUND};
use super::membership::Membership;
use crate::defence::{
    AUDIT_LOG_BEGUN, BACKUP_RESTORED, INSTANCE_JOINED, INSTANCE_TWICE, OPERATORS_SET, RUN_BEGAN,
    RUN_ELSEWHERE,
};

/// In the audit log: IAMS was ready.
const STARTED: &str = "system.start";
const CONTEXT: &[u8] = b"iams: made by a key keeper\n";
const VERSION: &[u8] = b"iams: this version was signed by a key keeper\n";
/// Where the mark is: the last thing in an object.
const FIELD: &str = ",\"run\":\"";
/// Characters of the ID of a key.
const SHORT: usize = 12;
/// A key keeper that has just started is known everywhere within some seconds. Whoever
/// isn't by then is none.
pub(super) const KNOWN_WITHIN_SECS: u64 = 60;
/// The other instances have to get a version of IAMS that marks things so long after the
/// first of them. Whoever turns up later without marks doesn't count.
const UPGRADED_WITHIN_SECS: u64 = 24 * 60 * 60;
/// Those that were there in time have to get it as well. After that, they count no longer:
/// whoever has the keys could say for ever that they are one of them.
const OLDER_FOR_SECS: u64 = 7 * 24 * 60 * 60;
/// By then, this one has seen in the store whatever such an instance has signed.
const FORGOTTEN_AFTER_SECS: u64 = 2 * 60 * 60;
/// Unknown ones remembered at most.
const MOST_STRANGE: usize = 1_000;
/// The others hear of commands and earlier runs that are no older than that. No link
/// is good for longer.
const TOLD_SECS: u64 = 8 * 24 * 60 * 60;
/// So many of them.
const MOST_TOLD: usize = 200;
/// All that are remembered.
const MOST_KNOWN: usize = 100_000;

/// A key keeper has started somewhere, or a command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Began {
    /// The public half of the key.
    key: String,
    at: u64,
    /// Which audit log it writes, and so which instance it is.
    instance: String,
    /// The identity that vouched for this run. Never take it from the peer's JSON.
    #[serde(skip)]
    pub(super) keeper: Option<String>,
}

impl Began {
    fn verifying_key(&self) -> Option<VerifyingKey> {
        VerifyingKey::from_bytes(Algorithm::EdDSA, &b64::decode(&self.key)?).ok()
    }

    /// Which audit log it writes.
    pub(super) fn instance(&self) -> &str {
        &self.instance
    }

    /// Its public key, if this has its mark.
    pub(super) fn has_marked(&self, json: &[u8]) -> Option<&str> {
        let marked = Marked::read(json)?;
        marked.is_by(&self.verifying_key()?).then_some(&self.key)
    }

    /// Nothing if the record is about something else.
    fn of(record: &Record) -> Option<Self> {
        let is_one = [RUN_BEGAN, RUN_ELSEWHERE].contains(&&*record.action);
        let detail = |name: &str| record.details.get(name).cloned();
        let at = detail("at").and_then(|at| at.parse().ok());
        is_one.then_some(())?;
        Some(Self {
            key: detail("key")?,
            keeper: detail("keeper"),
            at: at.unwrap_or(record.ts),
            instance: detail("instance").unwrap_or_default(),
        })
    }
}

/// What the mark of something says about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Origin {
    /// A key keeper has made it, here or elsewhere.
    Keeper,
    /// It is from before there were marks, or from an instance that makes none yet.
    Older,
    /// No key keeper is known that has made it. It may have started a moment ago.
    Unknown,
    /// Somebody else has.
    Copy,
}

/// What somebody shows who should have it from a key keeper: JSON with a mark in it.
pub(crate) struct Marked<'a> {
    /// Everything but the mark and the bracket after it.
    rest: &'a [u8],
    run: &'a str,
    signature: Vec<u8>,
}

impl<'a> Marked<'a> {
    /// Nothing if there is no mark.
    pub(crate) fn read(json: &'a [u8]) -> Option<Self> {
        let json = json.strip_suffix(b"\"}")?;
        let mark = json.iter().rposition(|b| *b == b'"')? + 1;
        let rest = json[..mark].strip_suffix(FIELD.as_bytes())?;
        let (run, signature) = std::str::from_utf8(&json[mark..]).ok()?.split_once('.')?;
        Some(Self {
            rest,
            run,
            signature: b64::decode(signature)?,
        })
    }

    pub(crate) fn run(&self) -> &str {
        self.run
    }

    pub(super) fn covers(&self, key: &VerifyingKey, original: &[u8]) -> bool {
        self.run == short(key) && original.strip_suffix(b"}") == Some(self.rest) && self.is_by(key)
    }

    pub(crate) fn is_by(&self, key: &VerifyingKey) -> bool {
        key.verify(&[CONTEXT, self.rest].concat(), &self.signature)
    }
}

fn short(key: &VerifyingKey) -> String {
    key.kid().chars().take(SHORT).collect()
}

/// One that is known.
#[derive(Debug)]
struct Known {
    key: VerifyingKey,
    /// It was one of this instance.
    is_ours: bool,
    /// Whose it is, if there is a list.
    keeper: Option<String>,
}

/// All key keepers that are known.
#[derive(Debug)]
pub(super) struct Runs {
    pub(super) membership: Membership,
    key: SigningKey,
    began: u64,
    is_recorded: bool,
    /// There are no other instances. Whoever says so counts for nothing.
    is_alone: bool,
    known: HashMap<String, Known>,
    /// From when on everything from this instance has a mark.
    since: Option<u64>,
    /// The log is from before that, and so may be other instances.
    is_updated: bool,
    /// There were other instances before this one. If there weren't, none of them can have an
    /// earlier version.
    is_later: bool,
    /// When the audit log begins, or was put back from a backup, or when the first run with
    /// this list of approved keepers has begun. It doesn't know all that were there before.
    knows_since: u64,
    /// The other instances that are known.
    instances: BTreeSet<String>,
    /// Key keepers of an earlier version, which marks nothing. They were there in time.
    older: BTreeSet<String>,
    /// When one of them was last seen.
    older_until: Option<u64>,
    untold: Vec<Began>,
    /// Unknown ones that somebody has shown, and when.
    strange: HashMap<String, u64>,
}

impl Runs {
    pub(super) fn new(now: u64) -> Self {
        let key = SigningKey::generate(Algorithm::EdDSA);
        let public = key.verifying_key().clone();
        let id = short(&public);
        let own = Known {
            key: public,
            is_ours: true,
            keeper: None,
        };
        Self {
            membership: Membership::default(),
            known: HashMap::from([(id, own)]),
            key,
            began: now,
            is_recorded: false,
            is_alone: false,
            since: None,
            is_updated: false,
            is_later: false,
            knows_since: now,
            instances: BTreeSet::new(),
            older: BTreeSet::new(),
            older_until: None,
            untold: Vec::new(),
            strange: HashMap::new(),
        }
    }

    /// See [`super::LocalAuthority::alone`].
    pub(super) fn are_alone(&mut self, is_alone: bool) {
        self.is_alone = is_alone;
    }

    /// Who was there before, going by the audit log. `me` is the name of this one.
    pub(super) fn learn(&mut self, log: &[Record], me: Option<&str>) {
        self.knows_since = log.first().map_or(self.began, |first| first.ts);
        let (mut list, mut listed_since) = (None, None);
        for record in log {
            if record.action == OPERATORS_SET && record.details.get("keepers") != list {
                (list, listed_since) = (record.details.get("keepers"), None);
            }
            if record.action == BACKUP_RESTORED {
                self.knows_since = record.ts;
            }
            if record.action == STARTED && self.since.is_none() {
                self.is_updated = true;
            }
            self.look_for_others(&record.action, &record.details);
            let instance = || record.details.get("instance").cloned();
            if record.action == INSTANCE_JOINED {
                self.instances.extend(instance());
            }
            let Some(began) = Began::of(record) else {
                if record.action == RUN_ELSEWHERE {
                    self.older.extend(instance());
                }
                continue;
            };
            let is_ours = record.action == RUN_BEGAN;
            // Forget removed identities after a roster change, including old announcements
            // with no verified sender. The historical audit records themselves stay intact.
            if !self.membership.admits(began.keeper.as_deref()) {
                continue;
            }
            if is_ours {
                self.since.get_or_insert(record.ts);
                listed_since.get_or_insert(record.ts);
            } else if !began.instance.is_empty() {
                self.instances.insert(began.instance.clone());
            }
            self.know(&began, is_ours);
            if is_ours
                && self
                    .membership
                    .name()
                    .is_none_or(|name| Some(name) == began.keeper.as_deref())
                && began.at.saturating_add(TOLD_SECS) > self.began
            {
                self.untold.push(Began {
                    instance: me.unwrap_or_default().into(),
                    ..began
                });
            }
        }
        if self.membership.name().is_some() {
            // Whoever isn't on the list may have been there until then. What they have made
            // is good for nothing now, but nobody has to have a copy of the keys for that.
            let since = listed_since.unwrap_or(self.began);
            self.knows_since = self.knows_since.max(since);
        }
        let too_many = self.untold.len().saturating_sub(MOST_TOLD);
        self.untold.drain(..too_many);
    }

    /// Whether this line of the log says that somebody was there before this instance.
    pub(super) fn look_for_others(&mut self, action: &str, details: &BTreeMap<String, String>) {
        let was_there = details.get("what").is_some_and(|what| what == FIRST);
        self.is_later |= match action {
            AUDIT_LOG_BEGUN => true,
            RECORDS_FOUND => was_there && details.contains_key("ids"),
            _ => false,
        };
    }

    /// Whether that is news.
    fn know(&mut self, began: &Began, is_ours: bool) -> bool {
        let Some(key) = began.verifying_key() else {
            return false;
        };
        let id = short(&key);
        if self.known.contains_key(&id) || self.known.len() >= MOST_KNOWN {
            return false;
        }
        self.strange.remove(&id);
        let keeper = began.keeper.clone();
        self.known.insert(
            id,
            Known {
                key,
                is_ours,
                keeper,
            },
        );
        true
    }

    /// Others are on the list now. What those have made that aren't any more is good for
    /// nothing, and nobody has to have a copy of the keys to show some of it.
    pub(super) fn are_others(&mut self, now: u64) {
        let before = self.known.len();
        let membership = &self.membership;
        self.known
            .retain(|_, known| known.is_ours || membership.admits(known.keeper.as_deref()));
        if self.known.len() < before {
            self.knows_since = now;
        }
    }

    /// The key that goes with this mark, if it is one of a key keeper that counts.
    fn key(&self, run: &str) -> Option<&VerifyingKey> {
        let known = self.known.get(run)?;
        (known.is_ours || !self.is_alone).then_some(&known.key)
    }

    fn public(&self) -> String {
        b64::encode(self.key.verifying_key().to_bytes())
    }

    /// For the audit log, before anybody sees a mark. Nothing if it is there already.
    /// See [`Self::is_on_record`].
    pub(super) fn to_record(&self) -> Option<Event> {
        let event = Event::new("system", RUN_BEGAN, Outcome::Success);
        (!self.is_recorded).then(|| {
            let event = event.detail("key", self.public());
            match self.membership.name() {
                Some(name) => event.detail("keeper", name),
                None => event,
            }
        })
    }

    pub(super) fn is_on_record(&mut self, now: u64) {
        self.is_recorded = true;
        self.since.get_or_insert(now);
    }

    /// That this one is there, for the others.
    pub(super) fn began(&self, me: String) -> Began {
        Began {
            key: self.public(),
            at: self.began,
            instance: me,
            keeper: self.membership.name().map(str::to_owned),
        }
    }

    /// Those that others can't know of because they are over: earlier ones, and commands.
    pub(super) fn untold(&mut self) -> Vec<Began> {
        std::mem::take(&mut self.untold)
    }

    /// Another instance says that. What to put on record. `me` is the name of this one.
    pub(super) fn hear(&mut self, began: &Began, me: Option<&str>, now: u64) -> Vec<Event> {
        if !self.membership.admits(began.keeper.as_deref()) || !self.know(began, false) {
            return Vec::new();
        }
        let about = |action| {
            let event =
                Event::new("system", action, Outcome::Success).detail("instance", &began.instance);
            match &began.keeper {
                Some(name) => event.detail("keeper", name),
                None => event,
            }
        };
        let mut events = vec![
            about(RUN_ELSEWHERE)
                .detail("key", &began.key)
                .detail("at", began.at),
        ];
        // An instance that is new itself knows nobody yet. The others know who was there.
        let is_new_here = self.is_within(KNOWN_WITHIN_SECS, now);
        if me == Some(&*began.instance) {
            events.push(about(INSTANCE_TWICE).detail("at", began.at));
        } else if self.instances.insert(began.instance.clone()) && !is_new_here {
            events.push(about(INSTANCE_JOINED).detail("at", began.at));
        }
        events
    }

    /// Whether the first mark was made no longer than `secs` ago, or there is none yet.
    fn is_within(&self, secs: u64, now: u64) -> bool {
        self.since
            .is_none_or(|since| now < since.saturating_add(secs))
    }

    /// The key keeper `name` is there, and doesn't say what it marks things with. What to
    /// put on record.
    ///
    /// Whoever has the keys and can write to the store may say so to have us believe in
    /// what has no mark.
    pub(super) fn hear_of_older(&mut self, name: &str, now: u64) -> Option<Event> {
        let is_new = !self.older.contains(name);
        let in_time = match is_new {
            true => self.is_within(UPGRADED_WITHIN_SECS, now),
            false => self.is_within(OLDER_FOR_SECS, now),
        };
        if !in_time || !(self.is_updated || self.is_later) {
            let is_news = self.instances.insert(name.into());
            let event = Event::new("system", INSTANCE_JOINED, Outcome::Success);
            return is_news.then(|| event.detail("instance", name).detail("marks", "nothing"));
        }
        self.older_until = self.older_until.max(Some(now));
        self.older.insert(name.into());
        let event = Event::new("system", RUN_ELSEWHERE, Outcome::Success);
        is_new.then(|| event.detail("instance", name).detail("marks", "nothing"))
    }

    pub(super) fn mark_key(&self) -> VerifyingKey {
        self.key.verifying_key().clone()
    }

    /// `json` is an object that isn't empty. The same with a mark.
    pub(super) fn mark(&self, json: &[u8]) -> Vec<u8> {
        let rest = json.strip_suffix(b"}").unwrap_or(json);
        let signature = self.key.sign(&[CONTEXT, rest].concat());
        let run = short(self.key.verifying_key());
        let mark = format!("{FIELD}{run}.{}\"}}", b64::encode(signature));
        [rest, mark.as_bytes()].concat()
    }

    /// For the version of a record with this fingerprint, which somebody else could have signed
    /// with a copy of the keys.
    pub(super) fn mark_version(&self, fingerprint: &str) -> String {
        let signature = self.key.sign(&[VERSION, fingerprint.as_bytes()].concat());
        let run = short(self.key.verifying_key());
        format!("{run}.{}", b64::encode(signature))
    }

    /// Whether a key keeper that is known has signed this version, here or elsewhere.
    pub(super) fn has_signed(&self, mark: &str, fingerprint: &str) -> bool {
        let Some((run, signature)) = mark.split_once('.') else {
            return false;
        };
        let signature = b64::decode(signature).unwrap_or_default();
        let version = [VERSION, fingerprint.as_bytes()].concat();
        self.key(run)
            .is_some_and(|key| key.verify(&version, &signature))
    }

    /// Who has made this, with a good signature, at `made_at`? It is good for no longer
    /// than `lasts`.
    pub(super) fn origin(&mut self, json: &[u8], (made_at, lasts): (u64, u64), now: u64) -> Origin {
        let Some(marked) = Marked::read(json) else {
            if self.membership.name().is_some() {
                return match made_at < self.knows_since {
                    true => Origin::Unknown,
                    false => Origin::Copy,
                };
            }
            let is_from_before = self.since.is_none_or(|since| made_at < since);
            // The last time that it was seen isn't the last time that it was there.
            let until = self.older_until.map(|at| at + KNOWN_WITHIN_SECS);
            let is_from_older = until.is_some_and(|until| made_at < until);
            // Others may be there that haven't been heard yet.
            let has_just_started = now < self.began.saturating_add(KNOWN_WITHIN_SECS);
            let knows_all = !self.is_within(KNOWN_WITHIN_SECS, now)
                && (self.older.is_empty() || !has_just_started);
            return if is_from_before || is_from_older {
                let is_over = made_at.saturating_add(lasts) < now;
                // Nobody can say any more, and it isn't good either.
                [Origin::Older, Origin::Unknown][usize::from(is_over)]
            } else if knows_all {
                Origin::Copy
            } else {
                Origin::Unknown
            };
        };
        match self.known.get(marked.run()) {
            Some(known) if !marked.is_by(&known.key) => Origin::Copy,
            // Of another instance, and there should be none. It may be from before that.
            Some(known) if self.is_alone && !known.is_ours => Origin::Unknown,
            Some(_) => Origin::Keeper,
            None => {
                let is_from_before = made_at < self.knows_since;
                if !is_from_before && self.strange.len() < MOST_STRANGE {
                    let run = marked.run().chars().take(SHORT).collect();
                    self.strange.entry(run).or_insert(now);
                }
                Origin::Unknown
            }
        }
    }

    /// Whether a key keeper has made this that is known, here or elsewhere.
    pub(super) fn is_by_a_keeper(&self, json: &[u8]) -> bool {
        Marked::read(json).is_some_and(|marked| {
            let key = self.key(marked.run());
            key.is_some_and(|key| marked.is_by(key))
        })
    }

    /// Whether there may be instances of an earlier version, or were a moment ago, that
    /// don't say what they sign.
    pub(super) fn may_be_older(&self, now: u64) -> bool {
        if self.is_alone || self.membership.name().is_some() {
            return false;
        }
        let until = self.older_until;
        let is_there = until.is_some_and(|at| now < at.saturating_add(FORGOTTEN_AFTER_SECS));
        is_there || (self.is_updated && self.is_within(UPGRADED_WITHIN_SECS, now))
    }

    /// The public key for this mark, for the server.
    pub(super) fn key_of(&self, run: &str) -> Option<String> {
        self.key(run).map(|key| b64::encode(key.to_bytes()))
    }

    /// Whether somebody has shown the mark of a key keeper that nobody has heard of since.
    /// Each counts once.
    pub(super) fn is_made_up(&mut self, now: u64) -> bool {
        let is_new = |since: &u64| now < since.saturating_add(KNOWN_WITHIN_SECS);
        let before = self.strange.len();
        self.strange.retain(|_, since| is_new(since));
        self.strange.len() < before
    }
}

#[cfg(test)]
mod tests {
    use iams_audit::{AuditLog, MemorySink};

    use super::*;

    const NOW: u64 = 1_800_000_000;
    const DAY: u64 = 24 * 60 * 60;
    const JSON: &[u8] = b"{\"a\":\"b\",\"n\":1}";
    const TTL: u64 = 600;

    fn log(events: Vec<(u64, Event)>) -> Vec<Record> {
        let log = AuditLog::new([1; 32], Box::new(MemorySink::default()), None);
        let records = events.into_iter().map(|(at, e)| log.record(at, e).unwrap());
        records.collect()
    }

    fn origin(runs: &mut Runs, json: &[u8], made_at: u64, now: u64) -> Origin {
        runs.origin(json, (made_at, TTL), now)
    }

    /// One that has put itself on record, and its log.
    fn started(at: u64) -> (Runs, Vec<Record>) {
        let mut runs = Runs::new(at);
        let log = log(vec![(at, runs.to_record().unwrap())]);
        runs.is_on_record(at);
        assert_eq!(runs.to_record(), None);
        (runs, log)
    }

    #[test]
    fn a_mark_is_the_last_thing_in_there_and_goes_for_everything_else() {
        let (mut runs, _) = started(NOW);
        let marked = runs.mark(JSON);
        let read: serde_json::Value = serde_json::from_slice(&marked).unwrap();
        assert_eq!((&read["a"], &read["n"]), (&"b".into(), &1.into()));
        assert_eq!(origin(&mut runs, &marked, NOW, NOW), Origin::Keeper);

        let text = String::from_utf8(marked).unwrap();
        let mark = text.split_once(FIELD).unwrap().1;
        for other in [
            text.replace("\"b\"", "\"c\""),
            text.replacen('{', "{\"x\":2,", 1),
            text.replace(FIELD, ",\"x\":2,\"run\":\""),
            format!("{{\"a\":\"c\"{FIELD}{mark}"),
        ] {
            assert_eq!(origin(&mut runs, other.as_bytes(), NOW, NOW), Origin::Copy);
        }
        // Whoever has the other keys can make one without, or with something else there.
        let later = NOW + KNOWN_WITHIN_SECS;
        for other in [
            String::from_utf8(JSON.to_vec()).unwrap(),
            text.replace(FIELD, ",\"ran\":\""),
            text.replace("\"}", "\" }"),
            text.replace("\"}", "\",\"y\":\"\"}"),
            "{}".into(),
            "\"}".into(),
            String::new(),
            format!("{{\"a\":1{FIELD}\"}}"),
            format!("{{\"a\":1{FIELD}a.*\"}}"),
        ] {
            let found = origin(&mut runs, other.as_bytes(), NOW, later);
            assert_eq!(found, Origin::Copy, "{other}");
        }
    }

    #[test]
    fn what_is_from_before_there_were_marks_is_good_for_as_long_as_it_lasts() {
        let (mut runs, log) = started(NOW);
        for after_a_restart in [false, true] {
            if after_a_restart {
                runs = Runs::new(NOW + 100);
                runs.learn(&log, None);
            }
            let now = NOW + 200;
            assert_eq!(origin(&mut runs, JSON, NOW - 1, now), Origin::Older);
            assert_eq!(origin(&mut runs, JSON, NOW, now), Origin::Copy);
            // Somebody with the keys says that it is old, and good for ever.
            let later = NOW + TTL;
            assert_eq!(origin(&mut runs, JSON, NOW - 1, later), Origin::Unknown);
        }
    }

    /// One instance after the other gets this version.
    #[test]
    fn an_instance_that_marks_nothing_yet_counts_if_it_was_there_in_time() {
        let actions = |event: Option<Event>| event.map(|e| e.action);
        let (mut runs, mut records) = started(NOW);
        let begun = Event::new("system", AUDIT_LOG_BEGUN, Outcome::Success);
        runs.look_for_others(&begun.action, &begun.details);
        records.extend(log(vec![(NOW, begun)]));
        // The first minute, it may be there or not. Whoever asks can ask again.
        let (last, over) = (NOW + KNOWN_WITHIN_SECS - 1, NOW + KNOWN_WITHIN_SECS);
        assert_eq!(origin(&mut runs, JSON, NOW, last), Origin::Unknown);
        assert_eq!(origin(&mut runs, JSON, NOW, over), Origin::Copy);

        let seen = NOW + DAY - 1;
        let event = runs.hear_of_older("old", seen).unwrap();
        assert_eq!(event.action, RUN_ELSEWHERE);
        records.extend(log(vec![(seen, event)]));
        assert_eq!(runs.hear_of_older("old", seen + 1), None);
        assert_eq!(origin(&mut runs, JSON, seen, seen + 1), Origin::Older);
        // It was last seen a second later.
        let end = seen + 1 + KNOWN_WITHIN_SECS;
        for (made_at, found) in [(end - 1, Origin::Older), (end, Origin::Copy)] {
            assert_eq!(origin(&mut runs, JSON, made_at, end + 100), found);
        }
        let late = end + TTL;
        assert_eq!(origin(&mut runs, JSON, end - 1, late), Origin::Unknown);

        // Whoever says so later isn't believed, but others hear of it, once.
        let later = NOW + 2 * DAY;
        let joined = Some(INSTANCE_JOINED.into());
        let event = runs.hear_of_older("thief", later);
        records.extend(log(vec![(later, event.clone().unwrap())]));
        assert_eq!(actions(event), joined);
        assert_eq!(runs.hear_of_older("thief", later), None);
        assert_eq!(origin(&mut runs, JSON, later, later), Origin::Copy);

        // The same after a restart. The one that was there still may be.
        let mut runs = Runs::new(later);
        runs.learn(&records, None);
        assert_eq!(runs.hear_of_older("thief", later), None);
        assert_eq!(origin(&mut runs, JSON, later, later), Origin::Unknown);
        let known = later + KNOWN_WITHIN_SECS;
        assert_eq!(origin(&mut runs, JSON, later, known), Origin::Copy);
        assert_eq!(runs.hear_of_older("old", known), None);
        assert_eq!(origin(&mut runs, JSON, later, known), Origin::Older);
        assert_eq!(actions(runs.hear_of_older("other", known)), joined);

        // It has to get this version as well. Until then it counts, but not for ever.
        let over = NOW + 7 * DAY;
        assert_eq!(runs.hear_of_older("old", over - 1), None);
        assert!(runs.may_be_older(over));
        let end = over - 1 + FORGOTTEN_AFTER_SECS;
        assert_eq!(actions(runs.hear_of_older("old", over)), joined);
        assert_eq!(runs.hear_of_older("old", over + 1), None);
        assert_eq!(
            [end - 1, end].map(|at| runs.may_be_older(at)),
            [true, false]
        );
        assert_eq!(origin(&mut runs, JSON, over + 60, over + 60), Origin::Copy);
    }

    /// Nobody was there before the first one of this version. So whoever says that they have an
    /// earlier one wants something else.
    #[test]
    fn the_first_of_all_instances_knows_that_there_is_no_earlier_version() {
        let found = |what: &str, ids: bool| {
            let event = Event::new("system", RECORDS_FOUND, Outcome::Success);
            let event = event.detail("what", what);
            if ids {
                event.detail("ids", "a=1=b")
            } else {
                event
            }
        };
        let started_before = Event::new("system", STARTED, Outcome::Success);
        for (event, may_be_there) in [
            (None, false),
            (Some(found("everything", false)), false),
            (Some(found("later", true)), false),
            (Some(found(FIRST, true)), true),
            (Some(started_before), true),
        ] {
            let mut events = vec![(NOW + 1, Runs::new(NOW).to_record().unwrap())];
            events.splice(0..0, event.map(|e| (NOW, e)));
            let mut runs = Runs::new(NOW + 2);
            runs.learn(&log(events), None);
            let heard = runs.hear_of_older("old", NOW + 3).unwrap();
            let expected = [INSTANCE_JOINED, RUN_ELSEWHERE][usize::from(may_be_there)];
            assert_eq!(heard.action, expected);
            assert_eq!(runs.may_be_older(NOW + 4), may_be_there);
            // If there is no other instance, nobody has to be asked.
            runs.are_alone(true);
            assert!(!runs.may_be_older(NOW + 4));
        }
        // This version has started before, and not an earlier one.
        let events = vec![
            (NOW, Runs::new(NOW).to_record().unwrap()),
            (NOW, Event::new("system", STARTED, Outcome::Success)),
        ];
        let mut runs = Runs::new(NOW + 2);
        runs.learn(&log(events), None);
        assert!(!runs.may_be_older(NOW + 2));
    }

    #[test]
    fn the_mark_of_a_version_is_good_for_that_one_only() {
        let (mut runs, _) = started(NOW);
        let (other, _) = started(NOW);
        let mark = other.mark_version("one");
        assert!(!runs.has_signed(&mark, "one"));
        runs.hear(&other.began("other".into()), None, NOW);
        assert!(runs.has_signed(&mark, "one") && !runs.has_signed(&mark, "two"));
        let own = runs.mark_version("one");
        assert!(runs.has_signed(&own, "one"));
        // Not one of something else, nor what is no mark at all.
        let (run, signature) = mark.split_once('.').unwrap();
        let of_own = own.split_once('.').unwrap().1;
        let token = String::from_utf8(other.mark(b"{\"one\"}")).unwrap();
        let token = token.split_once(FIELD).unwrap().1.trim_end_matches("\"}");
        for made_up in ["", ".", run, signature, &format!("{run}.{of_own}"), token] {
            assert!(!runs.has_signed(made_up, "one"), "{made_up}");
        }
        // Whoever knows that nobody else is there goes by its own only.
        runs.are_alone(true);
        assert!(!runs.has_signed(&mark, "one") && runs.has_signed(&own, "one"));
        assert_eq!(
            origin(&mut runs, &other.mark(JSON), NOW, NOW),
            Origin::Unknown
        );
        assert!(!runs.is_by_a_keeper(&other.mark(JSON)));
        assert!(runs.is_by_a_keeper(&runs.mark(JSON)));
        assert!(!runs.is_made_up(NOW + DAY), "it was there once");
        assert_eq!(
            [run, own.split_once('.').unwrap().0].map(|r| runs.key_of(r).is_some()),
            [false, true]
        );
    }

    /// The log ends where the backup was made. IAMS went on after that.
    #[test]
    fn a_log_from_a_backup_does_not_know_everybody() {
        let (_, mut records) = started(NOW);
        let restored = Event::new("system", BACKUP_RESTORED, Outcome::Success);
        records.extend(log(vec![(NOW + DAY, restored)]));
        let forgotten = started(NOW + 5).0.mark(JSON);
        let mut runs = Runs::new(NOW + DAY);
        runs.learn(&records, None);
        for (made_at, is_made_up) in [(NOW + DAY - 1, false), (NOW + DAY, true)] {
            let found = origin(&mut runs, &forgotten, made_at, NOW + DAY);
            assert_eq!(found, Origin::Unknown);
            assert_eq!(runs.is_made_up(NOW + 2 * DAY), is_made_up);
        }
    }

    #[test]
    fn earlier_runs_and_those_of_others_are_known() {
        let (first, log_of_one) = started(NOW);
        let (second, _) = started(NOW);
        let (a, b) = (first.mark(JSON), second.mark(JSON));
        let mut runs = Runs::new(NOW + 10);
        runs.learn(&log_of_one, Some("one"));
        assert_eq!(origin(&mut runs, &a, NOW, NOW + 10), Origin::Keeper);
        assert_eq!(origin(&mut runs, &b, NOW, NOW + 10), Origin::Unknown);
        let events = runs.hear(&second.began("two".into()), Some("one"), NOW + 11);
        assert_eq!(origin(&mut runs, &b, NOW, NOW + 11), Origin::Keeper);
        assert!(!runs.is_made_up(NOW + DAY));
        let again = runs.hear(&second.began("two".into()), Some("one"), NOW + 12);
        assert_eq!(again, []);

        // That is in its log, for the next start.
        let mut records = log_of_one.clone();
        records.extend(log(events.into_iter().map(|e| (NOW + 11, e)).collect()));
        let mut runs = Runs::new(NOW + 20);
        runs.learn(&records, Some("one"));
        for marked in [&a, &b] {
            assert_eq!(origin(&mut runs, marked, NOW, NOW + 20), Origin::Keeper);
        }
        // Others hear of its own, but not of theirs.
        let told: Vec<_> = runs.untold();
        assert_eq!(told, [first.began("one".into())]);
        assert_eq!(runs.untold(), []);
        let mut much_later = Runs::new(NOW + 8 * DAY);
        much_later.learn(&records, Some("one"));
        assert_eq!(much_later.untold(), []);
        assert_eq!(origin(&mut much_later, &a, NOW, NOW), Origin::Keeper);
    }

    #[test]
    fn whoever_makes_up_a_key_keeper_is_noticed_a_minute_later() {
        let (mut runs, _) = started(NOW);
        let (stranger, _) = started(NOW);
        let (made_up, later) = (stranger.mark(JSON), NOW + KNOWN_WITHIN_SECS);
        // Nobody can know who was there before the log was.
        assert_eq!(origin(&mut runs, &made_up, NOW - 1, NOW), Origin::Unknown);
        assert!(!runs.is_made_up(later));

        assert_eq!(origin(&mut runs, &made_up, NOW, NOW), Origin::Unknown);
        assert_eq!(origin(&mut runs, &made_up, NOW, NOW + 30), Origin::Unknown);
        assert!(!runs.is_made_up(later - 1));
        assert!(runs.is_made_up(later));
        assert!(!runs.is_made_up(later));

        for n in 0..MOST_STRANGE + 5 {
            let json = format!("{{\"a\":1{FIELD}{n}.AAAA\"}}");
            origin(&mut runs, json.as_bytes(), NOW, NOW);
        }
        assert_eq!(runs.strange.len(), MOST_STRANGE);
    }

    #[test]
    fn a_new_instance_is_no_secret() {
        let actions =
            |events: Vec<Event>| -> Vec<String> { events.into_iter().map(|e| e.action).collect() };
        let hear = |runs: &mut Runs, name: &str, now| {
            let began = started(now).0.began(name.into());
            actions(runs.hear(&began, Some("one"), now))
        };
        let (mut runs, log) = started(NOW);
        // It has just been made, and hears of those that were there.
        assert_eq!(hear(&mut runs, "two", NOW + 5), [RUN_ELSEWHERE]);
        let later = NOW + DAY;
        assert_eq!(hear(&mut runs, "two", later), [RUN_ELSEWHERE]);
        let joined = [RUN_ELSEWHERE, INSTANCE_JOINED];
        assert_eq!(hear(&mut runs, "three", later), joined);
        assert_eq!(hear(&mut runs, "three", later), [RUN_ELSEWHERE]);
        // Somebody has a copy of this very folder.
        for _ in 0..2 {
            let twice = [RUN_ELSEWHERE, INSTANCE_TWICE];
            assert_eq!(hear(&mut runs, "one", later), twice);
        }
        let mut again = Runs::new(later);
        again.learn(&log, Some("one"));
        assert_eq!(hear(&mut again, "three", later), joined);
    }
}
