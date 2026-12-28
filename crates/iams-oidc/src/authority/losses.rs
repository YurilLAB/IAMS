//! What the store has lost.
//!
//! Nothing in IAMS deletes an account, a role or an application. If one isn't in the
//! store any more, somebody has taken it out there, or has put an older copy of the store
//! in its place. IAMS would go on without a word, and whoever is missing hears that their
//! password is wrong. So whoever has the store lists what is in it, at the start and now
//! and then, and this compares it with the audit log.
//!
//! Something can be signed that the store never gets, because it is out of reach at that
//! moment, or because the name is taken. So nobody misses a record that nobody has ever
//! seen, and one older version is no reason to think that the whole store is older.
//! It is if the store doesn't have any of the last changes.
//!
//! While IAMS is running, it is easier: whoever has saved something has said so. If the
//! store had newer versions of several accounts, it is older. If it is only one, that
//! is on record for the account.
//!
//! There can also be more than the log knows: a version that this instance hasn't signed.
//! Another instance has, or somebody else who has the master key, and then the log at
//! least says when the store had it for the first time. Such a record can claim to be
//! from any time it likes.
//!
//! An older copy of the store together with the log fits. That can only show by the time
//! that has passed since the last line of the log.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};

use iams_audit::{Event, Outcome, Record};
use iams_core::store::{Listed, RecordKind};
use iams_core::{Contents, RoleId, UserId};
use iams_crypto::{b64, hash};

use super::compared::{
    EVERYTHING, FoundOne, LONGEST_ID, RECORDS_FOUND, STORE_ACCEPTED, Signing, all, found,
    found_everything, found_in, ids_in, in_lists, seen_in,
};
use super::newest::PutBack;
use super::records::{self, Change};
use crate::defence::{
    ACCOUNT_ENABLED, AFTER_A_RESTART, BACKUP_RESTORED, COUNTS, LET_IN, LONG_SILENCE, RECORDS_GONE,
    STORE_OLDER,
};

/// If the machine stops, what was signed at the last moment may never get there.
const LAST_MOMENT_SECS: u64 = 10;
/// So many of the last changes have to be missing. One can go wrong.
const MISSING_AT_LEAST: usize = 2;
/// Longer than anybody needs to restart a machine.
const LONG_SILENCE_SECS: u64 = 24 * 60 * 60;
/// Whoever can write to the store can add rows, too.
const MOST_UNKNOWN: usize = 1_000_000;
/// Names in the log and in e-mails.
const MOST_NAMES: usize = 10;
/// Records in one list that the keeper wants to have a look at. The next one has more.
const MOST_STRANGE: usize = 1000;

/// There can be a million accounts.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Id {
    Account(UserId),
    Role(RoleId),
    Application(Box<str>),
}

impl Id {
    fn new(kind: RecordKind, id: &str) -> Option<Self> {
        Some(match kind {
            RecordKind::Account => Self::Account(id.parse().ok()?),
            RecordKind::Role => Self::Role(id.parse().ok()?),
            RecordKind::Application => Self::Application(id.into()),
        })
    }

    fn kind(&self) -> RecordKind {
        match self {
            Self::Account(_) => RecordKind::Account,
            Self::Role(_) => RecordKind::Role,
            Self::Application(_) => RecordKind::Application,
        }
    }
}

impl std::fmt::Display for Id {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Account(id) => id.fmt(f),
            Self::Role(id) => id.fmt(f),
            Self::Application(id) => id.fmt(f),
        }
    }
}

/// What is known about one record.
#[derive(Debug, Default)]
struct Known {
    name: Option<Box<str>>,
    /// Something shows that the store has had it since this time at least. 0 is before
    /// the last list, or before the start.
    there_since: Option<u64>,
    /// The last version before the start, and when that was signed. 0 if nobody would
    /// miss it.
    before: (u64, u64),
    /// It is on record that it is gone.
    is_told: bool,
    /// The last list that it was in.
    listed: u32,
    /// The version in the first one.
    first_listed: u64,
}

/// A part of a list of everything in the store.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StoreList {
    /// This is the first part.
    pub begins: bool,
    /// What there is.
    pub records: Vec<(RecordKind, Listed)>,
    /// This was the last part.
    pub ends: bool,
}

/// Compares what is there with what should be.
#[derive(Debug, Default)]
pub(super) struct Losses {
    known: HashMap<Id, Known>,
    /// How many of them were in the log at the start.
    on_record: usize,
    /// Which list this is, and when it was begun.
    list: Option<(u32, u64)>,
    lists: u32,
    /// The versions that the log knows, see [`in_short`].
    versions: HashSet<[u8; 16]>,
    /// Those of which it only knows the number, see [`by_number`].
    numbers: HashSet<[u8; 16]>,
    /// The log has said what was there when it began to say so.
    has_begun: bool,
    /// How many records this list has, and how many of them are strange.
    in_list: (usize, usize),
    /// Accounts in this list of which the store has had a newer version.
    put_back: Vec<PutBack>,
    /// The last line of the log before the start that a server wrote, and whether that
    /// says that it ended.
    last: Option<(u64, bool)>,
}

/// What comes of a part of a list.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Compared {
    /// For the log.
    pub(super) events: Vec<Event>,
    /// The log doesn't know these versions. Whoever has the store should
    /// [show](Losses::look_at) them.
    pub(super) strange: Vec<(RecordKind, String)>,
    /// What is in `events` is about these, too.
    pub(super) put_back: Vec<PutBack>,
}

/// Which version it is, by its fingerprint.
fn in_short(fingerprint: &str) -> Option<[u8; 16]> {
    b64::decode(fingerprint)?.first_chunk().copied()
}

/// The same for what an earlier version of IAMS has put on record. Whoever has the master
/// key can sign something else under that number, so these only count until the log says
/// which ones the store has.
fn by_number(kind: RecordKind, id: &str, serial: u64) -> [u8; 16] {
    let hash = hash::sha256(format!("{kind} {id} {serial}"));
    *hash.first_chunk().expect("32 are more than 16")
}

impl Losses {
    /// Everything that the log has to say about it.
    pub(super) fn on_record(log: &[Record]) -> Self {
        let mut losses = Self::default();
        for record in log {
            losses.learn_from(record);
        }
        losses.on_record = losses.known.len();
        losses.last = last_of_a_server(log);
        losses
    }

    fn learn_from(&mut self, record: &Record) {
        if record.outcome == Outcome::Success && record.action == STORE_ACCEPTED {
            for (kind, id, serial) in ids_in(record) {
                let version = serial.map(|serial| by_number(kind, &id, serial));
                self.numbers.extend(version);
                let known = Id::new(kind, &id).and_then(|id| self.known.get_mut(&id));
                match (known, serial) {
                    (Some(known), Some(serial)) => known.before.0 = serial,
                    (Some(known), None) => known.is_told = true,
                    (None, _) => {}
                }
            }
            return;
        }
        if record.action == RECORDS_GONE {
            for (kind, id, _) in ids_in(record) {
                let known = Id::new(kind, &id).and_then(|id| self.known.get_mut(&id));
                known.into_iter().for_each(|k| k.is_told = true);
            }
            return;
        }
        if record.action == RECORDS_FOUND && record.outcome == Outcome::Success {
            let what = record.details.get("what").map(String::as_str);
            if what == Some(EVERYTHING) {
                self.has_begun = true;
                self.numbers.clear();
            }
            for one in found_in(record) {
                self.versions.extend(in_short(one.fingerprint));
                if let Some(id) = Id::new(one.kind, one.id) {
                    let known = self.known.entry(id).or_default();
                    (known.there_since, known.is_told) = (Some(0), false);
                }
            }
            return;
        }
        if record.action == STORE_OLDER {
            // That is what counts now.
            self.known.values_mut().for_each(|k| k.before.0 = 0);
            return;
        }
        for id in seen_in(record) {
            for kind in RecordKind::ALL {
                let known = Id::new(kind, id).and_then(|id| self.known.get_mut(&id));
                known.into_iter().for_each(|k| k.there_since = Some(0));
            }
        }
        if let Some(signing) = Signing::of(record)
            && let Some(known) = self.signed(&signing, 0)
            // Somebody has used the account at the last moment, so nothing came of it.
            && !signing.changes.split(", ").any(|c| c == Change::Unused.to_string())
        {
            known.before = known.before.max((signing.serial, signing.at));
        }
    }

    /// Something was signed just now, here or elsewhere.
    pub(super) fn hear(&mut self, record: &Record) {
        if let Some(signing) = Signing::of(record) {
            self.signed(&signing, record.ts);
        }
    }

    /// The store has got this account.
    pub(super) fn is_saved(&mut self, id: UserId, now: u64) {
        let known = self.known.entry(Id::Account(id)).or_default();
        known.there_since.get_or_insert(now);
        known.is_told = false;
    }

    fn signed(&mut self, signing: &Signing<'_>, now: u64) -> Option<&mut Known> {
        let id = Id::new(signing.kind, signing.id)?;
        match signing.fingerprint {
            Some(fingerprint) => self.versions.extend(in_short(fingerprint)),
            None => {
                let version = by_number(signing.kind, signing.id, signing.serial);
                self.numbers.insert(version);
            }
        }
        let known = self.known.entry(id).or_default();
        if let Some(name) = signing.name {
            known.name = Some(name.into());
        }
        if signing.changes != records::CREATED && signing.changes != records::FOUND {
            // Whoever changes it has got it from the store.
            known.there_since.get_or_insert(now);
            known.is_told = false;
        }
        Some(known)
    }

    /// The store has these, and has had a newer version of some. What is gone comes out
    /// once it was all of it.
    pub(super) fn list(&mut self, part: StoreList, put_back: Vec<PutBack>, now: u64) -> Compared {
        if part.begins {
            self.lists += 1;
            self.list = Some((self.lists, now));
            self.in_list = (0, 0);
            self.put_back.clear();
        }
        let mut compared = Compared::default();
        let Some((number, began)) = self.list else {
            return compared;
        };
        self.in_list.0 += part.records.len();
        self.put_back.extend(put_back);
        self.find_new(&part.records, &mut compared);
        for (kind, one) in part.records {
            let Some(id) = Id::new(kind, &one.id) else {
                continue;
            };
            if self.known.len() >= self.on_record + MOST_UNKNOWN && !self.known.contains_key(&id) {
                continue;
            }
            let known = self.known.entry(id).or_default();
            if number == 1 {
                known.first_listed = one.serial;
            }
            (known.there_since, known.is_told, known.listed) = (Some(0), false, number);
        }
        if !part.ends {
            return compared;
        }
        self.list = None;
        if !std::mem::replace(&mut self.has_begun, true) {
            compared.events.push(found_everything(self.in_list.0));
        }
        let mut older = (number == 1).then(|| self.older()).flatten();
        let put_back = std::mem::take(&mut self.put_back);
        if put_back.len() >= MISSING_AT_LEAST {
            older =
                put_back.iter().map(|p| p.since).min().map(|since| {
                    store_older(put_back.len(), since).detail(COUNTS, AFTER_A_RESTART)
                });
            compared.put_back = put_back;
        } else {
            // Whoever sees the account can say whose it is.
            let one = put_back
                .iter()
                .map(|p| (RecordKind::Account, p.id.to_string()));
            compared.strange.extend(one);
        }
        let gone = self.gone(number, began);
        compared.events.extend(older.into_iter().chain(gone));
        compared
    }

    /// Versions that the log doesn't know. In the first list ever, that is no surprise.
    fn find_new(&mut self, there: &[(RecordKind, Listed)], compared: &mut Compared) {
        let mut new = Vec::new();
        for (kind, one) in there {
            let fingerprint = hash::fingerprint(&one.signature);
            let version = in_short(&fingerprint);
            // Not signed at all is nothing new.
            if one.signature.is_empty()
                || version.is_some_and(|v| self.versions.contains(&v))
                || (self.has_begun
                    && self.numbers.contains(&by_number(*kind, &one.id, one.serial)))
                // Lines of the log are separated by these.
                || one.id.contains([' ', '='])
                || one.id.len() > LONGEST_ID
            {
                continue;
            }
            if self.has_begun {
                if self.in_list.1 < MOST_STRANGE {
                    self.in_list.1 += 1;
                    compared.strange.push((*kind, one.id.clone()));
                }
            } else if self.versions.len() < self.on_record + MOST_UNKNOWN {
                self.versions.extend(version);
                new.push((*kind, one, fingerprint));
            }
        }
        let new: Vec<_> = new
            .iter()
            .map(|(kind, one, fingerprint)| FoundOne {
                kind: *kind,
                id: &one.id,
                serial: one.serial,
                fingerprint,
            })
            .collect();
        compared.events = found(&new, true);
    }

    /// These were strange, and they are genuine. Whoever has signed them, the log knows
    /// them from now on.
    pub(super) fn look_at(&mut self, genuine: &Contents) -> Vec<Event> {
        let mut new = all(genuine);
        new.retain(|one| {
            let version = in_short(&one.fingerprint);
            let number = by_number(one.kind, &one.id, one.serial);
            version.is_some_and(|v| self.versions.insert(v)) && !self.numbers.contains(&number)
        });
        let new: Vec<_> = new
            .iter()
            .map(|one| FoundOne {
                kind: one.kind,
                id: &one.id,
                serial: one.serial,
                fingerprint: &one.fingerprint,
            })
            .collect();
        found(&new, false)
    }

    /// Whether the store is older than the log.
    fn older(&self) -> Option<Event> {
        let (last, _) = self.last?;
        let is_settled = |at: u64| at.saturating_add(LAST_MOMENT_SECS) <= last;
        let all = self.known.values();
        let all = all.filter(|k| k.before.0 > 0 && is_settled(k.before.1));
        // Nobody can say whether it was ever there, or everybody knows that it is gone.
        let all = all.filter(|k| k.there_since.is_some() && !k.is_told);
        let mut all: Vec<_> = all
            .map(|k| (k.before.1, k.first_listed < k.before.0))
            .collect();
        // If there are several in one second and the store has one of them, it isn't older.
        all.sort_unstable_by_key(|(at, is_missing)| (Reverse(*at), *is_missing));
        let missing = all.iter().take_while(|(_, is_missing)| *is_missing);
        let missing: Vec<_> = missing.map(|(at, _)| *at).collect();
        let since = missing
            .last()
            .filter(|_| missing.len() >= MISSING_AT_LEAST)?;
        Some(store_older(missing.len(), *since))
    }

    /// What is gone, and nobody knows yet.
    fn gone(&mut self, number: u32, began: u64) -> Vec<Event> {
        let is_gone = |k: &Known| {
            // Something new can come before the place where the list is by then.
            k.there_since.is_some_and(|since| since < began) && !k.is_told && k.listed != number
        };
        let gone = self.known.iter_mut().filter(|(_, k)| is_gone(k));
        let mut gone: Vec<_> = gone
            .map(|(id, known)| {
                known.is_told = true;
                (id.clone(), known.name.clone())
            })
            .collect();
        gone.sort_unstable();
        let mut events = Vec::new();
        for of_a_kind in gone.chunk_by(|(a, _), (b, _)| a.kind() == b.kind()) {
            let names = of_a_kind.iter().filter_map(|(_, name)| name.as_deref());
            let names: Vec<_> = names.take(MOST_NAMES).collect();
            for ids in in_lists(of_a_kind.iter().map(|(id, _)| id.to_string())) {
                let event = Event::new("system", RECORDS_GONE, Outcome::Failure)
                    .detail("kind", of_a_kind[0].0.kind())
                    .detail("records", of_a_kind.len())
                    .detail("names", names.join(", "))
                    .detail("ids", ids);
                events.push(event);
            }
        }
        events
    }

    /// How long nobody has written to the log, if that is strange. To be asked at the
    /// start, before anybody writes to it.
    pub(super) fn silence(&self, now: u64) -> Option<Event> {
        let (last, has_ended) = self.last?;
        (last.saturating_add(LONG_SILENCE_SECS) <= now).then(|| {
            Event::new("system", LONG_SILENCE, Outcome::Success)
                .detail("last", last)
                .detail("ended", has_ended)
        })
    }
}

fn store_older(changes: usize, since: u64) -> Event {
    Event::new("system", STORE_OLDER, Outcome::Failure)
        .detail("changes", changes)
        .detail("since", since)
}

/// The last line that a server has written, and not a command that somebody used after
/// they had put back an older copy, for example. Nothing if this is a backup that was just
/// restored: they know what they do.
fn last_of_a_server(log: &[Record]) -> Option<(u64, bool)> {
    let is_of_a_command = |r: &Record| {
        [
            ACCOUNT_ENABLED,
            LET_IN,
            super::compared::RECORDS_SIGNED,
            STORE_ACCEPTED,
        ]
        .contains(&&*r.action)
            || (r.actor == "system" && Signing::of(r).is_some())
    };
    let last = log.iter().rfind(|r| !is_of_a_command(r))?;
    (last.action != BACKUP_RESTORED).then(|| (last.ts, last.action == "system.stop"))
}

#[cfg(test)]
mod tests {
    use super::super::compared::{Difference, Finding, NAME, RECORDS_SIGNED, accepted};
    use super::super::newest::{ELSEWHERE, SIGNED};
    use super::*;
    use iams_audit::{AuditLog, MemorySink};
    use iams_core::Contents;

    fn listed(id: &str, serial: u64) -> Listed {
        Listed {
            id: id.into(),
            serial,
            signature: format!("{id} {serial}"),
        }
    }

    /// An audit log, and a store.
    struct Site {
        log: AuditLog,
        records: Vec<Record>,
        store: Vec<(RecordKind, Listed)>,
        losses: Losses,
    }

    impl Site {
        fn new() -> Self {
            Self {
                log: AuditLog::new([1; 32], Box::new(MemorySink::default()), None),
                records: Vec::new(),
                store: Vec::new(),
                losses: Losses::default(),
            }
        }

        fn add(&mut self, at: u64, event: Event) {
            let record = self.log.record(at, event).unwrap();
            self.losses.hear(&record);
            self.records.push(record);
        }

        /// The authority signs it, and the store gets it unless something goes wrong.
        fn sign(&mut self, at: u64, id: &str, changes: &str, is_saved: bool) {
            let kind = match id.parse::<UserId>() {
                Ok(_) => RecordKind::Account,
                Err(_) => RecordKind::Application,
            };
            let event = Event::new("admin", SIGNED, Outcome::Success)
                .target(id)
                .detail("kind", kind)
                .detail("changes", changes)
                .detail("serial", at);
            self.add(
                at,
                match changes {
                    records::CREATED => event.detail(NAME, format!("name of {id}")),
                    _ => event,
                },
            );
            if is_saved {
                self.store.retain(|(_, l)| l.id != id);
                self.store.push((kind, listed(id, at)));
            }
        }

        fn use_it(&mut self, at: u64, id: &str) {
            self.add(at, Event::new(id, "auth.login", Outcome::Success));
        }

        fn start(&mut self) {
            self.losses = Losses::on_record(&self.records);
        }

        /// List everything, and put on record what comes of it.
        fn list(&mut self, now: u64) -> Vec<String> {
            let events = self.losses.list(
                StoreList {
                    begins: true,
                    records: self.store.clone(),
                    ends: true,
                },
                Vec::new(),
                now,
            );
            let events = events.events;
            let says = events.iter().filter_map(|e| {
                let detail = |name| e.details.get(name).map_or("", String::as_str);
                Some(match &*e.action {
                    STORE_OLDER => format!("{} older since {}", detail("changes"), detail("since")),
                    RECORDS_GONE => detail("ids").to_string(),
                    RECORDS_FOUND => return None,
                    other => panic!("{other}"),
                })
            });
            let says = says.collect();
            events.into_iter().for_each(|event| self.add(now, event));
            says
        }
    }

    const NOTHING: [&str; 0] = [];

    #[test]
    fn what_is_gone_is_said_once() {
        let mut site = Site::new();
        let (alice, bob) = (
            UserId::generate().to_string(),
            UserId::generate().to_string(),
        );
        site.sign(100, &alice, records::CREATED, true);
        site.sign(100, &bob, records::CREATED, true);
        site.sign(100, "app", records::CREATED, true);
        // The name was taken, or the store was out of reach.
        site.sign(100, "never", records::CREATED, false);
        site.use_it(101, &alice);
        site.add(102, Event::new("app", "oauth.token", Outcome::Success));
        site.start();
        assert_eq!(site.list(1000), NOTHING);
        site.store.retain(|(_, l)| l.id != alice);
        assert_eq!(site.list(2000), [&*alice]);
        let said = &site.records.last().unwrap().details;
        assert_eq!(said["names"], format!("name of {alice}"));
        assert_eq!((&*said["records"], &*said["kind"]), ("1", "account"));
        assert_eq!(site.list(3000), NOTHING);
        // Nobody has used Bob's account, but it was in a list.
        site.store.clear();
        assert_eq!(site.list(4000), [&*bob, "app"]);
        site.start();
        assert_eq!(site.list(5000), NOTHING, "it is in the log");

        // It comes back, and is gone again.
        let app = |id: &str| (RecordKind::Application, listed(id, 100));
        site.store.push(app("app"));
        assert_eq!(site.list(6000), NOTHING);
        site.store.clear();
        assert_eq!(site.list(7000), ["app"]);
        // Or somebody has changed it since.
        site.sign(8000, "app", "secret", false);
        site.start();
        assert_eq!(site.list(9000), ["app"]);
        // Not even IAMS knew of this one.
        site.store.push(app("planted"));
        assert_eq!(site.list(10_000), NOTHING);
        site.store.clear();
        assert_eq!(site.list(11_000), ["planted"]);
    }

    /// Nobody has to use a new account, and no list has to have it, until it is missed.
    #[test]
    fn what_was_saved_since_the_last_list_is_missed() {
        let mut site = Site::new();
        let ids = [(); 2].map(|()| UserId::generate());
        for id in ids {
            site.sign(100, &id.to_string(), records::CREATED, false);
        }
        assert_eq!(site.list(1000), NOTHING);
        site.losses.is_saved(ids[0], 1000);
        assert_eq!(site.list(1000), NOTHING, "it may have come after its place");
        assert_eq!(site.list(1001), [ids[0].to_string()]);
        assert_eq!(site.list(1002), NOTHING);
        site.losses.is_saved(ids[0], 1003);
        assert_eq!(site.list(1004), [ids[0].to_string()]);
    }

    #[test]
    fn a_start_goes_by_the_log() {
        let mut site = Site::new();
        let all: Vec<_> = (0..4).map(|_| UserId::generate().to_string()).collect();
        for id in &all {
            site.sign(100, id, records::CREATED, true);
        }
        site.use_it(101, &all[0]);
        let changed = Event::new("admin", "admin.user_created", Outcome::Success);
        site.add(101, changed.target(&all[1]));
        let enabled = Event::new("system", ACCOUNT_ENABLED, Outcome::Success);
        site.add(101, enabled.target(&all[2]));
        site.store.clear();
        site.start();
        let mut gone = all[..3].to_vec();
        gone.sort();
        assert_eq!(
            site.list(1000),
            [gone.join(" ")],
            "nothing says that there was a fourth"
        );
    }

    #[test]
    fn a_list_counts_once_it_is_complete() {
        let mut site = Site::new();
        site.sign(100, "app", records::CREATED, true);
        site.sign(100, "other", records::CREATED, true);
        assert_eq!(site.list(1000), NOTHING);
        let part = |begins, ids: &[&str], ends| StoreList {
            begins,
            records: ids
                .iter()
                .map(|id| (RecordKind::Application, listed(id, 100)))
                .collect(),
            ends,
        };
        let gone = |losses: &mut Losses, part, now| {
            let mut events = losses.list(part, Vec::new(), now).events;
            events.retain(|e| e.action == RECORDS_GONE);
            events.len()
        };
        let losses = &mut site.losses;
        assert_eq!(gone(losses, part(true, &["app"], false), 2000), 0);
        // The store didn't answer any more, and an hour later it does.
        assert_eq!(gone(losses, part(true, &["app"], false), 3000), 0);
        assert_eq!(gone(losses, part(false, &["other"], false), 3000), 0);
        assert_eq!(gone(losses, part(false, &[], true), 3000), 0);
        // There is no list to go on with.
        assert_eq!(gone(losses, part(false, &[], true), 3000), 0);
        // What was in the last one doesn't count for this one.
        assert_eq!(gone(losses, part(true, &["app"], false), 4000), 0);
        assert_eq!(gone(losses, part(false, &[], true), 4000), 1);

        // Something new can come before the place where the list is by then.
        assert_eq!(gone(losses, part(true, &["app", "other"], false), 5000), 0);
        site.sign(5000, "a", records::CREATED, true);
        site.sign(5000, "a", "secret", true);
        assert_eq!(gone(&mut site.losses, part(false, &[], true), 5001), 0);
        site.store.retain(|(_, l)| l.id != "a");
        assert_eq!(site.list(6000), ["a"]);
    }

    #[test]
    fn a_line_of_the_log_has_only_so_many() {
        let mut site = Site::new();
        for n in 0..250 {
            site.sign(100, &format!("app{n:03}"), "secret", true);
        }
        site.use_it(200, "somebody");
        site.start();
        site.store.clear();
        let mut said = site.list(1000);
        assert_eq!(said.remove(0), "250 older since 100");
        assert_eq!(said.len(), 3);
        assert_eq!(said[2].split(' ').count(), 50);
        let gone = site.records.iter().filter(|r| r.action == RECORDS_GONE);
        assert!(gone.clone().all(|r| r.details["records"] == "250"));
        site.start();
        assert_eq!(site.list(2000), NOTHING);
    }

    /// Whoever has saved something has said so. That is enough while IAMS is running.
    #[test]
    fn older_versions_are_noticed_at_once() {
        let mut site = Site::new();
        let ids = [(); 3].map(|()| UserId::generate());
        for id in ids {
            site.sign(100, &id.to_string(), "password", true);
        }
        assert_eq!(site.list(1000), NOTHING);
        let put_back = |n: usize| PutBack {
            id: ids[n],
            had: 100,
            since: 300 - n as u64,
        };
        let part = |begins, ends| StoreList {
            begins,
            records: Vec::new(),
            ends,
        };
        // One of them is a matter of that account.
        let losses = &mut site.losses;
        let compared = losses.list(part(true, true), vec![put_back(0)], 2000);
        assert_eq!(
            compared.strange,
            [(RecordKind::Account, ids[0].to_string())]
        );
        assert!(compared.put_back.is_empty());
        let is_older = |e: &&Event| e.action == STORE_OLDER;
        assert_eq!(compared.events.iter().filter(is_older).count(), 0);
        // What an incomplete list had doesn't count for the next one.
        losses.list(part(true, false), vec![put_back(2)], 3000);
        losses.list(part(true, false), vec![put_back(0)], 4000);
        losses.list(part(false, false), Vec::new(), 4000);
        let compared = losses.list(part(false, true), vec![put_back(1)], 4000);
        assert!(compared.strange.is_empty());
        assert_eq!(compared.put_back, [put_back(0), put_back(1)]);
        let older: Vec<_> = compared.events.iter().filter(is_older).cloned().collect();
        let [older] = &older[..] else {
            panic!("{older:?}")
        };
        assert_eq!(
            (&*older.details["changes"], &*older.details["since"]),
            ("2", "299")
        );
        assert_eq!(older.details[COUNTS], AFTER_A_RESTART);

        // The next start doesn't say the same again.
        for (_, one) in &mut site.store {
            one.serial = 50;
        }
        site.use_it(500, "somebody");
        site.start();
        assert_eq!(site.list(5000), ["3 older since 100"]);
        site.records.pop();
        site.add(4000, older.clone());
        site.use_it(4001, "somebody");
        site.start();
        assert_eq!(site.list(5000), NOTHING);
    }

    #[test]
    fn an_older_store_is_noticed() {
        let mut site = Site::new();
        for id in ["a", "b", "c", "d"] {
            site.sign(100, id, "secret", true);
        }
        site.use_it(150, "somebody");
        let before = site.store.clone();
        for (at, id) in [(200, "a"), (250, "d"), (300, "b"), (400, "a")] {
            site.sign(at, id, "secret", true);
        }
        site.use_it(500, "somebody");
        let after = std::mem::replace(&mut site.store, before.clone());
        let is_noticed = |site: &mut Site| {
            site.start();
            // Without putting it on record.
            let records = site.records.clone();
            let said = site.list(1000);
            site.records = records;
            said
        };
        assert_eq!(is_noticed(&mut site), ["3 older since 250"]);
        site.store.clone_from(&after);
        assert_eq!(is_noticed(&mut site), NOTHING);
        // It has the last change, or the last but one, so something else went wrong with
        // the others.
        for (a, b, is_older) in [
            (400, 100, false),
            (100, 300, false),
            (200, 300, false),
            (200, 100, true),
        ] {
            site.store.clone_from(&before);
            for (id, serial) in [("a", a), ("b", b)] {
                let one = site.store.iter_mut().find(|(_, l)| l.id == id);
                one.unwrap().1.serial = serial;
            }
            assert_eq!(is_noticed(&mut site).len(), usize::from(is_older));
        }

        // Neither what may not have been saved when the power failed, nor what
        // nobody has ever seen, nor what came to nothing says anything about it.
        let mut other = Site::new();
        (other.store, other.records) = (before.clone(), site.records[..5].to_vec());
        other.sign(300, "new", records::CREATED, false);
        other.sign(300, "newer", records::CREATED, false);
        let account = |site: &mut Site| {
            let id = UserId::generate().to_string();
            site.sign(290, &id, "password", true);
            site.sign(295, &id, &Change::Unused.to_string(), false);
        };
        account(&mut other);
        account(&mut other);
        other.sign(391, "a", "secret", false);
        other.sign(395, "b", "secret", false);
        other.use_it(400, "somebody");
        assert_eq!(is_noticed(&mut other), NOTHING);
        other.use_it(405, "somebody");
        assert_eq!(is_noticed(&mut other), ["2 older since 391"]);

        // Once, and only at the start: later, something else has gone wrong.
        site.store.clone_from(&before);
        site.start();
        assert_eq!(site.list(1000), ["3 older since 250"]);
        assert_eq!(site.list(2000), NOTHING);
        site.start();
        assert_eq!(site.list(3000), NOTHING);
        site.sign(4000, "a", "secret", false);
        site.sign(4000, "b", "secret", false);
        assert_eq!(site.list(5000), NOTHING);
        site.use_it(5000, "somebody");
        assert_eq!(is_noticed(&mut site), ["2 older since 4000"]);
    }

    #[test]
    fn whoever_restores_the_store_can_say_so() {
        let mut site = Site::new();
        for id in ["a", "b", "c"] {
            site.sign(100, id, "secret", true);
        }
        let mut before = site.store.clone();
        before.pop();
        site.sign(200, "a", "secret", true);
        site.sign(300, "b", "secret", true);
        site.use_it(500, "somebody");
        site.store = before;
        let finding = |id: &str, what, serial| Finding {
            kind: RecordKind::Application,
            id: id.into(),
            name: None,
            what,
            serial,
            versions: Vec::new(),
        };
        let found = [
            finding("a", Difference::Older, 100),
            finding("b", Difference::Older, 100),
            finding("c", Difference::Gone, 0),
        ];
        let records = site.records.clone();
        site.start();
        assert_eq!(site.list(1000), ["3 older since 100", "c"]);
        site.records = records;
        for event in accepted(&found) {
            site.add(600, event);
        }
        site.start();
        assert_eq!(site.list(1000), NOTHING);
        // It doesn't cover what happens later.
        site.sign(1100, "a", "secret", false);
        site.sign(1200, "b", "secret", false);
        site.sign(1200, "c", "secret", false);
        site.use_it(1300, "somebody");
        site.start();
        assert_eq!(site.list(2000), ["3 older since 1100", "c"]);

        // The same for whoever compares it with a backup.
        let mut history = super::super::compared::History::default();
        history.add(&site.records[..site.records.len() - 6]);
        let found = history.compare(&Contents::default());
        let found: Vec<_> = found.iter().map(|f| (&*f.id, f.versions.len())).collect();
        assert_eq!(found, [("a", 1), ("b", 1)]);
    }

    #[test]
    fn a_long_silence_is_noticed() {
        const DAY: u64 = 24 * 60 * 60;
        let mut site = Site::new();
        let system = |action: &str| Event::new("system", action, Outcome::Success);
        let silence = |site: &mut Site, now| {
            site.start();
            let event = site.losses.silence(now)?;
            let detail = |name| event.details[name].clone();
            Some(format!("{} {}", detail("last"), detail("ended")))
        };
        assert_eq!(
            silence(&mut site, 5000 * DAY),
            None,
            "the first start of all"
        );
        site.use_it(100, "somebody");
        assert_eq!(silence(&mut site, 99 + DAY), None);
        assert_eq!(silence(&mut site, 100 + DAY).unwrap(), "100 false");
        site.add(200, system("system.stop"));
        assert_eq!(silence(&mut site, 199 + DAY), None);
        assert_eq!(silence(&mut site, 200 + DAY).unwrap(), "200 true");
        // Whoever has put back an older copy, and then uses a command, still has one.
        site.add(DAY, system(ACCOUNT_ENABLED).target("somebody"));
        site.add(DAY, system(RECORDS_SIGNED));
        site.add(DAY, system(STORE_ACCEPTED));
        let signed = system(SIGNED).target("app").detail("kind", "application");
        site.add(DAY, signed.detail("serial", DAY));
        assert_eq!(silence(&mut site, 200 + DAY).unwrap(), "200 true");
        // But this one is about that very thing.
        site.add(DAY, system(BACKUP_RESTORED));
        assert_eq!(silence(&mut site, 5 * DAY), None);
        let elsewhere = system(ELSEWHERE);
        site.add(6 * DAY, elsewhere);
        assert!(silence(&mut site, 7 * DAY).is_some());
    }

    /// The first list ever says what there was. Whatever comes later without being signed
    /// here is worth a look.
    #[test]
    fn versions_that_the_log_does_not_know_are_looked_at() {
        let app = |id: &str, serial| (RecordKind::Application, listed(id, serial));
        let shown = |all: &[(&str, u64)]| Contents {
            clients: all
                .iter()
                .map(|(id, serial)| {
                    let mut client = client(id);
                    client.card.serial = *serial;
                    client.card.signature = listed(id, *serial).signature;
                    client
                })
                .collect(),
            ..Contents::default()
        };
        let ids = |events: &[Event]| -> Vec<String> {
            let other = events.iter().find(|e| e.action != RECORDS_FOUND);
            assert_eq!(other, None);
            let ids = events.iter().filter_map(|e| e.details.get("ids"));
            let ids = ids.flat_map(|ids| ids.split(' '));
            ids.map(|id| id.rsplit_once('=').unwrap().0.into())
                .collect()
        };
        let mut site = Site::new();
        let list = |site: &mut Site, begins, there: &[(RecordKind, Listed)], ends| {
            let records = there.to_vec();
            let part = StoreList {
                begins,
                records,
                ends,
            };
            let compared = site.losses.list(part, Vec::new(), 1000);
            for event in &compared.events {
                site.add(1000, event.clone());
            }
            let strange = compared.strange.into_iter().map(|(_, id)| id);
            (ids(&compared.events), strange.collect::<Vec<_>>())
        };
        let nothing = || (Vec::<String>::new(), Vec::<String>::new());

        // The machine stops in the middle of it.
        let old = [app("a", 1), app("b", 1), app("c", 1)];
        let first = list(&mut site, true, &old[..1], false);
        assert_eq!(first, (vec!["a=1".to_string()], vec![]));
        site.start();
        site.sign(500, "new", records::CREATED, true);
        let mut unsigned = app("unsigned", 1);
        unsigned.1.signature.clear();
        let long = "x".repeat(LONGEST_ID + 1);
        let odd = [unsigned.clone(), app("a =", 1), app(&long, 1)];
        let some = [&old[..], &odd].concat();
        let first = list(&mut site, true, &some, false);
        assert_eq!(first, (vec!["b=1".to_string(), "c=1".to_string()], vec![]));
        // An earlier version of IAMS has only written down the number of this one.
        let first = list(&mut site, false, &[app("new", 500)], true);
        assert_eq!(first, (vec!["new=500".to_string()], vec![]));
        let last = site.records.last().unwrap();
        assert_eq!(last.details["what"], EVERYTHING);
        assert_eq!(last.details["records"], "7");

        // From now on, that is news. It is strange until somebody has shown it.
        let mut all = [&some[..], &[app("new", 500)]].concat();
        for _ in 0..2 {
            site.start();
            assert_eq!(list(&mut site, true, &all, true), nothing());
        }
        // So nobody can sign something else under that number.
        let mut forged = all.clone();
        forged.last_mut().unwrap().1.signature = listed("forged", 500).signature;
        let strange = vec!["new".to_string()];
        for _ in 0..2 {
            assert_eq!(
                list(&mut site, true, &forged, true),
                (vec![], strange.clone())
            );
            site.start();
        }
        // Another instance may still have an earlier version, and only tell the number.
        site.sign(600, "elsewhere", "secret", true);
        all.push(app("elsewhere", 600));
        for _ in 0..2 {
            assert_eq!(list(&mut site, true, &all, true), nothing());
            site.start();
        }
        (all[0], all[1]) = (app("a", 2), app("b", 1000));
        all.push(app("backdoor", 1));
        let strange = ["a", "b", "backdoor"].map(String::from).to_vec();
        for _ in 0..2 {
            let found = list(&mut site, true, &all, true);
            assert_eq!(found, (vec![], strange.clone()));
        }
        let seen = shown(&[("a", 2), ("backdoor", 1), ("c", 1), ("new", 500)]);
        let events = site.losses.look_at(&seen);
        assert_eq!(ids(&events), ["a=2", "backdoor=1"]);
        assert!(events.iter().all(|e| e.details["what"] == "later"));
        events.into_iter().for_each(|e| site.add(1000, e));
        assert_eq!(site.losses.look_at(&seen), []);
        for _ in 0..2 {
            let found = list(&mut site, true, &all, true);
            assert_eq!(found, (vec![], vec!["b".to_string()]));
            site.start();
        }
        // Somebody has put back an older one on purpose.
        let older = Finding {
            kind: RecordKind::Application,
            id: "b".into(),
            name: None,
            what: Difference::Older,
            serial: 1000,
            versions: Vec::new(),
        };
        accepted(&[older])
            .into_iter()
            .for_each(|e| site.add(1000, e));
        site.start();
        assert_eq!(list(&mut site, true, &all, true), nothing());

        // Never more than so many at once.
        let mut site = Site::new();
        assert_eq!(list(&mut site, true, &[], true), nothing());
        let many: Vec<_> = (0..1500).map(|n| app(&format!("app{n}"), 1)).collect();
        assert!(list(&mut site, true, &many[..600], false).1.len() == 600);
        assert!(list(&mut site, false, &many[600..], true).1.len() == 400);
        assert!(list(&mut site, true, &many[..600], false).1.len() == 600);
    }

    fn client(id: &str) -> iams_core::model::OAuthClient {
        iams_core::model::OAuthClient {
            client_id: id.into(),
            tenant_id: iams_core::TenantId::generate(),
            name: id.into(),
            kind: iams_core::model::ClientKind::Public,
            redirect_uris: Vec::new(),
            allowed_scopes: Default::default(),
            backchannel_logout_uri: None,
            networks: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            own_sign_in: false,
            created_at: 1,
            card: Default::default(),
        }
    }
}
