//! What was signed, going by the audit log, compared with what a store or a backup has.
//!
//! Every record has a serial number, and the log says which ones there were and what
//! was different each time. So it shows what is missing, what is older than it should
//! be, and what was changed since a certain time: since somebody broke in, for example.
//! It doesn't say what the records looked like, but it has a fingerprint of each
//! signature. A record that is genuine, and that the log knows nothing about, was signed
//! by somebody else who has the master key, whatever time it claims to be from.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use iams_audit::{Event, Outcome, Record};
use iams_core::Contents;
pub use iams_core::store::RecordKind as Kind;

use super::doubts::{Shown, refused_in};
use super::newest::{ELSEWHERE, SIGNED};
use super::off;
use super::records::{self, Change};
use crate::defence::{ACCOUNT_ENABLED, RECORDS_FORGED};

/// In the audit log: what people call a record that was signed.
pub(super) const NAME: &str = "name";
/// In the audit log: which version was signed, see [`records::fingerprint`].
pub(super) const FINGERPRINT: &str = "fingerprint";
/// In the audit log: whoever has said that another instance has signed this didn't show
/// that they are one. What it takes away is gone all the same.
pub(super) const UNMARKED: &str = "unmarked";
/// `iams sign-records`, or an update.
pub const RECORDS_SIGNED: &str = "system.records_signed";
/// Somebody knows that the store lacks what the log says it had: after going on from a
/// backup, or because they have taken it out themselves. See [`accepted`].
pub const STORE_ACCEPTED: &str = "system.store_accepted";
/// The store contained versions whose signatures were absent from the log.
pub const RECORDS_FOUND: &str = "system.records_found";
/// What was found when the log began to say so.
pub(super) const FIRST: &str = "first";
/// Nothing else was there then.
pub(super) const EVERYTHING: &str = "everything";
/// So many IDs go into one line of the log, if they aren't longer than [`LONGEST_LIST`]
/// together. Whoever passes the log on may cut off lines of 64 KiB.
const IN_ONE_EVENT: usize = 100;
const LONGEST_LIST: usize = 32 * 1024;
/// Nothing in IAMS has a longer ID.
pub(super) const LONGEST_ID: usize = 1024;

/// As many lists as it takes. An ID can't have a space in it.
pub(super) fn in_lists(ids: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut lists = Vec::new();
    let (mut list, mut count, mut length) = (String::new(), 0, 0);
    for id in ids {
        // As it is written in the log.
        let more = serde_json::to_string(&id).map_or(id.len(), |id| id.len());
        if count == IN_ONE_EVENT || (count > 0 && length + more > LONGEST_LIST) {
            lists.push(std::mem::take(&mut list));
            (count, length) = (0, 0);
        }
        if count > 0 {
            list.push(' ');
        }
        list.push_str(&id);
        (count, length) = (count + 1, length + more);
    }
    lists.extend((count > 0).then_some(list));
    lists
}

/// A line of the log that says that something was signed.
pub(super) struct Signing<'a> {
    pub(super) kind: Kind,
    pub(super) id: &'a str,
    pub(super) serial: u64,
    /// By the clock of whoever has signed it.
    pub(super) at: u64,
    pub(super) changes: &'a str,
    pub(super) name: Option<&'a str>,
    pub(super) fingerprint: Option<&'a str>,
}

impl<'a> Signing<'a> {
    pub(super) fn of(record: &'a Record) -> Option<Self> {
        // Anybody who has a copy of the keys can say that they are another instance.
        if !Self::is_one(record) || record.details.contains_key(UNMARKED) {
            return None;
        }
        let detail = |name: &str| record.details.get(name).map(String::as_str);
        let at = detail("at").and_then(|at| at.parse().ok());
        Some(Self {
            kind: Kind::parse(detail("kind")?)?,
            id: record.target.as_deref()?,
            serial: detail("serial")?.parse().ok()?,
            at: at
                .filter(|_| record.action == ELSEWHERE)
                .unwrap_or(record.ts),
            changes: detail("changes").unwrap_or_default(),
            name: detail(NAME),
            fingerprint: detail(FINGERPRINT),
        })
    }

    /// Also if it isn't clear what was signed.
    fn is_one(record: &Record) -> bool {
        [SIGNED, ELSEWHERE].contains(&&*record.action) && record.outcome == Outcome::Success
    }
}

/// Of which records this shows that the store has had them: somebody has used or changed
/// them. Nothing if it is about signing.
pub(super) fn seen_in(record: &Record) -> impl Iterator<Item = &String> {
    let is_other = !Signing::is_one(record) && record.action != crate::defence::APPLICATION_ACCESS;
    let all = record.target.iter().chain([&record.actor]);
    all.filter(move |_| is_other)
}

/// Lines for the log that say that somebody knows of this. What is `found` later is news
/// again.
pub fn accepted(found: &[Finding]) -> Vec<Event> {
    let mut events = Vec::new();
    for kind in Kind::ALL {
        let of = |is_there: bool| {
            let found = found.iter().filter(move |f| f.kind == kind);
            let found = found.filter(move |f| (f.what == Difference::Older) == is_there);
            found.collect::<Vec<_>>()
        };
        for ids in in_lists(of(false).iter().map(|f| f.id.clone())) {
            let event = Event::new("system", STORE_ACCEPTED, Outcome::Success);
            let event = event.detail("kind", kind).detail("what", "gone");
            events.push(event.detail("ids", ids));
        }
        let older = of(true);
        let older = older.iter().map(|f| match &*f.fingerprint {
            "" => format!("{}={}", f.id, f.serial),
            print => format!("{}={}={print}", f.id, f.serial),
        });
        for ids in in_lists(older) {
            let event = Event::new("system", STORE_ACCEPTED, Outcome::Success);
            let event = event.detail("kind", kind).detail("what", "older");
            events.push(event.detail("ids", ids));
        }
    }
    events
}

/// Accounts whose password somebody has typed at `since` or later, going by this log.
/// Whoever was on the machine then may know it.
pub fn passwords_typed_since(log: &[Record], since: u64) -> BTreeSet<String> {
    let was_right = |r: &Record| {
        let reason = r.details.get("reason").map(String::as_str);
        let but_right = [off::DISABLED_BUT_RIGHT, off::UNUSED_BUT_RIGHT];
        r.outcome == Outcome::Success || reason.is_some_and(|r| but_right.contains(&r))
    };
    let is_one = |r: &&Record| match &*r.action {
        "auth.password" => was_right(r),
        // Also if it was the new one that wasn't good enough.
        "auth.held_back" | "account.accepted" | "account.password_change" | "account.secured" => {
            true
        }
        _ => false,
    };
    let since = log.iter().filter(|r| r.ts >= since);
    since.filter(is_one).map(|r| r.actor.clone()).collect()
}

/// One version in the store, see [`found`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FoundOne<'a> {
    pub(super) kind: Kind,
    pub(super) id: &'a str,
    pub(super) serial: u64,
    pub(super) fingerprint: &'a str,
}

/// Lines for the log that say that the store has these versions, of which the log hasn't
/// said that they were signed. That is so for all of them if it `is_first`: when the log
/// is new, or IAMS begins to write that down. Later, another instance has signed them,
/// or somebody else who has the master key.
pub(super) fn found(all: &[FoundOne<'_>], is_first: bool) -> Vec<Event> {
    let mut events = Vec::new();
    for of_a_kind in all.chunk_by(|a, b| a.kind == b.kind) {
        let ids = of_a_kind.iter();
        let ids = ids.map(|f| format!("{}={}={}", f.id, f.serial, f.fingerprint));
        for ids in in_lists(ids) {
            let event = Event::new("system", RECORDS_FOUND, Outcome::Success)
                .detail("kind", of_a_kind[0].kind)
                .detail("what", if is_first { FIRST } else { "later" })
                .detail("ids", ids);
            events.push(event);
        }
    }
    events
}

/// The line after the first ones: there was nothing else.
pub(super) fn found_everything(records: usize) -> Event {
    Event::new("system", RECORDS_FOUND, Outcome::Success)
        .detail("what", EVERYTHING)
        .detail("records", records)
}

/// What such a line says was there.
pub(super) fn found_in(record: &Record) -> impl Iterator<Item = FoundOne<'_>> {
    let detail = |name: &str| record.details.get(name).map(String::as_str);
    let kind = detail("kind").and_then(Kind::parse);
    let ids = detail("ids").unwrap_or_default().split_ascii_whitespace();
    ids.filter_map(move |one| {
        let (rest, fingerprint) = one.rsplit_once('=')?;
        let (id, serial) = rest.rsplit_once('=')?;
        Some(FoundOne {
            kind: kind?,
            id,
            serial: serial.parse().ok()?,
            fingerprint,
        })
    })
}

/// The version of a record that counts from then on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Accepted {
    pub(super) serial: u64,
    /// Earlier versions of IAMS didn't write that down.
    pub(super) fingerprint: Option<String>,
}

/// What a line of [`accepted`] is about: IDs, and the version that counts from then on, if there is
/// one.
pub(super) fn ids_in(record: &Record) -> Vec<(Kind, String, Option<Accepted>)> {
    let detail = |name: &str| record.details.get(name).map(String::as_str);
    let Some(kind) = detail("kind").and_then(Kind::parse) else {
        return Vec::new();
    };
    let is_older = detail("what") == Some("older");
    let ids = detail("ids").unwrap_or_default().split_ascii_whitespace();
    let ids = ids.filter_map(|id| match is_older {
        true => {
            let (rest, last) = id.rsplit_once('=')?;
            let (id, serial, fingerprint) = match last.parse() {
                Ok(serial) => (rest, serial, None),
                Err(_) => {
                    let (id, serial) = rest.rsplit_once('=')?;
                    (id, serial.parse().ok()?, Some(last.to_string()))
                }
            };
            let accepted = Accepted {
                serial,
                fingerprint,
            };
            Some((kind, id.to_string(), Some(accepted)))
        }
        false => Some((kind, id.to_string(), None)),
    });
    ids.collect()
}

/// Something was signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    /// The how-manyth it is. Never smaller than the time.
    pub serial: u64,
    /// Unix time, by the clock of the authority.
    pub at: u64,
    /// Who made the change: the ID of an account, or `system`.
    pub by: String,
    /// What was different, separated by commas.
    pub changes: String,
    /// Of the signature. Earlier versions of IAMS didn't write that down.
    fingerprint: Option<String>,
    /// Somebody knows that the store doesn't have it any more.
    is_given_up: bool,
}

impl Version {
    pub(super) fn may_let_in(&self) -> bool {
        may_let_in(&self.changes)
    }
}

/// Whether these changes may be the work of somebody who wants to get in. Closing a door
/// is not, and what people read as the name of an account opens none.
pub(super) fn may_let_in(changes: &str) -> bool {
    let closes = [
        Change::PreviousPassword,
        Change::PreviousPasswordExpired,
        Change::Name,
        Change::Disabled,
        Change::Unused,
        Change::NotForEmergencies,
        Change::SignedOut,
        Change::SessionEnded,
        Change::LinksCut,
        Change::BrowsersForgotten,
    ]
    .map(|c| c.to_string());
    let is_harmless = |change: &str| {
        closes.iter().any(|c| c == change)
            || change.starts_with(Change::ROLE_TAKEN)
            || change.starts_with(records::ROLE_APPROVED)
            || [records::CODE_USED, records::TAKEN_BEFORE].contains(&change)
    };
    !changes.split(", ").all(is_harmless)
}

/// How a record that is there, or should be, differs from what the log says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Difference {
    /// There was one, and it is gone. Nobody can delete one in IAMS.
    Gone,
    /// It was signed, and nothing shows that it was ever saved.
    NeverSeen,
    /// There are later versions than the one that is there.
    Older,
    /// Somebody may have used it to get in: it was signed since a certain time.
    Recent,
    /// It is genuine, but the log doesn't say that this version was ever signed.
    Unexplained,
}

/// One of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// What sort of record.
    pub kind: Kind,
    /// Its ID.
    pub id: String,
    /// What people call it, if that is known.
    pub name: Option<String>,
    /// What is the matter.
    pub what: Difference,
    /// The version that is there, or 0.
    pub serial: u64,
    /// Of its signature, or nothing.
    pub fingerprint: String,
    /// The versions that this is about, the earliest first.
    pub versions: Vec<Version>,
}

/// What is known about one record.
#[derive(Debug, Default)]
struct Past {
    name: Option<String>,
    /// By serial number. Two instances can have used the same.
    versions: BTreeMap<u64, Vec<Version>>,
    was_there: bool,
    /// Somebody knows that it is gone.
    is_given_up: bool,
    /// Versions that the store had, though the log hadn't said that they were signed.
    found: BTreeMap<String, Found>,
    /// Versions that somebody has put back on purpose, by serial number, and the
    /// fingerprint if the log has it.
    accepted: BTreeMap<u64, Option<String>>,
}

/// When the store had it for the first time, going by the log.
#[derive(Debug)]
struct Found {
    at: u64,
    serial: u64,
    /// That was when the log began to say so, and nobody knows since when it was there.
    is_first: bool,
}

impl Past {
    fn learn(&mut self, new: Version) {
        let same = self.versions.entry(new.serial).or_default();
        // It can come by several ways, and an earlier version of IAMS on one of them.
        let is_same = |v: &&mut Version| {
            v.changes == new.changes
                && (v.fingerprint == new.fingerprint
                    || v.fingerprint.is_none()
                    || new.fingerprint.is_none())
        };
        match same.iter_mut().find(is_same) {
            Some(known) => known.fingerprint = known.fingerprint.take().or(new.fingerprint),
            None => same.push(new),
        }
    }
}

/// Where a genuine version of a record comes from, going by the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The log says that IAMS has signed it.
    Signed,
    /// It was there when the log began to say which versions there are. If somebody had a
    /// copy of the master key by then, nobody can tell whether it is theirs.
    WasThere,
    /// It may be from before that, or from the time that somebody was in.
    Uncertain,
    /// The log should have it, and doesn't. Somebody else has the master key. Or it was
    /// signed at another instance whose log isn't among these, or a machine that loses
    /// power has lost the last lines of the log, so one of these alone proves nothing.
    Unexplained,
}

/// Everything that audit logs say about it.
#[derive(Debug, Default)]
pub struct History {
    records: BTreeMap<(Kind, String), Past>,
    /// When `iams sign-records` or an update has signed what was there. The log doesn't
    /// say which records that were.
    signed_all: Vec<u64>,
    /// Since when the log has fingerprints.
    exact_since: Option<u64>,
    /// The log has those of everything that was there at some moment, and what came later.
    has_seen_all: bool,
    has_company: bool,
    /// Fingerprints of what doesn't count, and whether that is certain to be the work of
    /// somebody else. See [`super::doubts`].
    refused: HashMap<String, bool>,
}

/// One record as it is there.
pub(super) struct Present {
    pub(super) kind: Kind,
    pub(super) id: String,
    name: String,
    pub(super) serial: u64,
    pub(super) fingerprint: String,
    created_at: u64,
}

impl Present {
    pub(super) fn into_shown(self) -> Shown {
        Shown {
            kind: self.kind,
            id: self.id,
            name: self.name,
            serial: self.serial,
            fingerprint: self.fingerprint,
        }
    }
}

pub(super) fn all(contents: &Contents) -> Vec<Present> {
    let users = contents.users.iter().map(|u| Present {
        kind: Kind::Account,
        id: u.id.to_string(),
        name: u.username.clone(),
        serial: u.card.serial,
        fingerprint: records::fingerprint(&u.card),
        created_at: u.created_at,
    });
    let roles = contents.roles.iter().map(|r| Present {
        kind: Kind::Role,
        id: r.id.to_string(),
        name: r.name.clone(),
        serial: r.card.serial,
        fingerprint: records::fingerprint(&r.card),
        created_at: r.created_at,
    });
    let clients = contents.clients.iter().map(|c| Present {
        kind: Kind::Application,
        id: c.client_id.clone(),
        name: c.name.clone(),
        serial: c.card.serial,
        fingerprint: records::fingerprint(&c.card),
        created_at: c.created_at,
    });
    users.chain(roles).chain(clients).collect()
}

impl History {
    /// Learn from one more log. It must have been verified.
    pub fn add(&mut self, log: &[Record]) {
        for record in log {
            self.learn_from(record);
        }
    }

    fn learn_from(&mut self, record: &Record) {
        if record.action == RECORDS_SIGNED {
            self.signed_all.push(record.ts);
            return;
        }
        for one in refused_in(record) {
            let is_certain = record.action == RECORDS_FORGED;
            self.refused.insert(one.fingerprint.into(), is_certain);
        }
        if record.action == STORE_ACCEPTED && record.outcome == Outcome::Success {
            for (kind, id, version) in ids_in(record) {
                let past = self.records.entry((kind, id)).or_default();
                match version {
                    // Nobody misses the later ones any more.
                    Some(version) => {
                        let since = version.serial.saturating_add(1);
                        let later = past.versions.range_mut(since..);
                        later
                            .flat_map(|(_, v)| v)
                            .for_each(|v| v.is_given_up = true);
                        past.accepted.insert(version.serial, version.fingerprint);
                    }
                    None => past.is_given_up = true,
                }
            }
            return;
        }
        if record.action == RECORDS_FOUND && record.outcome == Outcome::Success {
            let what = record.details.get("what").map(String::as_str);
            self.has_seen_all |= what == Some(EVERYTHING);
            for one in found_in(record) {
                let past = self.records.entry((one.kind, one.id.into())).or_default();
                (past.was_there, past.is_given_up) = (true, false);
                past.found.entry(one.fingerprint.into()).or_insert(Found {
                    at: record.ts,
                    serial: one.serial,
                    is_first: what == Some(FIRST),
                });
            }
            return;
        }
        if let (ACCOUNT_ENABLED, Some(id)) = (&*record.action, &record.target) {
            // By a command. The number is this one or a larger one.
            let past = self.records.entry((Kind::Account, id.clone())).or_default();
            past.was_there = true;
            past.learn(Version {
                serial: record.ts,
                at: record.ts,
                by: record.actor.clone(),
                changes: Change::Enabled.to_string(),
                fingerprint: None,
                is_given_up: false,
            });
            return;
        }
        for id in seen_in(record) {
            for kind in Kind::ALL {
                if let Some(past) = self.records.get_mut(&(kind, id.clone())) {
                    past.was_there = true;
                }
            }
        }
        let Some(Signing {
            kind,
            id,
            serial,
            at,
            changes,
            name,
            fingerprint,
        }) = Signing::of(record)
        else {
            return;
        };
        self.has_company |= record.action == ELSEWHERE;
        let past = self.records.entry((kind, id.to_string())).or_default();
        if let Some(name) = name {
            past.name = Some(name.into());
        }
        if changes != records::CREATED && changes != records::FOUND {
            // Whoever changes it has got it from the store.
            past.was_there = true;
            past.is_given_up = false;
        }
        if fingerprint.is_some() {
            let since = self.exact_since.unwrap_or(record.ts);
            self.exact_since = Some(since.min(record.ts));
        }
        past.learn(Version {
            serial,
            at,
            by: record.actor.clone(),
            changes: changes.into(),
            fingerprint: fingerprint.map(String::from),
            is_given_up: false,
        });
    }

    /// Something if this version doesn't count, although its signature is good: whether it is
    /// certain that somebody with a copy of the keys has signed it. Otherwise, nobody knows
    /// who has.
    pub fn refused<R: records::Record>(&self, record: &R) -> Option<bool> {
        let fingerprint = records::fingerprint(record.card());
        self.refused.get(&fingerprint).copied()
    }

    /// Whether there were other instances that had something to tell.
    pub fn has_company(&self) -> bool {
        self.has_company
    }

    /// Where this version of a record comes from, which must be genuine. With `since`,
    /// somebody else may have been in from then on.
    pub fn origin<R: records::Record>(&self, record: &R, since: Option<u64>) -> Origin {
        let (kind, id) = record.describe();
        let Some(kind) = Kind::parse(kind) else {
            return Origin::Uncertain;
        };
        let fingerprint = records::fingerprint(record.card());
        self.origin_of((kind, id), record.card().serial, &fingerprint, since)
    }

    fn origin_of(
        &self,
        id: (Kind, String),
        serial: u64,
        fingerprint: &String,
        since: Option<u64>,
    ) -> Origin {
        if self.refused.contains_key(fingerprint) {
            return Origin::Unexplained;
        }
        let is_before = |at: u64| since.is_none_or(|since| at < since);
        let past = self.records.get(&id);
        let same = past.and_then(|p| p.versions.get(&serial));
        let mut prints = same.into_iter().flatten().map(|v| v.fingerprint.as_ref());
        if prints.clone().any(|print| print == Some(fingerprint)) {
            return Origin::Signed;
        }
        match past.and_then(|p| p.found.get(fingerprint)) {
            Some(Found {
                at, is_first: true, ..
            }) => {
                return match is_before(*at) {
                    true => Origin::WasThere,
                    false => Origin::Uncertain,
                };
            }
            // Before anybody was in, it was another instance, if there is one.
            Some(Found { at, .. }) if self.has_company && since.is_some() && is_before(*at) => {
                return Origin::WasThere;
            }
            Some(_) => return Origin::Unexplained,
            None => {}
        }
        let mut found = past.into_iter().flat_map(|p| p.found.values());
        if prints.any(|print| print.is_some()) || found.any(|f| f.serial == serial) {
            // The log has another one under this number.
            return Origin::Unexplained;
        }
        let accepted = past.and_then(|p| p.accepted.get(&serial));
        if let Some(Some(other)) = accepted
            && other != fingerprint
        {
            return Origin::Unexplained;
        }
        if same.is_some() || accepted.is_some() {
            return Origin::Uncertain;
        }
        let is_exact = self.exact_since.is_some_and(|since| serial >= since);
        // Then it can't have been there before that.
        let is_all_there = past.is_some_and(|past| {
            let first = past.versions.values().flatten().next();
            let is_first = |v: &Version| [records::CREATED, records::FOUND].contains(&&*v.changes);
            first.is_some_and(|v| is_first(v) && v.fingerprint.is_some())
        });
        match self.has_seen_all || is_exact || is_all_there {
            true => Origin::Unexplained,
            false => Origin::Uncertain,
        }
    }

    fn explains(&self, one: &Present, since: Option<u64>) -> Origin {
        let id = (one.kind, one.id.clone());
        self.origin_of(id, one.serial, &one.fingerprint, since)
    }

    /// What in `contents` is genuine, but not in the log, also if it claims to be old.
    /// Whoever has the master key can make such a record. So can another instance whose log
    /// isn't among these: if there is one, what was there before `since` counts as its
    /// work. The records must be genuine.
    pub fn unexplained(&self, contents: &Contents, since: Option<u64>) -> Vec<Finding> {
        let all = all(contents).into_iter();
        let found = all.filter(|one| self.explains(one, since) == Origin::Unexplained);
        found.map(|one| self.unexplained_one(one)).collect()
    }

    fn unexplained_one(&self, one: Present) -> Finding {
        let past = self.records.get(&(one.kind, one.id.clone()));
        let found = past.and_then(|p| p.found.get(&one.fingerprint));
        let version = found.map(|found| Version {
            serial: one.serial,
            at: found.at,
            by: "somebody else".into(),
            changes: "found in the store".into(),
            fingerprint: Some(one.fingerprint.clone()),
            is_given_up: false,
        });
        Finding {
            kind: one.kind,
            serial: one.serial,
            id: one.id,
            name: Some(one.name),
            fingerprint: one.fingerprint,
            what: Difference::Unexplained,
            versions: version.into_iter().collect(),
        }
    }

    /// How many in `contents` may be from before the log said which versions there were, or
    /// from before `since`: nobody can tell.
    pub fn uncertain(&self, contents: &Contents, since: Option<u64>) -> usize {
        let all = all(contents).into_iter();
        let found = all.filter(|one| self.explains(one, since) == Origin::Uncertain);
        found.count()
    }

    /// What is missing in `contents`, or older than it should be.
    pub fn compare(&self, contents: &Contents) -> Vec<Finding> {
        let present: BTreeMap<_, _> = all(contents)
            .into_iter()
            .map(|p| ((p.kind, p.id.clone()), p))
            .collect();
        let mut found = Vec::new();
        for (key, past) in &self.records {
            let there = present.get(key);
            let since = there.map_or(0, |p| p.serial.saturating_add(1));
            let versions = past.versions.range(since..).flat_map(|(_, v)| v);
            let versions: Vec<_> = versions.filter(|v| !v.is_given_up).cloned().collect();
            if versions.is_empty() || (there.is_none() && past.is_given_up) {
                continue;
            }
            found.push(Finding {
                serial: there.map_or(0, |p| p.serial),
                fingerprint: there.map(|p| p.fingerprint.clone()).unwrap_or_default(),
                kind: key.0,
                id: key.1.clone(),
                name: there.map(|p| p.name.clone()).or_else(|| past.name.clone()),
                what: match there {
                    Some(_) => Difference::Older,
                    None if past.was_there => Difference::Gone,
                    None => Difference::NeverSeen,
                },
                versions,
            });
        }
        found
    }

    /// What in `contents` was signed at `since` or later, in a way that could let
    /// somebody in. Also what the log knows nothing about: `iams sign-records` signs
    /// without saying what in earlier versions of IAMS, and so did an update. And
    /// whatever is [unexplained](Self::unexplained), from whenever it claims to be.
    pub fn signed_since(&self, since: u64, contents: &Contents) -> Vec<Finding> {
        let mut found = Vec::new();
        for one in all(contents) {
            let origin = self.explains(&one, Some(since));
            if origin == Origin::Unexplained {
                found.push(self.unexplained_one(one));
                continue;
            }
            if one.serial < since {
                continue;
            }
            let past = self.records.get(&(one.kind, one.id.clone()));
            let versions = past.iter().flat_map(|p| p.versions.range(..=one.serial));
            // A serial number can be ahead of the time, but not behind it.
            let mut versions: Vec<_> = versions.flat_map(|(_, v)| v.clone()).collect();
            let last = versions.last().filter(|v| v.serial == one.serial);
            // Several writes in one second can advance a serial past
            // the cutoff. With a peer, the log may have observed the
            // exact version before it received the signing record. Use
            // that observation only for the already classified peer
            // version. Keep checking later changes that can grant access.
            let last = last.map(|v| v.at).or_else(|| {
                if origin != Origin::WasThere {
                    return None;
                }
                let seen = past?.found.get(&one.fingerprint)?;
                (!seen.is_first && seen.serial == one.serial && seen.at < since).then_some(seen.at)
            });
            // Those that were created by the settings are not in the log one by one.
            let is_explained = one.created_at < since
                && last.is_some_and(|last| {
                    let mut unknown = self.signed_all.iter();
                    !unknown.any(|at| (since..=last).contains(at))
                });
            versions.retain(|v| v.at >= since && v.may_let_in());
            if is_explained && versions.is_empty() {
                continue;
            }
            found.push(Finding {
                serial: one.serial,
                kind: one.kind,
                id: one.id,
                name: Some(one.name),
                fingerprint: one.fingerprint,
                what: Difference::Recent,
                versions,
            });
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iams_audit::{AuditLog, MemorySink};
    use iams_core::model::{Card, OAuthClient, Role, User};
    use iams_core::{RoleId, TenantId, UserId};

    fn contents(accounts: &[(UserId, u64)], roles: &[(RoleId, u64)]) -> Contents {
        let card = |serial| Card {
            serial,
            ..Card::default()
        };
        let user = |(id, serial): &(UserId, u64)| User {
            id: *id,
            card: card(*serial),
            ..User::new(TenantId::generate(), "alice".into(), 1)
        };
        let role = |(id, serial): &(RoleId, u64)| Role {
            id: *id,
            tenant_id: TenantId::generate(),
            name: "boss".into(),
            description: None,
            permissions: Default::default(),
            created_at: 1,
            card: card(*serial),
        };
        Contents {
            users: accounts.iter().map(user).collect(),
            roles: roles.iter().map(role).collect(),
            ..Contents::default()
        }
    }

    struct Log(AuditLog, Vec<Record>);

    impl Log {
        fn new() -> Self {
            let sink = Box::new(MemorySink::default());
            Self(AuditLog::new([1; 32], sink, None), Vec::new())
        }

        fn add(&mut self, at: u64, event: Event) {
            self.1.push(self.0.record(at, event).unwrap());
        }

        /// The authority signs something at this time, which is also its number.
        fn signed(&mut self, at: u64, kind: Kind, id: impl ToString, changes: &str) {
            let event = Event::new("admin", SIGNED, Outcome::Success)
                .target(id.to_string())
                .detail("kind", kind)
                .detail("changes", changes)
                .detail("serial", at);
            let event = match changes {
                records::CREATED => event.detail(NAME, "bob"),
                _ => event,
            };
            self.add(at, event);
        }

        /// The same as a line of this version of IAMS.
        fn exact(&mut self, at: u64, id: impl ToString, changes: &str, card: &Card) {
            self.line(at, SIGNED, id, changes, card, true);
        }

        fn line(
            &mut self,
            at: u64,
            action: &str,
            id: impl ToString,
            changes: &str,
            card: &Card,
            with_fingerprint: bool,
        ) {
            let event = Event::new("system", action, Outcome::Success)
                .target(id.to_string())
                .detail("kind", Kind::Account)
                .detail("changes", changes)
                .detail("serial", card.serial);
            let event = match with_fingerprint {
                true => event.detail(FINGERPRINT, records::fingerprint(card)),
                false => event,
            };
            self.add(at, event);
        }

        fn history(&self) -> History {
            let mut history = History::default();
            history.add(&self.1);
            history
        }
    }

    fn whats(found: &[Finding]) -> Vec<(Kind, &str, &Difference, usize)> {
        let all = found.iter();
        all.map(|f| (f.kind, &*f.id, &f.what, f.versions.len()))
            .collect()
    }

    #[test]
    fn no_line_is_too_long() {
        let lists = |ids: &[String]| {
            let lists = in_lists(ids.to_vec());
            assert_eq!(lists.join(" "), ids.join(" "));
            let longest = lists
                .iter()
                .map(|l| serde_json::to_string(l).unwrap().len());
            assert!(longest.max().unwrap_or(0) <= LONGEST_LIST);
            lists.len()
        };
        assert_eq!(lists(&[]), 0);
        assert_eq!(lists(&vec!["id".into(); 100]), 1);
        assert_eq!(lists(&vec!["id".into(); 101]), 2);
        assert_eq!(lists(&vec!["x".repeat(LONGEST_ID); 100]), 4);
        // This takes six times as much there.
        assert_eq!(lists(&vec!["\u{1}".repeat(LONGEST_ID); 10]), 2);
    }

    #[test]
    fn passwords_that_were_typed_are_known() {
        let mut log = Log::new();
        let mut typed = |at, who: &str, action: &str, outcome, reason: &str| {
            log.add(
                at,
                Event::new(who, action, outcome).detail("reason", reason),
            );
        };
        let (yes, no) = (Outcome::Success, Outcome::Failure);
        typed(9, "before", "auth.password", yes, "");
        typed(10, "a", "auth.password", yes, "");
        typed(10, "wrong", "auth.password", no, "wrong password");
        typed(11, "b", "auth.password", no, off::DISABLED_BUT_RIGHT);
        typed(11, "c", "auth.password", no, off::UNUSED_BUT_RIGHT);
        typed(11, "wrong", "auth.password", no, off::DISABLED);
        typed(11, "wrong", "auth.password", no, off::UNUSED);
        typed(12, "d", "auth.held_back", Outcome::Denied, "");
        typed(12, "e", "account.accepted", yes, "");
        typed(12, "f", "account.password_change", no, "too short");
        typed(12, "g", "account.secured", yes, "");
        typed(12, "passkey", "auth.passkey", yes, "");
        let known = passwords_typed_since(&log.1, 10);
        assert_eq!(
            known,
            ["a", "b", "c", "d", "e", "f", "g"].map(String::from).into()
        );
    }

    #[test]
    fn what_is_gone_or_older_is_found() {
        let (alice, bob, role) = (UserId::generate(), UserId::generate(), RoleId::generate());
        let mut log = Log::new();
        log.signed(10, Kind::Account, alice, records::CREATED);
        log.signed(11, Kind::Account, bob, records::CREATED);
        log.signed(12, Kind::Role, role, records::CREATED);
        log.signed(13, Kind::Application, "app", records::CREATED);
        let new = Event::new(
            "admin",
            crate::defence::APPLICATION_ACCESS,
            Outcome::Success,
        );
        log.add(13, new.target("app"));
        let everything = {
            let mut all = contents(&[(alice, 10), (bob, 11)], &[(role, 12)]);
            all.clients.push(app(13));
            all
        };
        assert_eq!(log.history().compare(&everything), []);
        // Nobody has seen them in the store yet, so it may never have got them.
        let nothing = Contents::default();
        let found = log.history().compare(&nothing);
        assert!(found.iter().all(|f| f.what == Difference::NeverSeen) && found.len() == 4);

        // It has created one, and the others were used.
        let created = Event::new("admin", "admin.user_created", Outcome::Success);
        log.add(14, created.target(alice.to_string()));
        log.add(
            15,
            Event::new(bob.to_string(), "auth.login", Outcome::Success),
        );
        let given = Event::new("admin", "admin.role_assigned", Outcome::Success);
        log.add(16, given.target(role.to_string()));
        log.add(17, Event::new("app", "oauth.token", Outcome::Success));
        let found = log.history().compare(&nothing);
        let ids = [alice.to_string(), bob.to_string()];
        let mut accounts = [&*ids[0], &*ids[1]];
        accounts.sort_unstable();
        let role = role.to_string();
        assert_eq!(
            whats(&found),
            [
                (Kind::Account, accounts[0], &Difference::Gone, 1),
                (Kind::Account, accounts[1], &Difference::Gone, 1),
                (Kind::Role, &*role, &Difference::Gone, 1),
                (Kind::Application, "app", &Difference::Gone, 1),
            ]
        );
        assert!(found.iter().all(|f| f.name.as_deref() == Some("bob")));
        assert_eq!(log.history().compare(&everything), []);

        // Two changes are missing in what there is.
        log.signed(20, Kind::Account, alice, "password");
        log.signed(21, Kind::Account, alice, "disabled, signed out");
        let found = log.history().compare(&everything);
        assert_eq!(
            whats(&found),
            [(Kind::Account, &*ids[0], &Difference::Older, 2)]
        );
        assert_eq!(found[0].name.as_deref(), Some("alice"));
        assert_eq!(found[0].versions[1].changes, "disabled, signed out");
        assert_eq!(
            (found[0].versions[0].at, &*found[0].versions[0].by),
            (20, "admin")
        );
        let one = contents(&[(alice, 20), (bob, 11)], &[]);
        let found = log.history().compare(&one);
        assert!(whats(&found).contains(&(Kind::Account, &*ids[0], &Difference::Older, 1)));
    }

    fn app(serial: u64) -> OAuthClient {
        OAuthClient {
            client_id: "app".into(),
            tenant_id: TenantId::generate(),
            name: "App".into(),
            kind: iams_core::model::ClientKind::Public,
            redirect_uris: Vec::new(),
            allowed_scopes: Default::default(),
            backchannel_logout_uri: None,
            networks: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            own_sign_in: false,
            created_at: 1,
            card: Card {
                serial,
                ..Card::default()
            },
        }
    }

    #[test]
    fn what_failed_or_somebody_else_says_does_not_count() {
        let alice = UserId::generate();
        let mut log = Log::new();
        let event = |action: &str, outcome| {
            Event::new("admin", action, outcome)
                .target(alice.to_string())
                .detail("kind", "account")
                .detail("changes", "password")
                .detail("serial", 20)
        };
        log.add(20, event(SIGNED, Outcome::Failure));
        log.add(20, event("admin.signed", Outcome::Success));
        assert_eq!(log.history().compare(&Contents::default()), []);
        // An older version of IAMS left out the number.
        let old = Event::new("admin", SIGNED, Outcome::Success).target(alice.to_string());
        log.add(
            21,
            old.detail("kind", "account").detail("changes", "password"),
        );
        assert_eq!(log.history().compare(&Contents::default()), []);
        // What this one has signed was signed when the log says so.
        let role = RoleId::generate();
        let signed = Event::new("admin", SIGNED, Outcome::Success);
        let signed = signed.target(role.to_string()).detail("kind", "role");
        log.add(22, signed.detail("serial", 22).detail("at", 1));
        let mut there = contents(&[], &[(role, 21)]);
        assert_eq!(log.history().compare(&there)[0].versions[0].at, 22);
        there.roles[0].card.serial = 22;
        assert_eq!(log.history().compare(&there), []);
        log.1.pop();
        // Another instance has signed it earlier.
        log.add(30, event(ELSEWHERE, Outcome::Success).detail("at", 19));
        let found = log.history().compare(&Contents::default());
        assert_eq!((found.len(), found[0].versions[0].at), (1, 19));
        // It comes by several ways.
        log.add(31, event(ELSEWHERE, Outcome::Success).detail("at", 19));
        assert_eq!(
            log.history().compare(&Contents::default())[0]
                .versions
                .len(),
            1
        );
    }

    #[test]
    fn what_was_signed_since_is_found_if_it_can_let_somebody_in() {
        let alice = UserId::generate();
        let since = |log: &Log, serial| {
            let there = contents(&[(alice, serial)], &[]);
            let found = log.history().signed_since(100, &there);
            assert!(found.iter().all(|f| f.what == Difference::Recent));
            found.first().map(|f| f.versions.len())
        };
        let mut log = Log::new();
        log.signed(50, Kind::Account, alice, records::CREATED);
        assert_eq!(since(&log, 50), None);
        // Doors that were closed stay closed.
        let taken = format!("disabled, signed out, {}{alice}", Change::ROLE_TAKEN);
        log.signed(100, Kind::Account, alice, &taken);
        log.signed(101, Kind::Account, alice, records::CODE_USED);
        assert_eq!(since(&log, 101), None);
        let given = format!("{}{alice}", Change::ROLE_GIVEN);
        for (at, change) in [
            (110, "password, previous password"),
            (111, "passkey added"),
            (112, "authenticator app removed"),
            (113, "e-mail address"),
            (114, "enabled"),
            (115, &*given),
            (116, "something that a later version does"),
        ] {
            log.signed(at, Kind::Account, alice, change);
            let found = since(&log, at);
            assert_eq!(found, Some(at as usize - 109), "{change}");
        }
        // One more that closes a door doesn't hide them.
        log.signed(120, Kind::Account, alice, "disabled");
        assert_eq!(since(&log, 120), Some(7));
        // Somebody has signed it without saying so.
        assert_eq!(since(&log, 121), Some(7));
        assert_eq!(since(&Log::new(), 100), Some(0));
        assert_eq!(since(&Log::new(), 99), None);
        // Later versions than that one are not in there.
        assert_eq!(since(&log, 110), Some(1));
        assert_eq!(since(&log, 101), None);

        // Nothing about an application is harmless.
        log.signed(130, Kind::Application, "app", "networks");
        let mut there = Contents::default();
        there.clients.push(app(130));
        assert_eq!(log.history().signed_since(100, &there).len(), 1);
        there.clients[0] = app(99);
        assert_eq!(log.history().signed_since(100, &there), []);
    }

    /// The log doesn't have the records one by one that a command or the settings have
    /// made, so nothing that comes later explains them.
    #[test]
    fn what_a_command_has_signed_is_found() {
        let alice = UserId::generate();
        let is_found = |log: &Log, serial, created_at| {
            let mut there = contents(&[(alice, serial)], &[]);
            there.users[0].created_at = created_at;
            !log.history().signed_since(100, &there).is_empty()
        };
        let command = |action| Event::new("system", action, Outcome::Success);
        let mut log = Log::new();
        log.signed(50, Kind::Account, alice, records::CREATED);
        log.add(99, command(RECORDS_SIGNED));
        log.signed(200, Kind::Account, alice, "signed out");
        assert!(!is_found(&log, 200, 50));
        assert!(is_found(&log, 200, 150), "by the settings");
        assert!(is_found(&log, 150, 50), "the log knows of no such version");
        log.add(250, command(RECORDS_SIGNED));
        assert!(!is_found(&log, 200, 50), "that was before");
        log.signed(300, Kind::Account, alice, "signed out");
        assert!(is_found(&log, 300, 50));

        let mut log = Log::new();
        log.signed(50, Kind::Account, alice, "disabled");
        log.add(150, command(ACCOUNT_ENABLED).target(alice.to_string()));
        for serial in [150, 151] {
            assert!(is_found(&log, serial, 50));
        }
        let found = log.history().compare(&contents(&[(alice, 50)], &[]));
        assert_eq!(found[0].versions[0].changes, "enabled");
        let found = log.history().compare(&contents(&[(alice, 151)], &[]));
        assert_eq!(found, []);
    }

    /// The key keeper has found out that it was forged. Then nothing else counts: not how
    /// old it says it is, and not that somebody has found it in the store later on.
    #[test]
    fn what_was_forged_stays_forged() {
        let (alice, card) = (
            UserId::generate(),
            Card {
                serial: 10,
                signature: "forged".into(),
                mark: None,
            },
        );
        let mut there = contents(&[(alice, 10)], &[]);
        there.users[0].card = card.clone();
        let mut log = Log::new();
        log.signed(5, Kind::Account, alice, "password");
        assert_eq!(log.history().uncertain(&there, None), 1);
        assert_eq!(log.history().refused(&there.users[0]), None);
        let ids = format!("{alice}=10={}", records::fingerprint(&card));
        let forged = |outcome| {
            let event = Event::new("system", RECORDS_FORGED, outcome);
            event.detail("kind", Kind::Account).detail("ids", &ids)
        };
        log.add(100, forged(Outcome::Denied));
        // With other instances, that would explain it, had nobody said otherwise.
        let another = UserId::generate();
        log.line(105, ELSEWHERE, another, "disabled", &card, true);
        assert!(log.history().has_company());
        let shown = one_found(alice, 10, &card);
        log.add(110, shown);
        for since in [None, Some(50), Some(1000)] {
            let history = log.history();
            assert_eq!(
                history.origin(&there.users[0], since),
                Origin::Unexplained,
                "{since:?}"
            );
            assert_eq!(history.uncertain(&there, since), 0);
        }
        assert_eq!(log.history().refused(&there.users[0]), Some(true));
        assert_eq!(log.history().signed_since(1000, &there).len(), 1);
        there.users[0].card.signature = "another".into();
        assert_eq!(log.history().refused(&there.users[0]), None);
    }

    fn one_found(id: UserId, serial: u64, card: &Card) -> Event {
        let (id, fingerprint) = (id.to_string(), records::fingerprint(card));
        let one = FoundOne {
            kind: Kind::Account,
            id: &id,
            serial,
            fingerprint: &fingerprint,
        };
        found(&[one], false).remove(0)
    }

    // Several changes in one second can put a serial ahead of wall time.
    // The first server has observed this exact peer version before the
    // incident, but the other server has not yet supplied its signing log.
    #[test]
    fn the_cutoff_for_an_observed_peer_version_uses_its_time_not_its_serial() {
        let user = UserId::generate();
        let mut log = Log::new();
        let mut there = contents(&[(user, 103)], &[]);
        let card = Card {
            serial: 103,
            signature: "peer".into(),
            mark: None,
        };
        there.users[0].card = card.clone();
        log.add(100, one_found(user, card.serial, &card));
        let suspects = |log: &Log, at, records: &Contents| log.history().signed_since(at, records);
        assert_eq!(suspects(&log, 101, &there).len(), 1);
        let other = Card {
            serial: 100,
            signature: "other".into(),
            mark: None,
        };
        log.line(100, ELSEWHERE, UserId::generate(), "disabled", &other, true);
        assert_eq!(suspects(&log, 100, &there).len(), 1);
        assert_eq!(
            log.history().origin(&there.users[0], Some(101)),
            Origin::WasThere
        );
        for cutoff in [101, 102, 103, 104] {
            assert!(suspects(&log, cutoff, &there).is_empty(), "cutoff {cutoff}");
        }
        let mut different = there.clone();
        different.users[0].card.signature = "another".into();
        assert_eq!(suspects(&log, 101, &different).len(), 1);
        different.users[0].card = card.clone();
        different.users[0].card.serial += 1;
        assert_eq!(suspects(&log, 101, &different).len(), 1);
        different.users[0] = there.users[0].clone();
        different.users[0].created_at = 101;
        assert_eq!(suspects(&log, 101, &different).len(), 1);
        // A known access-granting change after the cutoff remains evidence
        // even when the earlier observation has a higher serial.
        log.signed(102, Kind::Account, user, "password");
        let changed = suspects(&log, 101, &there);
        assert_eq!(changed.len(), 1);
        assert_eq!(changed[0].versions[0].at, 102);
    }

    /// Whoever has the master key can sign whatever they like, under any number.
    #[test]
    fn a_version_that_the_log_does_not_know_is_found() {
        let (alice, old, other) = (UserId::generate(), UserId::generate(), UserId::generate());
        let signed = |serial, signature: &str| Card {
            serial,
            signature: signature.into(),
            mark: None,
        };
        let what = |log: &Log, id: UserId, card: &Card| {
            let mut there = contents(&[(id, card.serial)], &[]);
            there.users[0].card = card.clone();
            let history = log.history();
            let found = history.unexplained(&there, None);
            // Then it is a suspect, however old it says it is.
            assert_eq!(history.signed_since(1000, &there), found);
            assert!(found.iter().all(|f| f.what == Difference::Unexplained));
            (found.len(), history.uncertain(&there, None))
        };
        let (known, unknown, unclear) = ((0, 0), (1, 0), (0, 1));
        let mut log = Log::new();
        // An earlier version of IAMS has left this.
        log.signed(20, Kind::Account, old, "password");
        for serial in [10, 20, 30, 2000] {
            // Not a word about when, so whatever is new is a suspect anyway.
            let there = contents(&[(old, serial)], &[]);
            assert_eq!(log.history().uncertain(&there, None), 1);
            assert_eq!(log.history().unexplained(&there, None), []);
        }

        let first = signed(50, "first");
        log.exact(50, alice, records::CREATED, &first);
        assert_eq!(what(&log, alice, &first), known);
        assert_eq!(what(&log, alice, &signed(50, "forged")), unknown);
        // There can't have been one before that, nor after it without a line.
        assert_eq!(what(&log, alice, &signed(10, "forged")), unknown);
        assert_eq!(what(&log, alice, &signed(60, "forged")), unknown);
        // Of these, there may have been one.
        assert_eq!(what(&log, old, &signed(20, "old")), unclear);
        assert_eq!(what(&log, old, &signed(49, "old")), unclear);
        assert_eq!(what(&log, old, &signed(50, "forged")), unknown);
        assert_eq!(what(&log, other, &signed(49, "other")), unclear);
        assert_eq!(what(&log, other, &signed(50, "forged")), unknown);
        let there = contents(
            &[(old, 20), (other, 1), (alice, 50)],
            &[(RoleId::generate(), 7)],
        );
        assert_eq!(log.history().uncertain(&there, None), 3);
        // Only its beginning says that there was nothing before.
        log.exact(70, other, "password", &signed(70, "second"));
        assert_eq!(what(&log, other, &signed(49, "other")), unclear);
        assert_eq!(what(&log, other, &signed(70, "second")), known);

        // By several ways, some of them without a fingerprint.
        let (second, third) = (signed(80, "second"), signed(90, "third"));
        for (card, with_it) in [(&second, [true, false]), (&third, [false, true])] {
            log.line(80, SIGNED, alice, "disabled", card, with_it[0]);
            log.line(85, ELSEWHERE, alice, "disabled", card, with_it[1]);
            assert_eq!(what(&log, alice, card), known);
            assert_eq!(what(&log, alice, &signed(card.serial, "forged")), unknown);
        }
        // Two instances at the same moment, with the same change.
        for one in ["one", "two"] {
            log.exact(100, alice, "disabled", &signed(100, one));
        }
        for one in ["one", "two"] {
            assert_eq!(what(&log, alice, &signed(100, one)), known);
        }
        let found = log.history().compare(&contents(&[(alice, 99)], &[]));
        let found = found.iter().find(|f| f.id == alice.to_string());
        assert_eq!(found.unwrap().versions.len(), 2);

        // What was found at the start began then, too.
        log.exact(110, other, records::FOUND, &signed(110, "x"));
        assert_eq!(what(&log, other, &signed(49, "other")), unclear);
        let new = UserId::generate();
        log.exact(110, new, records::FOUND, &signed(110, "found"));
        assert_eq!(what(&log, new, &signed(110, "found")), known);
        assert_eq!(what(&log, new, &signed(10, "forged")), unknown);
        let nothing = Contents::default();
        let found = log.history().compare(&nothing);
        let found = found.iter().find(|f| f.id == new.to_string());
        assert_eq!(found.unwrap().what, Difference::NeverSeen);
    }

    /// What was in the store when the log began to have fingerprints, and what came later
    /// without being signed here.
    #[test]
    fn the_log_says_what_was_there_when_it_began() {
        let (old, mallory) = (UserId::generate(), UserId::generate());
        let ids = [old.to_string(), mallory.to_string()];
        let one = |of: usize, serial, fingerprint| FoundOne {
            kind: Kind::Account,
            id: &ids[of],
            serial,
            fingerprint,
        };
        let signed = |serial, signature: &str| Card {
            serial,
            signature: signature.into(),
            mark: None,
        };
        let print = |signature| records::fingerprint(&signed(0, signature));
        let (first, later) = (print("first"), print("later"));
        let mut log = Log::new();
        log.signed(20, Kind::Account, old, "password");
        for event in found(&[one(0, 20, &first)], true) {
            log.add(100, event);
        }
        let is = |log: &Log, id: UserId, card: Card, since| {
            let mut there = contents(&[(id, card.serial)], &[]);
            there.users[0].card = card;
            let history = log.history();
            let found = history.unexplained(&there, since);
            let uncertain = history.uncertain(&there, since);
            let origin = history.origin(&there.users[0], since);
            assert_eq!(found.len() == 1, origin == Origin::Unexplained);
            assert_eq!(uncertain == 1, origin == Origin::Uncertain);
            (found.first().map(|f| f.versions.len()), uncertain)
        };
        // Until the list is complete, there may have been others.
        let forged = || signed(10, "forged");
        assert_eq!(is(&log, mallory, forged(), None), (None, 1));
        log.add(100, found_everything(1));
        assert_eq!(is(&log, mallory, forged(), None), (Some(0), 0));
        // The line with this number doesn't say which one it is, but the list does.
        assert_eq!(is(&log, old, signed(20, "forged"), None), (Some(0), 0));
        assert_eq!(is(&log, old, signed(19, "forged"), None), (Some(0), 0));
        let mut there = contents(&[(old, 20)], &[]);
        there.users[0].card = signed(20, "first");
        let origin = |log: &Log, since| log.history().origin(&there.users[0], since);
        assert_eq!(origin(&log, None), Origin::WasThere);
        let mut other = Log::new();
        other.exact(20, old, "password", &signed(20, "first"));
        assert_eq!(origin(&other, None), Origin::Signed);
        // If somebody was in by then, it may be theirs.
        for (since, uncertain) in [(None, 0), (Some(101), 0), (Some(100), 1), (Some(50), 1)] {
            assert_eq!(is(&log, old, signed(20, "first"), since), (None, uncertain));
        }

        // This one says that it is older than the list, but wasn't in it.
        for event in found(&[one(1, 10, &later)], false) {
            log.add(200, event);
        }
        let planted = || signed(10, "later");
        assert_eq!(is(&log, mallory, planted(), None), (Some(1), 0));
        assert_eq!(is(&log, mallory, planted(), Some(200)), (Some(1), 0));
        assert_eq!(is(&log, mallory, planted(), Some(201)), (Some(1), 0));
        let mut there = contents(&[(mallory, 10)], &[]);
        there.users[0].card = planted();
        let suspects = log.history().signed_since(150, &there);
        assert_eq!((suspects.len(), suspects[0].versions[0].at), (1, 200));
        assert_eq!(log.history().signed_since(201, &there).len(), 1);
        // If there is another instance, it has changed something before that.
        let mut with_another = Log::new();
        with_another.1.clone_from(&log.1);
        with_another.line(210, ELSEWHERE, old, "disabled", &signed(210, "x"), true);
        let is_from = |since| is(&with_another, mallory, planted(), since);
        assert_eq!(is_from(None), (Some(1), 0));
        assert_eq!(is_from(Some(200)), (Some(1), 0));
        assert_eq!(is_from(Some(201)), (None, 0));
        assert_eq!(with_another.history().signed_since(201, &there), []);
        // It was there, so somebody misses it if it is gone.
        log.signed(300, Kind::Account, mallory, records::CREATED);
        let gone = log.history().compare(&Contents::default());
        assert!(gone.iter().all(|f| f.what == Difference::Gone) && gone.len() == 2);

        // Somebody has put back an older version on purpose, and then the newer one again.
        let older = |fingerprint: String| Finding {
            kind: Kind::Account,
            id: old.to_string(),
            name: None,
            what: Difference::Older,
            serial: 5,
            fingerprint,
            versions: Vec::new(),
        };
        log.exact(400, old, "password", &signed(400, "newest"));
        // Earlier versions of IAMS have only written down which number it had.
        for (fingerprint, others) in [
            (String::new(), (None, 1)),
            (records::fingerprint(&signed(5, "older")), (Some(0), 0)),
        ] {
            for event in accepted(&[older(fingerprint)]) {
                log.add(500, event);
            }
            assert_eq!(is(&log, old, signed(5, "older"), None), (None, 1));
            assert_eq!(is(&log, old, signed(5, "forged"), None), others);
            assert_eq!(is(&log, old, signed(6, "older"), None), (Some(0), 0));
        }
        assert_eq!(is(&log, old, signed(400, "newest"), None), (None, 0));
        let there = contents(&[(old, 5), (mallory, 300)], &[]);
        assert_eq!(log.history().compare(&there), []);
    }
}
