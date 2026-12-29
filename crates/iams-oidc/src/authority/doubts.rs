//! Versions that nobody owns up to.
//!
//! Whoever has a copy of the master key can sign an account as well as IAMS does, and put
//! it into the store: with another password, or the role of an administrator. The
//! signature is good. But every version that IAMS signs is in the audit log before
//! anybody sees it, and the key keepers of other instances say which ones are theirs, with
//! a mark that no copy of the keys can make (see [`super::runs`]). So a version that is
//! neither was signed by somebody else.
//!
//! That one doesn't count, and people hear of it. The same goes for one that nobody can tell
//! from it, as an intruder could bring that about, but people don't hear then that somebody
//! has a copy of the keys:
//!
//! * The last lines of the log are gone.
//! * Another instance has ended before the others knew of it.
//! * It says that it is from before the log had fingerprints. The store had another one by
//!   then, so somebody has put back a very old copy of it, or says so.
//!
//! Until all of that is clear, it doesn't count either. No honest version has to wait: a key
//! keeper marks whatever it signs, so that every instance knows it at once. Only those of an
//! earlier version of IAMS don't, and theirs count as long as there may be some.

use std::collections::{HashMap, HashSet};

use iams_audit::{Event, Outcome, Record};
use iams_core::store::RecordKind;

use super::compared::{FoundOne, found, found_in, in_lists};
use super::losses::in_short;
use crate::defence::{RECORDS_FORGED, RECORDS_UNCLEAR};

/// By then, every other instance has said what it signed.
pub(super) const SAID_WITHIN_SECS: u64 = 60;
/// Clocks of several machines are never quite the same.
const CLOCKS_DIFFER_SECS: u64 = 10 * 60;
/// Somebody who can write to the store can put a lot there. The next list has the rest.
const MOST_OPEN: usize = 10_000;
/// Said to be theirs by other instances, and not in the log yet.
const MOST_SAID: usize = 2_000_000;
/// Names in the log and in e-mails.
const MOST_NAMES: usize = 10;

type Version = [u8; 16];

/// A version of a record that is genuine by its signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Shown {
    pub(super) kind: RecordKind,
    pub(super) id: String,
    /// What people call it.
    pub(super) name: String,
    pub(super) serial: u64,
    pub(super) fingerprint: String,
}

#[derive(Debug)]
struct Doubt {
    shown: Shown,
    since: u64,
    /// When the last complete list was begun that didn't have it. Nothing if that would be
    /// before the start.
    missing_at: Option<u64>,
    /// It is from before the log had fingerprints, going by what it says itself. The log
    /// knows other versions of the same record.
    is_old: bool,
}

/// Who else may have signed something.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Company {
    /// Nobody uses the same store. What others say counts for nothing.
    pub(super) is_alone: bool,
    /// Up to when all that others have to say was heard. Each of those that are there has
    /// said something since then.
    pub(super) heard_at: Option<u64>,
    /// One of them may have an earlier version, which says and marks nothing.
    pub(super) may_be_older: bool,
    /// When those were there for the last time that aren't now.
    pub(super) gone: Vec<u64>,
}

/// What the log of this instance is worth.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Memory {
    /// Since when it has the fingerprint of every version.
    pub(super) exact_since: Option<u64>,
    /// Lines after this time may be gone, as IAMS hasn't ended as it should, or somebody has
    /// cut off the log.
    pub(super) lost_after: Option<u64>,
}

/// What a version counts for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Worth {
    /// It counts.
    Good,
    /// Nobody has said yet whose it is.
    Doubtful,
    /// Somebody else has signed it, or nobody knows who.
    Nothing,
}

/// What has come of a doubt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Forged,
    /// It doesn't count either until somebody has looked at it.
    Unclear,
    /// It counts, as from an instance of an earlier version.
    Good,
}

#[derive(Debug, Default)]
pub(super) struct Doubts {
    open: HashMap<Version, Doubt>,
    said: HashSet<Version>,
    /// These don't count.
    refused: HashSet<Version>,
}

/// What has come of some doubts.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Settled {
    /// For the log.
    pub(super) events: Vec<Event>,
    /// These are known from now on.
    pub(super) known: Vec<Version>,
    /// Somebody has a copy of the keys.
    pub(super) is_forged: bool,
}

impl Doubts {
    /// The log says that this doesn't count.
    pub(super) fn learn_from(&mut self, record: &Record) {
        let all = refused_in(record);
        self.refused
            .extend(all.filter_map(|f| in_short(f.fingerprint)));
    }

    /// Another instance has signed these, and has shown that it is one.
    pub(super) fn are_said(&mut self, versions: impl IntoIterator<Item = Version>) {
        for version in versions {
            if self.said.len() < MOST_SAID {
                self.said.insert(version);
            }
        }
    }

    /// Somebody shows a version that the log doesn't know. For `is_old` and `missing_at`,
    /// see [`Doubt`].
    pub(super) fn show(
        &mut self,
        (shown, is_old): (Shown, bool),
        missing_at: Option<u64>,
        now: u64,
    ) -> Worth {
        let Some(version) = in_short(&shown.fingerprint) else {
            return Worth::Nothing;
        };
        if self.refused.contains(&version) {
            return Worth::Nothing;
        }
        if self.said.contains(&version) {
            return Worth::Good;
        }
        self.open(version, (shown, is_old), missing_at, now);
        Worth::Doubtful
    }

    /// The same for one that is in the store, and that the log should know from now on.
    pub(super) fn look_at(
        &mut self,
        (shown, is_old): (Shown, bool),
        missing_at: Option<u64>,
        now: u64,
    ) {
        let Some(version) = in_short(&shown.fingerprint) else {
            return;
        };
        if !self.refused.contains(&version) {
            self.open(version, (shown, is_old), missing_at, now);
        }
    }

    fn open(
        &mut self,
        version: Version,
        (shown, is_old): (Shown, bool),
        missing_at: Option<u64>,
        since: u64,
    ) {
        if self.open.len() < MOST_OPEN || self.open.contains_key(&version) {
            self.open.entry(version).or_insert(Doubt {
                shown,
                since,
                missing_at,
                is_old,
            });
        }
    }

    pub(super) fn is_refused(&self, version: &Version) -> bool {
        self.refused.contains(version)
    }

    pub(super) fn has_open(&self) -> bool {
        !self.open.is_empty()
    }

    /// Decide what can be decided.
    pub(super) fn settle(&mut self, company: &Company, memory: Memory) -> Settled {
        let mut settled = Settled::default();
        let is_over = |since: u64| {
            let by = since.saturating_add(SAID_WITHIN_SECS);
            company.is_alone || company.heard_at.is_some_and(|at| at >= by)
        };
        let (mut good, mut unclear, mut forged) = (Vec::new(), Vec::new(), Vec::new());
        let said = &self.said;
        self.open.retain(|version, doubt| {
            let to = if said.contains(version) {
                &mut good
            } else if !is_over(doubt.since) {
                return true;
            } else {
                match doubt.verdict(company, memory) {
                    Verdict::Forged => &mut forged,
                    Verdict::Unclear => &mut unclear,
                    Verdict::Good => &mut good,
                }
            };
            to.push((*version, doubt.shown.clone()));
            false
        });
        for some in [&mut good, &mut unclear, &mut forged] {
            some.sort_unstable_by(|(_, a), (_, b)| (a.kind, &a.id).cmp(&(b.kind, &b.id)));
        }
        for (some, action) in [(&unclear, RECORDS_UNCLEAR), (&forged, RECORDS_FORGED)] {
            self.refused
                .extend(some.iter().map(|(version, _)| *version));
            settled.events.extend(say(some, action));
        }
        settled.is_forged = !forged.is_empty();
        let shown: Vec<_> = good.iter().map(|(_, shown)| shown.found()).collect();
        settled.events.extend(found(&shown, false));
        settled.known = good.iter().map(|(version, _)| *version).collect();
        settled
    }
}

impl Shown {
    fn found(&self) -> FoundOne<'_> {
        FoundOne {
            kind: self.kind,
            id: &self.id,
            serial: self.serial,
            fingerprint: &self.fingerprint,
        }
    }
}

impl Doubt {
    /// Whether anybody but somebody with a copy of the keys can have signed it.
    fn verdict(&self, company: &Company, memory: Memory) -> Verdict {
        if memory.exact_since.is_none() || company.may_be_older {
            return Verdict::Good;
        }
        // Whoever is gone since before that list can't have signed it.
        let was_there = |gone: &u64| {
            let until = gone.saturating_add(CLOCKS_DIFFER_SECS);
            self.missing_at.is_none_or(|at| until >= at)
        };
        let is_by_another = !company.is_alone && company.gone.iter().any(was_there);
        let is_since = |at| self.shown.serial.saturating_add(CLOCKS_DIFFER_SECS) >= at;
        let is_lost = self.missing_at.is_none() && memory.lost_after.is_some_and(is_since);
        match self.is_old || is_by_another || is_lost {
            true => Verdict::Unclear,
            false => Verdict::Forged,
        }
    }
}

/// What this line of the log says doesn't count.
pub(super) fn refused_in(record: &Record) -> impl Iterator<Item = FoundOne<'_>> {
    let actions = [RECORDS_FORGED, RECORDS_UNCLEAR];
    let is_one = record.outcome == Outcome::Denied && actions.contains(&&*record.action);
    found_in(record).filter(move |_| is_one)
}

/// Lines for the log about these, which are in order.
fn say(all: &[(Version, Shown)], action: &str) -> Vec<Event> {
    let mut events = Vec::new();
    for some in all.chunk_by(|(_, a), (_, b)| a.kind == b.kind) {
        let names = some.iter().map(|(_, s)| s.name.as_str());
        let names: Vec<_> = names.take(MOST_NAMES).collect();
        let ids = some
            .iter()
            .map(|(_, s)| format!("{}={}={}", s.id, s.serial, s.fingerprint));
        for ids in in_lists(ids) {
            events.push(
                Event::new("system", action, Outcome::Denied)
                    .detail("kind", some[0].1.kind)
                    .detail("records", some.len())
                    .detail("names", names.join(", "))
                    .detail("ids", ids),
            );
        }
    }
    events
}

#[cfg(test)]
mod tests {
    use iams_audit::{AuditLog, MemorySink};
    use iams_crypto::hash;

    use super::*;

    const NOW: u64 = 1_800_000_000;
    const HOUR: u64 = 60 * 60;
    const EXACT: Memory = Memory {
        exact_since: Some(NOW - 1000 * HOUR),
        lost_after: None,
    };

    fn shown(id: &str, serial: u64) -> Shown {
        Shown {
            kind: RecordKind::Account,
            id: id.into(),
            name: format!("name of {id}"),
            serial,
            fingerprint: hash::fingerprint(&format!("{id} {serial}")),
        }
    }

    fn version(id: &str, serial: u64) -> Version {
        in_short(&shown(id, serial).fingerprint).unwrap()
    }

    /// Others are there and have said all.
    fn heard(at: u64) -> Company {
        Company {
            heard_at: Some(at),
            ..Company::default()
        }
    }

    fn alone() -> Company {
        Company {
            is_alone: true,
            ..Company::default()
        }
    }

    fn actions(settled: &Settled) -> Vec<&str> {
        let short = |e: &'_ Event| match e.action.as_str() {
            RECORDS_FORGED => "forged",
            RECORDS_UNCLEAR => "unclear",
            _ => "found",
        };
        settled.events.iter().map(short).collect()
    }

    /// What becomes of one version that was shown at `NOW` if things are like that.
    fn becomes(
        serial: u64,
        missing_at: Option<u64>,
        company: &Company,
        memory: Memory,
    ) -> &'static str {
        // The authority goes by this as well.
        let is_old = memory.exact_since.is_some_and(|since| serial < since);
        let shown = || (shown("a", serial), is_old);
        let mut doubts = Doubts::default();
        let worth = doubts.show(shown(), missing_at, NOW);
        assert_eq!(worth, Worth::Doubtful);
        let settled = doubts.settle(company, memory);
        let counts = doubts.show(shown(), missing_at, NOW) != Worth::Nothing;
        match actions(&settled)[..] {
            [] => {
                assert!(doubts.has_open() && settled == Settled::default());
                "open"
            }
            ["forged"] => {
                assert!(settled.known.is_empty() && settled.is_forged && !counts);
                "forged"
            }
            ["unclear"] => {
                assert!(settled.known.is_empty() && !settled.is_forged && !counts);
                "unclear"
            }
            ["found"] => {
                assert!(!settled.is_forged && counts);
                assert_eq!(settled.known, [version("a", serial)]);
                "found"
            }
            ref other => panic!("{other:?}"),
        }
    }

    #[test]
    fn nobody_else_can_have_signed_it_if_there_is_nobody() {
        let was_there = Some(NOW - HOUR);
        assert_eq!(becomes(NOW, was_there, &alone(), EXACT), "forged");
        assert_eq!(becomes(NOW, None, &alone(), EXACT), "forged");
        // It can say that it is from any time.
        assert_eq!(
            becomes(NOW - 99 * HOUR, was_there, &alone(), EXACT),
            "forged"
        );
        // This instance has crashed, and that was there when it came back.
        let last = NOW - 1;
        let crashed = Memory {
            lost_after: Some(last),
            ..EXACT
        };
        assert_eq!(becomes(NOW, None, &alone(), crashed), "unclear");
        // Nothing was lost of the time before the last line that is there.
        let since = last - CLOCKS_DIFFER_SECS;
        assert_eq!(becomes(since, None, &alone(), crashed), "unclear");
        assert_eq!(becomes(since - 1, None, &alone(), crashed), "forged");
        assert_eq!(becomes(NOW, was_there, &alone(), crashed), "forged");
        // From an old copy of the store. Whoever wants to get in can say so as well.
        let since = EXACT.exact_since.unwrap();
        for company in [alone(), heard(NOW + HOUR)] {
            assert_eq!(becomes(since - 1, was_there, &company, EXACT), "unclear");
            assert_eq!(becomes(since - 1, None, &company, EXACT), "unclear");
            assert_eq!(becomes(since, was_there, &company, EXACT), "forged");
        }
        // The log has no fingerprints yet.
        assert_eq!(
            becomes(NOW, was_there, &alone(), Memory::default()),
            "found"
        );
    }

    #[test]
    fn others_have_a_minute_to_say_that_it_is_theirs() {
        let was_there = Some(NOW - HOUR);
        let after = |secs: u64| heard(NOW + secs);
        for (company, expected) in [
            (Company::default(), "open"),
            (after(0), "open"),
            (after(SAID_WITHIN_SECS - 1), "open"),
            (after(SAID_WITHIN_SECS), "forged"),
        ] {
            assert_eq!(becomes(NOW, was_there, &company, EXACT), expected);
            assert_eq!(becomes(NOW, None, &company, EXACT), expected);
        }

        let mut doubts = Doubts::default();
        let (theirs, forged) = (shown("theirs", NOW), shown("forged", NOW));
        for one in [&theirs, &forged] {
            assert_eq!(
                doubts.show((one.clone(), false), was_there, NOW),
                Worth::Doubtful
            );
        }
        doubts.are_said([version("theirs", NOW), version("later", NOW + 5)]);
        let settled = doubts.settle(&after(1), EXACT);
        assert_eq!(actions(&settled), ["found"]);
        assert_eq!(settled.known, [version("theirs", NOW)]);
        assert_eq!(doubts.show((theirs, false), was_there, NOW), Worth::Good);
        let later = shown("later", NOW + 5);
        assert_eq!(
            doubts.show((later.clone(), false), was_there, NOW + 5),
            Worth::Good
        );
        assert!(doubts.open.len() == 1);
        // If the store has it, the log should say so.
        doubts.look_at((later, false), was_there, NOW + 5);
        let settled = doubts.settle(&after(1), EXACT);
        assert_eq!(settled.known, [version("later", NOW + 5)]);
        let settled = doubts.settle(&after(SAID_WITHIN_SECS), EXACT);
        assert_eq!(actions(&settled), ["forged"]);
        assert_eq!(doubts.show((forged, false), was_there, NOW), Worth::Nothing);
        assert!(!doubts.has_open());
        // Somebody who says so afterwards comes too late.
        doubts.are_said([version("forged", NOW)]);
        let forged = shown("forged", NOW);
        assert_eq!(doubts.show((forged, false), was_there, NOW), Worth::Nothing);
    }

    /// One that has crashed can have signed what nobody has heard of. But only as long as it
    /// was there.
    #[test]
    fn whoever_is_gone_may_have_had_no_time_to_say_so() {
        let with_gone = |at: u64| Company {
            gone: vec![NOW - 500 * HOUR, at],
            ..heard(NOW + HOUR)
        };
        let listed = NOW - HOUR;
        let since = listed - CLOCKS_DIFFER_SECS;
        for (gone_at, expected) in [
            (NOW - 5, "unclear"),
            (since, "unclear"),
            (since - 1, "forged"),
        ] {
            let company = with_gone(gone_at);
            assert_eq!(becomes(NOW, Some(listed), &company, EXACT), expected);
            assert_eq!(becomes(NOW, None, &company, EXACT), "unclear");
            // Whatever it says itself.
            let old = becomes(NOW - 400 * HOUR, Some(listed), &company, EXACT);
            assert_eq!(old, expected);
        }
        // If nobody uses the same store, nobody else was there either.
        let company = Company {
            is_alone: true,
            ..with_gone(NOW - 5)
        };
        assert_eq!(becomes(NOW, Some(listed), &company, EXACT), "forged");
    }

    #[test]
    fn an_update_is_no_reason_for_a_message() {
        let company = Company {
            may_be_older: true,
            ..heard(NOW + HOUR)
        };
        for missing_at in [None, Some(NOW - HOUR)] {
            assert_eq!(becomes(NOW, missing_at, &company, EXACT), "found");
        }
    }

    #[test]
    fn the_next_start_knows_what_was_forged() {
        let mut doubts = Doubts::default();
        for n in 0..12 {
            doubts.show((shown(&format!("a{n:02}"), NOW), false), None, NOW);
        }
        let role = Shown {
            kind: RecordKind::Role,
            ..shown("role", NOW)
        };
        doubts.show((role.clone(), false), None, NOW);
        let settled = doubts.settle(&alone(), EXACT);
        assert_eq!(actions(&settled), ["forged"; 2]);
        let about = &settled.events[0].details;
        assert_eq!(about["records"], "12");
        assert_eq!(about["names"].split(", ").count(), MOST_NAMES);
        assert!(about["names"].starts_with("name of a00, name of a01, "));

        let log = AuditLog::new([1; 32], Box::new(MemorySink::default()), None);
        let mut next = Doubts::default();
        for event in settled.events {
            // Nobody else can say so.
            let mut other = event.clone();
            other.outcome = Outcome::Success;
            let mut nobody = Doubts::default();
            nobody.learn_from(&log.record(NOW, other).unwrap());
            assert!(nobody.refused.is_empty());
            next.learn_from(&log.record(NOW, event).unwrap());
        }
        assert_eq!(next.refused.len(), 13);
        // Nobody has to look at it again, whoever shows it.
        next.look_at((role.clone(), false), None, NOW);
        assert!(!next.has_open());
        assert_eq!(next.show((role, false), None, NOW), Worth::Nothing);
        assert_eq!(
            next.show((shown("a11", NOW), false), None, NOW),
            Worth::Nothing
        );
        // Another version of the same is another question.
        assert_eq!(
            next.show((shown("a11", NOW + 1), false), None, NOW),
            Worth::Doubtful
        );
    }

    #[test]
    fn nobody_can_fill_the_memory() {
        let mut doubts = Doubts::default();
        for n in 0..=MOST_OPEN as u64 {
            let worth = doubts.show((shown("a", n), false), None, NOW);
            assert_eq!(worth, Worth::Doubtful);
        }
        assert_eq!(doubts.open.len(), MOST_OPEN);
        let broken = Shown {
            fingerprint: "?".into(),
            ..shown("a", 1)
        };
        assert_eq!(doubts.show((broken, false), None, NOW), Worth::Nothing);
    }
}
