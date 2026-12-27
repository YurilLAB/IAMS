//! Records that somebody should hear of soon. The log has all of them, so this
//! may forget details, but not that something has happened: whoever knows that
//! somebody is watching may try to drown one thing in many others. So every
//! kind has its own room, and what happens again and again takes the room of one.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::Record;

/// Different things of one kind that are kept. More are only counted.
pub const MOST_DIFFERENT: usize = 20;
/// Addresses that are kept for each of them.
pub const MOST_ADDRESSES: usize = 50;
/// More than there are, unless somebody makes them up.
const MOST_KINDS: usize = 100;
/// So many things are handed out at once, or a few more. The others
/// follow when somebody asks again.
const MOST_AT_ONCE: usize = 100;

/// Something that has happened, once or more often.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Happened {
    /// The first time.
    pub record: Record,
    /// How often.
    pub times: u64,
    /// The last time.
    pub last: u64,
    /// Where it came from: [`MOST_ADDRESSES`] at most.
    pub addresses: BTreeSet<String>,
}

impl From<Record> for Happened {
    fn from(record: Record) -> Self {
        Self {
            times: 1,
            last: record.ts,
            addresses: record.source_ip.iter().cloned().collect(),
            record,
        }
    }
}

impl Happened {
    /// Whether only time and place are different.
    fn is_like(&self, other: &Self) -> bool {
        let (a, b) = (&self.record, &other.record);
        (&a.action, &a.actor, &a.target, &a.tenant) == (&b.action, &b.actor, &b.target, &b.tenant)
            && (a.outcome, &a.details) == (b.outcome, &b.details)
    }

    /// Add another one, which is as good as the same.
    pub fn join(&mut self, other: Self) {
        self.times += other.times;
        self.last = self.last.max(other.last);
        for address in other.addresses {
            if self.addresses.len() < MOST_ADDRESSES {
                self.addresses.insert(address);
            }
        }
    }
}

/// Everything of one kind.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bundle {
    /// Which one.
    pub kind: String,
    /// What has happened: the first [`MOST_DIFFERENT`] of it.
    pub things: Vec<Happened>,
    /// How often something else has happened.
    pub more: u64,
}

impl Bundle {
    /// Nothing yet.
    pub fn new(kind: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            ..Self::default()
        }
    }

    /// Add one thing.
    pub fn add(&mut self, thing: Happened) {
        if let Some(same) = self.things.iter_mut().find(|t| t.is_like(&thing)) {
            same.join(thing);
        } else if self.things.len() < MOST_DIFFERENT {
            self.things.push(thing);
        } else {
            self.more += thing.times;
        }
    }

    /// Add what has happened since.
    pub fn join(&mut self, later: Self) {
        later.things.into_iter().for_each(|thing| self.add(thing));
        self.more += later.more;
    }
}

/// What nobody has asked for yet.
#[derive(Debug)]
pub(crate) struct Notable {
    pub(crate) kind_of: fn(&Record) -> String,
    bundles: Vec<Bundle>,
}

impl Default for Notable {
    fn default() -> Self {
        Self {
            kind_of: |record| record.action.clone(),
            bundles: Vec::new(),
        }
    }
}

impl Notable {
    pub(crate) fn add(&mut self, record: Record) {
        let mut kind = (self.kind_of)(&record);
        let find = |bundles: &[Bundle], kind: &str| bundles.iter().position(|b| b.kind == kind);
        let mut found = find(&self.bundles, &kind);
        if found.is_none() && self.bundles.len() >= MOST_KINDS {
            // There are only so many actions.
            kind.clone_from(&record.action);
            found = find(&self.bundles, &kind);
        }
        let at = found.unwrap_or_else(|| {
            self.bundles.push(Bundle::new(kind));
            self.bundles.len() - 1
        });
        self.bundles[at].add(record.into());
    }

    pub(crate) fn take(&mut self) -> Vec<Bundle> {
        let mut things = 0;
        let enough = self.bundles.iter().position(|bundle| {
            things += bundle.things.len();
            things >= MOST_AT_ONCE
        });
        let end = enough.map_or(self.bundles.len(), |last| last + 1);
        self.bundles.drain(..end).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AuditLog, Event, MemorySink, Outcome};

    fn log() -> AuditLog {
        AuditLog::new([1; 32], Box::new(MemorySink::default()), None)
            .watching(&["knock", "fire", "door"])
    }

    fn knock(n: u64) -> Event {
        Event::new("system", "knock", Outcome::Denied).ip(Some(format!("192.0.2.{n}")))
    }

    #[test]
    fn the_same_things_are_put_together() {
        let log = log();
        log.record(5, Event::new("system", "bell", Outcome::Denied))
            .unwrap();
        for n in 1..=200 {
            log.record(1000 + n, knock(n)).unwrap();
        }
        log.record(3000, knock(1).detail("how", "loud")).unwrap();
        let found = log.take_bundles();
        assert_eq!((found.len(), &*found[0].kind), (1, "knock"));
        let [soft, loud] = &found[0].things[..] else {
            panic!("{found:?}")
        };
        assert_eq!((soft.record.ts, soft.times, soft.last), (1001, 200, 1200));
        assert_eq!(soft.addresses.len(), MOST_ADDRESSES);
        assert_eq!((loud.times, loud.addresses.len()), (1, 1));
        assert_eq!(found[0].more, 0);
        assert!(log.take_bundles().is_empty());
    }

    #[test]
    fn many_things_of_one_kind_leave_room_for_others() {
        let log = log();
        let different = |n: u64| knock(1).detail("n", n);
        for n in 0..500 {
            log.record(n, different(n)).unwrap();
        }
        log.record(501, Event::new("x", "fire", Outcome::Success))
            .unwrap();
        // Known ones still count.
        log.record(502, different(3)).unwrap();
        let mut found = log.take_bundles();
        assert_eq!(found.len(), 2);
        assert_eq!(found[1].things[0].record.action, "fire");
        let knocks = found.remove(0);
        assert_eq!(knocks.things.len(), MOST_DIFFERENT);
        assert_eq!(knocks.more, 480);
        assert_eq!((knocks.things[3].times, knocks.things[3].last), (2, 502));
        // Later ones are added to those that wait.
        let mut waiting = knocks.clone();
        waiting.join(knocks);
        assert_eq!((waiting.things.len(), waiting.more), (MOST_DIFFERENT, 960));
        assert_eq!(waiting.things[3].times, 4);
    }

    /// Whatever somebody makes up, there is an end to it, also to what one
    /// answer has to carry.
    #[test]
    fn made_up_kinds_do_not_take_all_the_room() {
        let log = log().sorted_by(|r| format!("{} {}", r.action, r.actor));
        for n in 0..10_000 {
            let event = Event::new(format!("kind {}", n % 500), "knock", Outcome::Denied);
            log.record(n, event.detail("n", n)).unwrap();
        }
        log.record(1, Event::new("x", "fire", Outcome::Denied))
            .unwrap();
        let (mut kinds, mut times) = (Vec::new(), 0);
        for _ in 0..1000 {
            let some = log.take_bundles();
            let things: usize = some.iter().map(|b| b.things.len()).sum();
            assert!(things < MOST_AT_ONCE + MOST_DIFFERENT, "{things} at once");
            times += some.iter().map(|b| b.more).sum::<u64>() + things as u64;
            kinds.extend(some.into_iter().map(|b| b.kind));
        }
        assert_eq!(kinds.len(), MOST_KINDS + 2);
        assert_eq!(kinds[MOST_KINDS..], ["knock", "fire"]);
        assert_eq!(times, 10_001, "nothing is lost");
    }
}
