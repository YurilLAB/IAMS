//! Whether all instances have heard what this one has said.
//!
//! If a message disappears from the store, whoever should have got it notices. But an instance
//! that is kept from hearing anything at all doesn't know that there is something: its porter may
//! have been taken over, or what answers it may not be the store that the others use. An account
//! that was disabled here could still be good there.
//!
//! So each key keeper says with every sign of life up to which message it has heard each of the
//! others, and whoever has written these compares. What got lost is said again. If an instance
//! is there and still hasn't heard it after a while, people are told.

use std::collections::{BTreeSet, VecDeque};

use iams_audit::{Event, Outcome};
use serde::{Deserialize, Serialize};

use super::alarms::Alarm;
use super::keepers::News;
use super::runs::Began;
use crate::defence::{INSTANCE_BEHIND, INSTANCE_CAUGHT_UP};

/// An instance that is there has heard a message by then, and has said so. It looks every few
/// seconds, and says so once a minute if nothing is new.
pub(super) const WITHIN_SECS: u64 = 2 * 60;
/// How often the same thing is said again. Whoever removes it once can do so again.
const MOST_TIMES: u8 = 3;
/// What was in the last ones is kept, so that it can be said again.
const MOST_KEPT: usize = 100;
/// Messages remembered at most.
const MOST_TOLD: usize = 10_000;

/// Which messages of another one a key keeper has heard: all after the first of these
/// numbers, up to the second.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct HasHeard {
    /// Some of those before are missing.
    pub after: u64,
    pub until: u64,
}

impl HasHeard {
    fn has(self, number: u64) -> bool {
        self.after < number && number <= self.until
    }
}

/// What is in a message.
#[derive(Debug, Clone, Default)]
pub(super) struct Contents {
    pub news: Vec<News>,
    pub alarms: Vec<Alarm>,
    pub began: Vec<Began>,
    pub versions: Vec<String>,
    /// How often it was lost, and since when the others should know it.
    times: u8,
    since: Option<u64>,
}

/// A message that the store has got.
#[derive(Debug)]
struct Told {
    number: u64,
    since: u64,
    /// Nothing if it is too long ago, or was said again.
    contents: Option<Contents>,
    heard_by: BTreeSet<String>,
}

/// Another key keeper that is there, and says what it has heard.
#[derive(Debug)]
pub(super) struct Listener<'a> {
    pub name: &'a str,
    /// Its audit log, and its identity if there is a list.
    pub instance: Option<&'a str>,
    pub keeper: Option<&'a str>,
    /// Of what was said here.
    pub has_heard: HasHeard,
    /// When it last said so, by the clock of this instance.
    pub at: u64,
}

/// What nobody can be sure of yet.
#[derive(Debug, Default)]
pub(super) struct Unconfirmed {
    told: VecDeque<Told>,
    behind: BTreeSet<String>,
}

impl Unconfirmed {
    /// The store has got it.
    pub(super) fn add(&mut self, number: u64, contents: Contents, now: u64) {
        if self.told.len() >= MOST_TOLD {
            self.told.pop_front();
        }
        self.told.push_back(Told {
            number,
            since: contents.since.unwrap_or(now),
            contents: Some(contents),
            heard_by: BTreeSet::new(),
        });
        if let Some(old) = self.told.iter_mut().rev().nth(MOST_KEPT) {
            old.contents = None;
        }
    }

    /// These are `there`. Says what has to be said again, and what people have to hear of.
    pub(super) fn compare(&mut self, there: &[Listener<'_>]) -> (Vec<Contents>, Vec<Event>) {
        let mut again = Vec::new();
        for told in &mut self.told {
            let has = there.iter().filter(|l| l.has_heard.has(told.number));
            told.heard_by.extend(has.map(|l| l.name.to_owned()));
            let is_lost = |l: &Listener<'_>| {
                told.number <= l.has_heard.after && !told.heard_by.contains(l.name)
            };
            if there.iter().any(is_lost)
                && let Some(mut contents) = told.contents.take_if(|c| c.times < MOST_TIMES)
            {
                contents.times += 1;
                contents.since = Some(told.since);
                // From now on, the next message counts.
                told.heard_by.extend(there.iter().map(|l| l.name.into()));
                again.push(contents);
            }
        }
        // Whoever comes later reads all that the store has.
        let is_open = |told: &Told| there.iter().any(|l| !told.heard_by.contains(l.name));
        self.told.retain(is_open);

        let mut events = Vec::new();
        self.behind
            .retain(|name| there.iter().any(|l| l.name == name));
        for listener in there {
            let name = listener.name;
            let open = self.told.iter().filter(|t| !t.heard_by.contains(name));
            let (mut open, mut late) = (open.peekable(), 0);
            let has_all = open.peek().is_none();
            for told in open {
                late += u64::from(told.since.saturating_add(WITHIN_SECS) <= listener.at);
            }
            if late > 0 && self.behind.insert(name.into()) {
                let event = Event::new("system", INSTANCE_BEHIND, Outcome::Failure);
                events.push(listener.named(event).detail("messages", late));
            } else if has_all && self.behind.remove(name) {
                let event = Event::new("system", INSTANCE_CAUGHT_UP, Outcome::Success);
                events.push(listener.named(event));
            }
        }
        (again, events)
    }

    /// How many are there and don't hear what is said.
    pub(super) fn behind(&self) -> usize {
        self.behind.len()
    }

    #[cfg(test)]
    pub(super) fn open(&self) -> usize {
        self.told.len()
    }

    #[cfg(test)]
    pub(super) fn kept(&self) -> usize {
        self.told.iter().filter(|t| t.contents.is_some()).count()
    }
}

impl Listener<'_> {
    fn named(&self, event: Event) -> Event {
        let event = event.detail("instance", self.instance.unwrap_or(self.name));
        match self.keeper {
            Some(keeper) => event.detail("keeper", keeper),
            None => event,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    /// With so much in it that it can be told apart.
    fn about(version: &str) -> Contents {
        Contents {
            versions: vec![version.into()],
            ..Contents::default()
        }
    }

    /// That one has heard all after the first number, up to the second.
    fn listener(name: &str, (after, until): (u64, u64), at: u64) -> Listener<'_> {
        Listener {
            name,
            instance: None,
            keeper: None,
            has_heard: HasHeard { after, until },
            at,
        }
    }

    fn actions(events: &[Event]) -> Vec<&str> {
        events.iter().map(|e| &*e.action).collect()
    }

    /// An instance that never hears anything would use up the memory of all others.
    #[test]
    fn there_is_an_end_to_what_is_remembered() {
        let mut all = Unconfirmed::default();
        for number in 1..=MOST_TOLD as u64 + 5 {
            all.add(number, Contents::default(), NOW);
        }
        assert_eq!(all.open(), MOST_TOLD);
        assert_eq!(all.told[0].number, 6, "the oldest ones go");
    }

    /// Somebody who removes it from the store each time could put off for ever that people hear
    /// of it.
    #[test]
    fn saying_it_again_gains_no_time() {
        let mut all = Unconfirmed::default();
        all.add(1, about("x"), NOW);
        let lost = listener("two", (1, 1), NOW + 20);
        let (mut again, events) = all.compare(&[lost]);
        assert!(events.is_empty());
        all.add(2, again.pop().unwrap(), NOW + 20);
        let at = |now| listener("two", (1, 1), now);
        assert!(all.compare(&[at(NOW + WITHIN_SECS - 1)]).1.is_empty());
        let events = all.compare(&[at(NOW + WITHIN_SECS)]).1;
        assert_eq!(actions(&events), [INSTANCE_BEHIND]);
    }

    /// Whoever misses one that comes later says so of all up to there.
    #[test]
    fn what_was_heard_is_not_lost_later() {
        let mut all = Unconfirmed::default();
        all.add(1, about("first"), NOW);
        let silent = || listener("three", (0, 0), NOW);
        assert!(
            all.compare(&[listener("two", (0, 1), NOW), silent()])
                .0
                .is_empty()
        );
        all.add(2, about("second"), NOW);
        let (again, _) = all.compare(&[listener("two", (2, 2), NOW), silent()]);
        let again: Vec<_> = again.iter().map(|c| &*c.versions[0]).collect();
        assert_eq!(again, ["second"]);
    }

    /// Nobody can do anything about it then, and the metrics shouldn't say so for ever.
    #[test]
    fn whoever_is_gone_is_not_behind() {
        let mut all = Unconfirmed::default();
        all.add(1, about("x"), NOW);
        let late = || listener("two", (0, 0), NOW + WITHIN_SECS);
        assert_eq!(actions(&all.compare(&[late()]).1), [INSTANCE_BEHIND]);
        assert!(all.compare(&[late()]).1.is_empty(), "once");
        assert_eq!(all.behind(), 1);
        assert!(all.compare(&[]).1.is_empty());
        assert_eq!(all.behind(), 0);
        // If it comes back and still hears nothing, people are told again.
        all.add(2, about("y"), NOW);
        assert_eq!(actions(&all.compare(&[late()]).1), [INSTANCE_BEHIND]);
    }
}
