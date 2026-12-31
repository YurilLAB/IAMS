//! Mistakes in IAMS itself, which have cost somebody an answer.
//!
//! IAMS goes on after most of them (see [`iams_fault`]), so nobody would notice. But somebody
//! has to repair it, and whoever has found a request that IAMS can't cope with may be looking
//! for one that does more.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use iams_audit::{Event, Outcome};
use iams_fault::{Found, Mutex};
use iams_oidc::defence::MISTAKE;

/// How often a process looks whether it has made any.
pub const LOOKS_EVERY: Duration = Duration::from_secs(2);

/// Of a process that was asked something.
#[derive(Debug, Default)]
pub struct Mistakes {
    /// How many there were at the last look.
    seen: AtomicU64,
    /// How often each has been reported.
    told: Mutex<HashMap<String, u64>>,
}

/// Whether to report the `times`th time: the first, third, tenth, thirtieth and so on. Whoever
/// knows how to cause one can do so all day.
pub fn is_due(times: u64) -> bool {
    let mut each = 1;
    while each * 3 < times {
        each *= 10;
    }
    times == each || times == each * 3
}

impl Mistakes {
    /// What to record, if there was anything new. It costs next to nothing if there wasn't.
    /// `process` is the one that this is about.
    pub fn new_ones(&self, process: &str) -> Vec<Event> {
        let times = iams_fault::times();
        if self.seen.swap(times, Ordering::Relaxed) == times {
            return Vec::new();
        }
        self.among(iams_fault::found(), process)
    }

    fn among(&self, found: Vec<Found>, process: &str) -> Vec<Event> {
        let mut told = self.told.lock();
        let mut events = Vec::new();
        for Found { at, times } in found {
            let before = told.insert(at.clone(), times).unwrap_or_default();
            // There can be many between two looks.
            let Some(due) = (before + 1..=times).rev().find(|n| is_due(*n)) else {
                continue;
            };
            tracing::error!(%at, times, "a mistake in IAMS itself: {process} has lost an answer");
            let event = Event::new("system", MISTAKE, Outcome::Failure);
            events.push(
                event
                    .detail("process", process)
                    .detail("at", at)
                    .detail("times", due),
            );
        }
        events
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_is_told_less_and_less_often() {
        let due: Vec<_> = (0..=1000).filter(|n| is_due(*n)).collect();
        assert_eq!(due, [1, 3, 10, 30, 100, 300, 1000]);
    }

    #[test]
    fn each_place_counts_for_itself() {
        let mistakes = Mistakes::default();
        let found = |at: &str, times| Found {
            at: at.into(),
            times,
        };
        let told = |found| {
            let events = mistakes.among(found, "the server");
            let what = |e: Event| (e.details["at"].clone(), e.details["times"].clone());
            events.into_iter().map(what).collect::<Vec<_>>()
        };
        let (a, b) = ("a.rs:1:1", "b.rs:2:2");
        assert_eq!(told(vec![found(a, 1)]), [(a.into(), "1".into())]);
        assert_eq!(told(vec![found(a, 1)]), []);
        assert_eq!(told(vec![found(a, 2)]), []);
        let both = told(vec![found(a, 2), found(b, 1)]);
        assert_eq!(both, [(b.into(), "1".into())]);
        // Many at once.
        let both = told(vec![found(a, 25), found(b, 2)]);
        assert_eq!(both, [(a.into(), "10".into())]);
        assert_eq!(told(vec![found(a, 29), found(b, 2)]), []);
        assert_eq!(told(vec![found(a, 30)]), [(a.into(), "30".into())]);
    }
}
