//! IAMS has started again, and nobody had ended it.
//!
//! The service manager starts it again within a second, so perhaps nobody notices. But there
//! was a reason, and somebody who knows how to cause it can do so again and again.

use iams_audit::{Event, Outcome, Record};
use iams_oidc::defence::{BACKUP_RESTORED, RESTARTED};

use crate::mistakes::is_due;

/// In the record of an end, if the server has just gone.
pub const CRASHED: &str = "crashed or was killed";
/// The same, if it was still there and did nothing.
pub const HALTED: &str = "came to a halt";
/// If there is no such record, because the key keeper has gone with it.
const EVERYTHING: &str = "everything ended at once";

/// It happens that somebody pulls out the plug. More than that is no accident.
const WITHIN_SECS: u64 = 24 * 60 * 60;

/// How this run of a server ended, if nobody had asked for that. It is what comes in the log
/// after a start, up to the next one.
fn how_it_ended(run: &[Record]) -> Option<String> {
    // Whoever has made this copy did so while IAMS was running.
    if run.iter().any(|r| r.action == BACKUP_RESTORED) {
        return None;
    }
    let Some(stop) = run.iter().rfind(|r| r.action == "system.stop") else {
        return Some(EVERYTHING.into());
    };
    let how = stop.details.get("how");
    how.filter(|how| [CRASHED, HALTED].contains(&how.as_str()))
        .cloned()
}

/// What to record at a start, going by the log until then. Somebody who makes IAMS crash
/// again and again doesn't cause as many messages, so this is only there for the first, third,
/// tenth, thirtieth time and so on within a day.
pub fn since_the_last_start(log: &[Record], now: u64) -> Option<Event> {
    let is_start = |r: &Record| r.action == "system.start";
    let mut runs = log.split(is_start);
    // What comes before the first start.
    runs.next();
    let runs: Vec<_> = runs.collect();
    let how = how_it_ended(runs.last()?)?;
    let last = log.last()?.ts;
    let is_recent = |run: &&&[Record]| {
        let end = run.last().map_or(last, |r| r.ts);
        end.saturating_add(WITHIN_SECS) > now
    };
    let recent = runs.iter().rev().take_while(is_recent);
    let times = recent.filter(|run| how_it_ended(run).is_some()).count();
    let times = times.max(1);
    is_due(times as u64).then(|| {
        Event::new("system", RESTARTED, Outcome::Failure)
            .detail("how", how)
            .detail("times", times)
            .detail("last", last)
    })
}

#[cfg(test)]
mod tests {
    use iams_audit::{AuditLog, MemorySink};

    use super::*;

    struct Log(AuditLog, Vec<Record>);

    impl Log {
        fn new() -> Self {
            let log = AuditLog::new([1; 32], Box::new(MemorySink::default()), None);
            Self(log, Vec::new())
        }

        fn add(&mut self, at: u64, action: &str, how: Option<&str>) {
            let mut event = Event::new("system", action, Outcome::Success);
            if let Some(how) = how {
                event = event.detail("how", how);
            }
            self.1.push(self.0.record(at, event).unwrap());
        }

        /// How it ended the last time, and how often it was like that.
        fn says(&self, now: u64) -> Option<(String, u64)> {
            let event = since_the_last_start(&self.1, now)?;
            let times = event.details["times"].parse().unwrap();
            Some((event.details["how"].clone(), times))
        }
    }

    #[test]
    fn an_end_that_nobody_wanted_is_noticed_at_the_next_start() {
        let mut log = Log::new();
        assert_eq!(log.says(1000), None, "a new one");
        log.add(1000, "system.run_began", None);
        assert_eq!(log.says(1000), None, "it has never been there for anybody");
        log.add(1000, "system.start", None);
        log.add(1500, "auth.login", None);
        assert_eq!(log.says(2000), Some((EVERYTHING.into(), 1)));
        let before = |log: &mut Log| {
            log.add(1000, "system.start", None);
            log.add(1500, "auth.login", None);
        };
        for (how, counts) in [
            (CRASHED, true),
            (HALTED, true),
            ("as asked", false),
            ("stopped after an alarm", false),
        ] {
            let mut log = Log::new();
            before(&mut log);
            log.add(2000, "system.stop", Some(how));
            // What became of the last mail.
            log.add(2001, "alert.email", None);
            let says = log.says(3000);
            assert_eq!(says, counts.then(|| (how.to_string(), 1)));
        }
        log.add(2000, BACKUP_RESTORED, None);
        assert_eq!(log.says(3000), None);
    }

    #[test]
    fn whoever_makes_it_crash_again_and_again_does_not_send_as_many_messages() {
        let mut log = Log::new();
        let mut said = Vec::new();
        for n in 0..100 {
            log.add(1000 + n, "system.start", None);
            log.add(1000 + n, "system.stop", Some(CRASHED));
            said.extend(log.says(1000 + n).map(|(_, times)| times));
        }
        assert_eq!(said, [1, 3, 10, 30, 100]);
        // Good runs in between don't count, and neither does what was long ago.
        for at in [2000, 2000 + WITHIN_SECS] {
            log.add(at, "system.start", None);
            log.add(at, "system.stop", Some("as asked"));
            assert_eq!(log.says(at), None);
        }
        let later = 3000 + WITHIN_SECS;
        log.add(later, "system.start", None);
        log.add(later, "system.stop", Some(HALTED));
        assert_eq!(log.says(later), Some((HALTED.into(), 1)));
    }

    /// The machine may have been off for a week, and that is how it ended.
    #[test]
    fn it_is_told_however_long_ago_it_was() {
        let mut log = Log::new();
        log.add(1000, "system.start", None);
        assert_eq!(
            log.says(1000 + 30 * WITHIN_SECS),
            Some((EVERYTHING.into(), 1))
        );
    }
}
