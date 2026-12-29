//! What follows from an alarm.
//!
//! The server has tried something that it never does by itself, so somebody else
//! may be sitting in it. They have the sign-ins of administrators who are at work,
//! and would like to leave something behind that lasts longer than they do: another
//! administrator, an application with a secret that they know, an account without
//! its second factor. For some hours after an alarm, the authority signs nothing of
//! the kind, for no administrator, here and in the other instances. Whoever looks
//! into it gets that time. Taking something away works as always, and so does
//! signing in.
//!
//! An alarm must not be a way to turn people away. That is why the settings say how
//! long this takes, and from when on alarms count. Those that can have another reason
//! hold nothing up.

use std::collections::{HashMap, HashSet, VecDeque};

use iams_audit::{Event, Outcome, Record};
use serde::{Deserialize, Serialize};

use crate::defence::{ALARM, ALARM_ELSEWHERE, ALARM_OPEN, NOT_APPROVED};

/// Alarms of the same kind are recorded this often at most, so that nobody can fill
/// the disk with them, or hide one behind another. In the same way, others hear of
/// one this often, whatever it is.
const EVERY_SECS: u64 = 60;
/// More than there are.
const MOST_KINDS: usize = 200;
/// Those that others haven't heard of yet, at most.
pub(super) const MOST_UNTOLD: usize = 20;
/// Nobody is held up for longer, whatever the settings say.
pub const LONGEST_HOLD_SECS: u64 = 7 * 24 * 60 * 60;
/// Without a hold, one of another instance is still news for this long.
const NEWS_SECS: u64 = 60 * 60;
/// Alarms of others that are remembered, at most. More than one a minute from each
/// of a few of them for [`LONGEST_HOLD_SECS`].
const MOST_HEARD: usize = 50_000;
/// Whatever was recorded so shortly before a start may not have been told.
const LAST_SECS: u64 = 60 * 60;
/// How often somebody hears again of an alarm that nobody has looked into.
const REMIND_EVERY_SECS: u64 = 24 * 60 * 60;
/// Whoever hasn't by then has decided not to.
const MOST_REMINDERS: usize = 7;
/// Of what somebody tried, for others.
const LONGEST_ATTEMPT: usize = 200;

/// These can happen with a server that is still itself. They are worth a look, but no
/// proof that anybody has got in.
const NOT_FROM_WITHIN: [&str; 4] = [
    // An administrator has lifted one lockout after the other.
    "guess a password or code",
    // The clock has jumped, as when a virtual machine wakes up.
    "pretend that it is another time",
    // What an application writes into its own proof is up to whoever has its key.
    "change something else than an administrator has seen",
    // In the log of an earlier version: an old copy of a cookie doesn't say how often
    // others were used.
    "use one session again and again",
];

/// How long an alarm holds something up, and from when on alarms count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct HoldRules {
    pub secs: u64,
    pub since: u64,
}

/// An alarm, for other instances.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(super) struct Alarm {
    pub at: u64,
    pub tried_to: String,
}

impl Alarm {
    fn new(at: u64, tried_to: &str) -> Self {
        Self {
            at,
            tried_to: tried_to.chars().take(LONGEST_ATTEMPT).collect(),
        }
    }

    /// One that others should hear of, from the audit log.
    pub(super) fn of(record: &Record) -> Option<Self> {
        let tried_to = record.details.get("tried_to")?;
        let is_one = [ALARM, NOT_APPROVED].contains(&&*record.action);
        let is_ours = is_one && record.outcome == Outcome::Denied;
        (is_ours && holds(tried_to)).then(|| Self::new(record.ts, tried_to))
    }

    /// The same, if the log took nothing.
    pub(super) fn unrecorded(at: u64, tried_to: &str) -> Option<Self> {
        holds(tried_to).then(|| Self::new(at, tried_to))
    }

    /// For the audit log of whoever hears of it.
    fn event(&self) -> Event {
        Event::new("system", ALARM_ELSEWHERE, Outcome::Denied)
            .detail("tried_to", &self.tried_to)
            .detail("at", self.at)
    }

    /// The same, from there.
    fn elsewhere(record: &Record) -> Option<Self> {
        let detail = |name| record.details.get(name);
        (record.action == ALARM_ELSEWHERE).then_some(())?;
        Some(Self {
            at: detail("at")?.parse().ok()?,
            tried_to: detail("tried_to")?.clone(),
        })
    }
}

/// Whether this has no other reason than that somebody has got in.
fn holds(tried_to: &str) -> bool {
    !NOT_FROM_WITHIN.contains(&tried_to)
}

/// All that there were.
#[derive(Debug, Default)]
pub(super) struct Alarms {
    /// What was tried, and when that will be recorded again.
    next: HashMap<String, u64>,
    /// The last one that holds something up, here or elsewhere.
    last: Option<Alarm>,
    /// When somebody was reminded of that one.
    reminded: Vec<u64>,
    /// The last one of these from here.
    here: Option<Alarm>,
    /// For the others.
    untold: VecDeque<Alarm>,
    told_at: Option<u64>,
    /// What others have said, which they say again after a start.
    heard: HashSet<Alarm>,
}

impl Alarms {
    /// Going by the audit log. A restart, which somebody in the server can bring
    /// about, doesn't end anything.
    pub(super) fn on_record(log: &[Record], now: u64) -> Self {
        let mut alarms = Self::default();
        for record in log {
            if record.action == ALARM_OPEN {
                alarms.reminded.push(record.ts);
            }
            let is_ours = Alarm::of(record);
            let Some(alarm) = is_ours.clone().or_else(|| Alarm::elsewhere(record)) else {
                continue;
            };
            alarms.holds_from(&alarm, now);
            if is_ours.is_some() {
                alarms.here = is_ours.clone();
            }
            // Nobody knows whether others have heard of the last ones.
            if is_ours.is_some() && is_near(alarm.at, now, LAST_SECS) {
                alarms.tell(alarm.clone());
            }
            if is_near(alarm.at, now, LONGEST_HOLD_SECS + NEWS_SECS) {
                alarms.heard.insert(alarm);
            }
        }
        alarms
    }

    /// The clock may have been wrong at the time.
    fn holds_from(&mut self, alarm: &Alarm, now: u64) {
        let at = alarm.at.min(now);
        if self.last.as_ref().is_none_or(|last| last.at < at) {
            self.last = Some(Alarm {
                at,
                ..alarm.clone()
            });
            self.reminded.clear();
        }
    }

    /// Somebody has tried this. Whether it is time to record it, which happens
    /// next.
    pub(super) fn rings(&mut self, tried_to: &str, now: u64) -> bool {
        if holds(tried_to) {
            let alarm = Alarm::new(now, tried_to);
            self.holds_from(&alarm, now);
            self.here = Some(alarm);
        }
        self.is_news(tried_to, now)
    }

    /// The same for something that is no alarm, but could fill the disk as well.
    pub(super) fn is_news(&mut self, tried_to: &str, now: u64) -> bool {
        if self.next.len() >= MOST_KINDS {
            self.next.retain(|_, next| now < *next);
        }
        let is_known = self.next.get(tried_to).is_some_and(|next| now < *next);
        if is_known || self.next.len() >= MOST_KINDS {
            return false;
        }
        self.next.insert(tried_to.to_string(), now + EVERY_SECS);
        true
    }

    /// It could not be recorded. Not for a whole minute, but not all the time
    /// either.
    pub(super) fn try_again(&mut self, tried_to: &str, now: u64) {
        self.next.insert(tried_to.to_string(), now + 1);
    }

    /// Others should hear of this one, unless they have just heard of another.
    pub(super) fn tell(&mut self, alarm: Alarm) {
        if self
            .told_at
            .is_some_and(|at| is_near(at, alarm.at, EVERY_SECS))
        {
            return;
        }
        // Without a store that others use as well, nobody ever asks.
        if self.untold.len() >= MOST_UNTOLD {
            self.untold.pop_front();
        }
        self.told_at = Some(alarm.at);
        self.untold.push_back(alarm);
    }

    pub(super) fn untold(&mut self) -> Vec<Alarm> {
        self.untold.drain(..).collect()
    }

    /// Another instance says this. Nothing if it is known, or long ago.
    pub(super) fn hear(&mut self, alarm: Alarm, rules: HoldRules, now: u64) -> Option<Event> {
        if !is_near(alarm.at, now, rules.secs.max(NEWS_SECS))
            || self.heard.len() >= MOST_HEARD
            || self.heard.contains(&alarm)
        {
            return None;
        }
        self.holds_from(&alarm, now);
        let event = alarm.event();
        self.heard.insert(alarm);
        Some(event)
    }

    /// The last one from here, if nobody has looked into it. However long ago it was.
    pub(super) fn open_here(&self, rules: HoldRules) -> Option<&Alarm> {
        self.here.as_ref().filter(|a| a.at >= rules.since)
    }

    /// The last one from anywhere, if nobody has looked into it.
    pub(super) fn open(&self, rules: HoldRules) -> Option<&Alarm> {
        self.last.as_ref().filter(|a| a.at >= rules.since)
    }

    /// Something for the audit log if it is time to say again that nobody has. Once it is
    /// there, see [`Self::has_reminded`].
    pub(super) fn reminds(&self, rules: HoldRules, now: u64) -> Option<Event> {
        let open = self.open(rules)?;
        let last = self.reminded.last().copied().unwrap_or(open.at);
        if self.reminded.len() >= MOST_REMINDERS || now < last.saturating_add(REMIND_EVERY_SECS) {
            return None;
        }
        let is_ours = self.here.as_ref().is_some_and(|here| here.at == open.at);
        let event = Event::new("system", ALARM_OPEN, Outcome::Denied)
            .detail("tried_to", &open.tried_to)
            .detail("at", open.at);
        Some(if is_ours {
            event
        } else {
            event.detail("elsewhere", true)
        })
    }

    pub(super) fn has_reminded(&mut self, now: u64) {
        self.reminded.push(now);
    }

    /// Until when administrators can't open a door, if they can't.
    pub(super) fn held_until(&self, rules: HoldRules, now: u64) -> Option<u64> {
        let last = self.open(rules)?.at;
        // If the clock was set back, nobody has to wait until it is there again.
        is_near(last, now, rules.secs).then(|| last.saturating_add(rules.secs))
    }
}

/// Until when administrators can't open a door, if IAMS starts with this log at `now`.
/// Alarms hold something up for `secs`, and only from `since` on.
pub fn held_until(log: &[Record], secs: u64, since: u64, now: u64) -> Option<u64> {
    Alarms::on_record(log, now).held_until(HoldRules { secs, since }, now)
}

fn is_near(at: u64, now: u64, within: u64) -> bool {
    at.abs_diff(now) < within
}

#[cfg(test)]
mod tests {
    use iams_audit::{AuditLog, MemorySink};

    use super::*;

    const NOW: u64 = 1_800_000_000;
    const HOUR: u64 = 60 * 60;
    const RULES: HoldRules = HoldRules {
        secs: 4 * HOUR,
        since: 0,
    };
    const OFF: HoldRules = HoldRules { secs: 0, since: 0 };

    fn alarm(at: u64) -> Alarm {
        Alarm::new(at, "read the keys")
    }

    /// What the log says about these, in this order.
    fn log(events: impl IntoIterator<Item = (u64, Event)>) -> Vec<Record> {
        let log = AuditLog::new([7; 32], Box::new(MemorySink::default()), None);
        let records = events.into_iter().map(|(at, e)| log.record(at, e).unwrap());
        records.collect()
    }

    fn ours(tried_to: &str) -> Event {
        Event::new("system", ALARM, Outcome::Denied).detail("tried_to", tried_to)
    }

    #[test]
    fn it_ends_after_a_while_and_the_last_one_counts() {
        let mut alarms = Alarms::default();
        assert_eq!(alarms.held_until(RULES, NOW), None);
        assert!(alarms.rings("read the keys", NOW));
        let end = NOW + 4 * HOUR;
        assert_eq!(alarms.held_until(RULES, NOW), Some(end));
        assert_eq!(alarms.held_until(RULES, end - 1), Some(end));
        assert_eq!(alarms.held_until(RULES, end), None);
        assert_eq!(alarms.held_until(OFF, NOW), None);
        // Not even one that is not recorded any more is without effect.
        assert!(!alarms.rings("read the keys", NOW + 59));
        assert_eq!(alarms.held_until(RULES, end), Some(end + 59));
        // Another instance had one before that, and says so late.
        let earlier = Alarm::new(NOW + 30, "write to the store");
        assert!(alarms.hear(earlier, RULES, NOW + 60).is_some());
        assert_eq!(alarms.held_until(RULES, NOW + 60), Some(end + 59));
        assert_eq!(alarms.open(RULES).unwrap().tried_to, "read the keys");
    }

    #[test]
    fn whoever_has_looked_into_it_ends_it() {
        let mut alarms = Alarms::default();
        alarms.rings("read the keys", NOW);
        let since = |since| HoldRules { since, ..RULES };
        assert!(alarms.held_until(since(NOW), NOW + 9).is_some());
        assert_eq!(alarms.held_until(since(NOW + 1), NOW + 9), None);
        // The next one counts.
        alarms.rings("read the keys", NOW + 1);
        assert!(alarms.held_until(since(NOW + 1), NOW + 9).is_some());
    }

    #[test]
    fn what_can_have_another_reason_holds_nothing_up() {
        let mut alarms = Alarms::default();
        for tried_to in NOT_FROM_WITHIN {
            assert!(alarms.rings(tried_to, NOW), "it is recorded");
            assert_eq!(Alarm::unrecorded(NOW, tried_to), None);
            let records = log([(NOW, ours(tried_to))]);
            assert_eq!(Alarm::of(&records[0]), None);
            let after = Alarms::on_record(&records, NOW);
            assert_eq!(after.held_until(RULES, NOW), None);
        }
        assert_eq!(alarms.held_until(RULES, NOW), None);
    }

    /// One mail is easily missed.
    #[test]
    fn it_says_every_day_that_nobody_has_looked_into_it() {
        const DAY: u64 = 24 * HOUR;
        let mut alarms = Alarms::default();
        assert_eq!(alarms.reminds(RULES, NOW), None);
        alarms.rings("guess a password or code", NOW);
        assert_eq!(alarms.reminds(RULES, NOW + DAY), None);
        alarms.rings("read the keys", NOW);
        // As in the audit log, where a restart finds it.
        let ours = Event::new("system", ALARM, Outcome::Denied).detail("tried_to", "read the keys");
        let mut on_record = vec![(NOW, ours.clone())];
        for day in 1..=7 {
            let now = NOW + day * DAY;
            let restarted = Alarms::on_record(&log(on_record.clone()), now);
            for alarms in [&alarms, &restarted] {
                assert_eq!(alarms.reminds(RULES, now - 1), None, "{day}");
                assert!(alarms.reminds(OFF, now).is_some(), "without a hold as well");
                let looked = HoldRules {
                    since: NOW + 1,
                    ..RULES
                };
                assert_eq!(alarms.reminds(looked, now), None);
            }
            let event = alarms.reminds(RULES, now).unwrap();
            assert_eq!(restarted.reminds(RULES, now), Some(event.clone()));
            assert_eq!(event.details["tried_to"], "read the keys");
            assert_eq!(event.details["at"], NOW.to_string());
            assert!(!event.details.contains_key("elsewhere"));
            alarms.has_reminded(now);
            on_record.push((now, event));
        }
        // That is enough.
        let much_later = NOW + 99 * DAY;
        let restarted = Alarms::on_record(&log(on_record.clone()), much_later);
        assert_eq!(alarms.reminds(RULES, much_later), None);
        assert_eq!(restarted.reminds(RULES, much_later), None);
        assert!(restarted.open(RULES).is_some());

        // Until there is another one, from wherever.
        let last = Alarm::new(much_later, "read them again");
        alarms.hear(last.clone(), RULES, much_later).unwrap();
        on_record.push((much_later, last.event()));
        let now = much_later + DAY;
        let restarted = Alarms::on_record(&log(on_record), now);
        for alarms in [&alarms, &restarted] {
            assert_eq!(alarms.reminds(RULES, now - 1), None);
            let event = alarms.reminds(RULES, now).unwrap();
            assert_eq!(event.details["tried_to"], "read them again");
            assert_eq!(event.details["elsewhere"], "true");
        }
        // IAMS was switched off for some days: once, and not for each of them.
        let mut restarted = Alarms::on_record(&log([(NOW, ours)]), NOW + 5 * DAY);
        assert!(restarted.reminds(RULES, NOW + 5 * DAY).is_some());
        restarted.has_reminded(NOW + 5 * DAY);
        assert_eq!(restarted.reminds(RULES, NOW + 6 * DAY - 1), None);
    }

    /// An instance that ends after an alarm stays that way, for its own alarms only.
    #[test]
    fn it_stays_open_until_somebody_has_looked_into_it() {
        let since = |since| HoldRules { secs: 0, since };
        let is_open = |alarms: &Alarms, from| alarms.open_here(since(from)).cloned();
        let mut alarms = Alarms::default();
        assert_eq!(is_open(&alarms, 0), None);
        alarms.rings("guess a password or code", NOW);
        assert_eq!(is_open(&alarms, 0), None);
        alarms.rings("read the keys", NOW);
        assert_eq!(is_open(&alarms, NOW), Some(alarm(NOW)));
        assert_eq!(is_open(&alarms, NOW + 1), None);

        let old = Event::new("system", ALARM, Outcome::Denied).detail("tried_to", "read the keys");
        let year = 365 * 24 * HOUR;
        let after = Alarms::on_record(&log([(NOW - year, old)]), NOW);
        assert_eq!(is_open(&after, 0), Some(alarm(NOW - year)));
        let after = Alarms::on_record(&log([(NOW, alarm(NOW).event())]), NOW);
        assert_eq!(is_open(&after, 0), None, "that was at another instance");
    }

    #[test]
    fn a_clock_that_was_set_back() {
        let mut alarms = Alarms::default();
        alarms.rings("read the keys", NOW + 365 * 24 * HOUR);
        assert_eq!(alarms.held_until(RULES, NOW), None);
        // By a little, it goes on.
        let mut alarms = Alarms::default();
        alarms.rings("read the keys", NOW);
        assert_eq!(alarms.held_until(RULES, NOW - 60), Some(NOW + 4 * HOUR));
        // One from the future in the log is no older than the start.
        let records = log([(NOW + 365 * 24 * HOUR, ours("read the keys"))]);
        let alarms = Alarms::on_record(&records, NOW);
        assert_eq!(alarms.held_until(RULES, NOW), Some(NOW + 4 * HOUR));
        assert_eq!(alarms.held_until(RULES, NOW + 4 * HOUR), None);
    }

    #[test]
    fn a_restart_ends_nothing() {
        let records = log([
            (NOW, ours("read the keys")),
            (NOW + 9, alarm(NOW + 5).event()),
            (
                NOW + 20,
                Event::new("system", "system.start", Outcome::Success),
            ),
        ]);
        let mut alarms = Alarms::on_record(&records, NOW + 30);
        let end = NOW + 5 + 4 * HOUR;
        assert_eq!(alarms.held_until(RULES, NOW + 30), Some(end));
        // The others may not have heard of its own. That of another is known.
        assert_eq!(alarms.untold(), [alarm(NOW)]);
        assert!(alarms.untold().is_empty());
        for known in [NOW, NOW + 5] {
            assert!(alarms.hear(alarm(known), RULES, NOW + 30).is_none());
        }
        let much_later = Alarms::on_record(&records, NOW + HOUR).untold();
        assert!(much_later.is_empty());
        // Somebody who may write into the log can't make one up.
        let strange = |action: &str, outcome| {
            let event = Event::new("system", action, outcome).detail("tried_to", "read the keys");
            Alarms::on_record(&log([(NOW, event)]), NOW).held_until(RULES, NOW)
        };
        assert!(strange(ALARM, Outcome::Denied).is_some());
        assert_eq!(strange(ALARM, Outcome::Failure), None);
        assert_eq!(strange("auth.login", Outcome::Denied), None);
        assert_eq!(strange(ALARM_ELSEWHERE, Outcome::Denied), None);
    }

    #[test]
    fn one_of_another_instance_counts_here_and_is_recorded_once() {
        let mut alarms = Alarms::default();
        let event = alarms.hear(alarm(NOW), RULES, NOW + 3).unwrap();
        let record = &log([(NOW + 3, event)])[0];
        assert_eq!(record.action, ALARM_ELSEWHERE);
        assert_eq!(record.details["tried_to"], "read the keys");
        assert_eq!(record.details["at"], NOW.to_string());
        assert_eq!(alarms.held_until(RULES, NOW + 3), Some(NOW + 4 * HOUR));
        assert!(alarms.hear(alarm(NOW), RULES, NOW + 4).is_none());
        // Nobody passes on what they have only heard.
        assert!(alarms.untold().is_empty());

        // The store can keep one back, but one that is long over changes nothing.
        let mut late = Alarms::default();
        let end = NOW + 4 * HOUR;
        assert!(late.hear(alarm(NOW), RULES, end).is_none());
        assert_eq!(late.held_until(RULES, end), None);
        assert!(late.hear(alarm(NOW), RULES, end - 1).is_some());
        // Without a hold it is still news, for an hour.
        let mut off = Alarms::default();
        assert!(off.hear(alarm(NOW), OFF, NOW + HOUR).is_none());
        assert!(off.hear(alarm(NOW), OFF, NOW + HOUR - 1).is_some());
        assert_eq!(off.held_until(OFF, NOW), None);
    }

    /// Somebody in the server can set off as many as they like.
    #[test]
    fn a_flood_fills_nothing() {
        let mut alarms = Alarms::default();
        let mut recorded = 0;
        for n in 0..10 * MOST_KINDS as u64 {
            let (at, tried_to) = (NOW + n % 60, format!("attempt {n}"));
            if alarms.rings(&tried_to, at) {
                recorded += 1;
                alarms.tell(Alarm::new(at, &tried_to));
            }
        }
        assert_eq!(recorded, MOST_KINDS);
        assert_eq!(alarms.next.len(), MOST_KINDS);
        assert_eq!(alarms.untold().len(), 1, "one a minute for the others");
        assert!(alarms.rings("another", NOW + 200));
        for n in 0..100 {
            alarms.tell(alarm(NOW + 200 + n * EVERY_SECS));
        }
        assert_eq!(alarms.untold.len(), MOST_UNTOLD);
        let last = alarms.untold().pop().unwrap();
        assert_eq!(last.at, NOW + 200 + 99 * EVERY_SECS);
        assert_eq!(
            Alarm::new(NOW, &"é".repeat(999)).tried_to.chars().count(),
            200
        );
        for n in 0..MOST_HEARD + 9 {
            alarms.hear(Alarm::new(NOW, &n.to_string()), RULES, NOW);
        }
        assert_eq!(alarms.heard.len(), MOST_HEARD);
    }

    #[test]
    fn what_could_not_be_recorded_is_tried_again_soon() {
        let mut alarms = Alarms::default();
        assert!(alarms.rings("read the keys", NOW));
        alarms.try_again("read the keys", NOW);
        assert!(!alarms.rings("read the keys", NOW));
        assert!(alarms.rings("read the keys", NOW + 1));
    }
}
