//! The audit log in the hands of somebody else (see [`iams_audit::outside`]). What goes
//! there is made here, and what comes back is checked here. Whoever carries it learns
//! nothing, and can't make up an answer.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use iams_audit::outside::{Said, Sender};
use iams_audit::{Event, Outcome, Record};
use parking_lot::{Condvar, Mutex};
use serde::{Deserialize, Serialize};

use super::{LocalAuthority, Refusal};
use crate::defence::{
    ALARM, ALARM_ELSEWHERE, AUDIT_LOG_DIFFERS, AUDIT_LOG_NOT_OUTSIDE, AUDIT_LOG_OUTSIDE_AGAIN,
    COLLECTOR_CHANGED,
};

/// What the collector should have at once, and tell somebody of.
pub const URGENT: &[&str] = &[ALARM, ALARM_ELSEWHERE];
/// Whoever has caused an alarm waits this long at most until somebody carries it away.
const GONE_WITHIN: Duration = Duration::from_millis(300);

/// If the collector had everything so many seconds ago, it is near enough.
const RECENT_SECS: u64 = 30;
/// Of a reason that comes from somebody else.
const LONGEST_REASON: usize = 200;

/// How much of the audit log is outside.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutsideLog {
    /// Records that the collector has not confirmed.
    pub waiting: u64,
    /// The last time that there were none, in Unix time.
    pub all_there_at: u64,
}

/// The way to a collector.
#[derive(Debug)]
pub(super) struct ToCollector {
    sender: Sender,
    /// Nobody gets new powers unless that is on record there.
    needed: bool,
    /// When somebody has looked whether things get there.
    looked_at: AtomicU64,
    hurry: Mutex<Hurry>,
    /// Somebody has fetched a parcel.
    fetched: Condvar,
}

/// Alarms on their way out.
#[derive(Debug, Default)]
struct Hurry {
    /// The number of the record after the last one.
    alarm: u64,
    /// The same for the last record that somebody has fetched.
    fetched: u64,
    /// Nobody came for one in time, and nothing has got to the collector since.
    is_slow: bool,
}

impl Hurry {
    fn is_urgent(&self) -> bool {
        self.fetched < self.alarm
    }
}

impl LocalAuthority {
    /// Send the audit log to a collector. If it is `needed`, nobody becomes an
    /// administrator and no application gets access as long as nothing gets there.
    #[must_use]
    pub fn with_collector(mut self, sender: Sender, needed: bool) -> Self {
        self.collector = Some(ToCollector {
            sender,
            needed,
            looked_at: AtomicU64::new(0),
            hurry: Mutex::default(),
            fetched: Condvar::new(),
        });
        self
    }

    pub(super) fn parcel(&self) -> Result<Option<String>, Refusal> {
        let now = self.now();
        let Some(to) = &self.collector else {
            return Ok(None);
        };
        let parcel = to.sender.parcel(self.audit.end(), now.saturating_mul(1000));
        to.hurry.lock().fetched = to.sender.handed_over();
        to.fetched.notify_all();
        Ok(parcel)
    }

    /// If this is an alarm, it goes first.
    pub(super) fn hurry(&self, record: &Record) {
        if let Some(to) = &self.collector
            && URGENT.contains(&&*record.action)
        {
            to.hurry.lock().alarm = record.seq + 1;
        }
    }

    /// Whether there is an alarm that nobody has fetched for the collector. Not a
    /// question, like the next one: only for the process that this lives in.
    pub fn has_urgent_records(&self) -> bool {
        let to = self.collector.as_ref();
        to.is_some_and(|to| to.hurry.lock().is_urgent())
    }

    /// Wait until whoever carries the parcels has fetched every alarm. Nobody waits for
    /// the collector, which may be slow or gone: if this takes too long, it isn't tried
    /// again before something has got there.
    pub fn let_alarms_go_first(&self) {
        let Some(to) = &self.collector else { return };
        let mut hurry = to.hurry.lock();
        if hurry.is_slow || !hurry.is_urgent() {
            return;
        }
        let waited = to
            .fetched
            .wait_while_for(&mut hurry, |h| h.is_urgent(), GONE_WITHIN);
        hurry.is_slow |= waited.timed_out();
    }

    pub(super) fn parcel_answered(&self, answer: Result<String, String>) -> Result<bool, Refusal> {
        let Some(to) = &self.collector else {
            return Err(Refusal::forbidden(
                "answer for a collector that isn't there",
            ));
        };
        let answer = answer.map_err(|why| {
            let printable = why.chars().filter(|c| !c.is_control());
            printable.take(LONGEST_REASON).collect::<String>()
        });
        let before = to.sender.waiting().0;
        if answer.is_ok() {
            to.hurry.lock().is_slow = false;
        }
        let answer = answer.as_deref().map_err(String::as_str);
        for said in to.sender.heard(answer, self.now()) {
            self.record(event(said))?;
        }
        let waiting = to.sender.waiting().0;
        Ok(waiting > 0 && waiting < before)
    }

    pub(super) fn say_goodbye(&self) -> Result<(), Refusal> {
        if let Some(to) = &self.collector {
            to.sender.say_goodbye();
        }
        Ok(())
    }

    pub(super) fn outside_log(&self) -> Result<Option<OutsideLog>, Refusal> {
        Ok(self.collector.as_ref().map(|to| {
            let (waiting, all_there_at) = to.sender.waiting();
            OutsideLog {
                waiting,
                all_there_at,
            }
        }))
    }

    /// Whoever should carry the parcels may have stopped, and say nothing about it. So
    /// this is looked at whatever question comes, once in a second.
    pub(super) fn look_at_collector(&self) {
        let Some(to) = &self.collector else { return };
        let now = self.now();
        if to.looked_at.swap(now, Ordering::Relaxed) == now {
            return;
        }
        if let Some(said) = to.sender.look_around(now)
            && let Err(e) = self.record(event(said))
        {
            tracing::error!(error = %e, "cannot record that the audit log is not outside");
        }
    }

    /// Whether somebody can get powers now that they could use to do harm.
    pub(super) fn may_give_powers(&self) -> Result<(), Refusal> {
        let is_held_up = self
            .collector
            .as_ref()
            .is_some_and(|to| to.needed && !to.sender.is_current(RECENT_SECS, self.now()));
        match is_held_up {
            true => Err(Refusal::NotOnRecord),
            false => Ok(()),
        }
    }
}

fn event(said: Said) -> Event {
    let failed = |action| Event::new("system", action, Outcome::Failure);
    match said {
        Said::NotOutside {
            since,
            waiting,
            why,
        } => failed(AUDIT_LOG_NOT_OUTSIDE)
            .detail("since", since)
            .detail("waiting", waiting)
            .detail("why", why),
        Said::OutsideAgain { since } => {
            Event::new("system", AUDIT_LOG_OUTSIDE_AGAIN, Outcome::Success).detail("since", since)
        }
        Said::CollectorChanged { why } => failed(COLLECTOR_CHANGED).detail("why", why),
        Said::LogChanged { outside, here } => failed(AUDIT_LOG_DIFFERS)
            .detail("outside", outside)
            .detail("here", here),
    }
}
