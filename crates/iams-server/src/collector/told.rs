//! What a collector tells the people who look after it.
//!
//! The first of a kind at once, more of the same once an hour: whoever has taken over an
//! instance could otherwise have so much sent that nobody reads it any more.

use std::collections::HashMap;
use std::fmt::Write;

use iams_audit::outside::{Alarm, What};
use jiff::tz::TimeZone;

use crate::when;

/// Time between messages about the same thing.
const AGAIN_AFTER_SECS: u64 = 60 * 60;
/// Of what happened, in one message.
const MOST_LINES: usize = 20;

/// What has not been told yet.
#[derive(Debug, Default)]
pub(super) struct Told {
    waiting: Vec<Waiting>,
    /// When each kind was last told, if that is less than an hour ago.
    told: HashMap<String, u64>,
}

/// Some of the same kind.
#[derive(Debug)]
struct Waiting {
    kind: String,
    subject: String,
    /// The first one.
    text: String,
    times: u32,
}

impl Told {
    /// Add something. It also goes to the log of the system.
    pub(super) fn add(&mut self, alarm: &Alarm, zone: &TimeZone) {
        let text = describe(alarm, zone);
        let Some((kind, subject)) = subject(alarm) else {
            tracing::info!(instance = alarm.instance, "{text}");
            return;
        };
        tracing::warn!(instance = alarm.instance, kind, "{text}");
        let kind = format!("{kind} {}", alarm.instance);
        match self.waiting.iter_mut().find(|w| w.kind == kind) {
            Some(same) => same.times = same.times.saturating_add(1),
            None => self.waiting.push(Waiting {
                kind,
                subject,
                text,
                times: 1,
            }),
        }
    }

    /// A subject and a text, if there is something that somebody should hear of now.
    pub(super) fn due(&mut self, now: u64) -> Option<(String, String)> {
        self.told.retain(|_, t| now < *t + AGAIN_AFTER_SECS);
        let is_old = |w: &Waiting| self.told.contains_key(&w.kind);
        // What is news comes first.
        self.waiting.sort_by_key(is_old);
        if self.waiting.first().is_none_or(is_old) {
            return None;
        }
        let waiting = std::mem::take(&mut self.waiting);
        let mut text = String::new();
        for thing in waiting.iter().take(MOST_LINES) {
            let times = match thing.times {
                1 => String::new(),
                n => format!(" This is the first of {n} times."),
            };
            let _ = writeln!(text, "{}{times}\n", thing.text);
        }
        if let Some(more) = waiting.len().checked_sub(MOST_LINES).filter(|n| *n > 0) {
            let _ = writeln!(
                text,
                "And {more} more, which are in the log of the system.\n"
            );
        }
        let subject = waiting[0].subject.clone();
        self.told.extend(waiting.into_iter().map(|w| (w.kind, now)));
        Some((subject, text))
    }
}

/// Which kind of thing it is, and what to call it. Nothing if everybody expects it.
fn subject(alarm: &Alarm) -> Option<(&'static str, String)> {
    let name = &alarm.instance;
    let (kind, what) = match &alarm.what {
        What::Records(_) | What::Log { before: None, .. } | What::Away { .. } => return None,
        What::Silent { .. } => ("silent", format!("nothing comes from {name} any more")),
        What::Back { .. } => ("back", format!("{name} is there again")),
        What::Forked { .. } => ("forked", format!("{name} has changed its audit log")),
        What::Log { .. } => ("log", format!("{name} has begun another audit log")),
        What::Missing { .. } => (
            "missing",
            format!("{name} has lost records of its audit log"),
        ),
        What::TooMuch => ("too much", format!("{name} sends too much")),
        What::Alarm => ("alarm", format!("there is an alarm at {name}")),
    };
    Some((kind, format!("IAMS audit collector: {what}")))
}

fn describe(alarm: &Alarm, zone: &TimeZone) -> String {
    let (name, date) = (&alarm.instance, |at| when::describe(at, zone));
    match &alarm.what {
        What::Records(records) => format!("{name} has sent {} records.", records.digests.len()),
        What::Log { before: None, .. } => format!("{name} sends its audit log for the first time."),
        What::Silent { since, goodbye } => format!(
            "Nothing has come from {name} since {}. {} If nobody has stopped it or cut the \
             connection on purpose, somebody may have taken over its machine and doesn't want \
             you to hear what they do. What it had sent until then is here, and it can't be \
             changed from there.",
            date(*since),
            match goodbye {
                true => "It had said that it was about to stop.",
                false => "It hadn't said that it would stop.",
            },
        ),
        What::Back { since } => format!(
            "{name} sends its audit log again. It hadn't since {}. Look at what happened there \
             in the meantime.",
            date(*since),
        ),
        What::Forked { first, had, .. } => format!(
            "{name} has sent other records than those that are here already: its audit log had \
             {had} records, and what it sends now begins at number {first} and isn't the same. If \
             a backup was restored there, that is why. If not, somebody has got at its machine, \
             and hides what they did. Both are here, the true ones first.",
        ),
        What::Log { .. } => format!(
            "{name} has begun another audit log. If its data folder was replaced, that is why. If \
             not, somebody has got at its machine, and hides what they did. The one from before \
             is still here.",
        ),
        What::Missing { first, until, .. } => format!(
            "Records {first} to {} of the audit log of {name} were removed there before they were \
             sent. Nothing in IAMS does that: somebody has got at its machine.",
            until.saturating_sub(1),
        ),
        What::Away { since } => format!("There was no collector since {}.", date(*since)),
        What::TooMuch => format!(
            "{name} has sent more than it may in a day (most_mib_per_day). Nothing more is taken \
             from it for now, and what it records waits there. Find out what records so much: it \
             may be somebody who wants to hide something behind it.",
        ),
        What::Alarm => format!(
            "The key keeper of {name} has raised an alarm: the server there, or that of another \
             instance, tried something that it never does by itself. Somebody may have taken it \
             over. What it was is in the audit log (\"iams collector read\"), here and there. \
             This comes from the collector because nobody may be able to tell you from there \
             any more.",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn alarm(instance: &str, what: What) -> Alarm {
        Alarm {
            instance: instance.into(),
            what,
        }
    }

    fn silent(instance: &str) -> Alarm {
        let (since, goodbye) = (NOW, false);
        alarm(instance, What::Silent { since, goodbye })
    }

    #[test]
    fn the_first_of_a_kind_is_told_at_once_and_more_of_it_later() {
        let (mut told, zone) = (Told::default(), TimeZone::UTC);
        assert_eq!(told.due(NOW), None);
        told.add(&silent("one"), &zone);
        let (subject, text) = told.due(NOW).unwrap();
        assert_eq!(
            subject,
            "IAMS audit collector: nothing comes from one any more"
        );
        assert!(
            text.contains("since 15 January 2027 at 8:00 am UTC"),
            "{text}"
        );
        // The same again and again.
        for n in 1..60 {
            told.add(&silent("one"), &zone);
            assert_eq!(told.due(NOW + n * 59), None);
        }
        // Something else doesn't wait, and takes the rest along.
        let log = String::new();
        let forked = What::Forked {
            log,
            first: 3,
            had: 9,
        };
        told.add(&alarm("one", forked), &zone);
        let (subject, text) = told.due(NOW + 3599).unwrap();
        assert!(subject.contains("one has changed its audit log"));
        assert!(text.starts_with("one has sent other records"), "{text}");
        assert_eq!(text.matches("Nothing has come from one").count(), 1);
        assert!(text.contains("the first of 59 times"), "{text}");
        // Nor does the same from another instance.
        told.add(&silent("two"), &zone);
        assert!(told.due(NOW + 3599).unwrap().0.contains("two"));
        told.add(&silent("one"), &zone);
        assert_eq!(told.due(NOW + 3599), None);
        assert!(told.due(NOW + 2 * 3600).is_some());
    }

    #[test]
    fn everything_has_words_and_what_is_expected_is_no_alarm() {
        let log = || "0123456789abcdef".to_string();
        let whats = [
            (
                What::Log {
                    log: log(),
                    before: None,
                },
                false,
            ),
            (
                What::Log {
                    log: log(),
                    before: Some(log()),
                },
                true,
            ),
            (
                What::Forked {
                    log: log(),
                    first: 1,
                    had: 2,
                },
                true,
            ),
            (
                What::Missing {
                    log: log(),
                    first: 1,
                    until: 2,
                },
                true,
            ),
            (
                What::Silent {
                    since: NOW,
                    goodbye: true,
                },
                true,
            ),
            (What::Back { since: NOW }, true),
            (What::TooMuch, true),
            (What::Alarm, true),
            (What::Away { since: NOW }, false),
        ];
        for (what, is_alarm) in whats {
            let mut told = Told::default();
            told.add(&alarm("one", what.clone()), &TimeZone::UTC);
            let due = told.due(NOW);
            assert_eq!(due.is_some(), is_alarm, "{what:?}");
            assert!(
                due.is_none_or(|(subject, text)| subject.contains("one") && text.contains("one"))
            );
        }
    }
}
