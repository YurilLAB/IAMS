//! Where audit logs ended, kept in the store.
//!
//! The log is on the machine of the key keeper, the store often on another one.
//! So whoever has taken over the first and cut off what they did would have to
//! change the second as well, and at the right moment. What the store has is
//! sealed: somebody who can write to it can take it away or put an older one in its
//! place, but can't make up another one.

use std::cmp::Reverse;

use iams_audit::{End, Event, Fit, Outcome, Outline};
use iams_crypto::SealKey;
use serde::{Deserialize, Serialize};

use crate::defence::{AUDIT_LOG_BEGUN, AUDIT_LOG_CUT};

const CONTEXT: &[u8] = b"iams: where an audit log ended";

/// Where the audit log ends now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeptEnd {
    /// For anybody.
    pub end: End,
    /// For the store.
    pub sealed: String,
    /// When the security contacts got mail for the last time before this start.
    pub mailed_at: Option<u64>,
    /// The digest of the last backup. For anybody, as well.
    pub backup: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Kept {
    end: End,
    at: u64,
}

pub(super) fn seal(key: &SealKey, end: End, at: u64) -> Option<String> {
    let kept = serde_json::to_vec(&Kept { end, at }).ok()?;
    Some(key.seal(CONTEXT, &kept))
}

/// The latest first.
fn open(key: &SealKey, kept: &[String]) -> Vec<Kept> {
    let opened = kept.iter().filter_map(|k| key.open(CONTEXT, k).ok());
    let mut kept: Vec<Kept> = opened
        .filter_map(|k| serde_json::from_slice(&k).ok())
        .collect();
    kept.sort_by_key(|k| Reverse(k.at));
    kept
}

/// Logs that none of these are, or that go on after the end of the one here: their names,
/// how many records there were, and when.
pub(super) fn missing(key: &SealKey, logs: &[Outline], kept: &[String]) -> Vec<(String, u64, u64)> {
    let mut kept = open(key, kept);
    kept.retain(|k| !logs.iter().any(|log| log.fits(&k.end) == Fit::Yes));
    let all = kept.iter();
    all.map(|k| (k.end.log(), k.end.records(), k.at)).collect()
}

/// What there is to say about a log that began or ended as this `outline` has
/// it, if the store has these ends.
pub(super) fn compare(key: &SealKey, outline: &Outline, kept: &[String]) -> Vec<Event> {
    let kept = open(key, kept);
    let mut events = Vec::new();
    let mut others = Vec::new();
    for Kept { end, at } in kept {
        let mut cut = |how, left: u64| {
            let event = Event::new("system", AUDIT_LOG_CUT, Outcome::Failure)
                .detail("how", how)
                .detail("records", end.records())
                .detail("at", at)
                .detail("left", left);
            events.push(event);
        };
        match outline.fits(&end) {
            Fit::Yes => {}
            Fit::CutOff(left) => cut("shorter", left),
            Fit::Rewritten => cut("rewritten", end.records()),
            Fit::AnotherLog => others.push((end, at)),
        }
    }
    if let Some((last, at)) = others.first()
        && outline.is_empty()
    {
        let event = Event::new("system", AUDIT_LOG_BEGUN, Outcome::Success)
            .detail("others", others.len())
            .detail("log", last.log())
            .detail("records", last.records())
            .detail("at", at);
        events.push(event);
    }
    events
}

#[cfg(test)]
mod tests {
    use iams_audit::{AuditLog, MemorySink, Record};
    use std::sync::Arc;

    use super::*;

    fn log(first: &str, records: u64) -> (Vec<Record>, End) {
        let sink = Arc::new(MemorySink::default());
        let log = AuditLog::new([1; 32], Box::new(sink.clone()), None);
        for n in 0..records {
            let event = Event::new("somebody", first, Outcome::Success);
            log.record(1000 + n, event).unwrap();
        }
        (sink.records(), log.end().unwrap())
    }

    #[test]
    fn what_is_missing_is_noticed_if_the_store_knew_of_it() {
        let key = SealKey::new(&[2; 32]);
        let kept = |end, at| seal(&key, end, at).unwrap();
        let said = |records: &[Record], kept: &[String]| {
            let events = compare(&key, &Outline::of(records), kept);
            let events = events.into_iter().map(|e| {
                let detail = |name: &str| e.details.get(name).cloned().unwrap_or_default();
                let (how, records) = (detail("how"), detail("records"));
                format!("{} {how} {records} {}", e.action, detail("left"))
            });
            events.collect::<Vec<_>>()
        };
        let (mine, end) = log("mine", 10);
        let (_, other) = log("other", 7);
        let nothing: [&str; 0] = [];
        assert_eq!(said(&mine, &[]), nothing);
        assert_eq!(said(&mine, &[kept(end, 50), kept(other, 60)]), nothing);
        assert_eq!(said(&[], &[]), nothing, "the first start of all");
        // Another instance has begun its log in the same second, and is further.
        let (_, twin) = log("mine", 20);
        assert_eq!(said(&mine, &[kept(end, 50), kept(twin, 60)]), nothing);

        let cut = ["system.audit_log_cut shorter 10 9"];
        assert_eq!(said(&mine[..9], &[kept(end, 50)]), cut);
        let mut again = mine[..5].to_vec();
        again.extend(log("something else", 10).0.split_off(5));
        let rewritten = ["system.audit_log_cut rewritten 10 10"];
        assert_eq!(said(&again, &[kept(other, 60), kept(end, 50)]), rewritten);
        // All of it is gone, or this is another instance.
        let begun = ["system.audit_log_begun  7 "];
        assert_eq!(said(&[], &[kept(end, 50), kept(other, 60)]), begun);

        // Nobody else can make one up. That would be a false alarm.
        let forged = seal(&SealKey::new(&[3; 32]), end, 50).unwrap();
        let plain = serde_json::to_string(&Kept { end, at: 50 }).unwrap();
        let elsewhere = key.seal(b"something else", plain.as_bytes());
        assert_eq!(said(&mine[..9], &[forged, plain, elsewhere]), nothing);
    }
}
