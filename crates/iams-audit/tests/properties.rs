//! Property-based tests: the audit chain detects any single-field change.

#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use iams_audit::{AuditLog, Event, MemorySink, Outcome, Record, verify};
use proptest::prelude::*;

const KEY: [u8; 32] = [9; 32];

fn log(events: &[(String, String, u8)]) -> Vec<Record> {
    let sink = Arc::new(MemorySink::default());
    let log = AuditLog::new(KEY, Box::new(sink.clone()), None);
    for (i, (actor, action, o)) in events.iter().enumerate() {
        let outcome = [Outcome::Success, Outcome::Failure, Outcome::Denied][usize::from(*o) % 3];
        log.record(
            i as u64,
            Event::new(actor.clone(), action.clone(), outcome).detail("k", i),
        )
        .unwrap();
    }
    sink.records()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn any_chain_verifies(events in prop::collection::vec((".{0,12}", "[a-z.]{1,12}", 0u8..3), 0..20)) {
        let records = log(&events);
        prop_assert_eq!(verify(&KEY, &records).unwrap().count, events.len());
    }

    #[test]
    fn any_single_edit_is_detected(
        events in prop::collection::vec((".{0,12}", "[a-z.]{1,12}", 0u8..3), 1..15),
        which in any::<prop::sample::Index>(),
        field in 0u8..7,
        junk in "[A-Za-z0-9]{1,8}",
    ) {
        let mut records = log(&events);
        let r = &mut records[which.index(events.len())];
        match field {
            0 => r.actor.push_str(&junk),
            1 => r.action.push_str(&junk),
            2 => r.ts += 1,
            3 => r.outcome = if r.outcome == Outcome::Success { Outcome::Denied } else { Outcome::Success },
            4 => { r.details.insert(junk.clone(), junk.clone()); }
            5 => r.tenant = Some(junk.clone()),
            _ => r.source_ip = Some(junk.clone()),
        }
        prop_assert!(verify(&KEY, &records).is_err());
    }

    #[test]
    fn dropping_or_swapping_records_is_detected(events in prop::collection::vec((".{0,8}", "[a-z]{1,8}", 0u8..3), 2..15), a in any::<prop::sample::Index>(), b in any::<prop::sample::Index>()) {
        let records = log(&events);
        let mut dropped = records.clone();
        dropped.remove(a.index(records.len() - 1));
        prop_assert!(verify(&KEY, &dropped).is_err());
        let (i, j) = (a.index(records.len()), b.index(records.len()));
        prop_assume!(i != j);
        let mut swapped = records;
        swapped.swap(i, j);
        prop_assert!(verify(&KEY, &swapped).is_err());
    }
}
