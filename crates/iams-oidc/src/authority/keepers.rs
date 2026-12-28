//! What the key keepers of several instances tell each other.
//!
//! One of them has disabled an account. The store has the new version, and so
//! every instance does. But somebody who can write to the store may put the
//! old one back, which is as genuine, and a server that has been taken over can
//! show whichever it likes. Only the keeper that signed the new one would know
//! better. So it tells the others.
//!
//! That goes from keeper to porter to store, and back the same way. The
//! servers have no part in it: one that has been taken over would keep it to
//! itself. The store can lose a message, but not without the others noticing:
//! the messages of each keeper have numbers, and now and then it says what the
//! last one was.

use std::collections::{BTreeSet, HashMap, VecDeque};

use iams_audit::{Event, Outcome, Record};
use iams_core::UserId;
use iams_core::store::KEEPER_MESSAGES_KEPT_SECS;
use iams_crypto::{SealKey, random};
use serde::{Deserialize, Serialize};

use super::alarms::{self, Alarm};
use super::compared::FINGERPRINT;
use super::newest::{ELSEWHERE, SIGNED, matters_elsewhere};
use crate::defence::MESSAGES_MISSING;

const MESSAGE: &[u8] = b"iams: from one key keeper to the others";
const SIGN: &[u8] = b"iams: a key keeper is there";
const DAY: u64 = 24 * 60 * 60;
/// A sign of life counts for so long. By then, the store has forgotten what it
/// speaks of.
const SIGNS_KEPT_SECS: u64 = DAY;
/// Whoever hasn't been heard for this long isn't there.
const IS_THERE_SECS: u64 = 3 * 60;
/// In one message.
const MOST_NEWS: usize = 200;
/// In bytes, or one of them if that is longer. Somebody may have had many roles.
const LONG: usize = 100 * 1024;
/// What hasn't been told, at most.
const MOST_UNTOLD: usize = 100_000;
/// Keepers remembered at most. Each start is a new one.
const MOST_OTHERS: usize = 10_000;
/// A message may turn up a little later than a sign that speaks of it.
const LATE_SECS: u64 = 15;
/// Whatever was signed so shortly before the end may not have been told.
const LAST_SECS: u64 = 10 * 60;

/// Something that other keepers should know.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum News {
    /// This was signed, whether or not the store has got it.
    Signed {
        kind: String,
        target: String,
        changes: String,
        serial: u64,
        at: u64,
        /// Earlier versions of IAMS leave it out.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fingerprint: Option<String>,
    },
    /// The store has got this version of an account, so nobody needs an older one.
    Saved { account: UserId, serial: u64 },
}

impl News {
    /// Nothing if it doesn't take anything away.
    pub(super) fn of(record: &Record) -> Option<Self> {
        (record.action == SIGNED).then(|| Self::in_log(record))?
    }

    /// The same for the log of another instance, which has what that one was told, too.
    pub(super) fn in_log(record: &Record) -> Option<Self> {
        let detail = |name: &str| record.details.get(name).cloned();
        let (kind, changes) = (detail("kind")?, detail("changes")?);
        let is_signed = [SIGNED, ELSEWHERE].contains(&&*record.action);
        let is_signed = is_signed && record.outcome == Outcome::Success;
        (is_signed && matters_elsewhere(&kind, &changes)).then_some(())?;
        let at = match detail("at") {
            Some(at) if record.action == ELSEWHERE => at.parse().ok()?,
            _ => record.ts,
        };
        Some(Self::Signed {
            kind,
            target: record.target.clone()?,
            changes,
            serial: detail("serial")?.parse().ok()?,
            at,
            fingerprint: detail(FINGERPRINT),
        })
    }

    /// What was signed elsewhere, its serial number, what it changed, and what to put
    /// on record.
    pub(super) fn signed_elsewhere(self) -> Option<(String, u64, String, Event)> {
        let Self::Signed {
            kind,
            target,
            changes,
            serial,
            at,
            fingerprint,
        } = self
        else {
            return None;
        };
        let event = Event::new("system", ELSEWHERE, Outcome::Success)
            .target(&target)
            .detail("kind", kind)
            .detail("changes", &changes)
            .detail("serial", serial)
            .detail("at", at);
        let event = match fingerprint {
            Some(fingerprint) => event.detail(FINGERPRINT, fingerprint),
            None => event,
        };
        Some((target, serial, changes, event))
    }

    fn size(&self) -> usize {
        match self {
            Self::Signed { changes, .. } => changes.len(),
            Self::Saved { .. } => 0,
        }
    }
}

/// What a keeper has for the others, by way of the store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForKeepers {
    /// By what name the store should keep the sign.
    pub name: String,
    /// That it is there, and which messages there are.
    pub sign: String,
    /// The next message, with its number. It comes again until the store has got it.
    pub message: Option<(u64, String)>,
}

/// What became of what the store had from others.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeardKeepers {
    /// Messages that no keeper with this `master.key` has written.
    pub strange: usize,
}

#[derive(Debug, Serialize, Deserialize)]
struct Message {
    from: String,
    number: u64,
    at: u64,
    news: Vec<News>,
    /// Earlier versions don't know these, and leave them out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    alarms: Vec<Alarm>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Numbers {
    /// The store still has everything from this one on.
    oldest: u64,
    last: u64,
    at: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct Sign {
    from: String,
    numbers: Numbers,
}

/// What was heard of another keeper.
#[derive(Debug, Default)]
struct Other {
    /// Everything up to this number is settled.
    all_until: u64,
    heard: BTreeSet<u64>,
    says: Option<Numbers>,
    /// By the clock of this instance.
    seen_at: u64,
    missing_since: Option<u64>,
}

impl Other {
    fn is_new(&mut self, number: u64) -> bool {
        number > self.all_until && self.heard.insert(number)
    }

    /// How many messages of this one are missing for good. Each counts once.
    fn missing(&mut self, now: u64) -> u64 {
        let Some(Numbers { oldest, last, .. }) = self.says else {
            return 0;
        };
        let first = oldest.max(self.all_until.saturating_add(1));
        let expected = last.saturating_add(1).saturating_sub(first);
        let heard = if expected == 0 {
            0
        } else {
            self.heard.range(first..=last).count() as u64
        };
        let missing = expected.saturating_sub(heard);
        if missing > 0 && now < *self.missing_since.get_or_insert(now) + LATE_SECS {
            return 0;
        }
        self.missing_since = None;
        self.all_until = self.all_until.max(last);
        self.heard = self.heard.split_off(&self.all_until.saturating_add(1));
        missing
    }
}

/// What came from the others.
#[derive(Debug, Default)]
pub(super) struct Heard {
    /// See [`News::signed_elsewhere`].
    pub signed: Vec<(String, u64, String, Event)>,
    /// Versions of accounts that the store has got.
    pub saved: Vec<(UserId, u64)>,
    /// Alarms of others.
    pub alarms: Vec<Alarm>,
    /// Messages are missing: whose, and how many.
    pub missing: Vec<(String, u64)>,
    /// What no keeper with this `master.key` has written.
    pub strange: usize,
}

impl Heard {
    /// For the audit log.
    pub(super) fn missing_events(&self) -> impl Iterator<Item = Event> {
        self.missing.iter().map(|(instance, missing)| {
            Event::new("system", MESSAGES_MISSING, Outcome::Failure)
                .detail("instance", instance)
                .detail("missing", missing)
        })
    }
}

/// This keeper among the others.
#[derive(Debug)]
pub(super) struct Keepers {
    me: String,
    began: u64,
    news: VecDeque<News>,
    alarms: Vec<Alarm>,
    last: u64,
    untold: Option<(u64, String)>,
    /// Numbers of messages that the store has got, and when.
    told: VecDeque<(u64, u64)>,
    others: HashMap<String, Other>,
}

impl Keepers {
    pub(super) fn new(now: u64) -> Self {
        Self {
            me: random::token(),
            began: now,
            news: VecDeque::new(),
            alarms: Vec::new(),
            last: 0,
            untold: None,
            told: VecDeque::new(),
            others: HashMap::new(),
        }
    }

    /// Nobody knows whether others have heard of the last ones in the log.
    pub(super) fn say_again(&mut self, log: &[Record]) {
        let Some(end) = log.last().map(|r| r.ts) else {
            return;
        };
        let last = log.iter().rev();
        let last = last.take_while(|r| r.ts.saturating_add(LAST_SECS) >= end);
        let mut last: Vec<_> = last.filter_map(News::of).collect();
        last.reverse();
        last.into_iter().for_each(|news| self.add(news));
    }

    pub(super) fn add(&mut self, news: News) {
        // Without a store that others use as well, nobody ever asks.
        if self.news.len() >= MOST_UNTOLD {
            self.news.pop_front();
        }
        self.news.push_back(news);
    }

    /// These go first, whatever else there is to say.
    pub(super) fn add_alarms(&mut self, alarms: Vec<Alarm>) {
        self.alarms.extend(alarms);
        // The store may be out of reach for days.
        let too_many = self.alarms.len().saturating_sub(alarms::MOST_UNTOLD);
        self.alarms.drain(..too_many);
    }

    /// What there is for the others. The store has `got` the message with that
    /// number.
    pub(super) fn tell(&mut self, key: &SealKey, got: Option<u64>, now: u64) -> ForKeepers {
        if let Some((number, _)) = self.untold.take_if(|(number, _)| got == Some(*number)) {
            self.told.push_back((number, now));
            self.last = number;
        }
        let has_more = !self.news.is_empty() || !self.alarms.is_empty();
        if self.untold.is_none() && has_more {
            let (mut news, mut size) = (Vec::new(), 0);
            while let Some(next) = self.news.front()
                && news.len() < MOST_NEWS
                && (news.is_empty() || size + next.size() <= LONG)
            {
                size += next.size();
                news.extend(self.news.pop_front());
            }
            let message = Message {
                from: self.me.clone(),
                number: self.last + 1,
                at: now,
                news,
                alarms: std::mem::take(&mut self.alarms),
            };
            self.untold = Some((message.number, seal(key, MESSAGE, &message)));
        }
        // A day before the store forgets them.
        let is_gone = |at: u64| at + KEEPER_MESSAGES_KEPT_SECS - DAY <= now;
        while self.told.front().is_some_and(|(_, at)| is_gone(*at)) {
            self.told.pop_front();
        }
        let sign = Sign {
            from: self.me.clone(),
            numbers: Numbers {
                oldest: self.told.front().map_or(self.last + 1, |(n, _)| *n),
                last: self.last,
                at: now,
            },
        };
        ForKeepers {
            name: self.me.clone(),
            sign: seal(key, SIGN, &sign),
            message: self.untold.clone(),
        }
    }

    /// Everything new in the store. If there are `signs`, there are no other
    /// messages in it.
    pub(super) fn hear(
        &mut self,
        key: &SealKey,
        messages: &[String],
        signs: Option<&[String]>,
        now: u64,
    ) -> Heard {
        let mut heard = Heard::default();
        for message in messages {
            let Some(Message {
                from,
                number,
                at,
                news,
                alarms,
            }) = open(key, MESSAGE, message)
            else {
                heard.strange += 1;
                continue;
            };
            if at.saturating_add(KEEPER_MESSAGES_KEPT_SECS) < now {
                continue;
            }
            // Before the start, the store may have been restored from a backup.
            let is_since = at >= self.began;
            if !self.other(from, now).is_some_and(|o| o.is_new(number)) {
                continue;
            }
            heard.alarms.extend(alarms);
            for news in news {
                match news {
                    News::Signed { .. } => heard.signed.extend(news.signed_elsewhere()),
                    News::Saved { account, serial } if is_since => {
                        heard.saved.push((account, serial));
                    }
                    News::Saved { .. } => {}
                }
            }
        }
        let Some(signs) = signs else {
            return heard;
        };
        for sign in signs {
            let Some(Sign { from, numbers }) = open(key, SIGN, sign) else {
                heard.strange += 1;
                continue;
            };
            if numbers.at.saturating_add(SIGNS_KEPT_SECS) < now {
                continue;
            }
            if let Some(other) = self.other(from, now)
                && other
                    .says
                    .is_none_or(|says| (says.at, says.last) < (numbers.at, numbers.last))
            {
                // One from before the start says nothing about now. A new one does,
                // even if their clocks are far apart.
                let is_there =
                    other.says.is_some() || numbers.at.saturating_add(IS_THERE_SECS) >= now;
                other.seen_at = if is_there { now } else { numbers.at };
                other.says = Some(numbers);
            }
        }
        for (name, other) in &mut self.others {
            let missing = other.missing(now);
            if missing > 0 {
                heard.missing.push((name.clone(), missing));
            }
        }
        heard
    }

    /// How many instances there are, with this one.
    pub(super) fn count(&self, now: u64) -> usize {
        let others = self.others.values();
        let there = others.filter(|o| o.seen_at.saturating_add(IS_THERE_SECS) > now);
        1 + there.count()
    }

    /// Nothing for this one itself.
    fn other(&mut self, name: String, now: u64) -> Option<&mut Other> {
        if name == self.me {
            return None;
        }
        if self.others.len() >= MOST_OTHERS && !self.others.contains_key(&name) {
            let is_there = |o: &Other| o.seen_at.saturating_add(SIGNS_KEPT_SECS) >= now;
            self.others.retain(|_, o| is_there(o));
            if self.others.len() >= MOST_OTHERS {
                return None;
            }
        }
        Some(self.others.entry(name).or_default())
    }
}

fn seal(key: &SealKey, context: &[u8], what: &impl Serialize) -> String {
    let json = serde_json::to_vec(what).expect("plain structs serialize");
    key.seal(context, &json)
}

fn open<T: serde::de::DeserializeOwned>(key: &SealKey, context: &[u8], what: &str) -> Option<T> {
    let json = key.open(context, what).ok()?;
    serde_json::from_slice(&json).ok()
}

#[cfg(test)]
mod tests {
    use iams_core::{RoleId, UserId};

    use super::*;

    const NOW: u64 = 100 * DAY;

    fn key() -> SealKey {
        SealKey::new(&[1; 32])
    }

    fn signed(n: u64) -> News {
        News::Signed {
            kind: "account".into(),
            target: format!("account {n}"),
            changes: "disabled".into(),
            serial: n,
            at: NOW,
            fingerprint: Some(format!("version {n}")),
        }
    }

    /// Everything it has to say, as the store gets it.
    fn all_of(keeper: &mut Keepers, now: u64) -> (Vec<String>, String) {
        let (mut messages, mut got) = (Vec::new(), None);
        loop {
            let ForKeepers { sign, message, .. } = keeper.tell(&key(), got, now);
            let Some((number, message)) = message else {
                return (messages, sign);
            };
            messages.push(message);
            got = Some(number);
        }
    }

    fn targets(heard: &Heard) -> Vec<&str> {
        heard.signed.iter().map(|(t, ..)| &**t).collect()
    }

    /// Instances of the version before are still running. They leave the alarms out, and
    /// say nothing about any themselves.
    #[test]
    fn an_earlier_version_understands_it() {
        #[derive(Debug, Serialize, Deserialize)]
        struct Before {
            from: String,
            number: u64,
            at: u64,
            news: Vec<News>,
        }
        let mut one = Keepers::new(NOW);
        one.add(signed(1));
        one.add_alarms(vec![Alarm::unrecorded(NOW, "read the keys").unwrap()]);
        let (messages, _) = all_of(&mut one, NOW);
        assert_eq!(messages.len(), 1);
        let theirs: Before = open(&key(), MESSAGE, &messages[0]).unwrap();
        assert_eq!((theirs.number, theirs.at, theirs.news.len()), (1, NOW, 1));

        let mut two = Keepers::new(NOW);
        assert_eq!(two.hear(&key(), &messages, None, NOW).alarms.len(), 1);
        let from = "somebody".into();
        let ours = seal(&key(), MESSAGE, &Before { from, ..theirs });
        let heard = two.hear(&key(), &[ours], None, NOW);
        assert_eq!((heard.strange, heard.alarms.len()), (0, 0));
        assert_eq!(targets(&heard), ["account 1"]);
    }

    /// The alarms go first, and there is always room for them.
    #[test]
    fn alarms_do_not_wait_for_the_news() {
        let mut one = Keepers::new(NOW);
        for n in 0..2 * MOST_NEWS as u64 {
            one.add(signed(n));
        }
        let alarm = |n| Alarm::unrecorded(NOW + n, "read the keys").unwrap();
        one.add_alarms((0..99).map(alarm).collect());
        one.add_alarms(vec![alarm(99)]);
        let (messages, _) = all_of(&mut one, NOW);
        let heard = Keepers::new(NOW).hear(&key(), &messages[..1], None, NOW);
        let expected: Vec<_> = (80..100).map(alarm).collect();
        assert_eq!(heard.alarms, expected);
        let rest = Keepers::new(NOW).hear(&key(), &messages[1..], None, NOW);
        assert!(rest.alarms.is_empty());
    }

    #[test]
    fn everybody_else_hears_it_once() {
        let [mut one, mut two, mut three] = [(); 3].map(|()| Keepers::new(NOW));
        assert_eq!(one.tell(&key(), None, NOW).message, None);
        for n in 0..=MOST_NEWS as u64 {
            one.add(signed(n));
        }
        let first = one.tell(&key(), None, NOW).message;
        assert_eq!(first.as_ref().unwrap().0, 1);
        // Until the store has it, it is the same one.
        for got in [None, Some(0), Some(2)] {
            assert_eq!(one.tell(&key(), got, NOW + 9).message, first);
        }
        let (messages, _) = all_of(&mut one, NOW);
        assert_eq!(messages.len(), 2);
        assert!(!messages[0].contains("account"));

        // In any order, and as often as the store likes.
        let backwards: Vec<_> = messages.iter().rev().cloned().collect();
        let heard = two.hear(&key(), &backwards, None, NOW);
        assert_eq!(heard.signed.len(), MOST_NEWS + 1);
        assert_eq!(targets(&heard)[..2], ["account 200", "account 0"]);
        assert_eq!(two.hear(&key(), &messages, None, NOW).signed.len(), 0);
        assert_eq!(one.hear(&key(), &messages, None, NOW).signed.len(), 0);
        let heard = three.hear(&key(), &messages[1..], None, NOW);
        assert_eq!(targets(&heard), ["account 200"]);

        let made_up = Message {
            from: "somebody".into(),
            number: 1,
            at: NOW,
            news: vec![signed(1)],
            alarms: vec![],
        };
        let strange = [
            "x".to_string(),
            serde_json::to_string(&made_up).unwrap(),
            seal(&SealKey::new(&[2; 32]), MESSAGE, &made_up),
            // Meant for something else.
            seal(&key(), SIGN, &made_up),
            key().seal(MESSAGE, b"{}"),
            one.tell(&key(), None, NOW).sign,
        ];
        let heard = two.hear(&key(), &strange, Some(&messages), NOW);
        assert_eq!((heard.strange, heard.signed.len()), (6 + 2, 0));
        let genuine = seal(&key(), MESSAGE, &made_up);
        let heard = two.hear(&key(), &[genuine], None, NOW);
        assert_eq!((heard.strange, heard.signed.len()), (0, 1));
    }

    #[test]
    fn a_missing_message_is_noticed_once() {
        let [mut one, mut two] = [(); 2].map(|()| Keepers::new(NOW));
        let mut say = |n| {
            one.add(signed(n));
            all_of(&mut one, NOW)
        };
        let said = [say(1), say(2), say(3)];
        let message = |n: usize| &said[n].0[..];
        let sign = |n: usize| Some(std::slice::from_ref(&said[n].1));
        let mut hear = |messages: &[String], signs: Option<&[String]>, now| {
            let heard = two.hear(&key(), messages, signs, now);
            assert_eq!(heard.strange, 0);
            let events: Vec<_> = heard.missing_events().collect();
            assert!(events.iter().all(|e| e.action == MESSAGES_MISSING));
            heard.missing.iter().map(|(_, n)| *n).collect::<Vec<_>>()
        };
        assert_eq!(hear(message(0), sign(0), NOW), [0; 0]);
        // The second one is late. That can happen.
        assert_eq!(hear(&[], sign(1), NOW), [0; 0]);
        assert_eq!(hear(&[], sign(1), NOW + LATE_SECS - 1), [0; 0]);
        assert_eq!(hear(message(1), sign(1), NOW + LATE_SECS), [0; 0]);
        // The third one never comes.
        assert_eq!(hear(&[], sign(2), NOW + LATE_SECS), [0; 0]);
        // Nor does it help to put back what it said before.
        assert_eq!(hear(&[], sign(0), NOW + LATE_SECS + 1), [0; 0]);
        assert_eq!(hear(&[], sign(0), NOW + 2 * LATE_SECS), [1]);
        assert_eq!(hear(&[], sign(2), NOW + 9 * LATE_SECS), [0; 0]);
        assert_eq!(hear(message(2), sign(2), NOW + 9 * LATE_SECS), [0; 0]);
        // The next one that goes missing counts again.
        let next = say(4);
        let sign = Some(std::slice::from_ref(&next.1));
        assert_eq!(hear(&[], sign, NOW + 9 * LATE_SECS), [0; 0]);
        assert_eq!(hear(&[], None, NOW + 10 * LATE_SECS), [0; 0]);
        assert_eq!(hear(&[], sign, NOW + 10 * LATE_SECS), [1]);
    }

    /// Most of what a keeper has said is so old that the store has forgotten it.
    #[test]
    fn what_was_forgotten_is_not_missing() {
        let mut one = Keepers::new(NOW);
        one.add(signed(1));
        all_of(&mut one, NOW);
        let later = NOW + KEEPER_MESSAGES_KEPT_SECS - DAY;
        let old = all_of(&mut one, later - 1).1;
        one.add(signed(2));
        let (messages, sign) = all_of(&mut one, later);
        let missing = |messages: &[String], sign: &String, now| {
            let mut new = Keepers::new(now);
            let signs = Some(std::slice::from_ref(sign));
            new.hear(&key(), messages, signs, now);
            let heard = new.hear(&key(), &[], signs, now + LATE_SECS);
            heard.missing.iter().map(|(_, n)| *n).sum::<u64>()
        };
        assert_eq!(missing(&messages, &sign, later), 0);
        assert_eq!(missing(&[], &sign, later), 1);
        assert_eq!(missing(&[], &old, later), 1, "it was still there");
        // Whoever said that is gone, and what it speaks of may be, too.
        assert_eq!(missing(&[], &old, later + SIGNS_KEPT_SECS), 0);
    }

    #[test]
    fn it_knows_how_many_there_are() {
        let [mut one, mut two, mut three] = [(); 3].map(|()| Keepers::new(NOW));
        assert_eq!(one.count(NOW), 1);
        let show = |k: &mut Keepers, now| k.tell(&key(), None, now).sign;
        let signs = [
            show(&mut two, NOW),
            show(&mut three, NOW),
            show(&mut one, NOW),
        ];
        one.hear(&key(), &[], Some(&signs), NOW);
        assert_eq!(one.count(NOW + IS_THERE_SECS - 1), 3);
        // The third one has ended, whatever the store still says.
        let later = NOW + IS_THERE_SECS;
        one.hear(
            &key(),
            &[],
            Some(&[show(&mut two, later), signs[1].clone()]),
            later,
        );
        assert_eq!(one.count(later), 2);
        let mut new = Keepers::new(later + 1);
        new.hear(&key(), &[], Some(&signs), later + 1);
        assert_eq!(new.count(later + 1), 1);
        // A clock that is wrong by an hour runs all the same.
        let mut slow = Keepers::new(NOW - 3600);
        for ahead in [0, 60] {
            let sign = show(&mut slow, later - 3600 + ahead);
            new.hear(&key(), &[], Some(&[sign]), later + ahead);
        }
        assert_eq!(new.count(later + 60), 2);
    }

    /// The store may have been restored from a backup before the start: then what
    /// it doesn't have any more must not keep people from what it has.
    #[test]
    fn what_was_saved_before_the_start_does_not_count() {
        let (id, mut one) = (UserId::generate(), Keepers::new(NOW));
        let saved = |serial| News::Saved {
            account: id,
            serial,
        };
        one.add(saved(5));
        one.add(signed(5));
        let (before, _) = all_of(&mut one, NOW);
        one.add(saved(6));
        let (after, _) = all_of(&mut one, NOW + 10);
        let mut two = Keepers::new(NOW + 10);
        let heard = two.hear(&key(), &[before, after].concat(), None, NOW + 10);
        assert_eq!(heard.saved, [(id, 6)]);
        assert_eq!(targets(&heard), ["account 5"]);
        // Nor does anything count that is older than the store ever has it.
        let mut much_later = Keepers::new(NOW + 31 * DAY);
        let (old, _) = all_of(&mut { Keepers::new(NOW) }, NOW);
        assert!(old.is_empty());
        one.add(signed(7));
        let (old, _) = all_of(&mut one, NOW);
        let heard = much_later.hear(&key(), &old, None, NOW + 31 * DAY);
        assert!(heard.signed.is_empty());
    }

    #[test]
    fn only_what_takes_something_away_or_gives_it_back_is_news() {
        let role = RoleId::generate();
        let taken = format!("role taken: {role}");
        let given = format!("e-mail address, role given: {role}");
        let of = |action: &str, kind: &str, changes: &str| {
            let sink = std::sync::Arc::new(iams_audit::MemorySink::default());
            let log = iams_audit::AuditLog::new([1; 32], Box::new(sink), None);
            let event = Event::new("system", action, Outcome::Success)
                .target("somebody")
                .detail("kind", kind)
                .detail("changes", changes)
                .detail("serial", 7);
            News::of(&log.record(NOW, event).unwrap())
        };
        let news = |kind: &str, changes: &str| of(SIGNED, kind, changes).is_some();
        for changes in ["disabled", "enabled", "signed out", &taken, &given] {
            assert!(news("account", changes), "{changes}");
        }
        assert!(news("account", "password, known browsers forgotten"));
        assert!(!news("account", "password, passkey added"));
        // Somebody may have used the account at the last moment.
        assert!(!news(
            "account",
            "switched off because nobody uses it, disabled"
        ));
        for (changes, is_news) in [("secret", true), ("networks", true), ("name", false)] {
            assert_eq!(news("application", changes), is_news, "{changes}");
        }
        assert!(!news("role", "disabled"));
        // What it has heard is not its own.
        assert_eq!(of(ELSEWHERE, "account", "disabled"), None);
        let expected = News::Signed {
            kind: "account".into(),
            target: "somebody".into(),
            changes: "disabled".into(),
            serial: 7,
            at: NOW,
            fingerprint: None,
        };
        assert_eq!(of(SIGNED, "account", "disabled"), Some(expected));
    }

    #[test]
    fn there_is_a_limit_to_everything() {
        let mut keeper = Keepers::new(NOW);
        for n in 0..MOST_UNTOLD as u64 + 5 {
            keeper.add(signed(n));
        }
        assert_eq!(keeper.news.len(), MOST_UNTOLD);
        // Somebody who had very many roles, twice.
        let mut keeper = Keepers::new(NOW);
        for n in 0..3 {
            let News::Signed {
                kind,
                target,
                serial,
                at,
                ..
            } = signed(n)
            else {
                unreachable!()
            };
            keeper.add(News::Signed {
                kind,
                target,
                changes: "x".repeat(LONG * 2 / 3),
                serial,
                at,
                fingerprint: None,
            });
        }
        assert_eq!(all_of(&mut keeper, NOW).0.len(), 3);
        for n in 0..=MOST_OTHERS {
            keeper.other(format!("keeper {n}"), NOW);
        }
        assert!(keeper.others.len() <= MOST_OTHERS);
    }
}
