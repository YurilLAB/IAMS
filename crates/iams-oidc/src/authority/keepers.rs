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
//!
//! Each keeper also says which versions it has signed, whatever has changed, so that the
//! others know the work of somebody who only has a copy of the keys (see
//! [`super::doubts`]). That one can write messages, too. So the real ones have a mark that
//! takes a key which is only in the memory of a keeper that is running (see
//! [`super::runs`]).
//!
//! And each says what it has heard of the others, see [`super::confirmed`].

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use iams_audit::{Event, Outcome, Record};
use iams_core::UserId;
use iams_core::store::KEEPER_MESSAGES_KEPT_SECS;
use iams_crypto::keeper::KeeperKey;
use iams_crypto::{SealKey, b64, random};
use serde::{Deserialize, Serialize};

use super::alarms::{self, Alarm};
use super::compared::FINGERPRINT;
use super::confirmed::{Contents, HasHeard, Listener, Unconfirmed};
use super::doubts::Company;
use super::losses::in_short;
use super::membership::{Listed, Membership};
use super::newest::{ELSEWHERE, SIGNED, matters_elsewhere};
use super::orders::There;
use super::runs::{Began, Runs};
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
/// Versions in one message.
const MOST_VERSIONS: usize = 2000;
/// After a start, those that were signed so shortly before the end are said again.
const VERSIONS_AGAIN_SECS: u64 = DAY;
/// What hasn't been told, at most.
const MOST_UNTOLD: usize = 100_000;
/// Keepers remembered at most. Each start is a new one.
const MOST_OTHERS: usize = 10_000;
/// A sign of life says of so many what was heard of them.
const MOST_HEARD: usize = 100;
/// A message may turn up a little later than a sign that speaks of it.
const LATE_SECS: u64 = 15;
/// An instance that isn't on the list may be one that hasn't started again since there is
/// a list. People hear of it if it is still there by then.
const STRANGE_AFTER_SECS: u64 = 10 * 60;
/// So many of them.
const MOST_STRANGERS: usize = 100;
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
    /// There was something new, and the others wait for a sign that it has arrived.
    pub is_new: bool,
}

/// Those that this one hears of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstancesThere {
    /// With this one.
    pub there: usize,
    /// They don't hear what this one says, see `system.instance_behind`.
    pub behind: usize,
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
    /// The one that says this, and those that are over: earlier runs, and commands.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    began: Vec<Began>,
    /// The beginnings of the fingerprints of versions that were signed there and that
    /// aren't in `news`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    versions: Vec<String>,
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
    /// The one that says this. Earlier versions of IAMS mark nothing, and leave it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    began: Option<Began>,
    /// The order of the operators that it goes by, if there was one.
    #[serde(default, skip_serializing_if = "is_none_yet")]
    order: u64,
    /// What it has heard of those that are there, by their names. Builds from before 0.3.0
    /// don't say so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    heard: Option<BTreeMap<String, HasHeard>>,
}

#[expect(clippy::trivially_copy_pass_by_ref, reason = "serde asks like this")]
fn is_none_yet(order: &u64) -> bool {
    *order == 0
}

/// What was heard of another keeper.
#[derive(Debug, Default)]
struct Other {
    /// Everything up to this number is settled.
    all_until: u64,
    /// Something was missing among those up to this one.
    missing_until: u64,
    heard: BTreeSet<u64>,
    says: Option<Numbers>,
    /// By the clock of this instance.
    seen_at: u64,
    missing_since: Option<u64>,
    /// Which instance that is. Nothing if it is one of an earlier version.
    instance: Option<String>,
    /// The identity that has signed what it says, if there is a list.
    keeper: Option<String>,
    /// By its own clock.
    wrote_at: u64,
    /// The key that it marks its signs with. The first one counts.
    run: Option<String>,
    /// What it says that it has heard of this one. Nothing if it has a version that
    /// doesn't say so.
    has_heard: Option<HasHeard>,
}

impl Other {
    fn is_there(&self, now: u64) -> bool {
        self.seen_at.saturating_add(IS_THERE_SECS) > now
    }

    /// It `has_heard` so much, and has said so in this `sign`. Somebody with a copy of the keys
    /// could say that as well, to keep people from hearing that it isn't so. Without the mark
    /// of the one that it was from the start, it has heard nothing.
    fn confirms(&mut self, has_heard: Option<HasHeard>, by: Option<&Began>, sign: &[u8]) {
        let run = by.and_then(|began| began.has_marked(sign));
        if let (None, Some(run)) = (&self.run, run) {
            self.run = Some(run.into());
        }
        let is_by_it = run.is_some() && self.run.as_deref() == run;
        // Nor does it go back to a version that doesn't say so. What it said last stays, and
        // nothing that comes after it is heard.
        if let Some(has_heard) = has_heard {
            self.has_heard = Some(if is_by_it {
                has_heard
            } else {
                HasHeard::default()
            });
        }
    }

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
        if missing > 0 {
            self.missing_until = self.all_until;
        }
        self.heard = self.heard.split_off(&self.all_until.saturating_add(1));
        missing
    }
}

/// A message that somebody with the keys has written.
#[derive(Debug, Default)]
pub(super) struct Letter {
    /// All of it, with the mark.
    pub json: Vec<u8>,
    /// Key keepers that are there or were.
    pub began: Vec<Began>,
    /// See [`News::signed_elsewhere`].
    pub signed: Vec<(String, u64, String, Event)>,
    /// Versions of accounts that the store has got.
    pub saved: Vec<(UserId, u64)>,
    /// The beginnings of fingerprints.
    pub versions: Vec<String>,
}

/// What came from the others.
#[derive(Debug, Default)]
pub(super) struct Heard {
    pub messages: Vec<Letter>,
    /// Alarms of others.
    pub alarms: Vec<Alarm>,
    /// Key keepers that are there.
    pub began: Vec<Began>,
    /// Names of those that are there and mark nothing.
    pub older: Vec<String>,
    /// Messages are missing: whose, and how many.
    pub missing: Vec<(String, u64)>,
    /// What no keeper with this `master.key` has written.
    pub strange: usize,
    /// They have the `master.key`, and aren't on the list: which identity they have shown,
    /// if any.
    pub strangers: BTreeSet<Option<String>>,
    /// The last order that one of them goes by.
    pub order: u64,
    /// Others don't hear what this one says, or do so again.
    pub behind: Vec<Event>,
    /// Whether there was anything that the others want to know of.
    pub is_new: bool,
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

/// Somebody who has the keys, and isn't on the list.
struct Stranger {
    /// Who they say they are, and have shown it.
    keeper: Option<String>,
    is_late: bool,
}

/// The next message, until the store has got it.
#[derive(Debug)]
struct Untold {
    number: u64,
    sealed: String,
    contents: Contents,
}

/// This keeper among the others.
#[derive(Debug)]
pub(super) struct Keepers {
    pub(super) membership: Membership,
    me: String,
    began: u64,
    news: VecDeque<News>,
    versions: VecDeque<String>,
    alarms: Vec<Alarm>,
    began_before: Vec<Began>,
    last: u64,
    untold: Option<Untold>,
    /// Others haven't got this.
    again: VecDeque<Contents>,
    unconfirmed: Unconfirmed,
    /// Numbers of messages that the store has got, and when.
    told: VecDeque<(u64, u64)>,
    others: HashMap<String, Other>,
    /// Instances that the store knew of at the start, and when each was there.
    before: HashMap<String, u64>,
    /// People have heard of these.
    strangers: BTreeSet<Option<String>>,
}

impl Keepers {
    pub(super) fn new(now: u64) -> Self {
        Self {
            membership: Membership::default(),
            me: random::token(),
            began: now,
            news: VecDeque::new(),
            versions: VecDeque::new(),
            alarms: Vec::new(),
            began_before: Vec::new(),
            last: 0,
            untold: None,
            again: VecDeque::new(),
            unconfirmed: Unconfirmed::default(),
            told: VecDeque::new(),
            others: HashMap::new(),
            before: HashMap::new(),
            strangers: BTreeSet::new(),
        }
    }

    /// Others are on the list now. What those have said that aren't any more is over, and
    /// nothing of it is missing.
    pub(super) fn are_others(&mut self) {
        let membership = &self.membership;
        self.others
            .retain(|_, other| membership.admits(other.keeper.as_deref()));
        let is_out = |name: &Option<String>| !membership.admits(name.as_deref());
        self.strangers.retain(is_out);
    }

    /// Somebody has written this who isn't on the list. Whether they have the keys, too.
    fn is_stranger(&mut self, key: &SealKey, context: &[u8], text: &str) -> Option<Stranger> {
        let (keeper, sealed) = self.membership.stranger(context, text)?;
        let json = key.open(context, sealed).ok()?;
        let at = match context {
            SIGN => serde_json::from_slice::<Sign>(&json).ok()?.numbers.at,
            _ => serde_json::from_slice::<Message>(&json).ok()?.at,
        };
        let is_late = at >= self.began.saturating_add(STRANGE_AFTER_SECS);
        Some(Stranger {
            keeper: keeper.map(|key| key.to_string()),
            is_late,
        })
    }

    /// What nobody on the list has written.
    fn look_at_strange(&mut self, heard: &mut Heard, key: &SealKey, context: &[u8], text: &str) {
        heard.strange += 1;
        let Some(stranger) = self.is_stranger(key, context, text) else {
            return;
        };
        if stranger.is_late
            && self.strangers.len() < MOST_STRANGERS
            && self.strangers.insert(stranger.keeper.clone())
        {
            heard.strangers.insert(stranger.keeper);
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
        let last = log.iter().rev();
        let last = last.take_while(|r| r.ts.saturating_add(VERSIONS_AGAIN_SECS) >= end);
        let own = last.filter(|r| r.action == SIGNED && r.outcome == Outcome::Success);
        let own = own.filter_map(|r| r.details.get(FINGERPRINT));
        let mut own: Vec<_> = own.take(MOST_UNTOLD).collect();
        own.reverse();
        own.into_iter().for_each(|f| self.add_version(f));
    }

    /// This was signed here.
    pub(super) fn signed(&mut self, record: &Record) {
        if let Some(news) = News::of(record) {
            self.add(news);
        }
        if let Some(fingerprint) = record.details.get(FINGERPRINT) {
            self.add_version(fingerprint);
        }
    }

    fn add_version(&mut self, fingerprint: &str) {
        let Some(version) = in_short(fingerprint) else {
            return;
        };
        if self.versions.len() >= MOST_UNTOLD {
            self.versions.pop_front();
        }
        self.versions.push_back(b64::encode(version));
    }

    /// The store knows of these instances, which were there at that time.
    pub(super) fn were_there(&mut self, instances: impl IntoIterator<Item = (String, u64)>) {
        self.before.extend(instances);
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

    pub(super) fn add_earlier(&mut self, began: Vec<Began>) {
        self.began_before.extend(began);
    }

    /// What there is for the others from the one that is called `me` there, marks things
    /// as `runs` does, and goes by the `order`. The store has `got` the message with that
    /// number.
    pub(super) fn tell(
        &mut self,
        key: &SealKey,
        (runs, me, order): (&Runs, Option<String>, u64),
        got: Option<u64>,
        now: u64,
    ) -> ForKeepers {
        let began = me.map(|me| runs.began(me));
        if let Some(told) = self.untold.take_if(|next| got == Some(next.number)) {
            self.told.push_back((told.number, now));
            self.last = told.number;
            self.unconfirmed.add(told.number, told.contents, now);
        }
        if self.untold.is_none()
            && let Some(contents) = self.next_contents()
        {
            let message = Message {
                from: self.me.clone(),
                number: self.last + 1,
                at: now,
                news: contents.news.clone(),
                alarms: contents.alarms.clone(),
                began: began.iter().chain(&contents.began).cloned().collect(),
                versions: contents.versions.clone(),
            };
            let json = serde_json::to_vec(&message).expect("plain structs serialize");
            let sealed = self
                .membership
                .sign(MESSAGE, key.seal(MESSAGE, &runs.mark(&json)));
            self.untold = Some(Untold {
                number: message.number,
                sealed,
                contents,
            });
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
            began,
            order,
            heard: Some(self.heard_of_others(now)),
        };
        let json = serde_json::to_vec(&sign).expect("plain structs serialize");
        let sealed = key.seal(SIGN, &runs.mark(&json));
        let next = self.untold.as_ref();
        ForKeepers {
            name: self.me.clone(),
            sign: self.membership.sign(SIGN, sealed),
            message: next.map(|next| (next.number, next.sealed.clone())),
        }
    }

    fn has_more(&self) -> bool {
        !(self.news.is_empty()
            && self.versions.is_empty()
            && self.alarms.is_empty()
            && self.began_before.is_empty())
    }

    /// For one message. Nothing if there is nothing to say.
    fn next_contents(&mut self) -> Option<Contents> {
        // Alarms first, and then what should have been known long ago.
        if self.alarms.is_empty()
            && let Some(lost) = self.again.pop_front()
        {
            return Some(lost);
        }
        self.has_more().then_some(())?;
        let (mut news, mut size) = (Vec::new(), 0);
        while let Some(next) = self.news.front()
            && news.len() < MOST_NEWS
            && (news.is_empty() || size + next.size() <= LONG)
        {
            size += next.size();
            news.extend(self.news.pop_front());
        }
        let some = self.versions.len().min(MOST_VERSIONS);
        let mut contents = Contents::default();
        contents.news = news;
        contents.alarms = std::mem::take(&mut self.alarms);
        contents.began = std::mem::take(&mut self.began_before);
        contents.versions = self.versions.drain(..some).collect();
        Some(contents)
    }

    /// What the others want to know: whether their messages have arrived here.
    fn heard_of_others(&self, now: u64) -> BTreeMap<String, HasHeard> {
        let there = self.others.iter().filter(|(_, other)| other.is_there(now));
        let heard = there.map(|(name, other)| {
            let heard = HasHeard {
                after: other.missing_until,
                until: other.all_until,
            };
            (name.clone(), heard)
        });
        heard.take(MOST_HEARD).collect()
    }

    /// Those that are there, and say what they have heard.
    fn listeners(&self, now: u64) -> Vec<Listener<'_>> {
        let there = self.others.iter().filter(|(_, other)| other.is_there(now));
        let there = there.filter_map(|(name, other)| {
            Some(Listener {
                name,
                instance: other.instance.as_deref(),
                keeper: other.keeper.as_deref(),
                has_heard: other.has_heard?,
                at: other.seen_at,
            })
        });
        there.collect()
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
            let Some((sender, message)) = self.membership.verify(MESSAGE, message) else {
                self.look_at_strange(&mut heard, key, MESSAGE, message);
                continue;
            };
            let sender = sender.map(str::to_owned);
            let json = key.open(MESSAGE, message).ok();
            let opened = json.and_then(|json| Some((serde_json::from_slice(&json).ok()?, json)));
            let Some((message, json)) = opened else {
                heard.strange += 1;
                continue;
            };
            let Message {
                from,
                number,
                at,
                news,
                alarms,
                mut began,
                versions,
            } = message;
            for run in &mut began {
                run.keeper.clone_from(&sender);
            }
            if at.saturating_add(KEEPER_MESSAGES_KEPT_SECS) < now {
                continue;
            }
            // Before the start, the store may have been restored from a backup.
            let is_since = at >= self.began;
            let Some(other) = self.other(from, now) else {
                continue;
            };
            if !other.is_new(number) {
                continue;
            }
            other.wrote_at = other.wrote_at.max(at);
            other.keeper = sender;
            if let Some(one) = began.first() {
                other.instance = Some(one.instance().into());
            }
            heard.alarms.extend(alarms);
            let mut letter = Letter {
                json: json.to_vec(),
                began,
                versions,
                ..Letter::default()
            };
            for news in news {
                match news {
                    News::Signed { .. } => letter.signed.extend(news.signed_elsewhere()),
                    News::Saved { account, serial } if is_since => {
                        letter.saved.push((account, serial));
                    }
                    News::Saved { .. } => {}
                }
            }
            heard.messages.push(letter);
        }
        let Some(signs) = signs else {
            return heard;
        };
        for sign in signs {
            let Some((sender, sign)) = self.membership.verify(SIGN, sign) else {
                self.look_at_strange(&mut heard, key, SIGN, sign);
                continue;
            };
            let sender = sender.map(str::to_owned);
            let json = key.open(SIGN, sign).ok();
            let opened = json.and_then(|json| Some((serde_json::from_slice(&json).ok()?, json)));
            let Some((sign, json)) = opened else {
                heard.strange += 1;
                continue;
            };
            let Sign {
                from,
                numbers,
                mut began,
                order,
                heard: has_heard,
            } = sign;
            let has_heard = has_heard.map(|all| all.get(&self.me).copied().unwrap_or_default());
            if let Some(run) = &mut began {
                run.keeper.clone_from(&sender);
            }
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
                other.keeper = sender;
                heard.order = heard.order.max(order);
                other.instance = began.as_ref().map(|b| b.instance().into());
                other.confirms(has_heard, began.as_ref(), &json);
                heard.began.extend(began);
            }
        }
        for (name, other) in &mut self.others {
            if other.instance.is_none() && other.says.is_some() && other.seen_at == now {
                heard.older.push(name.clone());
            }
            let before = other.all_until;
            let missing = other.missing(now);
            if missing > 0 {
                heard.missing.push((name.clone(), missing));
            }
            heard.is_new |= other.all_until > before;
        }
        // It borrows all of it.
        let mut unconfirmed = std::mem::take(&mut self.unconfirmed);
        let (again, behind) = unconfirmed.compare(&self.listeners(now));
        self.unconfirmed = unconfirmed;
        self.again.extend(again);
        heard.behind = behind;
        heard
    }

    /// How many others are there and don't hear what this one says.
    pub(super) fn behind(&self) -> usize {
        self.unconfirmed.behind()
    }

    /// Who else there is. `heard_at`: when the store was read for the last time.
    pub(super) fn company(&self, me: Option<&str>, heard_at: Option<u64>, now: u64) -> Company {
        let there = self.others.values().filter(|o| o.is_there(now));
        // One that has said nothing since then may have crashed right after signing
        // something.
        let last_said = there.clone().map(|o| o.seen_at);
        let heard_at = heard_at.map(|at| last_said.fold(at, u64::min));
        let there: BTreeSet<_> = there.filter_map(|o| o.instance.as_deref()).collect();
        let mut last: HashMap<&str, u64> = HashMap::new();
        for other in self.others.values() {
            let at = other.seen_at.max(other.wrote_at);
            if let Some(instance) = other.instance.as_deref() {
                let before = last.entry(instance).or_default();
                *before = at.max(*before);
            }
        }
        for (instance, at) in &self.before {
            let before = last.entry(instance).or_default();
            *before = (*at).max(*before);
        }
        // One that has just started again says what it signed before.
        last.retain(|instance, _| !there.contains(instance) && Some(*instance) != me);
        let mut gone: Vec<_> = last.into_values().collect();
        gone.sort_unstable();
        Company {
            heard_at,
            gone,
            ..Company::default()
        }
    }

    /// How many instances there are, with this one, which is `me`. Where one has just started
    /// again, the store still has the sign of the run before.
    pub(super) fn count(&self, me: Option<&str>, now: u64) -> usize {
        let there = self.others.values().filter(|o| o.is_there(now));
        let name = |o: &'_ Other| o.instance.clone().filter(|name| !name.is_empty());
        let there: Vec<_> = there.map(name).collect();
        let nameless = there.iter().filter(|name| name.is_none()).count();
        let names: BTreeSet<_> = there.into_iter().flatten().collect();
        let others = names
            .iter()
            .filter(|name| Some(name.as_str()) != me)
            .count();
        1 + others + nameless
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

/// Which of these are there, going by their signs of life.
pub(super) fn who_is_there(
    key: &SealKey,
    listed: &Listed,
    signs: &[String],
    now: u64,
) -> Vec<There> {
    let signs = signs.iter().filter_map(|sign| {
        let (keeper, sign) = listed.verify(SIGN, sign)?;
        let sign: Sign = open(key, SIGN, sign)?;
        let is_there = sign.numbers.at.saturating_add(IS_THERE_SECS) > now;
        is_there.then(|| There {
            keeper: keeper.clone(),
            instance: sign.began.map_or_else(String::new, |b| b.instance().into()),
            at: sign.numbers.at,
            order: sign.order,
        })
    });
    // One that has started again has left a sign of the last time.
    let mut last: HashMap<KeeperKey, There> = HashMap::new();
    for there in signs {
        let is_later = last.get(&there.keeper).is_none_or(|t| t.at <= there.at);
        if is_later {
            last.insert(there.keeper.clone(), there);
        }
    }
    let mut all: Vec<_> = last.into_values().collect();
    all.sort_by(|a, b| a.keeper.cmp(&b.keeper));
    all
}

/// How many are there without any list.
pub(super) fn how_many_are_there(key: &SealKey, signs: &[String], now: u64) -> usize {
    let signs = signs
        .iter()
        .filter_map(|sign| open::<Sign>(key, SIGN, sign));
    let there = signs.filter(|sign| sign.numbers.at.saturating_add(IS_THERE_SECS) > now);
    // One that has started again has left a sign of the last time.
    let logs: BTreeSet<_> = there
        .map(|sign| sign.began.map_or(sign.from, |b| b.instance().into()))
        .collect();
    logs.len()
}

fn open<T: serde::de::DeserializeOwned>(key: &SealKey, context: &[u8], what: &str) -> Option<T> {
    let json = key.open(context, what).ok()?;
    serde_json::from_slice(&json).ok()
}

#[cfg(test)]
mod tests {
    use iams_audit::{AuditLog, MemorySink};
    use iams_core::{RoleId, UserId};
    use iams_crypto::hash;

    use super::*;

    const NOW: u64 = 100 * DAY;

    fn key() -> SealKey {
        SealKey::new(&[1; 32])
    }

    fn seal(key: &SealKey, context: &[u8], what: &impl Serialize) -> String {
        key.seal(context, &serde_json::to_vec(what).unwrap())
    }

    impl Keepers {
        /// What there is to tell, from one without a name.
        fn said(&mut self, got: Option<u64>, now: u64) -> ForKeepers {
            self.tell(&key(), (&Runs::new(NOW), None, 0), got, now)
        }
    }

    impl Heard {
        fn signed(&self) -> Vec<&(String, u64, String, Event)> {
            self.messages.iter().flat_map(|m| &m.signed).collect()
        }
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
            let ForKeepers { sign, message, .. } = keeper.said(got, now);
            let Some((number, message)) = message else {
                return (messages, sign);
            };
            messages.push(message);
            got = Some(number);
        }
    }

    fn targets(heard: &Heard) -> Vec<&str> {
        heard.signed().iter().map(|(t, ..)| &**t).collect()
    }

    #[test]
    fn membership_is_checked_before_an_alarm_or_a_sequence_number_counts() {
        use iams_crypto::keeper::KeeperSecret;

        let (a, b) = (KeeperSecret::generate(), KeeperSecret::generate());
        let allowed = BTreeSet::from([a.public(), b.public()]);
        let mut one = Keepers::new(NOW);
        let mut two = Keepers::new(NOW);
        one.membership = Membership::new(a, &allowed).unwrap();
        two.membership = Membership::new(b, &allowed).unwrap();
        one.add(signed(3));
        one.add_alarms(vec![Alarm::unrecorded(NOW, "read the keys").unwrap()]);
        let (messages, sign) = all_of(&mut one, NOW);
        let mut changed = messages.clone();
        changed[0].push('x');
        let rejected = two.hear(&key(), &changed, Some(&[sign.clone() + "x"]), NOW);
        assert_eq!(rejected.strange, 2);
        assert!(rejected.alarms.is_empty() && rejected.messages.is_empty());
        assert_eq!(two.count(None, NOW), 1);
        let heard = two.hear(&key(), &messages, Some(&[sign]), NOW);
        assert_eq!(heard.strange, 0);
        assert_eq!(heard.alarms.len(), 1);
        assert_eq!(targets(&heard), ["account 3"]);
        assert_eq!(two.count(None, NOW), 2);
        assert!(two.hear(&key(), &messages, None, NOW).alarms.is_empty());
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
        assert_eq!(one.said(None, NOW).message, None);
        for n in 0..=MOST_NEWS as u64 {
            one.add(signed(n));
        }
        let first = one.said(None, NOW).message;
        assert_eq!(first.as_ref().unwrap().0, 1);
        // Until the store has it, it is the same one.
        for got in [None, Some(0), Some(2)] {
            assert_eq!(one.said(got, NOW + 9).message, first);
        }
        let (messages, _) = all_of(&mut one, NOW);
        assert_eq!(messages.len(), 2);
        assert!(!messages[0].contains("account"));

        // In any order, and as often as the store likes.
        let backwards: Vec<_> = messages.iter().rev().cloned().collect();
        let heard = two.hear(&key(), &backwards, None, NOW);
        assert_eq!(heard.signed().len(), MOST_NEWS + 1);
        assert_eq!(targets(&heard)[..2], ["account 200", "account 0"]);
        assert_eq!(two.hear(&key(), &messages, None, NOW).signed().len(), 0);
        assert_eq!(one.hear(&key(), &messages, None, NOW).signed().len(), 0);
        let heard = three.hear(&key(), &messages[1..], None, NOW);
        assert_eq!(targets(&heard), ["account 200"]);

        let made_up = Message {
            from: "somebody".into(),
            number: 1,
            at: NOW,
            news: vec![signed(1)],
            alarms: vec![],
            began: vec![],
            versions: vec![],
        };
        let strange = [
            "x".to_string(),
            serde_json::to_string(&made_up).unwrap(),
            seal(&SealKey::new(&[2; 32]), MESSAGE, &made_up),
            // Meant for something else.
            seal(&key(), SIGN, &made_up),
            key().seal(MESSAGE, b"{}"),
            one.said(None, NOW).sign,
        ];
        let heard = two.hear(&key(), &strange, Some(&messages), NOW);
        assert_eq!((heard.strange, heard.signed().len()), (6 + 2, 0));
        let genuine = seal(&key(), MESSAGE, &made_up);
        let heard = two.hear(&key(), &[genuine], None, NOW);
        assert_eq!((heard.strange, heard.signed().len()), (0, 1));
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
        assert_eq!(one.count(None, NOW), 1);
        let show = |k: &mut Keepers, now| k.said(None, now).sign;
        let signs = [
            show(&mut two, NOW),
            show(&mut three, NOW),
            show(&mut one, NOW),
        ];
        one.hear(&key(), &[], Some(&signs), NOW);
        assert_eq!(one.count(None, NOW + IS_THERE_SECS - 1), 3);
        // The third one has ended, whatever the store still says.
        let later = NOW + IS_THERE_SECS;
        one.hear(
            &key(),
            &[],
            Some(&[show(&mut two, later), signs[1].clone()]),
            later,
        );
        assert_eq!(one.count(None, later), 2);
        let mut new = Keepers::new(later + 1);
        new.hear(&key(), &[], Some(&signs), later + 1);
        assert_eq!(new.count(None, later + 1), 1);
        // A clock that is wrong by an hour runs all the same.
        let mut slow = Keepers::new(NOW - 3600);
        for ahead in [0, 60] {
            let sign = show(&mut slow, later - 3600 + ahead);
            new.hear(&key(), &[], Some(&[sign]), later + ahead);
        }
        assert_eq!(new.count(None, later + 60), 2);
    }

    /// Otherwise, there would be one more for three minutes, and then one would seem to be gone.
    #[test]
    fn one_that_has_started_again_is_still_one() {
        let sign = |instance: &str, at: u64| {
            let runs = (&Runs::new(at), Some(instance.to_string()), 0);
            Keepers::new(at).tell(&key(), runs, None, at).sign
        };
        let mut one = Keepers::new(NOW);
        let signs = [
            sign("one", NOW - 20),
            sign("two", NOW - 30),
            sign("two", NOW),
            sign("three", NOW),
        ];
        one.hear(&key(), &[], Some(&signs), NOW);
        assert_eq!(one.count(Some("one"), NOW), 3);
        assert_eq!(one.count(Some("four"), NOW), 4);
        // Some builds don't say which instance they are.
        let nameless = Keepers::new(NOW).said(None, NOW).sign;
        one.hear(&key(), &[], Some(&[nameless]), NOW);
        assert_eq!(one.count(Some("one"), NOW), 4);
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
        let saved = heard.messages.iter().flat_map(|m| m.saved.clone());
        assert_eq!(saved.collect::<Vec<_>>(), [(id, 6)]);
        assert_eq!(targets(&heard), ["account 5"]);
        // Nor does anything count that is older than the store ever has it.
        let mut much_later = Keepers::new(NOW + 31 * DAY);
        let (old, _) = all_of(&mut { Keepers::new(NOW) }, NOW);
        assert!(old.is_empty());
        one.add(signed(7));
        let (old, _) = all_of(&mut one, NOW);
        let heard = much_later.hear(&key(), &old, None, NOW + 31 * DAY);
        assert!(heard.signed().is_empty());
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

    /// Earlier versions don't say which instance they are, and mark nothing.
    #[test]
    fn who_marks_nothing_yet_is_known() {
        let runs = Runs::new(NOW);
        let sign = |me: Option<&str>, at| {
            let mut one = Keepers::new(NOW);
            one.me = "one".into();
            let me = me.map(String::from);
            one.tell(&key(), (&runs, me, 0), None, at).sign
        };
        let mut two = Keepers::new(NOW);
        let mut hear = |sign: &String, now| {
            let heard = two.hear(&key(), &[], Some(std::slice::from_ref(sign)), now);
            (heard.began, heard.older)
        };
        let there = vec!["one".to_string()];
        let first = sign(None, NOW);
        assert_eq!(hear(&first, NOW), (vec![], there.clone()));
        // It hasn't said anything since. And then it has the new version.
        assert_eq!(hear(&first, NOW + 5), (vec![], vec![]));
        assert_eq!(hear(&sign(None, NOW + 9), NOW + 9), (vec![], there));
        let marks = sign(Some("log 1"), NOW + 12);
        let began = runs.began("log 1".into());
        assert_eq!(hear(&marks, NOW + 12), (vec![began.clone()], vec![]));

        // Those that are over come with a message, once, after the one that says it.
        let mut one = Keepers::new(NOW);
        let earlier = Runs::new(NOW - 5).began("log 1".into());
        one.add_earlier(vec![earlier.clone()]);
        let mut tell = |got| {
            let me = Some("log 1".to_string());
            one.tell(&key(), (&runs, me, 0), got, NOW).message
        };
        let (number, message) = tell(None).unwrap();
        let heard = two.hear(&key(), &[message], None, NOW);
        assert_eq!(heard.messages[0].began, [began, earlier]);
        assert!(runs.is_by_a_keeper(&heard.messages[0].json));
        assert_eq!(tell(Some(number)), None);
    }

    /// An instance with keepers of its own, and what the store shows it.
    struct Instance {
        keeper: Keepers,
        runs: Runs,
        name: &'static str,
        got: Option<u64>,
    }

    impl Instance {
        fn new(name: &'static str) -> Self {
            let (keeper, runs, got) = (Keepers::new(NOW), Runs::new(NOW), None);
            Self {
                keeper,
                runs,
                name,
                got,
            }
        }

        /// Its next message, if there is one, and its sign.
        fn says(&mut self, now: u64) -> (Option<String>, String) {
            let who = (&self.runs, Some(self.name.to_string()), 0);
            let told = self.keeper.tell(&key(), who, self.got, now);
            self.got = told.message.as_ref().map(|(number, _)| *number);
            (told.message.map(|(_, message)| message), told.sign)
        }

        /// All that it has to say, and the sign after that.
        fn says_all(&mut self, now: u64) -> (Vec<String>, String) {
            let mut messages = Vec::new();
            loop {
                let (message, sign) = self.says(now);
                match message {
                    Some(message) => messages.push(message),
                    None => return (messages, sign),
                }
            }
        }

        fn hears(&mut self, messages: &[String], signs: &[&String], now: u64) -> Heard {
            let signs: Vec<_> = signs.iter().map(|s| (*s).clone()).collect();
            self.keeper.hear(&key(), messages, Some(&signs), now)
        }
    }

    fn of_behind(heard: &Heard) -> Vec<(&str, &str)> {
        let events = heard.behind.iter();
        let named = events.map(|e| (&*e.action, &*e.details["instance"]));
        named.collect()
    }

    /// Somebody removes them from the store.
    #[test]
    fn what_got_lost_is_said_again() {
        let (mut one, mut two) = (Instance::new("one"), Instance::new("two"));
        let alarm = Alarm::unrecorded(NOW, "read the keys").unwrap();
        one.keeper.add(signed(1));
        one.keeper.add_alarms(vec![alarm.clone()]);
        one.keeper.add_version(&hash::fingerprint("1"));
        let mut now = NOW;
        // They are never heard. After the third time, one gives up, and people hear of it.
        for (times, is_over) in [(1, false), (2, false), (3, false), (4, true)] {
            let (messages, sign) = one.says_all(now);
            assert_eq!(messages.len(), 1, "time {times}");
            two.hears(&[], &[&sign], now);
            now += LATE_SECS;
            let heard = two.hears(&[], &[&sign], now);
            assert_eq!((heard.missing.len(), heard.is_new), (1, true));
            let sign = two.says_all(now).1;
            let heard = one.hears(&[], &[&sign], now);
            assert!(heard.behind.is_empty());
            assert_eq!(one.says(now).0.is_none(), is_over, "time {times}");
            one.got = None;
        }
        now += super::super::confirmed::WITHIN_SECS;
        let sign = two.says(now).1;
        let heard = one.hears(&[], &[&sign], now);
        assert_eq!(of_behind(&heard), [("system.instance_behind", "two")]);

        // If only the first one was lost, the second one has all of it.
        let (mut one, mut two) = (Instance::new("one"), Instance::new("two"));
        one.keeper.add(signed(1));
        one.keeper.add_alarms(vec![alarm.clone()]);
        one.keeper.add_version(&hash::fingerprint("1"));
        let sign = one.says_all(NOW).1;
        for at in [NOW, NOW + LATE_SECS] {
            two.hears(&[], &[&sign], at);
        }
        let sign = two.says(NOW + LATE_SECS).1;
        one.hears(&[], &[&sign], NOW + LATE_SECS);
        // Something new comes up. That doesn't get mixed up with it.
        one.keeper.add(signed(2));
        let (messages, sign) = one.says_all(NOW + 20);
        assert_eq!(messages.len(), 2);
        let heard = two.hears(&messages, &[&sign], NOW + 20);
        assert_eq!(targets(&heard), ["account 1", "account 2"]);
        assert_eq!(heard.alarms, [alarm]);
        assert_eq!(heard.messages[0].versions.len(), 1);
        let sign = two.says(NOW + 20).1;
        one.hears(&[], &[&sign], NOW + 20);
        assert!(one.says(NOW + 20).0.is_none());
        assert_eq!(one.keeper.unconfirmed.open(), 0);
    }

    /// One whose porter keeps everything from it doesn't know that there is something.
    #[test]
    fn whoever_hears_nothing_is_noticed_by_the_others() {
        use super::super::confirmed::WITHIN_SECS;

        let [mut one, mut two, mut three] = ["one", "two", "three"].map(Instance::new);
        one.keeper.add(signed(1));
        let (messages, sign) = one.says_all(NOW);
        let heard = two.hears(&messages, &[&sign], NOW);
        assert!(heard.is_new);
        assert!(!two.hears(&messages, &[&sign], NOW).is_new);
        let mut latest = String::new();
        let mut step = |now: u64, three: &mut Instance, latest: &mut String| {
            *latest = one.says(now).1;
            let signs = [two.says(now).1, three.says(now).1];
            let heard = one.hears(&[], &[&signs[0], &signs[1]], now);
            let behind = of_behind(&heard);
            let behind: Vec<_> = behind.iter().map(|(a, b)| format!("{a} {b}")).collect();
            (behind, one.keeper.unconfirmed.open(), one.keeper.behind())
        };
        assert_eq!(step(NOW, &mut three, &mut latest), (vec![], 1, 0));
        let almost = NOW + WITHIN_SECS - 1;
        assert_eq!(step(almost, &mut three, &mut latest), (vec![], 1, 0));
        let late = vec!["system.instance_behind three".to_string()];
        assert_eq!(step(almost + 1, &mut three, &mut latest), (late, 1, 1));
        // Once.
        assert_eq!(step(almost + 60, &mut three, &mut latest), (vec![], 1, 1));
        three.hears(&messages, &[&latest], almost + 70);
        let again = vec!["system.instance_caught_up three".to_string()];
        assert_eq!(step(almost + 70, &mut three, &mut latest), (again, 0, 0));
        assert_eq!(step(almost + 130, &mut three, &mut latest), (vec![], 0, 0));
    }

    /// There may be a lot to say again.
    #[test]
    fn an_alarm_goes_before_what_got_lost() {
        let (mut one, mut two) = (Instance::new("one"), Instance::new("two"));
        one.keeper.add(signed(1));
        let sign = one.says_all(NOW).1;
        for at in [NOW, NOW + LATE_SECS] {
            two.hears(&[], &[&sign], at);
        }
        let sign = two.says(NOW + LATE_SECS).1;
        one.hears(&[], &[&sign], NOW + LATE_SECS);
        let alarm = Alarm::unrecorded(NOW, "read the keys").unwrap();
        one.keeper.add_alarms(vec![alarm.clone()]);
        let (messages, _) = one.says_all(NOW + LATE_SECS);
        let mut hears = |m: String| two.hears(&[m], &[], NOW + LATE_SECS);
        let heard: Vec<_> = messages.into_iter().map(&mut hears).collect();
        assert_eq!(heard[0].alarms, [alarm]);
        assert!(targets(&heard[0]).is_empty());
        assert_eq!(targets(&heard[1]), ["account 1"]);
    }

    /// Nor does a sign become longer with each instance that there ever was.
    #[test]
    fn it_only_speaks_of_those_that_are_there() {
        let (mut one, mut two) = (Instance::new("one"), Instance::new("two"));
        two.hears(&[], &[&one.says(NOW).1], NOW);
        for (at, known) in [(NOW, 1), (NOW + IS_THERE_SECS, 0)] {
            let sign: Sign = open(&key(), SIGN, &two.says(at).1).unwrap();
            assert_eq!(sign.heard.unwrap().len(), known);
        }
    }

    /// One that has ended doesn't have to hear anything. It reads everything when it is back.
    #[test]
    fn nobody_waits_for_whoever_is_gone() {
        let (mut one, mut two) = (Instance::new("one"), Instance::new("two"));
        let sign = two.says(NOW).1;
        one.hears(&[], &[&sign], NOW);
        one.keeper.add(signed(1));
        one.says_all(NOW);
        assert_eq!(one.keeper.unconfirmed.open(), 1);
        // The store still has its last sign.
        for at in [NOW + IS_THERE_SECS - 1, NOW + IS_THERE_SECS] {
            assert!(one.hears(&[], &[&sign], at).behind.is_empty());
        }
        assert_eq!(one.keeper.unconfirmed.open(), 0);
    }

    /// Builds from before 0.3.0 don't say what they have heard. And somebody who has a copy of the
    /// keys may say whatever they like.
    #[test]
    fn only_a_keeper_itself_can_say_what_it_has_heard() {
        use super::super::confirmed::WITHIN_SECS;

        /// Without `heard`, as it was before.
        fn without(sign: &str, runs: Option<&Runs>, to: &dyn Fn(&mut Sign)) -> String {
            let mut sign: Sign = open(&key(), SIGN, sign).unwrap();
            to(&mut sign);
            let json = serde_json::to_vec(&sign).unwrap();
            let json = runs.map_or(json.clone(), |runs| runs.mark(&json));
            key().seal(SIGN, &json)
        }
        let later = NOW + WITHIN_SECS;
        let behind = |change: &dyn Fn(&Instance, &str, &str) -> String| {
            let (mut one, mut two) = (Instance::new("one"), Instance::new("two"));
            one.keeper.add(signed(1));
            one.says_all(NOW);
            let first = two.says(NOW).1;
            one.hears(&[], &[&first], NOW);
            let me = one.keeper.me.clone();
            let genuine = two.says(later).1;
            let sign = change(&two, &genuine, &me);
            of_behind(&one.hears(&[], &[&sign], later)).len()
        };
        assert_eq!(behind(&|_, sign, _| sign.into()), 1);
        let has_all = |me: &str| {
            let me = me.to_string();
            let heard = HasHeard { after: 0, until: 1 };
            move |sign: &mut Sign| sign.heard = Some([(me.clone(), heard)].into())
        };
        // It would be enough if it said so itself.
        let itself =
            |two: &Instance, sign: &str, me: &str| without(sign, Some(&two.runs), &has_all(me));
        assert_eq!(behind(&itself), 0);
        // With no mark, and with that of somebody else, in the same name or another one.
        assert_eq!(behind(&|_, sign, me| without(sign, None, &has_all(me))), 1);
        let thief = Runs::new(NOW);
        assert_eq!(
            behind(&|_, sign, me| without(sign, Some(&thief), &has_all(me))),
            1
        );
        let as_thief = |sign: &mut Sign, me: &str| {
            has_all(me)(sign);
            sign.began = Some(thief.began("two".into()));
        };
        assert_eq!(
            behind(&|_, sign, me| without(sign, Some(&thief), &|s| as_thief(s, me))),
            1
        );
        // Nor does it help to look like an earlier version all of a sudden.
        let older = |sign: &mut Sign| sign.heard = None;
        assert_eq!(behind(&|_, sign, _| without(sign, None, &older)), 1);

        // One that has always been one is left alone.
        let (mut one, mut two) = (Instance::new("one"), Instance::new("two"));
        one.keeper.add(signed(1));
        one.says_all(NOW);
        for at in [NOW, later, later + 60] {
            let sign = without(&two.says(at).1, None, &older);
            assert!(one.hears(&[], &[&sign], at).behind.is_empty());
            assert_eq!(one.keeper.count(None, at), 2);
        }
        assert_eq!(one.keeper.unconfirmed.open(), 0);
    }

    #[test]
    fn what_nobody_confirms_has_a_limit() {
        let (mut one, mut two) = (Instance::new("one"), Instance::new("two"));
        let sign = two.says(NOW).1;
        one.hears(&[], &[&sign], NOW);
        for n in 0..150 {
            one.keeper.add(signed(n));
            one.says_all(NOW);
        }
        assert_eq!(one.keeper.unconfirmed.open(), 150);
        assert_eq!(one.keeper.unconfirmed.kept(), 100);
        // All of them are lost. What is still known is said again.
        let last = one.says(NOW).1;
        for at in [NOW, NOW + LATE_SECS] {
            two.hears(&[], &[&last], at);
        }
        let sign = two.says(NOW + LATE_SECS).1;
        one.hears(&[], &[&sign], NOW + LATE_SECS);
        assert_eq!(one.says_all(NOW + LATE_SECS).0.len(), 100);
    }

    /// Everything that is signed, as far as the log says which version that is.
    #[test]
    fn it_says_which_versions_are_its_own() {
        let log = AuditLog::new([1; 32], Box::new(MemorySink::default()), None);
        let version = |n: u64| hash::fingerprint(&n.to_string());
        let sign = |at: u64, action: &str, changes: &str| {
            let event = Event::new("somebody", action, Outcome::Success)
                .target(format!("account {at}"))
                .detail("kind", "account")
                .detail("changes", changes)
                .detail("serial", at)
                .detail(FINGERPRINT, version(at));
            log.record(at, event).unwrap()
        };
        let short = |n: u64| b64::encode(in_short(&version(n)).unwrap());
        let mut one = Keepers::new(NOW);
        one.signed(&sign(NOW, SIGNED, "password"));
        one.signed(&sign(NOW + 1, SIGNED, "disabled"));
        let mut two = Keepers::new(NOW);
        let heard = two.hear(&key(), &all_of(&mut one, NOW).0, None, NOW);
        assert_eq!(heard.signed().len(), 1, "only this takes something away");
        assert_eq!(heard.messages[0].versions, [short(NOW), short(NOW + 1)]);

        // After a start, whoever hears it a second time doesn't mind.
        let records = [
            sign(NOW + 2, SIGNED, "too long ago"),
            sign(NOW + 2 + DAY, SIGNED, "password"),
            sign(NOW + 3 + DAY, ELSEWHERE, "password"),
        ];
        let mut one = Keepers::new(NOW + 2 * DAY);
        one.say_again(&records);
        let (messages, _) = all_of(&mut one, NOW + 2 * DAY);
        let heard = two.hear(&key(), &messages, None, NOW + 2 * DAY);
        assert_eq!(heard.messages[0].versions, [short(NOW + 2 + DAY)]);

        // After an import, it takes a while.
        let mut one = Keepers::new(NOW);
        for n in 0..=MOST_VERSIONS as u64 {
            one.add_version(&version(n));
        }
        let (messages, _) = all_of(&mut one, NOW);
        let heard = Keepers::new(NOW).hear(&key(), &messages, None, NOW);
        let told = heard.messages.iter().map(|m| m.versions.len());
        assert_eq!(told.collect::<Vec<_>>(), [MOST_VERSIONS, 1]);
        for n in 0..=MOST_UNTOLD as u64 {
            one.add_version(&version(n));
        }
        assert_eq!(one.versions.len(), MOST_UNTOLD);
    }

    #[test]
    fn it_knows_who_is_gone_and_since_when() {
        let sign = |instance: &str, at: u64| {
            let runs = (&Runs::new(at), Some(instance.to_string()), 0);
            Keepers::new(at).tell(&key(), runs, None, at).sign
        };
        let mut one = Keepers::new(NOW);
        let nobody = one.company(Some("one"), Some(NOW), NOW);
        assert_eq!(nobody.heard_at, Some(NOW));
        assert!(nobody.gone.is_empty());
        one.were_there([
            ("one".into(), NOW - 9 * DAY),
            ("two".into(), NOW - 5 * DAY),
            ("three".into(), NOW - 4 * DAY),
        ]);
        let both = vec![NOW - 5 * DAY, NOW - 4 * DAY];
        assert_eq!(one.company(Some("one"), None, NOW).gone, both);
        // One has crashed, and is back.
        let mut hear = |signs: &[String], now| {
            one.hear(&key(), &[], Some(signs), now);
            let company = one.company(Some("one"), Some(now), now);
            (company.gone, company.heard_at.unwrap())
        };
        let signs = [
            sign("two", NOW - 3600),
            sign("two", NOW),
            sign("three", NOW - 7200),
        ];
        assert_eq!(hear(&signs, NOW), (vec![NOW - 7200], NOW));
        let later = NOW + IS_THERE_SECS;
        // It may have signed something, and couldn't say so any more.
        assert_eq!(hear(&[], later - 1), (vec![NOW - 7200], NOW));
        assert_eq!(hear(&[], later), (vec![NOW - 7200, NOW], later));
        // Whoever has only left a message was there when they wrote it.
        let mut four = Keepers::new(NOW);
        four.add(signed(1));
        let runs = (&Runs::new(NOW), Some("four".to_string()), 0);
        let (_, message) = four.tell(&key(), runs, None, later + 5).message.unwrap();
        one.hear(&key(), &[message], None, later + 9);
        let gone = one.company(Some("one"), None, later + 9).gone;
        assert_eq!(gone, [NOW - 7200, NOW, later + 5]);
    }
}
