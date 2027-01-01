//! What several instances tell each other.
//!
//! They only have the store in common, and whoever can read or write that must
//! not learn who has tried to sign in, or have a network paused. So the authority
//! seals each message, with a key that all instances have from the same
//! `master.key`, and numbers it. A message counts once, however often the store
//! gives it out. What it says is for the servers; the authority only sees to it
//! that it comes from one of them.
//!
//! An authority can answer several servers that have machines of their own. They tell each other
//! the same things in the same way, so each of them has its own name here, and hears everything
//! once.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::membership::Membership;
use iams_audit::Record;
use iams_core::store::MESSAGES_KEPT_SECS;
use iams_crypto::{SealKey, random};
use serde::{Deserialize, Serialize};

const CONTEXT: &[u8] = b"iams: from one instance to the others";
/// Instances remembered at most. Each start is a new one.
const MOST_SENDERS: usize = 10_000;
/// So many numbers of each. Messages come in the right order, give or take a few.
const MOST_NUMBERS: usize = 1_000;
/// Longer than anything that a server and its key keeper have to say at once, as
/// the store gets it.
pub const LONGEST: usize = 512 * 1024;
/// Records told of at once. The others follow with the next message.
pub const MOST_REPORTED: usize = 200;

/// The answer to a message for the other instances.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exchanged {
    /// To be left where they find it.
    pub to_tell: Option<String>,
    /// What others have said, in the order it came.
    pub heard: Vec<Told>,
    /// Messages that no instance with this `master.key` has written.
    pub strange: usize,
}

/// Something that another instance has said.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Told {
    /// When.
    pub at: u64,
    /// What. This is what the server says, which may have been taken over.
    pub said: String,
    /// What its key keeper says.
    pub reported: Vec<Reported>,
    /// It comes from another key keeper, and no other server of this one has heard it. Whoever
    /// serves all of them has to hear it once.
    #[serde(default)]
    pub is_first: bool,
}

/// Something that is in the audit log of another instance, and will so come to
/// whoever should know.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reported {
    /// Which action.
    pub action: String,
    /// Where it came from.
    pub source: Option<String>,
    /// What it was about.
    pub target: Option<String>,
}

impl From<Record> for Reported {
    fn from(record: Record) -> Self {
        Self {
            action: record.action,
            source: record.source_ip,
            target: record.target,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct Message {
    /// Which server.
    from: String,
    /// Which key keeper. Earlier versions don't say so.
    #[serde(default)]
    keeper: String,
    number: u64,
    at: u64,
    said: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    reported: Vec<Reported>,
}

#[derive(Debug, Default)]
struct Sender {
    /// Everything up to this number was there.
    all_until: u64,
    others: BTreeSet<u64>,
    last: u64,
}

impl Sender {
    fn is_new(&mut self, number: u64) -> bool {
        if number <= self.all_until || !self.others.insert(number) {
            return false;
        }
        if self.others.len() > MOST_NUMBERS {
            self.all_until = self.others.pop_first().unwrap_or_default();
        }
        true
    }
}

/// Everybody that something was heard from.
#[derive(Debug, Default)]
struct Senders(HashMap<String, Sender>);

impl Senders {
    /// Whether this is the first time that this message is heard.
    fn is_new(&mut self, message: &Message, now: u64) -> bool {
        let senders = &mut self.0;
        if senders.len() >= MOST_SENDERS && !senders.contains_key(&message.from) {
            senders.retain(|_, s| s.last.saturating_add(MESSAGES_KEPT_SECS) >= now);
        }
        if senders.len() >= MOST_SENDERS && !senders.contains_key(&message.from) {
            return false;
        }
        let sender = senders.entry(message.from.clone()).or_default();
        sender.last = sender.last.max(message.at.min(now));
        sender.is_new(message.number)
    }
}

/// One that this key keeper answers.
#[derive(Debug)]
struct Server {
    me: String,
    number: u64,
    heard: Senders,
}

impl Default for Server {
    fn default() -> Self {
        Self {
            me: random::token(),
            number: 0,
            heard: Senders::default(),
        }
    }
}

/// This instance among the others.
#[derive(Debug)]
pub(super) struct Instances {
    pub(super) membership: Membership,
    me: String,
    /// What any server of this instance has heard.
    heard: Senders,
    /// By their numbers.
    servers: BTreeMap<u8, Server>,
}

impl Default for Instances {
    fn default() -> Self {
        Self {
            membership: Membership::default(),
            me: random::token(),
            heard: Senders::default(),
            servers: BTreeMap::new(),
        }
    }
}

impl Instances {
    /// This server has just started. It knows nothing of what the one before it has heard, and
    /// hears what that has said.
    pub(super) fn arrives(&mut self, server: u8) {
        self.servers.insert(server, Server::default());
    }

    /// Whether this instance has more than one.
    pub(super) fn has_several(&self) -> bool {
        self.servers.len() > 1
    }

    /// Nothing if it is too long.
    pub(super) fn tell(
        &mut self,
        server: u8,
        key: &SealKey,
        said: String,
        reported: Vec<Reported>,
        now: u64,
    ) -> Option<String> {
        let server = self.servers.entry(server).or_default();
        server.number += 1;
        let message = Message {
            from: server.me.clone(),
            keeper: self.me.clone(),
            number: server.number,
            at: now,
            said,
            reported,
        };
        let message = serde_json::to_vec(&message).ok()?;
        let sealed = self.membership.sign(CONTEXT, key.seal(CONTEXT, &message));
        (sealed.len() <= LONGEST).then_some(sealed)
    }

    /// What is new in these messages, and how many are not from any instance.
    pub(super) fn hear(
        &mut self,
        server: u8,
        key: &SealKey,
        messages: &[String],
        now: u64,
    ) -> (Vec<Told>, usize) {
        let (mut heard, mut strange) = (Vec::new(), 0);
        let server = self.servers.entry(server).or_default();
        for message in messages {
            let opened = self
                .membership
                .verify(CONTEXT, message)
                .and_then(|(_, sealed)| key.open(CONTEXT, sealed).ok());
            let message = opened.and_then(|m| serde_json::from_slice::<Message>(&m).ok());
            let Some(message) = message else {
                strange += 1;
                continue;
            };
            let is_old = message.at.saturating_add(MESSAGES_KEPT_SECS) < now;
            if message.from == server.me || is_old || !server.heard.is_new(&message, now) {
                continue;
            }
            let is_ours = message.keeper == self.me;
            heard.push(Told {
                // Its clock may be ahead of this one.
                at: message.at.min(now),
                is_first: !is_ours && self.heard.is_new(&message, now),
                said: message.said,
                reported: message.reported,
            });
        }
        (heard, strange)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn said(heard: (Vec<Told>, usize)) -> Vec<(u64, String)> {
        assert_eq!(heard.1, 0);
        heard.0.into_iter().map(|t| (t.at, t.said)).collect()
    }

    #[test]
    fn each_message_counts_once_and_only_from_an_instance() {
        let key = SealKey::new(&[1; 32]);
        let [mut one, mut two, mut three] = [(); 3].map(|()| Instances::default());
        let first = one.tell(0, &key, "first".into(), vec![], 1000).unwrap();
        let second = one.tell(0, &key, "second".into(), vec![], 1001).unwrap();
        assert!(!first.contains("first"));
        let both = [second.clone(), first.clone()];
        let news = [(1001, "second".to_string()), (1000, "first".to_string())];
        assert_eq!(said(two.hear(0, &key, &both, 1002)), news);
        assert_eq!(said(two.hear(0, &key, &both, 1002)), []);
        assert_eq!(
            said(three.hear(0, &key, std::slice::from_ref(&first), 1002)),
            news[1..]
        );
        assert_eq!(said(one.hear(0, &key, &both, 1002)), [], "its own");
        // Whose word it is stays with it.
        let reported = Reported {
            action: "attack.started".into(),
            source: None,
            target: None,
        };
        let say = r#"{"reported":["attack.started"]}"#.to_string();
        let third = one.tell(0, &key, say.clone(), vec![reported.clone()], 1002);
        let fourth = one.tell(0, &key, say, vec![], 1002);
        let (heard, _) = two.hear(0, &key, &[third.unwrap(), fourth.unwrap()], 1002);
        assert_eq!(heard[0].reported, [reported]);
        assert!(heard[1].reported.is_empty());
        // It knows what time it is, whatever others say.
        let ahead = one.tell(0, &key, "later".into(), vec![], 9000).unwrap();
        let heard = said(two.hear(0, &key, &[ahead], 1003));
        assert_eq!(heard, [(1003, "later".to_string())]);

        // From somebody who can write to the store.
        let other_key = SealKey::new(&[2; 32]);
        let forged = one.tell(0, &other_key, "pause everybody".into(), vec![], 1003);
        let elsewhere = key.seal(b"something else", b"{}");
        let nonsense = key.seal(CONTEXT, b"{}");
        let plain = Message {
            from: "another instance".into(),
            keeper: "another instance".into(),
            number: 1,
            at: 1003,
            said: "pause everybody".into(),
            reported: vec![],
        };
        let plain = serde_json::to_string(&plain).unwrap();
        let strange = [forged.unwrap(), elsewhere, nonsense, plain, "x".into()];
        assert_eq!(two.hear(0, &key, &strange, 1003), (vec![], 5));
        // Who has started again would believe a message from yesterday.
        let mut fresh = Instances::default();
        let yesterday = 1000 + MESSAGES_KEPT_SECS + 1;
        assert_eq!(said(fresh.hear(0, &key, &[first], yesterday)), []);
        assert_eq!(one.tell(0, &key, "x".repeat(LONGEST), vec![], 1), None);
    }

    /// As with a load balancer and a machine for each server behind it.
    #[test]
    fn several_servers_of_one_instance_hear_each_other() {
        let key = SealKey::new(&[1; 32]);
        let [mut here, mut elsewhere] = [(); 2].map(|()| Instances::default());
        let [one, two] = [1, 2];
        here.arrives(one);
        assert!(!here.has_several());
        here.arrives(two);
        assert!(here.has_several());
        let first = here.tell(one, &key, "from one".into(), vec![], 1000);
        let second = here.tell(two, &key, "from two".into(), vec![], 1000);
        let third = elsewhere.tell(0, &key, "from elsewhere".into(), vec![], 1000);
        let all = [first, second, third].map(Option::unwrap);
        let mut hears = |server| {
            let (heard, strange) = here.hear(server, &key, &all, 1000);
            assert_eq!(strange, 0);
            let told = heard.into_iter().map(|t| (t.said, t.is_first));
            told.collect::<Vec<_>>()
        };
        let it = |said: &str, is_first| (said.to_string(), is_first);
        // What goes to somebody that they share has to get there once.
        assert_eq!(
            hears(one),
            [it("from two", false), it("from elsewhere", true)]
        );
        assert_eq!(
            hears(two),
            [it("from one", false), it("from elsewhere", false)]
        );
        assert_eq!((hears(one), hears(two)), (vec![], vec![]));
        // One that has just started has a lot to catch up with, also on what was said from there.
        here.arrives(one);
        let heard = here.hear(one, &key, &all, 1000).0;
        let heard: Vec<_> = heard.into_iter().map(|t| (t.said, t.is_first)).collect();
        let before = [it("from one", false), it("from two", false)];
        assert_eq!(heard[..2], before);
        assert_eq!(heard[2..], [it("from elsewhere", false)]);
        // Nobody else has to know how many there are.
        let heard = elsewhere.hear(0, &key, &all, 1000).0;
        assert_eq!(heard.iter().filter(|t| t.is_first).count(), 2);
    }

    #[test]
    fn what_is_remembered_has_a_limit() {
        let mut sender = Sender::default();
        for number in 1..=3 * MOST_NUMBERS as u64 {
            assert!(sender.is_new(number));
            assert!(!sender.is_new(number.saturating_sub(5)));
        }
        assert!(sender.others.len() <= MOST_NUMBERS);
        assert!(!sender.is_new(1));
    }
}
