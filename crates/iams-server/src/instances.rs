//! Several instances against one database, seen from one of them.
//!
//! What may happen only once, and how many changes an administrator may still
//! make, is a matter for the database at that very moment (see
//! [`Store::first_time`](iams_core::Store::first_time) and
//! [`Store::spend`](iams_core::Store::spend)). Everything else would take too many
//! questions that way: whether somebody is trying passwords, whose network is
//! paused, how many requests came from where. So the instances tell each other
//! what they see, once every second, and each of them comes to its own
//! conclusions. If the database is gone, they are on their own until it is back.
//!
//! The database gets nothing that it could read or make up: the key keeper seals
//! what is said, and opens what is heard.
//!
//! In the same way, the servers of one instance tell each other, if it has several machines in
//! front of it (see [`crate::link`]), also if its store is a file.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::Duration;

use iams_core::store::{InstanceMessage, MESSAGES_KEPT_SECS};
use iams_oidc::ProviderError;
use iams_oidc::authority::{LONGEST_MESSAGE, Told};
use iams_oidc::defence::Sign;
use serde::{Deserialize, Serialize};

use crate::app::AppState;
use crate::mail::{Post, Sent};

/// How often they do.
pub const EVERY: Duration = Duration::from_secs(1);
/// Signs told at once at most, and as many more in each second after that.
/// Somebody who sends millions of requests must not fill the database with them.
const MOST_SIGNS: u64 = 1_500;
const SIGNS_PER_SEC: u64 = 100;
/// Addresses told of at once, those with the most requests first.
const MOST_ADDRESSES: usize = 500;
/// Accounts told of at once that have got mail, and what they got.
pub(crate) const MOST_MAILS: usize = 500;
/// What others have sent is passed on in parts. No question may be longer than the porter, or
/// the scanner in front of it, takes, and after a start there may be a lot of it.
const MAILS_AT_ONCE: usize = 2_000;
/// Messages read at once. When starting, these are the latest ones.
const MOST_MESSAGES: u32 = 1_000;
/// Opened at once, in bytes. The key keeper takes no more than twice that.
const LONGEST: usize = LONGEST_MESSAGE;
/// Messages that the database doesn't take, at most.
const MOST_UNSENT: usize = 60;
/// A message can turn up this much later than those with larger numbers.
const LATE_SECS: u64 = 10;
/// No two clocks are further apart than this, or somebody should look at them.
const CLOCKS_SECS: u64 = 10 * 60;
/// How many requests somebody has sent matters for about this long.
const REQUESTS_SECS: u64 = 60;

/// What one instance tells the others. Parts that a later version adds are for
/// that version.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Said {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    signs: Vec<Sign>,
    /// Requests that counted towards the limit for sensitive pages, and for what
    /// other pages send.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    requests: HashMap<IpAddr, u32>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    page_requests: HashMap<IpAddr, u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    mails: Vec<Sent>,
}

impl Said {
    fn is_empty(&self) -> bool {
        self.signs.is_empty()
            && self.requests.is_empty()
            && self.page_requests.is_empty()
            && self.mails.is_empty()
    }
}

/// What somebody has said, and when.
fn understood(told: Told) -> Option<(u64, Said)> {
    let mut said = serde_json::from_str::<Said>(&told.said).ok()?;
    if !told.is_first {
        // Whoever sends the mail has counted this already: they do so for all servers of this
        // instance.
        said.mails.clear();
    }
    Some((told.at, said))
}

/// This instance's part in it.
#[derive(Debug, Default)]
pub struct Exchange {
    /// Who knows how much mail everybody got.
    post: Option<Post>,
    /// How much they got from the others, which that one hasn't heard of.
    mails: Vec<Sent>,
    has_started: bool,
    /// Everything up to this message has been read.
    after: i64,
    /// Later ones that have been read, and when.
    read: VecDeque<(i64, u64)>,
    unsent: VecDeque<String>,
    /// Signs told since then, less those that have been made up for.
    told: u64,
    since: u64,
    /// Said so, and won't again for a while.
    warned_at: Option<u64>,
}

impl Exchange {
    /// With whoever sends the mail, if somebody does.
    pub fn new(post: Option<Post>) -> Self {
        Self {
            post,
            ..Self::default()
        }
    }

    /// Tell the others what is new here, and hear what they have to say.
    pub async fn go(&mut self, s: &AppState) -> Result<(), ProviderError> {
        let now = s.provider.now();
        let messages = self.read(s, now).await;
        // Even if there is no way to hear anything, what was seen here must not
        // be lost.
        let say = self.what_to_say(s, now).await;
        let mut say = (!say.is_empty())
            .then(|| serde_json::to_string(&say))
            .transpose()
            .map_err(|e| ProviderError::Internal(e.to_string()))?;
        let (messages, problem) = match messages {
            Ok(messages) => (messages, None),
            Err(e) => (Vec::new(), Some(e)),
        };
        let mut strange = 0;
        let mut rest = messages.into_iter().peekable();
        // Even if there is nothing to say or to hear, the key keeper may have
        // something to tell.
        loop {
            let mut size = 0;
            let mut some = Vec::new();
            while let Some(next) = rest.next_if(|m| some.is_empty() || size + m.len() <= LONGEST) {
                size += next.len();
                // Nobody has anything of that length to say.
                if next.len() <= LONGEST {
                    some.push(next);
                } else {
                    strange += 1;
                }
            }
            let answer = s.provider.authority.exchange(say.take(), some)?;
            strange += answer.strange;
            if let Some(to_tell) = answer.to_tell {
                self.unsent.push_back(to_tell);
            }
            for told in &answer.heard {
                for reported in &told.reported {
                    s.provider.watch.reported(reported.clone(), told.at);
                }
            }
            let heard = answer.heard.into_iter().filter_map(understood);
            self.take_in(s, heard, now).await?;
            if rest.peek().is_none() {
                break;
            }
        }
        if strange > 0 && self.warned_at.is_none_or(|at| now >= at + 3600) {
            self.warned_at = Some(now);
            tracing::warn!(
                messages = strange,
                "instance messages failed verification. Check the master key and approved keeper identities"
            );
        }
        self.send(s, now).await?;
        problem.map_or(Ok(()), Err)
    }

    async fn read(&mut self, s: &AppState, now: u64) -> Result<Vec<String>, ProviderError> {
        let back = if self.has_started {
            CLOCKS_SECS
        } else {
            MESSAGES_KEPT_SECS
        };
        let since = now.saturating_sub(back);
        let store = &s.provider.store;
        let found = store.told_instances(self.after, since, MOST_MESSAGES);
        let found = found.await?;
        self.has_started = true;
        Ok(self.unread(found, now))
    }

    /// Those that haven't been read yet. One that turns up late still counts.
    fn unread(&mut self, mut found: Vec<InstanceMessage>, now: u64) -> Vec<String> {
        found.retain(|m| self.read.iter().all(|(id, _)| *id != m.id));
        self.read.extend(found.iter().map(|m| (m.id, now)));
        while let Some((id, at)) = self.read.front()
            && *at + LATE_SECS <= now
        {
            self.after = self.after.max(*id);
            self.read.pop_front();
        }
        found.into_iter().map(|m| m.body).collect()
    }

    async fn what_to_say(&mut self, s: &AppState, now: u64) -> Said {
        let passed = now.saturating_sub(self.since);
        self.told = self
            .told
            .saturating_sub(passed.saturating_mul(SIGNS_PER_SEC));
        self.since = now;
        let most = usize::try_from(MOST_SIGNS.saturating_sub(self.told)).unwrap_or(0);
        let signs = s.provider.watch.to_tell(most);
        self.told += signs.len() as u64;
        let requests = |limiter: &Option<crate::limits::RateLimiter>| {
            let limiter = limiter.as_ref();
            limiter.map_or_else(HashMap::new, |l| l.to_tell(MOST_ADDRESSES))
        };
        let mails = match &self.post {
            Some(post) => {
                let mut elsewhere = std::mem::take(&mut self.mails);
                while elsewhere.len() > MAILS_AT_ONCE {
                    let rest = elsewhere.split_off(MAILS_AT_ONCE);
                    post.swap_counts(elsewhere, 0).await;
                    elsewhere = rest;
                }
                post.swap_counts(elsewhere, MOST_MAILS).await
            }
            None => Vec::new(),
        };
        Said {
            mails,
            signs,
            requests: requests(&s.limiter),
            page_requests: requests(&s.page_limiter),
        }
    }

    async fn send(&mut self, s: &AppState, now: u64) -> Result<(), ProviderError> {
        while self.unsent.len() > MOST_UNSENT {
            self.unsent.pop_front();
        }
        while let Some(next) = self.unsent.front() {
            s.provider.store.tell_instances(next, now).await?;
            self.unsent.pop_front();
        }
        Ok(())
    }

    async fn take_in(
        &mut self,
        s: &AppState,
        heard: impl Iterator<Item = (u64, Said)>,
        now: u64,
    ) -> Result<(), ProviderError> {
        let mut signs = Vec::new();
        for (at, said) in heard {
            if now < at + REQUESTS_SECS {
                for (limiter, requests) in [
                    (&s.limiter, said.requests),
                    (&s.page_limiter, said.page_requests),
                ] {
                    if let Some(limiter) = limiter {
                        limiter.hear(requests);
                    }
                }
            }
            if self.post.is_some() {
                self.mails.extend(said.mails);
            }
            if !said.signs.is_empty() {
                signs.push((at, said.signs));
            }
        }
        if signs.is_empty() {
            return Ok(());
        }
        s.provider.hear(signs).await
    }
}

#[cfg(test)]
mod tests {
    use iams_oidc::authority::{MOST_REPORTED, Reported};

    use super::*;

    /// Opening them again would be work for nothing, ten times over.
    #[test]
    fn each_message_is_read_once_even_if_it_is_late() {
        let mut exchange = Exchange::default();
        let mut read = |ids: &[i64], now| {
            let found = ids.iter().map(|id| InstanceMessage {
                id: *id,
                at: now,
                body: id.to_string(),
            });
            let new = exchange.unread(found.collect(), now);
            (new.join(" "), exchange.after)
        };
        assert_eq!(read(&[1, 2, 4], 100), ("1 2 4".into(), 0));
        assert_eq!(read(&[1, 2, 4], 101), (String::new(), 0));
        // Written before the last one, but not to be seen until now.
        assert_eq!(read(&[1, 2, 3, 4, 5], 105), ("3 5".into(), 0));
        // From then on, the database needn't look for them.
        assert_eq!(read(&[1, 2, 3, 4, 5], 110), (String::new(), 4));
        assert_eq!(read(&[5, 6], 115), ("6".into(), 5));
    }

    /// Several servers of one instance have the same one that sends their mail. If each of them
    /// told it what the others have said, a mailbox would seem to have got more than it has.
    #[test]
    fn mail_counts_once_for_all_servers_of_an_instance() {
        let say = Said {
            mails: Sent::longest(3),
            page_requests: HashMap::from([(IpAddr::from([192, 0, 2, 1]), 5)]),
            ..Said::default()
        };
        let mails = |is_first| {
            let told = Told {
                at: 1000,
                said: serde_json::to_string(&say).unwrap(),
                reported: Vec::new(),
                is_first,
            };
            let (at, said) = understood(told).unwrap();
            // Everything else, each of them has to know.
            assert_eq!((at, said.page_requests), (1000, say.page_requests.clone()));
            said.mails.len()
        };
        assert_eq!((mails(true), mails(false)), (3, 0));
    }

    /// After a start, there may be a lot to pass on. None of it is worth ending for.
    #[test]
    fn whatever_there_is_to_pass_on_at_once_is_short_enough() {
        for (mails, most) in [(MAILS_AT_ONCE, 0), (MAILS_AT_ONCE, MOST_MAILS)] {
            let question = serde_json::to_vec(&(Sent::longest(mails), most)).unwrap();
            #[cfg(target_os = "linux")]
            assert!(crate::scanner::schema("swap_counts", &question));
            assert!(question.len() < 1000 * 1000);
        }
        #[cfg(target_os = "linux")]
        {
            let message = serde_json::to_vec(&("x".repeat(LONGEST), u64::MAX)).unwrap();
            assert!(crate::scanner::schema("tell_instances", &message));
        }
    }

    /// The key keeper adds what is in its log, and seals it.
    #[test]
    fn whatever_there_is_to_say_at_once_is_short_enough() {
        let number = u64::MAX;
        let source = "2001:0db8:ffff:ffff::/64".to_string();
        let sign = Sign::Failed {
            name: number,
            typed_in: Some(number),
            source: Some(source.clone()),
        };
        let address = |n: usize| {
            let network = 0x2001_0db8_ffff_u128 << 80 | (n as u128) << 64;
            IpAddr::from(std::net::Ipv6Addr::from(network))
        };
        let requests: HashMap<_, _> = (0..MOST_ADDRESSES)
            .map(|n| (address(n), u32::MAX))
            .collect();
        let said = Said {
            signs: vec![sign; usize::try_from(MOST_SIGNS).unwrap()],
            requests: requests.clone(),
            page_requests: requests,
            mails: Sent::longest(MOST_MAILS),
        };
        let said = serde_json::to_string(&said).unwrap();
        let reported = Reported {
            action: "attack.source_paused".into(),
            source: Some(source),
            target: Some(iams_core::UserId::generate().to_string()),
        };
        let message = serde_json::json!({
            "from": "x".repeat(100),
            "keeper": "x".repeat(100),
            "number": number,
            "at": number,
            "said": said,
            "reported": vec![reported; MOST_REPORTED],
        });
        let sealed = iams_crypto::SealKey::new(&[1; 32]).seal(b"", message.to_string().as_bytes());
        assert!(sealed.len() < LONGEST * 19 / 20, "{}", sealed.len());
    }
}
