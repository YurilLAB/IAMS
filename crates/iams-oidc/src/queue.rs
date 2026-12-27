//! Who goes first when more passwords arrive than this machine can check.
//!
//! Checking a password takes a lot of work, on purpose, and anybody may send
//! one. So people in browsers that they have used before never wait for
//! strangers. Everybody else waits in a line that is kept short: whoever comes
//! when it is too long is told so at once, instead of a minute later.
//!
//! Applications have a line of their own for their secrets, and one that has
//! shown the right secret doesn't wait again.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};

use iams_core::UserId;
use iams_crypto::{Secret, hash, random};
use parking_lot::Mutex;
use tokio::sync::oneshot;

use crate::Provider;

/// Strangers are sent away when they would have to wait for longer than this.
const LONGEST_WAIT: Duration = Duration::from_secs(2);
/// But not when only so many are waiting, on a machine that is very slow.
const SHORT_LINE: usize = 4;
/// So many may wait whatever the machine can do.
const MOST_WAITING: usize = 5_000;
/// Whoever has an account can sign in with it all the time. Only so many of
/// their passwords go first.
const FIRST_PER_ACCOUNT: usize = 5;
/// What checking a password takes, until it is known.
const FIRST_GUESS: Duration = Duration::from_millis(50);
/// Networks counted at most.
const MOST_NETWORKS: usize = 50_000;
/// Secrets of applications remembered at most.
const MOST_SECRETS: usize = 10_000;

/// It would take too long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Busy;

#[derive(Debug)]
struct Waiting {
    /// Sent when it is their turn.
    call: oneshot::Sender<()>,
    account: Option<UserId>,
}

#[derive(Debug)]
struct State {
    /// How many can be worked on at this moment.
    free: usize,
    known: VecDeque<Waiting>,
    strangers: VecDeque<Waiting>,
    /// How long one has taken lately.
    each: Duration,
}

/// People waiting for something that only a few can have at a time.
#[derive(Debug)]
pub struct Queue {
    at_once: usize,
    state: Mutex<State>,
}

/// Ends when dropped. Then the next one is called.
#[derive(Debug)]
pub struct Turn {
    queue: Arc<Queue>,
    since: Instant,
}

/// Somebody who waits, and may go away.
struct Place {
    queue: Arc<Queue>,
    called: oneshot::Receiver<()>,
}

impl Queue {
    /// One for a machine that can do so many at once.
    pub fn new(at_once: NonZeroUsize) -> Self {
        Self {
            at_once: at_once.get(),
            state: Mutex::new(State {
                free: at_once.get(),
                known: VecDeque::new(),
                strangers: VecDeque::new(),
                each: FIRST_GUESS,
            }),
        }
    }

    /// Wait for a turn. `known` is whose browser this is, if they have used it
    /// before. Nobody else is sure to get one.
    pub async fn turn(self: &Arc<Self>, known: Option<UserId>) -> Result<Turn, Busy> {
        let called = {
            let mut state = self.state.lock();
            if state.free > 0 {
                state.free -= 1;
                None
            } else {
                let (call, called) = oneshot::channel();
                let waiting = Waiting {
                    call,
                    account: known,
                };
                state.join(waiting, self.at_once)?;
                Some(called)
            }
        };
        if let Some(called) = called {
            let mut place = Place {
                queue: self.clone(),
                called,
            };
            // The other end is only gone if this queue is.
            (&mut place.called).await.map_err(|_| Busy)?;
        }
        Ok(Turn {
            queue: self.clone(),
            since: Instant::now(),
        })
    }

    /// How many are waiting: in browsers that are known, and strangers.
    pub fn waiting(&self) -> (usize, usize) {
        let state = self.state.lock();
        (state.known.len(), state.strangers.len())
    }

    /// Somebody is done. Call the next one who is still there.
    fn next(&self, took: Option<Duration>) {
        let mut state = self.state.lock();
        if let Some(took) = took {
            state.each = (state.each * 7 + took) / 8;
        }
        while let Some(next) = state
            .known
            .pop_front()
            .or_else(|| state.strangers.pop_front())
        {
            if next.call.send(()).is_ok() {
                return;
            }
        }
        state.free += 1;
    }
}

impl State {
    fn join(&mut self, waiting: Waiting, at_once: usize) -> Result<(), Busy> {
        let same = |w: &&Waiting| w.account == waiting.account;
        let goes_first = waiting.account.is_some()
            && self.known.len() < MOST_WAITING
            && self.known.iter().filter(same).count() < FIRST_PER_ACCOUNT;
        if goes_first {
            self.known.push_back(waiting);
            return Ok(());
        }
        self.strangers.retain(|w| !w.call.is_closed());
        let ahead = self.known.len() + self.strangers.len();
        let wait = self.each.as_secs_f64() * (ahead + 1) as f64 / at_once as f64;
        let too_long = ahead >= SHORT_LINE && wait > LONGEST_WAIT.as_secs_f64();
        if too_long || ahead >= MOST_WAITING {
            return Err(Busy);
        }
        self.strangers.push_back(waiting);
        Ok(())
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.queue.next(Some(self.since.elapsed()));
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.called.close();
        // Called at the very moment when they left: somebody else can have it.
        if self.called.try_recv().is_ok() {
            self.queue.next(None);
        }
    }
}

/// Passwords from strangers in one IPv6 network, in this minute.
#[derive(Debug, Default)]
struct Crowds {
    minute: u64,
    /// By the length of the prefix and the network.
    tries: HashMap<(u32, u128), u32>,
    /// How many were sent away, for the log.
    turned_away: u64,
}

/// Providers give their customers networks of these sizes, and whoever rents a
/// server may have 65,536 of the smallest. So a larger one may send more than a
/// smaller one, but not that much more. Prefix length, and how many times what
/// [`network_tries_per_minute`](crate::ProviderConfig::network_tries_per_minute)
/// says.
pub const NETWORKS: [(u32, u32); 2] = [(56, 1), (48, 4)];

/// Everybody who waits for something to be checked.
#[derive(Debug)]
pub struct Queues {
    /// For passwords.
    pub passwords: Arc<Queue>,
    /// For the secrets of applications.
    pub secrets: Arc<Queue>,
    crowds: Mutex<Crowds>,
    /// Never leaves this process.
    key: Box<[u8; 32]>,
    /// What the hard work came to for secrets that were right. They pass through
    /// here with every request, so this gives nothing away that isn't here
    /// anyway.
    right: Mutex<HashMap<[u8; 32], Secret>>,
}

impl Queues {
    /// For a machine that can check so many passwords, and so many secrets of
    /// applications, at once.
    pub fn new(passwords: NonZeroUsize, secrets: NonZeroUsize) -> Self {
        Self {
            passwords: Arc::new(Queue::new(passwords)),
            secrets: Arc::new(Queue::new(secrets)),
            crowds: Mutex::default(),
            key: Box::new(*random::bytes()),
            right: Mutex::default(),
        }
    }

    /// Whether there have been too many passwords from around there in this
    /// minute. `most` is how many a network of the usual size may send.
    fn is_crowded(&self, ip: Option<&str>, most: u32, now: u64) -> bool {
        let Some(Ok(IpAddr::V6(ip))) = ip.map(str::parse::<IpAddr>) else {
            return false;
        };
        if most == 0 || ip.to_ipv4_mapped().is_some() {
            return false;
        }
        let mut crowds = self.crowds.lock();
        crowds.begin(now);
        let network = |(bits, _)| (bits, u128::from(ip) >> (128 - bits));
        let is_full = |size: &(u32, u32)| {
            let tries = crowds.tries.get(&network(*size));
            tries.is_some_and(|n| *n >= most.saturating_mul(size.1))
        };
        if NETWORKS.iter().any(is_full) {
            return true;
        }
        if crowds.tries.len() >= MOST_NETWORKS {
            // So many different ones are no crowd.
            crowds.tries.clear();
        }
        for size in NETWORKS {
            *crowds.tries.entry(network(size)).or_default() += 1;
        }
        false
    }

    fn turned_away(&self, now: u64) {
        let mut crowds = self.crowds.lock();
        crowds.begin(now);
        crowds.turned_away += 1;
    }

    fn mark(&self, stored: &str, secret: &str) -> [u8; 32] {
        // A hash contains no line break.
        hash::hmac_sha256(&*self.key, format!("{stored}\n{secret}").as_bytes())
    }

    /// What was derived from this secret, if it was right the last time, for the
    /// same hash. Whether it still is, is for the authority to say.
    pub(crate) fn derived(&self, stored: &str, secret: &str) -> Option<Secret> {
        self.right.lock().get(&self.mark(stored, secret)).cloned()
    }

    /// It was right.
    pub(crate) fn remember(&self, stored: &str, secret: &str, derived: Secret) {
        let mark = self.mark(stored, secret);
        let mut right = self.right.lock();
        if right.len() >= MOST_SECRETS && !right.contains_key(&mark) {
            right.clear();
        }
        right.insert(mark, derived);
    }
}

impl Default for Queues {
    fn default() -> Self {
        let cores = std::thread::available_parallelism().unwrap_or(NonZeroUsize::MIN);
        Self::new(cores, NonZeroUsize::MIN)
    }
}

impl Crowds {
    fn begin(&mut self, now: u64) {
        let minute = now / 60;
        if minute == self.minute {
            return;
        }
        if self.turned_away > 0 {
            tracing::warn!(
                tries = self.turned_away,
                "more passwords than this machine can check: new browsers were asked to try again"
            );
        }
        *self = Self {
            minute,
            ..Self::default()
        };
    }
}

impl Provider {
    /// Wait for a turn to have a password checked. `known` is whose browser it
    /// comes from, if they have used it before.
    pub(crate) async fn password_turn(
        &self,
        known: Option<UserId>,
        ip: Option<&str>,
    ) -> Result<Turn, Busy> {
        self.wait_in(&self.queues.passwords, known, ip).await
    }

    /// The same for the secret of an application.
    pub(crate) async fn secret_turn(&self, ip: Option<&str>) -> Result<Turn, Busy> {
        self.wait_in(&self.queues.secrets, None, ip).await
    }

    async fn wait_in(
        &self,
        queue: &Arc<Queue>,
        known: Option<UserId>,
        ip: Option<&str>,
    ) -> Result<Turn, Busy> {
        let (most, now) = (self.config.network_tries_per_minute, self.now());
        let is_crowded = known.is_none() && self.queues.is_crowded(ip, most, now);
        let turn = if is_crowded {
            Err(Busy)
        } else {
            queue.turn(known).await
        };
        if turn.is_err() {
            self.queues.turned_away(now);
        }
        turn
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn queue(at_once: usize) -> Arc<Queue> {
        Arc::new(Queue::new(NonZeroUsize::new(at_once).unwrap()))
    }

    /// Somebody who writes down their name when it is their turn, and is done
    /// at once.
    fn wait(
        q: &Arc<Queue>,
        known: Option<UserId>,
        name: impl ToString,
        order: &Arc<Mutex<Vec<String>>>,
    ) -> tokio::task::JoinHandle<bool> {
        let (q, name, order) = (q.clone(), name.to_string(), order.clone());
        tokio::spawn(async move {
            let turn = q.turn(known).await;
            order.lock().push(name);
            turn.is_ok()
        })
    }

    async fn settle() {
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
    }

    fn is_empty(q: &Queue, at_once: usize) -> bool {
        let s = q.state.lock();
        s.free == at_once && s.known.is_empty() && s.strangers.is_empty()
    }

    #[tokio::test]
    async fn known_browsers_go_first() {
        let q = queue(1);
        let busy = q.turn(None).await.unwrap();
        let order = Arc::default();
        let mut all = Vec::new();
        for n in 1..=3 {
            all.push(wait(&q, None, format!("stranger {n}"), &order));
            settle().await;
        }
        for n in 1..=2 {
            let owner = Some(UserId::generate());
            all.push(wait(&q, owner, format!("owner {n}"), &order));
            settle().await;
        }
        drop(busy);
        for one in all {
            assert!(one.await.unwrap());
        }
        let wanted = [
            "owner 1",
            "owner 2",
            "stranger 1",
            "stranger 2",
            "stranger 3",
        ];
        assert_eq!(*order.lock(), wanted);
        assert!(is_empty(&q, 1));
    }

    #[tokio::test]
    async fn a_long_line_sends_strangers_away_but_not_owners() {
        let q = queue(2);
        let busy = [q.turn(None).await.unwrap(), q.turn(None).await.unwrap()];
        q.state.lock().each = Duration::from_millis(100);
        let order = Arc::default();
        // Two at a time, a tenth of a second each: 40 in two seconds.
        let waiting: Vec<_> = (0..40).map(|n| wait(&q, None, n, &order)).collect();
        settle().await;
        for _ in 0..1000 {
            assert_eq!(q.turn(None).await.err(), Some(Busy));
        }
        assert_eq!(
            q.state.lock().strangers.len(),
            40,
            "and nothing is kept of them"
        );
        let owner = wait(&q, Some(UserId::generate()), "owner", &order);
        settle().await;
        drop(busy);
        assert!(owner.await.unwrap());
        assert_eq!(order.lock()[0], "owner");
        for one in waiting {
            assert!(one.await.unwrap());
        }
        assert!(is_empty(&q, 2));
        // Everybody is welcome again.
        q.turn(None).await.unwrap();
    }

    #[tokio::test]
    async fn one_account_cannot_have_every_turn() {
        let q = queue(1);
        let busy = q.turn(None).await.unwrap();
        let order = Arc::default();
        let insider = Some(UserId::generate());
        let mut all: Vec<_> = (0..20)
            .map(|n| wait(&q, insider, format!("insider {n}"), &order))
            .collect();
        settle().await;
        all.push(wait(&q, Some(UserId::generate()), "owner", &order));
        settle().await;
        drop(busy);
        for one in all {
            assert!(one.await.unwrap());
        }
        let at = order.lock().iter().position(|n| n == "owner");
        assert_eq!(at, Some(FIRST_PER_ACCOUNT));
    }

    #[tokio::test]
    async fn whoever_leaves_gives_way() {
        let q = queue(1);
        let busy = q.turn(None).await.unwrap();
        let order = Arc::default();
        let gone: Vec<_> = (0..10)
            .map(|n| wait(&q, None, format!("gone {n}"), &order))
            .collect();
        settle().await;
        let stays = wait(&q, None, "stays", &order);
        settle().await;
        for one in &gone {
            one.abort();
        }
        settle().await;
        drop(busy);
        assert!(stays.await.unwrap());
        assert_eq!(*order.lock(), ["stays"]);
        // Called, but gone before they knew.
        let busy = q.turn(None).await.unwrap();
        let mut late = Box::pin(q.turn(None));
        let waker = std::task::Waker::noop();
        let mut context = std::task::Context::from_waker(waker);
        assert!(late.as_mut().poll(&mut context).is_pending());
        drop(busy);
        assert_eq!(q.state.lock().free, 0, "it is theirs");
        drop(late);
        assert!(is_empty(&q, 1));
    }

    #[tokio::test]
    async fn a_line_has_an_end_whatever_happens() {
        let q = queue(1);
        let busy = q.turn(None).await.unwrap();
        // As fast as can be.
        q.state.lock().each = Duration::ZERO;
        let order = Arc::default();
        let mut waiting = Vec::new();
        for n in 0..MOST_WAITING + 100 {
            waiting.push(wait(&q, None, n, &order));
        }
        for n in 0..MOST_WAITING + 100 {
            waiting.push(wait(&q, Some(UserId::generate()), n, &order));
        }
        for _ in 0..1000 {
            settle().await;
        }
        {
            let s = q.state.lock();
            assert_eq!(
                (s.known.len(), s.strangers.len()),
                (MOST_WAITING, MOST_WAITING)
            );
        }
        drop(busy);
        let mut refused = 0;
        for one in waiting {
            refused += usize::from(!one.await.unwrap());
        }
        assert_eq!(refused, 200);
        assert!(is_empty(&q, 1));
    }

    #[test]
    fn large_networks_may_send_more_but_not_everything() {
        let q = Queues::default();
        let mut now = 6000;
        let from = |site: u32, net: u32| format!("2001:db8:77:{:x}::1", site << 8 | net);
        let is_crowded = |ip: &str, now| q.is_crowded(Some(ip), 100, now);
        // 250 networks of the size of a home, all in one /48.
        let mut accepted = 0;
        for round in 0..10 {
            for n in 0..250 {
                accepted += u32::from(!is_crowded(&from(n, round), now));
            }
        }
        assert_eq!(accepted, 400);
        // A neighbour has nothing to do with that.
        assert!(!is_crowded("2001:db8:78::1", now));
        // One /56 gets a quarter of it.
        now += 60;
        let accepted = (0..200).filter(|n| !is_crowded(&from(1, *n), now));
        assert_eq!(accepted.count(), 100);
        assert!(!is_crowded(&from(2, 1), now));
        // Addresses of the old kind are limited one by one, elsewhere.
        for n in 0..1000 {
            let ip = format!("203.0.113.{}", n % 9);
            assert!(!is_crowded(&ip, now) && !is_crowded(&format!("::ffff:{ip}"), now));
        }
        assert!(!q.is_crowded(None, 100, now));
        for _ in 0..1000 {
            assert!(!q.is_crowded(Some("2001:db8::1"), 0, now), "switched off");
        }
    }

    #[test]
    fn memory_is_bounded() {
        let q = Queues::default();
        for n in 0..(MOST_NETWORKS as u128 * 2) {
            let ip = std::net::Ipv6Addr::from((0x2001 << 112) | (n << 72));
            q.is_crowded(Some(&ip.to_string()), 100, 60);
        }
        assert!(q.crowds.lock().tries.len() <= MOST_NETWORKS + NETWORKS.len());
        for n in 0..MOST_SECRETS + 10 {
            q.remember("a hash", &n.to_string(), "derived".into());
        }
        assert!(q.right.lock().len() <= MOST_SECRETS);
    }

    #[test]
    fn a_secret_is_remembered_with_its_hash() {
        let q = Queues::default();
        let derived = |stored, secret| q.derived(stored, secret).map(|d| d.to_string());
        assert_eq!(derived("hash", "secret"), None);
        q.remember("hash", "secret", "derived".into());
        assert_eq!(derived("hash", "secret").as_deref(), Some("derived"));
        assert_eq!(derived("another hash", "secret"), None, "it was replaced");
        assert_eq!(derived("hash", "another secret"), None);
    }
}
