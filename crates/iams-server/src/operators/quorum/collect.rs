//! Bounded parallel fan-out. The relay owns transport authentication, framing
//! and per-peer quotas. No relay status can replace an executor's verification.
use super::{Context, Question, Request, View};
use iams_core::{Clock, SystemClock};
use iams_crypto::keeper::{KeeperKey, vote::Vote};
use parking_lot::Mutex;
use std::{collections::BTreeSet, time::Duration};
use tokio::{
    sync::Semaphore,
    task::JoinSet,
    time::{Instant, timeout_at},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    Busy,
    Invalid,
    Insufficient,
    Deadline,
}

/// Fixed-size diagnostic information only. Do not use this as authorization.
#[derive(Debug)]
pub struct Responses {
    pub latency: Duration,
    pub replies: usize,
    pub votes: Vec<Vote>,
}

const CAPACITY: usize = 16;

/// Process-local collection statistics. No peer names, proposal IDs, user
/// identifiers, or payloads. An eligible voter need not be reachable.
#[derive(Clone, Copy, Debug, Default)]
pub struct Counts {
    pub in_flight: usize,
    pub peak: usize,
    pub completed: u64,
    pub denied: u64,
    pub timed_out: u64,
    pub busy: u64,
    pub stale_replies: u64,
    pub total_latency: Duration,
}

#[derive(Debug)]
pub struct Collector {
    room: Semaphore,
    counts: Mutex<Counts>,
}
impl Default for Collector {
    fn default() -> Self {
        Self {
            room: Semaphore::new(CAPACITY),
            counts: Mutex::default(),
        }
    }
}

impl Collector {
    pub fn counts(&self) -> Counts {
        Counts {
            in_flight: CAPACITY - self.room.available_permits(),
            ..*self.counts.lock()
        }
    }

    pub async fn collect<F>(
        &self,
        view: &View,
        r: &Request,
        peers: [(KeeperKey, F); 5],
        within: Duration,
    ) -> Result<Responses, Stop>
    where
        F: Future<Output = Option<Vote>> + Send + 'static,
    {
        self.ask(
            Context::Grants(view),
            &Question::Grant(Box::new(r.clone())),
            peers,
            within,
        )
        .await
    }

    pub async fn ask<F>(
        &self,
        view: Context<'_>,
        r: &Question,
        peers: [(KeeperKey, F); 5],
        within: Duration,
    ) -> Result<Responses, Stop>
    where
        F: Future<Output = Option<Vote>> + Send + 'static,
    {
        let start = Instant::now();
        let result = self.gather(view, r, peers, within).await;
        let mut c = self.counts.lock();
        c.total_latency = c.total_latency.saturating_add(start.elapsed());
        match result {
            Ok(_) => c.completed = c.completed.saturating_add(1),
            Err(Stop::Deadline) => c.timed_out = c.timed_out.saturating_add(1),
            Err(Stop::Busy) => c.busy = c.busy.saturating_add(1),
            Err(Stop::Invalid | Stop::Insufficient) => c.denied = c.denied.saturating_add(1),
        }
        result
    }

    /// Each future covers exactly one pinned peer and is cancelled on return.
    /// Peers must use cancellation-safe, bounded transports. Do not reuse a
    /// partially consumed stream after cancellation.
    async fn gather<F>(
        &self,
        view: Context<'_>,
        r: &Question,
        peers: [(KeeperKey, F); 5],
        within: Duration,
    ) -> Result<Responses, Stop>
    where
        F: Future<Output = Option<Vote>> + Send + 'static,
    {
        let _slot = self.room.try_acquire().map_err(|_| Stop::Busy)?;
        {
            let mut c = self.counts.lock();
            c.peak = c.peak.max(CAPACITY - self.room.available_permits());
        }
        let start = Instant::now();
        let deadline = start + within.min(Duration::from_secs(5));
        let mut identities = BTreeSet::new();
        if !r.accepts(view, SystemClock.now())
            || !peers
                .iter()
                .all(|(key, _)| view.roster().contains(key) && identities.insert(key.clone()))
        {
            return Err(Stop::Invalid);
        }
        let mut pending = JoinSet::new();
        for (key, work) in peers {
            pending.spawn(async move { (key, work.await) });
        }
        let ballot = r.ballot();
        let mut votes = Vec::with_capacity(3);
        let mut replies = 0;
        while votes.len() + pending.len() >= 3 {
            if Instant::now() >= deadline || SystemClock.now() >= ballot.expires {
                return Err(Stop::Deadline);
            }
            let reply = timeout_at(deadline, pending.join_next())
                .await
                .map_err(|_| Stop::Deadline)?;
            let Some(Ok((key, Some(vote)))) = reply else {
                continue;
            };
            replies += 1;
            if vote.ballot != ballot {
                let mut c = self.counts.lock();
                c.stale_replies = c.stale_replies.saturating_add(1);
                continue;
            }
            if vote.yes && vote.authentic(&key) {
                votes.push(vote);
                if votes.len() == 3 {
                    if Instant::now() >= deadline || !r.accepts(view, SystemClock.now()) {
                        return Err(Stop::Deadline);
                    }
                    return Ok(Responses {
                        latency: start.elapsed(),
                        replies,
                        votes,
                    });
                }
            }
        }
        Err(Stop::Insufficient)
    }
}
