//! Bounded parallel fan-out. The relay owns transport authentication, framing
//! and per-peer quotas. No relay status can replace an executor's verification.
use super::{Request, View};
use iams_core::{Clock, SystemClock};
use iams_crypto::keeper::{KeeperKey, vote::Vote};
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

#[derive(Debug)]
pub struct Collector(Semaphore);
impl Default for Collector {
    fn default() -> Self {
        Self(Semaphore::new(16))
    }
}

impl Collector {
    /// Each future covers exactly one pinned peer and is cancelled on return.
    /// Peers must use cancellation-safe, bounded transports. Do not reuse a
    /// partially consumed stream after cancellation.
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
        let _slot = self.0.try_acquire().map_err(|_| Stop::Busy)?;
        let start = Instant::now();
        let deadline = start + within.min(Duration::from_secs(5));
        let mut identities = BTreeSet::new();
        if !view.accepts(r, SystemClock.now())
            || !peers
                .iter()
                .all(|(key, _)| view.roster.contains(key) && identities.insert(key.clone()))
        {
            return Err(Stop::Invalid);
        }
        let mut pending = JoinSet::new();
        for (key, work) in peers {
            pending.spawn(async move { (key, work.await) });
        }
        let ballot = r.proposal.ballot();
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
            if vote.yes && vote.ballot == ballot && vote.authentic(&key) {
                votes.push(vote);
                if votes.len() == 3 {
                    if Instant::now() >= deadline || !view.accepts(r, SystemClock.now()) {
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
