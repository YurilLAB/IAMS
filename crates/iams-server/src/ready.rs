//! Whether IAMS can do its work.
//!
//! A load balancer asks this all the time, and sends people to another instance if the answer is
//! no. Anybody else can ask as well. So however many do, the store and the key keeper hear of it
//! once a second at most, and there is an answer even if they don't give one.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use iams_oidc::Provider;
use tokio::sync::Mutex;

/// It is still true after this time.
const GOOD_FOR: Duration = Duration::from_secs(1);
/// Load balancers wait for some seconds.
const ANSWERS_WITHIN: Duration = Duration::from_secs(2);
/// IAMS wants to know it itself, even if nobody asks.
pub const LOOKS_EVERY: Duration = Duration::from_secs(5);

/// What works.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Health {
    /// The store answers, and takes changes.
    pub store: bool,
    /// The key keeper answers, and can write the audit log. Nothing happens that isn't on record.
    pub audit_log: bool,
}

impl Health {
    /// Whether that is enough to let somebody in.
    pub fn is_fine(self) -> bool {
        self.store && self.audit_log
    }
}

/// What it was the last time.
#[derive(Debug, Default)]
pub struct Readiness {
    /// Whoever comes while somebody looks waits for that.
    last: Mutex<Option<(Instant, Health)>>,
    is_leaving: AtomicBool,
    /// The key keeper isn't one that can be asked for this.
    only_store: bool,
}

impl Readiness {
    /// It all depends on the store.
    pub fn of_the_store() -> Self {
        Self {
            only_store: true,
            ..Self::default()
        }
    }

    /// How it is now.
    pub async fn look(&self, provider: &Provider) -> Health {
        let mut last = self.last.lock().await;
        if let Some((when, health)) = *last
            && when.elapsed() < GOOD_FOR
        {
            return health;
        }
        let store = tokio::time::timeout(ANSWERS_WITHIN, provider.store.ping());
        let authority = (!self.only_store).then(|| provider.authority.clone());
        let log =
            iams_fault::blocking(move || authority.is_none_or(|a| a.can_record() == Ok(true)));
        let log = tokio::time::timeout(ANSWERS_WITHIN, log);
        let (store, log) = tokio::join!(store, log);
        let health = Health {
            store: matches!(store, Ok(Ok(()))),
            audit_log: matches!(log, Ok(Ok(true))),
        };
        let before = last.replace((Instant::now(), health));
        let before = before.map(|(_, health)| health);
        // Once, and not for everybody who asks.
        if !health.is_fine() && before != Some(health) {
            tracing::error!(
                store = health.store,
                audit_log = health.audit_log,
                "IAMS can't do its work: nobody can sign in until all of this is true"
            );
        } else if health.is_fine() && before.is_some_and(|b| !b.is_fine()) {
            tracing::info!("IAMS can do its work again");
        }
        health
    }

    /// Nobody new should come any more.
    pub fn leave(&self) {
        self.is_leaving.store(true, Ordering::Relaxed);
    }

    /// The answer for a load balancer.
    pub async fn is_ready(&self, provider: &Provider) -> bool {
        !self.is_leaving.load(Ordering::Relaxed) && self.look(provider).await.is_fine()
    }
}
