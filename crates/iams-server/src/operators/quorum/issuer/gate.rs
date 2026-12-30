//! The only online decision path for the credential verifier. The collector
//! sees authenticated fingerprints, never a password, grant or JWT body.
//! A valid signed receipt is still checked again by the OIDC authority.
use super::{Digest, Issuance};
use crate::link::votes::{QUESTION, submission::BUNDLE};
use crate::operators::quorum::{
    membership::lease::Lease,
    order::tokens::process::Client,
    wire::{Wire, invalid},
};
use iams_core::{Clock, SystemClock};
use iams_crypto::{SigningKey, VerifyingKey, hash::sha256, keeper::vote::Vote};
use iams_oidc::authority::release::{Attestation, Authorized, Bodies, Service};
use std::{
    io,
    ops::Range,
    os::unix::net::UnixStream,
    sync::{Arc, Mutex, MutexGuard, TryLockError},
    time::Duration,
};

pub struct Gate {
    view: Issuance,
    window: Range<u64>,
    collector: Mutex<Option<Wire>>,
    order: Arc<Client>,
    public: SigningKey,
}
impl std::fmt::Debug for Gate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Gate").finish_non_exhaustive()
    }
}

impl Gate {
    /// Supply the verifier's own independently pinned policy and roster,
    /// and a fresh lease from its trusted supervisor. Never derive the
    /// expected view from a response on either service channel.
    pub fn new(
        root: Digest,
        lease: &Lease,
        view: Issuance,
        public: VerifyingKey,
        order: Arc<Client>,
        collector: UnixStream,
    ) -> io::Result<Self> {
        if !lease.active(
            root,
            &view.domain,
            &view.operators,
            lease.challenge,
            SystemClock.now(),
        ) || sha256(public.to_bytes()) != view.domain.executor
        {
            return Err(invalid());
        }
        Ok(Self {
            view,
            window: lease.issued..lease.until,
            collector: Mutex::new(Some(Wire::new(collector)?)),
            order,
            public: SigningKey::held_elsewhere(public),
        })
    }

    /// Whether anything can still be approved. Not without the voters, nor the orderer.
    pub fn is_open(&self) -> bool {
        self.collector.lock().is_ok_and(|line| line.is_some()) && self.order.is_open()
    }
}

/// Others may be signing in at the same moment. Whoever isn't let in has to start again, and
/// their old refresh token is used up by then. So wait, for as long as `is_good`.
fn turn<T>(slot: &Mutex<T>, is_good: impl Fn() -> bool) -> Option<MutexGuard<'_, T>> {
    while is_good() {
        match slot.try_lock() {
            Ok(slot) => return Some(slot),
            Err(TryLockError::Poisoned(_)) => return None,
            Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(5)),
        }
    }
    None
}

/// For the verifier, which wants to own it, while somebody else looks whether it is open.
#[derive(Debug, Clone)]
pub struct Shared(pub Arc<Gate>);

impl Service for Shared {
    fn authorize(&self, factors: &Attestation, bodies: Option<&Bodies>) -> Option<Authorized> {
        self.0.authorize(factors, bodies)
    }
}

impl Service for Gate {
    fn authorize(&self, factors: &Attestation, bodies: Option<&Bodies>) -> Option<Authorized> {
        let mut slot = turn(&self.collector, || {
            factors.statement.current(SystemClock.now())
        })?;
        slot.as_ref()?;
        let p = &factors.statement;
        let now = SystemClock.now();
        if !self.window.contains(&now)
            || !self.view.verified(factors, now)
            || !self.view.exact(p, bodies)
        {
            return None;
        }
        let e = self.order.prepare(factors.clone()).ok()??;
        let now = SystemClock.now();
        if e.factors != *factors || !self.window.contains(&now) || !self.view.accepts(&e, now) {
            return None;
        }
        let mut line = slot.take()?;
        line.vote_round();
        line.send(&e, QUESTION).ok()?;
        let votes: Vec<Vote> = line.receive(BUNDLE).ok()?;
        if votes.len() > 5 {
            return None;
        }
        *slot = Some(line);
        let now = SystemClock.now();
        if !self.window.contains(&now) || !self.view.permits(&e, &votes, now) {
            return None;
        }
        let done = self.order.release(&e, &votes, bodies).ok()??;
        let now = SystemClock.now();
        let matches = match (&done.tokens, bodies) {
            (None, None) => true,
            (Some(tokens), Some(body)) => tokens.matches(&self.public, body),
            _ => false,
        };
        (matches
            && self.window.contains(&now)
            && self.view.permits(&e, &done.votes, now)
            && done.permits(&self.view.domain, &self.view.roster, p, now))
        .then_some(done)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn whoever_comes_second_waits_but_not_for_ever() {
        let slot = Mutex::new(0);
        let first = turn(&slot, || true).unwrap();
        std::thread::scope(|all| {
            let second = all.spawn(|| *turn(&slot, || true).unwrap());
            std::thread::sleep(Duration::from_millis(50));
            assert!(!second.is_finished());
            // The approval that they have is over.
            let until = std::time::Instant::now() + Duration::from_millis(50);
            assert!(turn(&slot, || std::time::Instant::now() < until).is_none());
            assert!(!second.is_finished());
            drop(first);
            assert_eq!(second.join().unwrap(), 0);
        });
        assert!(turn(&slot, || false).is_none());
    }
}
