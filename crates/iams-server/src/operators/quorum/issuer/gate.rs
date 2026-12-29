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
    sync::{Arc, Mutex},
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
}

impl Service for Gate {
    fn authorize(&self, factors: &Attestation, bodies: Option<&Bodies>) -> Option<Authorized> {
        let mut slot = self.collector.try_lock().ok()?;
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
