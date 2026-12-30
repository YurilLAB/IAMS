//! Independent Linux record or token signer. The supervisor supplies the
//! two trusted public pins on launch. Its private control socket (stdin)
//! closes before the orderer's restricted socket (stdout) can be used.
mod client;
mod key;
use super::wire;
use super::{
    Digest, Request, Snapshot, View, Vote,
    issuer::{Evidence, Issuance, Issuer, Policy},
    membership::lease::Lease,
    readiness::Observation,
    receipt::Receipt,
};
use crate::confine::{self, Needs};
pub use client::{Channel, Launch};
use iams_core::{
    Clock, SystemClock,
    model::{Card, Role, User},
};
use iams_crypto::{Algorithm, SigningKey, b64, hash::sha256, random};
use iams_oidc::authority::{records::Record, release::Bodies};
pub use key::{Purpose, create};
use serde::{Deserialize, Serialize};
use std::{
    io,
    ops::Range,
    os::{fd::AsFd, unix::net::UnixStream},
    path::Path,
};
use wire::{MAX, Wire, invalid};

const RECEIPT: usize = 2048;

/// Authenticated state for exactly one purpose. Account details are never
/// sent to the voting relay. Do not print record bodies in diagnostics.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Material {
    Records {
        before: Box<User>,
        options: Vec<Snapshot>,
    },
    Tokens(Box<Policy>),
}
impl std::fmt::Debug for Material {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Material").finish_non_exhaustive()
    }
}

pub(super) fn order_key(path: &Path) -> io::Result<(std::fs::File, SigningKey)> {
    let (lock, purpose, key) = key::open(path)?;
    if purpose != Purpose::Ordering {
        return Err(invalid());
    }
    Ok((lock, key))
}

pub fn run(path: &Path, root: &str, domain_pin: &str) -> io::Result<()> {
    let _ = rustix::thread::set_name(c"iams-q-signer");
    // Service managers signal the entire group. Whoever started this one says when it ends.
    crate::keeper::ignore_signals().map_err(|_| invalid())?;
    let (_lock, purpose, key) = key::open(path)?;
    let mut supervisor = Wire::new(UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?))?;
    let line = Wire::new(UnixStream::from(io::stdout().as_fd().try_clone_to_owned()?))?;
    let protection = confine::confine(&Needs::of_keeper()).map_err(|_| invalid())?;
    if !protection.gaps().is_empty() {
        return Err(invalid());
    }
    let challenge: Digest = *random::bytes();
    supervisor.send(&(key.verifying_key().to_bytes(), challenge), 512)?;
    let (lease, material): (Lease, Material) = supervisor.receive(MAX)?;
    let last = lease.history.last().ok_or_else(invalid)?;
    let domain = &last.certificate.transition.to;
    let ops = &last.recorded;
    let now = SystemClock.now();
    let initial = lease
        .history
        .first()
        .and_then(|i| i.pin())
        .ok_or_else(invalid)?;
    if b64::encode(initial) != root
        || b64::encode(Lease::domain_pin(domain).ok_or_else(invalid)?) != domain_pin
        || sha256(key.verifying_key().to_bytes()) != domain.executor
        || !lease.active(initial, domain, ops, challenge, now)
    {
        return Err(invalid());
    }
    let window = lease.issued..lease.until;
    let ready = move || {
        if !window.contains(&SystemClock.now()) {
            return Err(invalid());
        }
        supervisor.send(&true, 5)?;
        supervisor.close()?;
        Ok(window)
    };
    match (purpose, material) {
        (Purpose::Records, Material::Records { before, options })
            if (1..=2).contains(&options.len()) =>
        {
            let mut views = Vec::with_capacity(options.len());
            for option in options {
                let view = option.verify(domain, ops, now).ok_or_else(invalid)?;
                let (grant, _) = super::Grant::derive(
                    option.access.actor,
                    &before,
                    &option.access.role,
                    option.access.digest().ok_or_else(invalid)?,
                )
                .ok_or_else(invalid)?;
                if option.grant != grant {
                    return Err(invalid());
                }
                views.push((view, option.access.role));
            }
            records(line, ready()?, key, &before, &views, initial)
        }
        (Purpose::Tokens, Material::Tokens(policy)) => {
            let view = Issuance::new(domain.clone(), ops.clone(), *policy).ok_or_else(invalid)?;
            let issuer = Issuer::new(key, view).ok_or_else(invalid)?;
            tokens(line, ready()?, issuer, initial)
        }
        _ => Err(invalid()),
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum RecordWork {
    Sign(Box<Request>, Vec<Vote>),
    Observe(Box<Request>, Box<Observation>),
}

fn records(
    mut line: Wire,
    window: Range<u64>,
    key: SigningKey,
    before: &User,
    views: &[(View, Role)],
    root: Digest,
) -> io::Result<()> {
    // Only one predecessor is installed. PostgreSQL serializes across
    // restarts and signers. A second in-process selection also fails.
    let mut issued: Option<Digest> = None;
    while let Some(work) = line.accept::<RecordWork>(MAX)? {
        let now = SystemClock.now();
        let (request, votes) = match work {
            RecordWork::Sign(request, votes) => (request, votes),
            RecordWork::Observe(request, observation) => {
                let proof = if issued.is_none_or(|digest| digest == observation.action)
                    && views.iter().any(|(view, _)| view.accepts(&request, now))
                {
                    observation.sign(&key, &request, root, &window, now)
                } else {
                    None
                };
                line.send(&proof, 512)?;
                continue;
            }
        };
        let digest = request.proposal.ballot().digest;
        if !window.contains(&now)
            || issued.is_some_and(|previous| previous != digest)
            || !views.iter().any(|(v, _)| v.permits(&request, &votes, now))
        {
            line.send(&None::<Digest>, 160)?;
            continue;
        }
        let challenge: Digest = *random::bytes();
        line.send(&Some(challenge), 160)?;
        let receipt: Option<Receipt> = line.receive(RECEIPT)?;
        let card = receipt.and_then(|receipt| {
            let at = SystemClock.now();
            if at < now || !window.contains(&at) {
                return None;
            }
            let next = views.iter().find_map(|(view, role)| {
                view.release(&request, &votes, at, before, role, (&receipt, &challenge))
            })?;
            // Deterministic on an authorized retry, even after restart.
            let serial = before
                .card
                .serial
                .checked_add(1)?
                .max(request.proposal.issued);
            let time = SystemClock.now();
            if time < at || !window.contains(&time) || time >= request.proposal.expires {
                return None;
            }
            let signature = b64::encode(key.try_sign(&next.message(serial)).ok()?);
            issued = Some(digest);
            let done = SystemClock.now();
            (time <= done && window.contains(&done) && done < request.proposal.expires).then_some(
                Card {
                    serial,
                    signature,
                    mark: None,
                },
            )
        });
        line.send(&card, RECEIPT)?;
    }
    Ok(())
}

// One schema for owned worker input and borrowed client output. A health
// challenge carries no JWT bodies, credential or signing reservation.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum TokenWork<T> {
    Sign(T),
    Observe(Box<Observation>),
}

fn tokens(mut line: Wire, window: Range<u64>, issuer: Issuer, root: Digest) -> io::Result<()> {
    type Input = TokenWork<(Box<Evidence>, Vec<Vote>, Bodies)>;
    while let Some(command) = line.accept::<Input>(MAX)? {
        let (e, votes, bodies) = match command {
            TokenWork::Observe(obs) => {
                line.send(&issuer.observe(&obs, root, &window, SystemClock.now()), 512)?;
                continue;
            }
            TokenWork::Sign(payload) => payload,
        };
        let mut challenged = false;
        let mut failed = false;
        let result = issuer.sign(&e, &votes, &bodies, &window, |nonce| {
            challenged = true;
            let reply = line
                .send(&Some(nonce), 160)
                .and_then(|_| line.receive(RECEIPT));
            failed = reply.is_err();
            reply.ok()?
        });
        if failed {
            return Err(invalid());
        }
        if challenged {
            line.send(&result.map(|(pair, _)| pair), MAX)?;
        } else {
            line.send(&None::<Digest>, 160)?;
        }
    }
    Ok(())
}
