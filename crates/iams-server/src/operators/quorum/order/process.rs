//! A single-action PostgreSQL worker on the independent ordering host.
//! No IAMS server configuration, bearer credentials or JWT signing key.
//! stdin is a dedicated socket to the confined record signer. stdout only
//! carries submissions. The supervisor owns a separate control socket.
mod client;
mod database;
pub use client::{Control, Submit};
pub use database::Database;

use super::{Orderer, ResultOfGrant, activation, epoch};
use crate::{
    confine::{self, Needs},
    operators::quorum::{
        Digest, Request, Snapshot, View, fingerprint,
        holds::{Holds, Session},
        membership::lease::Lease,
        private,
        readiness::{Observation, Proof},
        signing,
        wire::{MAX, Wire, channels, invalid},
    },
};
use iams_core::{Clock, SystemClock};
use iams_crypto::{Algorithm, SigningKey, VerifyingKey, b64, hash::sha256, keeper::vote::Vote};
use serde::{Deserialize, Serialize};
use sqlx_postgres::PgPool;
use std::{
    io,
    os::unix::net::UnixStream,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};
use zeroize::Zeroizing;

/// Supplied once by the independent supervisor. Only the digest is
/// supplied as a command-line pin. Do not put passwords in this object.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub database: Database,
    pub signer: Vec<u8>,
    pub root: Digest,
    pub startup: Digest,
    pub lease: Lease,
    pub snapshot: Snapshot,
    pub request: Request,
    pub holds: Digest,
}
impl std::fmt::Debug for Plan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Plan").finish_non_exhaustive()
    }
}
impl Plan {
    pub fn pin(&self) -> Option<String> {
        Some(b64::encode(fingerprint(&("iams grant orderer v1", self))?))
    }
    fn view(&self, key: &SigningKey, now: u64) -> Option<View> {
        let domain = &self.request.proposal.domain;
        if key.verifying_key().to_bytes() != domain.ordering
            || sha256(&self.signer) != domain.executor
        {
            return None;
        }
        self.snapshot
            .leased(&self.request, &self.lease, self.root, now)
    }
    async fn check(&self, order: &Orderer<'_>, view: &View) -> Option<activation::Publication> {
        let mut tx = epoch::fenced(order, view, self.lease.issued, self.lease.until)
            .await
            .ok()??;
        // Before installing the restriction, verify this session's rights
        // explicitly. Every subsequent transaction checks both in fenced().
        if order.writer.is_none()
            && !self
                .database
                .writer
                .check(&mut tx, &self.database.schema)
                .await
                .ok()?
        {
            return None;
        }
        let publication = activation::pinned(&mut tx, &self.lease, self.root, self.startup).await?;
        if !super::access::current(&mut tx, view, &self.request.proposal)
            .await
            .ok()?
        {
            return None;
        }
        tx.commit().await.ok()?;
        Some(publication)
    }
}

/// Deliberately excludes user data, proposal IDs, paths and key material.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Status {
    pub epoch: u64,
    pub lease_current: bool,
    pub held: bool,
    pub commits: u64,
    pub recorded: u64,
    pub denied: u64,
}
#[derive(Default)]
struct Counts {
    commits: AtomicU64,
    recorded: AtomicU64,
    denied: AtomicU64,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Command {
    Status,
    Hold,
}

fn control(
    mut line: Wire,
    counts: &Counts,
    holds: &Holds,
    plan: &Plan,
    session: Session,
) -> io::Result<()> {
    while let Some(command) = line.accept::<Command>(32)? {
        match command {
            Command::Status => {
                let now = SystemClock.now();
                line.send(
                    &Status {
                        epoch: plan.request.proposal.domain.epoch,
                        lease_current: (plan.lease.issued..plan.lease.until).contains(&now),
                        held: holds.refuses(session),
                        commits: counts.commits.load(Ordering::Relaxed),
                        recorded: counts.recorded.load(Ordering::Relaxed),
                        denied: counts.denied.load(Ordering::Relaxed),
                    },
                    512,
                )?;
            }
            Command::Hold => line.send(&holds.deny(session)?, 160)?,
        }
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Work {
    Observe(Digest),
    Commit(Digest, Vec<Vote>),
}

struct Service<'a> {
    plan: &'a Plan,
    view: &'a View,
    order: Orderer<'a>,
    signer: &'a signing::Channel,
    counts: Counts,
}
impl Service<'_> {
    fn observe(&self, rt: &tokio::runtime::Handle, nonce: Digest) -> Option<Proof> {
        let plan = self.plan;
        let now = SystemClock.now();
        if self.order.held(self.view) || !self.view.accepts(&plan.request, now) {
            return None;
        }
        let observation = Observation::new(&plan.request, plan.root, nonce, now, plan.lease.until)?;
        let signed = self.signer.observe(&plan.request, &observation)?;
        // Never hold a PostgreSQL lock across an external operation.
        rt.block_on(plan.check(&self.order, self.view))?;
        let now = SystemClock.now();
        if self.order.held(self.view) || !self.view.accepts(&plan.request, now) {
            return None;
        }
        Proof::complete(
            observation,
            plan.startup,
            plan.signer.clone(),
            signed,
            self.order.key,
            now,
        )
    }

    fn process(&self, rt: &tokio::runtime::Handle, mut work: Wire) -> io::Result<()> {
        let request = &self.plan.request;
        let lease = &self.plan.lease;
        let expected = request.proposal.ballot().digest;
        while let Some(message) = work.accept::<Work>(8192)? {
            let (digest, votes) = match message {
                Work::Commit(digest, votes) => (digest, votes),
                Work::Observe(nonce) => {
                    work.send(&self.observe(rt, nonce), 4096)?;
                    continue;
                }
            };
            let now = SystemClock.now();
            let result = if digest == expected
                && (lease.issued..lease.until).contains(&now)
                && self.view.permits(request, &votes, now)
            {
                // No collection or untrusted transport under a database lock.
                rt.block_on(self.order.commit(self.view, request, &votes))
                    .map_err(|_| invalid())?
            } else {
                ResultOfGrant::Denied
            };
            let counter = match &result {
                ResultOfGrant::Denied => &self.counts.denied,
                ResultOfGrant::Committed(_) => &self.counts.commits,
                ResultOfGrant::Recorded(_) => &self.counts.recorded,
            };
            counter.fetch_add(1, Ordering::Relaxed);
            work.send(&result, 2048)?;
        }
        Ok(())
    }
}

/// SQLx returns pooled connections and rolls back dropped transactions
/// on the runtime. Keep that driver awake even when the next submission
/// never arrives. Start all additional threads only after confinement.
pub(super) fn drive(
    rt: &tokio::runtime::Runtime,
    work: impl FnOnce(&tokio::runtime::Handle) -> io::Result<()> + Send,
) -> io::Result<()> {
    std::thread::scope(|scope| {
        let (finished, end) = tokio::sync::oneshot::channel::<()>();
        let worker = scope.spawn(move || {
            let _until_return = finished;
            work(rt.handle())
        });
        let _ = rt.block_on(end);
        worker.join().map_err(|_| invalid())?
    })
}

pub fn run(key: &Path, log: &Path, pin: &str) -> io::Result<()> {
    let _ = rustix::thread::set_name(c"iams-q-order");
    // Service managers signal the entire group. Whoever started this one says when it ends.
    crate::keeper::ignore_signals().map_err(|_| invalid())?;
    let (signing, stop_work, stop_control) = channels()?;
    let (_lock, key) = signing::order_key(key)?;
    let file = private::journal(log)?;
    let work = Wire::new(stop_work.try_clone()?)?;
    let mut supervisor = Wire::new(stop_control.try_clone()?)?;
    let (plan, secret): (Plan, String) = supervisor.receive(MAX)?;
    let password = Zeroizing::new(secret);
    if plan.pin().as_deref() != Some(pin) {
        return Err(invalid());
    }
    let holds = Holds::open(file, plan.holds)?;
    let public = VerifyingKey::from_bytes(Algorithm::EdDSA, &plan.signer).map_err(|_| invalid())?;
    let signer = signing::Channel::new(signing, public)?;
    let view = plan.view(&key, SystemClock.now()).ok_or_else(invalid)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let pool = runtime.block_on(plan.database.open(&password))?;
    drop(password);
    // No new connections or files after confinement. Losing the trusted
    // session requires a fresh launch, never an administrator fallback.
    let protected = confine::confine(&Needs::of_server()).map_err(|_| invalid())?;
    if !protected.gaps().is_empty() {
        return Err(invalid());
    }
    let order = Orderer::new(
        &pool,
        &plan.database.schema,
        plan.request.proposal.domain.cluster,
        &key,
        &signer,
        &holds,
    );
    let publication = runtime
        .block_on(plan.check(&order, &view))
        .ok_or_else(invalid)?;
    let order = order.restricted(&plan.database.writer, publication);
    let service = Service {
        plan: &plan,
        view: &view,
        order,
        signer: &signer,
        counts: Counts::default(),
    };
    supervisor.send(&true, 5)?;
    let session = Session::of(&view);
    std::thread::scope(|scope| {
        let control = scope.spawn(|| {
            let result = control(supervisor, &service.counts, &holds, &plan, session);
            let _ = stop_work.shutdown(std::net::Shutdown::Both);
            result
        });
        let result = drive(&runtime, |rt| service.process(rt, work));
        let _ = stop_control.shutdown(std::net::Shutdown::Both);
        control.join().map_err(|_| invalid())??;
        result
    })
}
