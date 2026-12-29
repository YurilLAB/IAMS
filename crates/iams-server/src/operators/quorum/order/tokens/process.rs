//! Private PostgreSQL worker for the signed OIDC profile. The three
//! inherited sockets carry signer challenges, submissions and supervision,
//! respectively. The separate credential writer never gets the signing
//! channel, the decision key or the key for encrypted retry results.
mod client;
pub mod credentials;
mod evidence;
use super::{
    Attestation, Authorized, Bodies, Digest, Evidence, Issuance, Permit, SealKey, Termination,
    TokenOrder,
};
use crate::{
    confine::{self, Needs},
    operators::quorum::{
        fingerprint,
        holds::family,
        issuer::{Policy, end},
        membership::lease::Lease,
        order::{
            activation, epoch,
            process::{Database, drive},
            rights::Issuer,
        },
        readiness::{Observation, Proof},
        signing,
        wire::{MAX, Wire, channels, invalid},
    },
};
pub use client::{Client, Control};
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

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub database: Database,
    pub roles: Issuer,
    pub signer: Vec<u8>,
    pub root: Digest,
    pub startup: Digest,
    pub lease: Lease,
    pub policy: Policy,
    /// Fingerprint of a separately provisioned, stable random key. Absent
    /// for the credential writer. Never the deployment encryption key.
    pub retry: Option<Digest>,
    /// Only the private evidence reader is pinned to one account.
    pub subject: Option<iams_core::UserId>,
}
impl std::fmt::Debug for Plan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Plan").finish_non_exhaustive()
    }
}
impl Plan {
    pub fn pin(&self) -> Option<String> {
        Some(b64::encode(fingerprint(&("iams oidc worker v1", self))?))
    }
    /// Separate launch purpose. The fingerprint of the reply key is
    /// public, and the key itself is never supplied to recovery.
    pub fn recovery_pin(&self) -> Option<String> {
        self.retry?;
        if self.subject.is_some() || self.database.writer != self.roles.ordering() {
            return None;
        }
        Some(b64::encode(fingerprint(&(
            "iams oidc family recovery v1",
            self,
        ))?))
    }
    fn view(&self, now: u64) -> Option<Issuance> {
        let last = self.lease.history.last()?;
        let domain = &last.certificate.transition.to;
        let expected = match (self.retry, self.subject) {
            (Some(_), None) => self.roles.ordering(),
            (None, None) => self.roles.credentials(),
            (None, Some(id)) if id == self.policy.subject => self.roles.evidence(),
            (_, Some(_)) => return None,
        };
        if self.database.writer != expected
            || sha256(&self.signer) != domain.executor
            || !self
                .lease
                .active(self.root, domain, &last.recorded, self.lease.challenge, now)
        {
            return None;
        }
        Issuance::new(domain.clone(), last.recorded.clone(), self.policy.clone())
    }
    async fn check(&self, pool: &PgPool, view: &Issuance) -> Option<Permit> {
        let db = &self.database;
        let window = self.lease.issued..self.lease.until;
        let mut tx = epoch::transaction(pool, &db.schema).await.ok()?;
        let (domain, ops) = epoch::pinned(&mut tx, window.start, window.end)
            .await
            .ok()??;
        if domain != view.domain
            || ops != view.operators
            || !self
                .roles
                .check(&mut tx, &db.schema, db.writer.clone())
                .await
                .ok()?
        {
            return None;
        }
        let publication = activation::pinned(&mut tx, &self.lease, self.root, self.startup).await?;
        tx.commit().await.ok()?;
        window.contains(&SystemClock.now()).then(|| Permit {
            schema: db.schema.clone(),
            roles: self.roles.clone(),
            login: db.writer.clone(),
            publication,
            window,
        })
    }

    /// Construct a recovery-only executor from an independently pinned
    /// ordering plan. Only public fingerprints of the JWT and retry keys
    /// are needed. Re-check the register and the login on every transaction.
    pub async fn termination<'a>(
        &self,
        pool: &'a PgPool,
        key: &'a SigningKey,
        expected: &str,
    ) -> Option<Termination<'a>> {
        if self.recovery_pin().as_deref() != Some(expected) {
            return None;
        }
        let view = self.view(SystemClock.now())?;
        if key.verifying_key().to_bytes() != view.domain.ordering {
            return None;
        }
        let permit = self.check(pool, &view).await?;
        Some(Termination {
            pool,
            view,
            key,
            permit,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Status {
    pub epoch: u64,
    pub lease_current: bool,
    pub prepared: u64,
    /// Includes synchronous replies to authorized retries.
    pub released: u64,
    pub denied: u64,
}
#[derive(Default)]
struct Counts {
    prepared: AtomicU64,
    released: AtomicU64,
    denied: AtomicU64,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    Status,
    Observe(Digest),
    ProposeEnd(Digest, [u8; 16]),
    RecordedEnd(Digest),
    End(Box<end::Request>, Vec<Vote>),
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Work {
    Prepare(Box<Attestation>),
    Release(Box<Evidence>, Vec<Vote>, Option<Bodies>),
}

struct Online<'a> {
    signer: &'a signing::Channel,
    holds: &'a family::Gate,
    plan: &'a Plan,
    serial: parking_lot::Mutex<()>,
}
impl Online<'_> {
    fn observe(
        &self,
        rt: &tokio::runtime::Handle,
        order: &Termination<'_>,
        nonce: Digest,
    ) -> Option<Proof> {
        // Never interleave health traffic with a reservation or wait in
        // a queue for a probe. Database locks do not cross IPC exchanges.
        let _guard = self.serial.try_lock()?;
        let window = &order.permit.window;
        let now = SystemClock.now();
        if !window.contains(&now) {
            return None;
        }
        let observation =
            Observation::issuer(&order.view.domain, self.plan.root, nonce, now, window.end)?;
        let signature = self.signer.observe_issuer(&observation)?;
        let tx = rt
            .block_on(
                order
                    .permit
                    .current(order.pool, &order.view, window.clone()),
            )
            .ok()??;
        rt.block_on(tx.commit()).ok()?;
        if !self.holds.ready() {
            return None;
        }
        Proof::complete(
            observation,
            self.plan.startup,
            self.plan.signer.clone(),
            signature,
            order.key,
            SystemClock.now(),
        )
    }
}

fn control(
    mut line: Wire,
    counts: &Counts,
    order: &Termination<'_>,
    rt: &tokio::runtime::Handle,
    online: Option<&Online<'_>>,
) -> io::Result<()> {
    while let Some(command) = line.accept(MAX)? {
        match command {
            Command::Status => line.send(
                &Status {
                    epoch: order.view.domain.epoch,
                    lease_current: order.permit.window.contains(&SystemClock.now()),
                    prepared: counts.prepared.load(Ordering::Relaxed),
                    released: counts.released.load(Ordering::Relaxed),
                    denied: counts.denied.load(Ordering::Relaxed),
                },
                512,
            )?,
            Command::Observe(nonce) => {
                let proof = online.and_then(|live| live.observe(rt, order, nonce));
                line.send(&proof, 4096)?;
            }
            Command::ProposeEnd(family, id) => {
                let result = rt
                    .block_on(order.propose_end(family, id))
                    .map_err(|_| invalid())?;
                line.send(&result, MAX)?;
            }
            Command::RecordedEnd(family) => {
                let result = rt
                    .block_on(order.recorded_end(family))
                    .map_err(|_| invalid())?;
                line.send(&result, MAX)?;
            }
            Command::End(request, votes) => {
                if votes.len() > 5 {
                    return Err(invalid());
                }
                let result = rt
                    .block_on(order.end_family(&request, &votes))
                    .map_err(|_| invalid())?;
                line.send(&result, MAX)?;
            }
        }
    }
    Ok(())
}

fn serve(
    rt: &tokio::runtime::Handle,
    mut work: Wire,
    order: &TokenOrder<'_>,
    counts: &Counts,
    online: &Online<'_>,
) -> io::Result<()> {
    while let Some(message) = work.accept::<Work>(MAX)? {
        // Behind somebody who asks how it is going. If that takes long, this one is refused, and
        // the next one may have more luck.
        let Some(_guard) = online
            .serial
            .try_lock_for(std::time::Duration::from_secs(1))
        else {
            work.send(&None::<()>, MAX)?;
            counts.denied.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let mut is_unavailable = false;
        let mut unless_unavailable = |_| is_unavailable = true;
        let (sent, success) = match message {
            Work::Prepare(factors) => {
                let proof = rt
                    .block_on(order.prepare(*factors))
                    .map_err(&mut unless_unavailable)
                    .unwrap_or_default();
                work.send(&proof, MAX)?;
                (proof.is_some(), &counts.prepared)
            }
            Work::Release(e, votes, bodies) => {
                if votes.len() > 5 {
                    return Err(invalid());
                }
                let authorized = rt
                    .block_on(order.release(&e, &votes, bodies.as_ref()))
                    .map_err(&mut unless_unavailable)
                    .unwrap_or_default();
                work.send(&authorized, MAX)?;
                (authorized.is_some(), &counts.released)
            }
        };
        let counter = if sent { success } else { &counts.denied };
        counter.fetch_add(1, Ordering::Relaxed);
        // Many who change the same rows, or a moment without an answer, cost one request. But
        // there is no second connection from in here.
        if is_unavailable && !rt.block_on(order.is_connected()) {
            return Err(io::ErrorKind::NotConnected.into());
        }
    }
    Ok(())
}

/// An independent recovery launch takes the exclusive ordering key lock
/// and opens only the restricted ordering session plus supervision. It
/// has no issuance, JWT, voter or credential port.
pub fn recover(key: &Path, pin: &str) -> io::Result<()> {
    let _ = rustix::thread::set_name(c"iams-q-recover");
    // Service managers signal the entire group. Whoever started this one says when it ends.
    crate::keeper::ignore_signals().map_err(|_| invalid())?;
    let mut line = Wire::new(crate::operators::quorum::wire::supervision()?)?;
    let (_lock, key) = signing::order_key(key)?;
    let (plan, password): (Plan, String) = line.receive(MAX)?;
    let password = Zeroizing::new(password);
    if plan.recovery_pin().as_deref() != Some(pin) {
        return Err(invalid());
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let pool = runtime.block_on(plan.database.open(&password))?;
    drop(password);
    let protected = confine::confine(&Needs::of_server()).map_err(|_| invalid())?;
    if !protected.gaps().is_empty() {
        return Err(invalid());
    }
    let end = runtime
        .block_on(plan.termination(&pool, &key, pin))
        .ok_or_else(invalid)?;
    line.send(&true, 5)?;
    drive(&runtime, |rt| {
        control(line, &Counts::default(), &end, rt, None)
    })
}

pub fn run(key: &Path, pin: &str) -> io::Result<()> {
    let _ = rustix::thread::set_name(c"iams-q-tokens");
    // Service managers signal the entire group. Whoever started this one says when it ends.
    crate::keeper::ignore_signals().map_err(|_| invalid())?;
    let (signing, stop_work, stop_control) = channels()?;
    let (_lock, key) = signing::order_key(key)?;
    let work = Wire::new(stop_work.try_clone()?)?;
    let mut supervisor = Wire::new(stop_control.try_clone()?)?;
    let [holds] = supervisor.take()?;
    let (plan, password, seed): (Plan, String, Vec<u8>) = supervisor.receive(MAX)?;
    let (password, seed) = (Zeroizing::new(password), Zeroizing::new(seed));
    if plan.pin().as_deref() != Some(pin)
        || plan.retry != Some(sha256(&*seed))
        || seed.as_slice() == [0; 32]
    {
        return Err(invalid());
    }
    let seal = SealKey::new(seed.as_slice().try_into().map_err(|_| invalid())?);
    drop(seed);
    let view = plan.view(SystemClock.now()).ok_or_else(invalid)?;
    let holds = family::Gate::open(UnixStream::from(holds), &view)?;
    if key.verifying_key().to_bytes() != view.domain.ordering {
        return Err(invalid());
    }
    let public = VerifyingKey::from_bytes(Algorithm::EdDSA, &plan.signer).map_err(|_| invalid())?;
    let signer = signing::Channel::new(signing, public)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let pool = runtime.block_on(plan.database.open(&password))?;
    drop(password);
    let protected = confine::confine(&Needs::of_server()).map_err(|_| invalid())?;
    if !protected.gaps().is_empty() {
        return Err(invalid());
    }
    let permit = runtime
        .block_on(plan.check(&pool, &view))
        .ok_or_else(invalid)?;
    let end = Termination {
        pool: &pool,
        view,
        key: &key,
        permit,
    };
    let order = TokenOrder::new(
        &pool,
        &plan.database.schema,
        &end.view,
        &key,
        &seal,
        &signer,
        &holds,
    )
    .online(&end.permit);
    let online = Online {
        signer: &signer,
        holds: &holds,
        plan: &plan,
        serial: parking_lot::Mutex::new(()),
    };
    let counts = Counts::default();
    supervisor.send(&true, 5)?;
    // Keep the I/O driver alive through the last control transaction.
    // Losing either connection must also interrupt the other receiver.
    drive(&runtime, |rt| {
        std::thread::scope(|scope| {
            let monitor = scope.spawn(|| {
                let result = control(supervisor, &counts, &end, rt, Some(&online));
                let _ = stop_work.shutdown(std::net::Shutdown::Both);
                result
            });
            let result = serve(rt, work, &order, &counts, &online);
            let _ = stop_control.shutdown(std::net::Shutdown::Both);
            monitor.join().map_err(|_| invalid())??;
            result
        })
    })
}
