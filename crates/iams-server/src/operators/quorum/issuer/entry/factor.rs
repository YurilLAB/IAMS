//! The trusted credential verifier has no network listener, PostgreSQL
//! login or usable token key. No client can ask it to reconfigure itself.
use super::{
    super::gate::{Gate, Shared},
    *,
};
use crate::{
    confine::{self, Needs},
    operators::quorum::{order::tokens::process::Client, wire::channels},
};
use iams_audit::{AuditLog, JsonlFileSink};
use iams_core::password::PasswordHasher;
use iams_crypto::{KeyRing, SealKey, random};
use iams_oidc::{
    authority::{Authority, Keys, LocalAuthority, Rules},
    defence::{NOTABLE, SHARED, kind_of},
};
use std::{net::Shutdown, sync::Arc};

struct Pending {
    enrollment: Enrollment,
    policy: Policy,
    evidence: SigningKey,
    verifier: LocalAuthority,
    log: Arc<AuditLog>,
}

fn prepare(supervisor: &mut Wire, audit: &Path, pin: &str) -> io::Result<Pending> {
    let (enrollment, secrets): (Enrollment, Material) = supervisor.receive(MAX)?;
    if enrollment.pin(&secrets)? != pin {
        return Err(invalid());
    }
    let settings = config(&enrollment.issuer)?;
    let public = verification_only(&enrollment.signer)?;
    // Explicit upper bound on memory and verification work at launch.
    let (sink, history) = JsonlFileSink::resume_strict(
        audit,
        &secrets.audit,
        enrollment.audit_head,
        8 * 1024 * 1024,
    )
    .map_err(|_| invalid())?;
    let log = Arc::new(
        AuditLog::new(secrets.audit, Box::new(sink), history.last())
            .begun_with(history.first())
            .watching(NOTABLE)
            .sharing(SHARED)
            .sorted_by(kind_of),
    );
    let verifier = LocalAuthority::new(
        Keys {
            tokens: Arc::new(KeyRing::new(SigningKey::held_elsewhere(public))),
            records: signing(&secrets.records)?,
            seal: SealKey::new(&secrets.seal),
            typing: secrets.typing.into(),
            decoys: secrets.decoys.into(),
            // It makes no statements.
            saml: random::bytes::<32>().into(),
        },
        PasswordHasher::recommended(),
        Rules::new(&settings, false, None),
        Arc::new(SystemClock),
        log.clone(),
    )
    .with_history(&history);
    let run = verifier
        .release_mark_key()
        .to_bytes()
        .try_into()
        .map_err(|_| invalid())?;
    let policy = enrollment.policy(&secrets, run)?;
    let evidence = signing(&secrets.evidence)?;
    supervisor.start();
    supervisor.send(&run, 256)?;
    Ok(Pending {
        enrollment,
        policy,
        evidence,
        verifier,
        log,
    })
}

fn supervise(control: &mut Wire, log: &AuditLog) -> io::Result<()> {
    // Only a checkpoint request is defined on this stream after launch.
    while control.accept::<()>(4)?.is_some() {
        say_head(control, log, false)?;
    }
    Ok(())
}

/// The supervisor has to keep where the log ends, or it can't be opened again. Nothing comes
/// after the last one.
fn say_head(control: &mut Wire, log: &AuditLog, is_last: bool) -> io::Result<()> {
    if !log.is_all_there()? {
        return Err(invalid());
    }
    control.start();
    let head = Head {
        is_last,
        end: log.end(),
    };
    control.send(&head, 192)
}

pub fn run(audit: &Path, pin: &str) -> io::Result<()> {
    let _ = rustix::thread::set_name(c"iams-q-factors");
    // Service managers signal the entire group. Whoever started this one says when it ends.
    crate::keeper::ignore_signals().map_err(|_| invalid())?;
    let (questions, reports, supervisor) = channels()?;
    let mut control = Wire::new(supervisor.try_clone()?)?;
    let Pending {
        enrollment,
        policy,
        evidence,
        verifier,
        log,
    } = prepare(&mut control, audit, pin)?;
    // The enrollment and the current run have to be independently approved
    // before the supervisor can return the plan. Keep both fronts closed.
    let plan = control.accept::<Plan>(MAX)?.ok_or_else(invalid)?;
    let view = plan.view().ok_or_else(invalid)?;
    if !enrollment.permits(&plan, &policy, &view) {
        return Err(invalid());
    }
    let [order, collector] = control.take()?;
    let gate = Arc::new(Gate::new(
        plan.root,
        &plan.lease,
        view.clone(),
        verification_only(&plan.signer)?,
        Arc::new(Client::new(order.into())?),
        collector.into(),
    )?);
    let verifier = verifier
        .with_external_release(
            view.domain.clone(),
            view.roster.clone(),
            evidence,
            Box::new(Shared(gate.clone())),
        )
        .map_err(|_| invalid())?;
    let ask = Wire::new(questions.try_clone()?)?;
    let append = Wire::new(reports.try_clone()?)?;
    let confinement = confine::confine(&Needs::of_keeper()).map_err(|_| invalid())?;
    if !confinement.gaps().is_empty() {
        return Err(invalid());
    }
    let nonce = *random::bytes();
    control.send(&nonce, 256)?;
    let health: Proof = control.receive(4096)?;
    if !plan.present(&view, &health, nonce) || !plan.live() || !log.is_all_there()? {
        return Err(invalid());
    }
    let authority: &dyn Authority = &verifier;
    authority.open_for_business().map_err(|_| invalid())?;
    control.send(&true, 5)?;
    // Loss of a private channel terminates all work. A caller can neither
    // recover a second authority nor switch to an ordinary signing path.
    let stop = || {
        for line in [&questions, &reports] {
            let _ = line.shutdown(Shutdown::Both);
        }
        // It still has to hear where the log ends.
        let _ = supervisor.shutdown(Shutdown::Read);
    };
    let result = std::thread::scope(|scope| {
        let watching = scope.spawn(|| {
            let result = supervise(&mut control, &log);
            stop();
            result
        });
        let writing = scope.spawn(|| {
            let result = authority::record(append, &plan, &log);
            stop();
            result
        });
        let served = authority::answer(ask, &plan, &view, &verifier, || gate.is_open());
        stop();
        writing.join().map_err(|_| invalid())??;
        watching.join().map_err(|_| invalid())??;
        served
    });
    // Everybody who writes to the log has ended. The supervisor may have, too.
    let _ = say_head(&mut control, &log, true);
    result
}

#[cfg(test)]
mod tests;
