//! What somebody at the machine says is in order: `iams sign-records` and
//! `iams enable-account`.
//!
//! Whatever isn't signed counts for nothing, and whoever is switched off can't sign in.
//! These commands change that without any administrator, so they work only there, with
//! the master key and while IAMS isn't running, and take the approval of the operators if
//! there are any ([`crate::operators`]).

use std::collections::BTreeMap;
use std::fmt::Display;
use std::sync::Arc;

use iams_audit::{Event, Outcome, Record};
use iams_core::model::Opening;
use iams_core::{Clock, Store, SystemClock, validate};
use iams_crypto::VerifyingKey;
use iams_oidc::authority::compared::{self, Difference, Finding, History};
use iams_oidc::authority::records::is_genuine;
use iams_oidc::authority::{GuardedStore, Proof, Signed};
use iams_oidc::defence::ACCOUNT_ENABLED;

use crate::config::{Backend, Config};
use crate::keystore::MasterKeyFrom;
use crate::let_in::{find_account, is_admin};
use crate::operators::{self, Act, Command, Gate, WAYS_IN, WAYS_IN_TAKEN};
use crate::others::Teller;
use crate::records::{self, Unsigned};
use crate::runtime::{self, Held, KeySettings, OF_ANOTHER_KEY};
use crate::{bootstrap, policies, when};

/// Names that `iams sign-records` prints.
const MOST_LOST: usize = 100;

/// What somebody says about it.
#[derive(Debug, Clone, Default)]
pub struct Accepted {
    /// It is in order.
    pub accept: bool,
    /// What the operators have sent back, if there are any.
    pub approvals: Vec<String>,
    /// Other instances may go on in the meantime.
    pub while_others_run: bool,
    /// Accounts that somebody else has signed keep their passwords and keys.
    pub with_ways_in: bool,
}

fn text(e: &dyn Display) -> String {
    e.to_string()
}

/// The audit log here, which has been verified a moment ago, and which nobody else can
/// write to.
fn own_log(cfg: &Config) -> Result<Vec<Record>, String> {
    let path = runtime::audit_path(&cfg.server.data_dir);
    let log = iams_audit::read_jsonl(&path);
    log.map(|(log, _)| log).map_err(|e| text(&e))
}

/// `iams sign-records`. `say` gets what somebody should read, line by line.
pub async fn sign_records(
    cfg: &Config,
    key: MasterKeyFrom,
    said: &Accepted,
    say: &mut dyn FnMut(String),
) -> Result<(), String> {
    let opened = runtime::open_keys(KeySettings::of_a_command(cfg, key));
    let (held, keeper) = opened.map_err(|e| text(&e))?;
    let store = runtime::open_store(cfg, None).await.map_err(|e| text(&e))?;
    let raw = store.as_ref();
    let log = own_log(cfg)?;
    let mut history = History::default();
    history.add(&log);
    let found = Unsigned::find(raw, &held.records, Some(&keeper)).await;
    let (mut unsigned, genuine) = found.map_err(|e| text(&e))?;
    let to = bootstrap::Target {
        raw,
        store: raw,
        authority: held.authority.as_ref(),
        audit: &held.audit,
        again: true,
        has_operators: held.has_operators,
    };
    let entries = bootstrap::entries(raw, cfg).await.map_err(|e| text(&e))?;
    let missing = entries.into_iter().filter(|(_, is_there)| !is_there);
    let missing: Vec<_> = missing.map(|(entry, _)| entry).collect();
    let waiting = bootstrap::waiting(to, cfg).await.map_err(|e| text(&e))?;
    let lost = lost(&history, raw).await?;
    let is_clean =
        unsigned.is_empty() && missing.is_empty() && waiting.is_empty() && lost.is_empty();
    let mut lines = Vec::new();
    if is_clean {
        say(format!(
            "ok: IAMS has written every record in the store ({genuine})"
        ));
    } else {
        let other_key = records::is_of_another_key(raw, &held.records).await;
        if other_key.map_err(|e| text(&e))? {
            say(format!("note: {OF_ANOTHER_KEY}\n"));
        }
        let known = (&held.records, &history);
        lines = list(cfg, raw, &unsigned, known, &lost).await?;
        lines.extend(missing.iter().map(|entry| format!("missing      {entry}")));
        lines.extend(waiting.iter().map(|entry| format!("new          {entry}")));
        lines.iter().for_each(|line| say(line.clone()));
    }
    let now = SystemClock.now();
    // As the store has it, so that it is the same the next time.
    let more = in_full(&cfg.fingerprint, &unsigned, &lost).map_err(|e| text(&e))?;
    let theirs = unsigned.of_somebody_else(&held.records);
    let ways_in = match (theirs.is_empty(), said.with_ways_in) {
        (true, _) => "",
        (false, true) => "kept",
        (false, false) => WAYS_IN_TAKEN,
    };
    if ways_in == WAYS_IN_TAKEN {
        say(format!(
            "\nWhoever has signed these accounts may know their passwords, or have added keys. So \
             with --accept, they lose their passwords, passkeys, authenticator apps and recovery \
             codes, and their owners need an invitation: {}. If it was another instance that nobody \
             here has heard of yet, start IAMS here for a minute first. If you know that it was IAMS, \
             for example because you have put back a very old copy of the store, leave that out with \
             --with-sign-in-methods.",
            theirs.join(", ")
        ));
        unsigned.take_ways_in(&held.records, now);
    }
    if !said.accept {
        explain(cfg, &unsigned, [&missing, &waiting], &lost, say);
        return Ok(());
    }

    if !is_clean && !said.while_others_run {
        runtime::nobody_else_runs(raw).await?;
    }
    operators::are_everywhere(&log, raw, &keeper, now).await?;
    let act = Act::new(Command::SignRecords)
        .about(WAYS_IN, ways_in)
        .list(&lines, more.as_bytes());
    let pass = Gate::new(&log, &cfg.server.issuer).pass(act, &said.approvals, now)?;
    pass.record(&held.audit, now)?;
    if is_clean {
        return accept_policies(&held, store, cfg).await;
    }
    // If this is interrupted, a start must not go on with it: by then, there may
    // be more in the store.
    let authority = held.authority.as_ref();
    authority.nothing_to_sign().map_err(|e| text(&e))?;
    let count = unsigned.to_string();
    let mut teller = Teller::new(cfg, &keeper, raw);
    if !unsigned.is_empty() {
        let by = (Some(&pass), &mut teller);
        let signed = runtime::sign_records(raw, &held, unsigned, by, now).await;
        signed.map_err(|e| text(&e))?;
    }
    say(format!("\nok: signed {count}"));
    for event in compared::accepted(&lost) {
        held.audit.record(now, event).map_err(|e| text(&e))?;
    }
    if !missing.is_empty() || !waiting.is_empty() {
        let created = bootstrap::apply(to, cfg, now).await;
        created.map_err(|e| text(&e))?;
        let accepted = bootstrap::sources(to, cfg, now).await;
        accepted.map_err(|e| text(&e))?;
        teller.all().await?;
        say(format!("ok: created {}", missing.len() + waiting.len()));
    }
    accept_policies(&held, store, cfg).await?;
    authority.open_for_business().map_err(|e| text(&e))
}

/// What is in the configuration file and in the records, and not only their names. And all
/// that is lost, of which only the first ones are listed.
fn in_full(file: &str, unsigned: &Unsigned, lost: &[Finding]) -> serde_json::Result<String> {
    let records = (&unsigned.users, &unsigned.roles, &unsigned.clients);
    let records = serde_json::to_string(&records)?;
    Ok(format!("{file}\n{records}\n{lost:?}"))
}

/// What the store has, and what it doesn't have any more.
async fn list(
    cfg: &Config,
    raw: &dyn Store,
    unsigned: &Unsigned,
    known: (&VerifyingKey, &History),
    lost: &[Finding],
) -> Result<Vec<String>, String> {
    fn signed(
        (key, history): (&VerifyingKey, &History),
        record: &impl records::Record,
    ) -> &'static str {
        match (is_genuine(key, record), history.refused(record)) {
            (false, _) => "",
            (true, Some(true)) => ", signed with a copy of the master key",
            (true, _) => ", signed by nobody knows whom",
        }
    }
    let zone = &runtime::time_zone(cfg);
    let mut lines = Vec::new();
    for role in &unsigned.roles {
        let permissions: Vec<_> = role.permissions.iter().map(ToString::to_string).collect();
        lines.push(format!(
            "role         {:?}: {}{}",
            role.name,
            permissions.join(", "),
            signed(known, role),
        ));
    }
    let mut names = BTreeMap::new();
    for tenant in raw.list_tenants().await.map_err(|e| text(&e))? {
        let roles = raw.list_roles(tenant.id).await.map_err(|e| text(&e))?;
        names.extend(roles.into_iter().map(|role| (role.id, role.name)));
    }
    for user in &unsigned.users {
        let roles: Vec<_> = user.roles.iter().filter_map(|r| names.get(r)).collect();
        lines.push(format!(
            "account      {:?}: e-mail {:?}, roles {roles:?}, {} passkey(s), created {}{}",
            user.username,
            user.email.as_deref().unwrap_or("-"),
            user.mfa.passkeys.len(),
            when::describe(user.created_at, zone),
            signed(known, user),
        ));
    }
    for client in &unsigned.clients {
        lines.push(format!(
            "application  {:?}: {:?}, sends people to {:?}{}",
            client.client_id,
            client.name,
            client.redirect_uris,
            signed(known, client),
        ));
    }
    for finding in lost.iter().take(MOST_LOST) {
        let name = finding.name.as_deref().unwrap_or("?");
        let last = finding.versions.last();
        let last = last.map_or_else(|| "?".into(), |v| when::describe(v.at, zone));
        let what = match finding.what {
            Difference::Older => "older",
            _ => "gone",
        };
        lines.push(format!(
            "{what:<12} {} {name:?} ({}), last changed {last}",
            finding.kind, finding.id,
        ));
    }
    if lost.len() > MOST_LOST {
        lines.push(format!("... and {} more", lost.len() - MOST_LOST));
    }
    Ok(lines)
}

fn explain(
    cfg: &Config,
    unsigned: &Unsigned,
    [missing, waiting]: [&[String]; 2],
    lost: &[Finding],
    say: &mut dyn FnMut(String),
) {
    if !unsigned.is_empty() {
        say(format!(
            "\nIAMS has not written {unsigned}, and ignores them. Nothing was changed. If you know \
             every one of them, run this again with --accept."
        ));
    }
    if !missing.is_empty() {
        say(format!(
            "\nThe configuration file has {} that the store doesn't have. With --accept, they are \
             created as they are in the file, with the passwords from there.",
            missing.len()
        ));
    }
    if !waiting.is_empty() {
        say(format!(
            "\n{} of these are new in the configuration file and don't count yet, because there are \
             operators. They do with --accept and the approval of the operators.",
            waiting.len()
        ));
    }
    if !lost.is_empty() {
        say(format!(
            "\nThe audit log has {} that the store doesn't have, or only an older version. If you \
             have taken them out yourself, or put back an older copy of the store, say so with \
             --accept. If not, somebody else can write to the store.",
            lost.len(),
        ));
        if lost.iter().any(|f| f.what == Difference::Older) {
            say(
                "The older versions count from the next start on, also without --accept: passwords \
                 that were replaced and passkeys that were removed since then work again. If \
                 somebody has broken in, they may know the old ones. What was disabled, signed out \
                 or taken away stays so."
                    .into(),
            );
        }
        if cfg.storage.backend == Backend::Postgres {
            say(
                "Stop all instances that use this database first, not only the one on this machine: \
                 the others still remember the later versions."
                    .into(),
            );
        }
    }
}

/// The organisations in the store are those that the policies are meant for.
async fn accept_policies(held: &Held, raw: Arc<dyn Store>, cfg: &Config) -> Result<(), String> {
    let (records, audit) = (held.records.clone(), held.audit.clone());
    let store = GuardedStore::new(raw, records, audit, Arc::new(SystemClock));
    let done = policies::apply(&store, held.authority.as_ref(), cfg, true).await;
    done.map(drop).map_err(|e| text(&e))
}

/// What the store should have, going by the audit log.
async fn lost(history: &History, raw: &dyn Store) -> Result<Vec<Finding>, String> {
    let contents = records::everything(raw).await.map_err(|e| text(&e))?;
    let mut lost = history.compare(&contents);
    lost.retain(|f| f.what != Difference::NeverSeen);
    Ok(lost)
}

/// `iams enable-account`. Says what has come of it.
pub async fn enable_account(
    cfg: &Config,
    key: MasterKeyFrom,
    tenant: Option<&str>,
    name: &str,
    approvals: &[String],
) -> Result<String, String> {
    let username = validate::username(name).map_err(|e| text(&e))?;
    let opened = runtime::open_keys(KeySettings::of_a_command(cfg, key));
    let (held, keeper) = opened.map_err(|e| text(&e))?;
    if held.signed != Signed::Completely {
        return Err("start the server first: it still has to prepare the store".into());
    }
    let raw = runtime::open_store(cfg, None).await;
    let (raw, clock) = (raw.map_err(|e| text(&e))?, Arc::new(SystemClock));
    let store = GuardedStore::new(raw, held.records.clone(), held.audit.clone(), clock);
    let (slug, user) = find_account(&store, tenant, &username).await?;
    records::is_ours(&keeper, &user)?;
    let (now, authority) = (SystemClock.now(), &held.authority);
    let off_at = authority.switched_off_at(Box::new(user.clone()));
    if user.is_active() && off_at.map_err(|e| text(&e))?.is_none_or(|at| now < at) {
        return Ok(format!(
            "{slug}/{username} is enabled already; nothing was changed"
        ));
    }
    let roles = store.list_roles(user.tenant_id).await;
    let roles = roles.map_err(|e| text(&e))?;
    roles
        .iter()
        .try_for_each(|r| records::is_ours(&keeper, r))?;
    let act = Act::new(Command::EnableAccount)
        .about("account", format!("{slug}/{username}"))
        .about("administrator", is_admin(&user, &roles, now))
        .about("id", user.id);
    let log = own_log(cfg)?;
    operators::are_everywhere(&log, &store, &keeper, now).await?;
    let pass = Gate::new(&log, &cfg.server.issuer).pass(act, approvals, now)?;
    pass.record(&held.audit, now)?;
    let mut enabled = user.clone();
    Opening::Enable.apply(&mut enabled, now);
    let signed = authority.change_user(Some(Box::new(user)), Box::new(enabled), Proof::Setup);
    let user = signed.map_err(|e| text(&e))?;
    let event = Event::new("system", ACCOUNT_ENABLED, Outcome::Success)
        .tenant(user.tenant_id)
        .target(user.id)
        .detail("username", &username);
    let event = pass.mark(event);
    held.audit.record(now, event).map_err(|e| text(&e))?;
    Teller::new(cfg, &keeper, &store).all().await?;
    store.update_user(*user).await.map_err(|e| text(&e))?;
    Ok(format!("enabled {slug}/{username}"))
}

#[cfg(test)]
mod tests {
    use iams_core::store::RecordKind as Kind;

    use super::*;

    /// Operators approve all of it, and not only what fits into the list.
    #[test]
    fn nothing_is_left_out_of_what_they_approve() {
        let lost = |last: &str| {
            let ids = (0..MOST_LOST).map(|n| n.to_string());
            let ids = ids.chain([last.to_string()]);
            let lost = ids.map(|id| Finding {
                kind: Kind::Account,
                id,
                name: None,
                what: Difference::Gone,
                serial: 0,
                fingerprint: String::new(),
                versions: Vec::new(),
            });
            lost.collect::<Vec<_>>()
        };
        let nothing = Unsigned::default();
        let of = |file, last| in_full(file, &nothing, &lost(last)).unwrap();
        assert_eq!(of("a", "alice"), of("a", "alice"));
        assert_ne!(of("a", "alice"), of("a", "bob"));
        assert_ne!(of("a", "alice"), of("b", "alice"));
    }
}
