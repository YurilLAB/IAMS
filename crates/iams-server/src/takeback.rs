//! `iams take-back`, for the day after a break-in.
//!
//! Lists what was done since then, and undoes what lets somebody in. The key keeper has
//! signed all of that and written it down, whatever the server says, so this goes by the
//! audit log and by what the records themselves say. Nothing is deleted: accounts are
//! switched off and applications are of no use any more, so whatever was in order can be had
//! again.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::path::PathBuf;
use std::sync::Arc;

use iams_audit::{Event, Outcome, Record};
use iams_core::clock::{Clock, SystemClock};
use iams_core::model::{ClientKind, OAuthClient, Role, Tenant, User};
use iams_core::password::PasswordHasher;
use iams_core::{RoleId, Store};
use iams_crypto::{b64, random};
use iams_oidc::authority::aftermath::{Aftermath, Undone, Uses, cut_off};
use iams_oidc::authority::{Authority, GuardedStore, LocalAuthority, Proof, Signed};
use iams_oidc::defence::TAKEN_BACK;
use jiff::tz::TimeZone;

use crate::config::Config;
use crate::keystore::MasterKeyFrom;
use crate::operators::{self, Act, Command, Gate, Pass};
use crate::others::Teller;
use crate::runtime::{self, Hashing, Held, KeySettings};
use crate::{bootstrap, keystore, records, when};

/// What somebody wants of it.
#[derive(Debug, Clone, Default)]
pub struct Wanted {
    /// Since when the intruder may have been there, as Unix time.
    pub since: u64,
    /// Do it, and don't only say so.
    pub accept: bool,
    /// What the operators have sent back, if there are any.
    pub approvals: Vec<String>,
    /// Other instances may go on in the meantime.
    pub while_others_run: bool,
    /// Accounts, roles and applications that are in order, as they are listed.
    pub keep: BTreeSet<String>,
    /// Administrators and systems whose changes were their own.
    pub keep_by: BTreeSet<String>,
    /// Audit logs of the other instances.
    pub logs: Vec<PathBuf>,
}

/// Something in the store, by the name it is listed under.
struct Named<T> {
    name: String,
    before: T,
    undone: Undone<T>,
}

/// What there is to do.
#[derive(Default)]
struct Plan {
    roles: Vec<Named<Role>>,
    accounts: Vec<Named<User>>,
    applications: Vec<Named<OAuthClient>>,
    /// Requests for an approval: the ID, and what it is about.
    requests: Vec<(String, String)>,
    /// Accounts in use that stay as they are, but for their sign-ins.
    used: Vec<(String, User)>,
    /// Nobody has used these, and nothing about them is undone, but somebody should know
    /// what has happened to them.
    others: Vec<(String, User)>,
}

fn text(e: &dyn fmt::Display) -> String {
    e.to_string()
}

/// Run it. `say` gets what somebody should read, line by line.
pub async fn run(
    cfg: &Config,
    master_key: MasterKeyFrom,
    wanted: &Wanted,
    say: &mut dyn FnMut(String),
) -> Result<(), String> {
    let now = SystemClock.now();
    if wanted.since > now {
        return Err("--intruder-since is a time to come".into());
    }
    // This waits for the server to be gone.
    let settings = KeySettings::of_a_command(cfg, master_key.clone());
    let (held, authority) = runtime::open_keys(settings).map_err(|e| text(&e))?;
    if held.signed != Signed::Completely {
        return Err("start the server first: it still has to prepare the store".into());
    }
    let logs = read_logs(cfg, &master_key, wanted)?;
    let raw = runtime::open_store(cfg, None).await;
    let raw = raw.map_err(|e| text(&e))?;
    let ends = raw.audit_ends().await.map_err(|e| text(&e))?;
    let clock = Arc::new(SystemClock);
    let store = GuardedStore::new(raw, held.records.clone(), held.audit.clone(), clock);
    let zone = runtime::time_zone(cfg);

    let keep_by = who(&store, &wanted.keep_by).await?;
    let mut aftermath = Aftermath::since(wanted.since, keep_by);
    logs.iter().for_each(|log| aftermath.read(log));
    look_for_forged(&mut aftermath, &store, &authority).await?;
    about_the_logs(&authority, wanted, &logs, &ends, &zone, say);

    let hasher = Hashing::new(cfg, std::num::NonZeroUsize::MIN).hasher();
    let hasher = hasher.map_err(|e| text(&e))?;
    let plan = plan(&store, cfg, &aftermath, wanted, &hasher, now).await?;
    let mut lines = Vec::new();
    list(&store, &aftermath, &plan, &mut |line| {
        lines.push(line.clone());
        say(line);
    })
    .await?;
    let systems = cfg.tenants.iter().flat_map(|t| &t.provisioning);
    let systems: Vec<_> = systems.map(|p| p.name.as_str()).collect();
    if !systems.is_empty() {
        say(format!(
            "tokens       that the server sees whenever somebody uses them, so give these systems \
             new ones: {}",
            systems.join(", ")
        ));
    }
    if !wanted.accept {
        say(String::new());
        say(
            "Nothing was changed. If something in this list is in order, name it with --keep, or \
             whoever has done it with --keep-by. Then run this again with --accept."
                .into(),
        );
        return Ok(());
    }
    // Somebody could leave their own accounts out.
    let kept = wanted.keep.iter().map(|name| ("kept", name));
    let kept = kept.chain(wanted.keep_by.iter().map(|name| ("kept, by", name)));
    lines.splice(0..0, kept.map(|(what, name)| format!("{what:<12} {name}")));
    let act = Act::new(Command::TakeBack)
        .about("since", wanted.since)
        .list(&lines, plan.ids().as_bytes());
    let own = logs.first().map_or(&[][..], Vec::as_slice);
    if !wanted.while_others_run {
        runtime::nobody_else_runs(&store).await?;
    }
    operators::are_everywhere(own, &store, &authority, now).await?;
    let pass = Gate::new(own, &cfg.server.issuer).pass(act, &wanted.approvals, now)?;
    pass.record(&held.audit, now)?;
    // What the other instances have signed is genuine, so changes can go on from there.
    for log in &logs[1..] {
        authority.learn_from(log).map_err(|e| text(&e))?;
    }
    let mut teller = Teller::new(cfg, &authority, &store);
    let count = plan
        .carry_out(&store, &held, (&pass, &mut teller), now)
        .await?;
    say(String::new());
    say(format!("ok: took back {count}"));
    say(format!(
        "Before you start the servers again, put this under [security] in the configuration \
         file of every instance, or the intruder's sign-ins still count:\n\n    \
         sign_ins_since = \"{at}\"\n    alarms_since = \"{at}\"\n\nIf nobody is left who can \
         enable the others, `iams enable-account` can.",
        at = in_settings(now, &zone)
    ));
    Ok(())
}

fn in_settings(now: u64, zone: &TimeZone) -> String {
    let at = i64::try_from(now).ok();
    let at = at.and_then(|s| jiff::Timestamp::from_second(s).ok());
    let at = at.unwrap_or_default().to_zoned_datetime(zone.clone());
    at.strftime("%Y-%m-%dT%H:%M:%S%:z").to_string()
}

fn read_logs(
    cfg: &Config,
    master_key: &MasterKeyFrom,
    wanted: &Wanted,
) -> Result<Vec<Vec<Record>>, String> {
    let secrets = keystore::load_existing_secrets(&cfg.server.data_dir, master_key);
    let key = secrets.map_err(|e| text(&e))?.audit_key;
    let own = runtime::audit_path(&cfg.server.data_dir);
    let read = |path: &PathBuf| {
        let log = key.with(|key| iams_audit::verify_jsonl(key, path));
        let log = log.map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(log.0)
    };
    std::iter::once(&own)
        .chain(&wanted.logs)
        .map(read)
        .collect()
}

/// Whatever somebody else has signed, whenever that was. The list says what is in there now, and
/// all of it goes.
async fn look_for_forged(
    aftermath: &mut Aftermath,
    store: &dyn Store,
    keeper: &LocalAuthority,
) -> Result<(), String> {
    fn look<R: records::Record>(aftermath: &mut Aftermath, keeper: &LocalAuthority, all: &[R]) {
        // Another instance may have signed it that nobody here has heard of, and its log is there.
        let is_forged = |r: &&R| !keeper.has_made(*r) && !aftermath.has_signed(*r);
        let forged: Vec<_> = all.iter().filter(is_forged).collect();
        for one in forged {
            aftermath.was_made_by_somebody_else(one.describe().1);
        }
    }
    let all = records::everything(store).await.map_err(|e| text(&e))?;
    look(aftermath, keeper, &all.users);
    look(aftermath, keeper, &all.roles);
    look(aftermath, keeper, &all.clients);
    Ok(())
}

/// The audit log has IDs of administrators, but names of other systems.
async fn who(store: &dyn Store, names: &BTreeSet<String>) -> Result<BTreeSet<String>, String> {
    let mut found = BTreeSet::new();
    let tenants = store.list_tenants().await.map_err(|e| text(&e))?;
    for name in names {
        let mut ids = Vec::new();
        for tenant in &tenants {
            let local = name.strip_prefix(&format!("{}/", tenant.slug));
            let user = store
                .user_by_username(tenant.id, local.unwrap_or(name))
                .await;
            ids.extend(user.map_err(|e| text(&e))?.map(|u| u.id.to_string()));
        }
        match ids.as_slice() {
            // Whatever it is, somebody of that name has signed nothing.
            [] => found.insert(name.clone()),
            [id] => found.insert(id.clone()),
            _ => {
                return Err(format!(
                    "more than one organisation has an account {name:?}; say which, as in \
                     organisation/{name}"
                ));
            }
        };
    }
    Ok(found)
}

/// Whether there is enough to go by.
fn about_the_logs(
    authority: &LocalAuthority,
    wanted: &Wanted,
    logs: &[Vec<Record>],
    ends: &[String],
    zone: &TimeZone,
    say: &mut dyn FnMut(String),
) {
    if let Some(first) = logs.first().and_then(|log| log.first())
        && first.ts > wanted.since
    {
        say(format!(
            "note: the audit log here begins only on {}; for what was signed before that, nobody \
             can say who it was, so all of it is in this list",
            when::describe(first.ts, zone)
        ));
    }
    for (name, records, at) in authority.other_logs(logs, ends) {
        if at >= wanted.since {
            say(format!(
                "note: another instance has an audit log ({name}) that had {records} records on \
                 {}; without it, nobody can say who has done what there, and --keep-by doesn't \
                 count for it. Copy its audit.jsonl to this machine and name it with --log",
                when::describe(at, zone)
            ));
        }
    }
}

async fn plan(
    store: &dyn Store,
    cfg: &Config,
    aftermath: &Aftermath,
    wanted: &Wanted,
    hasher: &PasswordHasher,
    now: u64,
) -> Result<Plan, String> {
    let entries = bootstrap::entries(store, cfg).await;
    let entries = entries.map_err(|e| text(&e))?;
    let configured: BTreeSet<String> = entries.into_iter().map(|(entry, _)| entry).collect();
    let mut keep = wanted.keep.clone();
    let mut plan = Plan::default();
    for Tenant { id, slug, .. } in store.list_tenants().await.map_err(|e| text(&e))? {
        // As it is listed, or without the organisation.
        let mut is_kept = |name: &str| {
            let full = format!("{slug}/{name}");
            wanted.keep.contains(name) | wanted.keep.contains(&full) && {
                keep.remove(name);
                keep.remove(&full);
                true
            }
        };
        let mut roles = BTreeMap::<RoleId, (String, bool)>::new();
        for role in store.list_roles(id).await.map_err(|e| text(&e))? {
            let is_configured = configured.contains(&bootstrap::role(&slug, &role.name));
            let is_kept = is_kept(&role.name);
            let is_suspect = !is_kept && aftermath.is_suspect_role(&role, is_configured);
            roles.insert(role.id, (role.name.clone(), is_suspect));
            if !is_kept && let Some(undone) = aftermath.role(&role, is_configured) {
                plan.roles.push(Named {
                    name: format!("{slug}/{}", role.name),
                    before: role,
                    undone,
                });
            }
        }
        for user in store.list_users(id).await.map_err(|e| text(&e))? {
            let is_configured = configured.contains(&bootstrap::account(&slug, &user.username));
            let name = format!("{slug}/{}", user.username);
            let undone = aftermath.account(&user, is_configured, &roles, now);
            match undone.filter(|_| !is_kept(&user.username)) {
                Some(undone) => plan.accounts.push(Named {
                    name,
                    before: user,
                    undone,
                }),
                None if aftermath.uses().contains_key(&user.id) => plan.used.push((name, user)),
                None if !aftermath.also(&user).is_empty() => plan.others.push((name, user)),
                None => {}
            }
        }
        for client in store.list_clients(id).await.map_err(|e| text(&e))? {
            let entry = bootstrap::application(&slug, &client.client_id);
            let secret = || unknown_secret(hasher);
            let undone = aftermath.application(&client, configured.contains(&entry), secret);
            if let Some(undone) = undone
                && !is_kept(&client.client_id)
            {
                plan.applications.push(Named {
                    name: format!("{slug}/{}", client.client_id),
                    before: client,
                    undone,
                });
            }
        }
        for request in store.list_change_requests(id).await.map_err(|e| text(&e))? {
            if request.asked_at >= wanted.since {
                plan.requests
                    .push((request.id, format!("{slug}/{}", request.user_id)));
            }
        }
    }
    if let Some(name) = keep.first() {
        // Better than to disable somebody because of a typing error.
        return Err(format!(
            "--keep {name:?}: there is nothing of that name to take back"
        ));
    }
    Ok(plan)
}

/// The hash of something that nobody gets to see, for an application that needs another secret.
pub(crate) fn unknown_secret(hasher: &PasswordHasher) -> String {
    let secret = b64::encode(*random::bytes::<32>());
    hasher.hash(&secret).expect("it is short enough")
}

async fn list(
    store: &dyn Store,
    aftermath: &Aftermath,
    plan: &Plan,
    say: &mut dyn FnMut(String),
) -> Result<(), String> {
    for (attempt, times) in aftermath.alarms() {
        say(format!(
            "alarm        somebody tried to {attempt} ({} times)",
            times.len()
        ));
    }
    for (who, things) in aftermath.by() {
        let user = match who.parse() {
            Ok(id) => store.user(id).await.map_err(|e| text(&e))?,
            Err(_) => None,
        };
        let who = user.as_ref().map_or(who, |u| &u.username);
        say(format!(
            "changes by   {who:?}: {things} account(s), role(s) or application(s)"
        ));
    }
    for role in &plan.roles {
        say(format!("role         {:?}: {}", role.name, role.undone));
    }
    for account in &plan.accounts {
        let also = also(aftermath, &account.before);
        say(format!(
            "account      {:?}: {}{also}",
            account.name, account.undone
        ));
    }
    for application in &plan.applications {
        let name = &application.before.name;
        say(format!(
            "application  {:?} ({name:?}): {}",
            application.name, application.undone
        ));
    }
    for (_, about) in &plan.requests {
        say(format!(
            "request      for an approval, about {about}: withdrawn"
        ));
    }
    for (name, user) in &plan.used {
        let uses = aftermath.uses().get(&user.id).cloned().unwrap_or_default();
        let also = also(aftermath, user);
        say(format!(
            "in use       {name:?}: {}{also}",
            describe(&uses, user)
        ));
    }
    for (name, user) in &plan.others {
        let also = aftermath.also(user).join(" and ");
        say(format!("not undone   {name:?}: it {also}"));
    }
    let mut seen = Vec::new();
    for id in aftermath.applications() {
        let client = store.client(id).await.map_err(|e| text(&e))?;
        let has_secret = |c: &OAuthClient| matches!(c.kind, ClientKind::Confidential { .. });
        let is_new = plan.applications.iter().any(|a| a.before.client_id == *id);
        seen.extend(
            client
                .filter(|c| has_secret(c) && !is_new)
                .map(|c| c.client_id),
        );
    }
    if !seen.is_empty() {
        say(format!(
            "secrets      that the server has seen, so give these applications new ones: {}",
            seen.join(", ")
        ));
    }
    let mut theirs = Vec::new();
    for id in aftermath.with_sessions_of_their_own() {
        let client = store.client(id).await.map_err(|e| text(&e))?;
        theirs.push(format!(
            "{:?}",
            client.map_or_else(|| id.clone(), |c| c.name)
        ));
    }
    if !theirs.is_empty() {
        say(format!(
            "sessions     in applications that only know SAML, which hear of no sign-out, so end \
             them there: {}",
            theirs.join(", ")
        ));
    }
    Ok(())
}

fn also(aftermath: &Aftermath, user: &User) -> String {
    let also = aftermath.also(user);
    if also.is_empty() {
        return String::new();
    }
    format!("; it {}, which this doesn't undo", also.join(" and "))
}

fn describe(uses: &Uses, user: &User) -> String {
    let mut text = format!("{} sign-ins and tokens, which end", uses.times);
    if !uses.from.is_empty() {
        let from: Vec<_> = uses.from.iter().take(5).map(String::as_str).collect();
        let more = if uses.from.len() > 5 {
            " and others"
        } else {
            ""
        };
        text += &format!(", from {}{more}", from.join(", "));
    }
    if uses.with_password {
        text += "; the password was typed in that time, so it needs a new one";
        if user.mfa.is_empty() {
            text += " at once: there is no second factor";
        }
    }
    text
}

impl Plan {
    /// Everything that this is about, and in which version.
    fn ids(&self) -> String {
        let mut all = String::new();
        let mut add = |id: &dyn fmt::Display, version: &str| {
            let _ = writeln!(all, "{id} {version}");
        };
        let roles = self.roles.iter().map(|r| &r.before);
        roles.for_each(|r| add(&r.id, &r.card.signature));
        let accounts = self.accounts.iter().map(|a| &a.before);
        let used = self.used.iter().map(|(_, user)| user);
        accounts
            .chain(used)
            .for_each(|u| add(&u.id, &u.card.signature));
        let applications = self.applications.iter().map(|a| &a.before);
        applications.for_each(|c| add(&c.client_id, &c.card.signature));
        self.requests.iter().for_each(|(id, _)| add(id, ""));
        all
    }

    /// Do all of it. If it is interrupted, the next time does what is left.
    async fn carry_out(
        self,
        store: &dyn Store,
        held: &Held,
        (pass, teller): (&Pass, &mut Teller<'_>),
        now: u64,
    ) -> Result<String, String> {
        let authority = held.authority.as_ref();
        let record = |tenant, target: String, name: &str, what: &str| {
            let event = Event::new("system", TAKEN_BACK, Outcome::Success);
            let event = event.tenant(tenant).target(target);
            let event = pass.mark(event.detail("name", name).detail("what", what));
            held.audit
                .record(now, event)
                .map(drop)
                .map_err(|e| text(&e))
        };
        let count = format!(
            "{} account(s), {} role(s) and {} application(s), and ended the sign-ins of {} more",
            self.accounts.len(),
            self.roles.len(),
            self.applications.len(),
            self.used.len()
        );
        for Named {
            name,
            before,
            undone,
        } in self.roles
        {
            let signed = authority.sign_role(undone.after.clone(), Proof::Setup);
            let signed = signed.map_err(|e| text(&e))?;
            teller.in_time().await?;
            store.update_role(signed).await.map_err(|e| text(&e))?;
            record(
                before.tenant_id,
                before.id.to_string(),
                &name,
                &undone.to_string(),
            )?;
        }
        for Named {
            name,
            before,
            undone,
        } in self.accounts
        {
            let (tenant, id, what) = (before.tenant_id, before.id, undone.to_string());
            let before = (!undone.is_forged).then_some(before);
            change_user((store, teller), authority, before, undone.after).await?;
            record(tenant, id.to_string(), &name, &what)?;
        }
        for Named {
            name,
            before,
            undone,
        } in self.applications
        {
            let (tenant, id) = (before.tenant_id, before.client_id.clone());
            let what = undone.to_string();
            let before = (!undone.is_forged).then_some(before);
            let signed = authority.change_client(before, undone.after, Proof::Setup);
            let signed = signed.map_err(|e| text(&e))?;
            teller.in_time().await?;
            store.update_client(signed).await.map_err(|e| text(&e))?;
            record(tenant, id, &name, &what)?;
        }
        for (id, _) in self.requests {
            store
                .delete_change_request(&id)
                .await
                .map_err(|e| text(&e))?;
        }
        for (_, user) in self.used {
            let mut after = user.clone();
            cut_off(&mut after, now);
            change_user((store, teller), authority, Some(user), after).await?;
        }
        teller.all().await?;
        Ok(count)
    }
}

async fn change_user(
    (store, teller): (&dyn Store, &mut Teller<'_>),
    authority: &dyn Authority,
    before: Option<User>,
    after: User,
) -> Result<(), String> {
    let id = after.id;
    let signed = authority.change_user(before.map(Box::new), Box::new(after), Proof::Setup);
    let signed = signed.map_err(|e| text(&e))?;
    teller.in_time().await?;
    store.update_user(*signed).await.map_err(|e| text(&e))?;
    let ended = store.revoke_user_tokens(id).await;
    ended.map(drop).map_err(|e| text(&e))
}
