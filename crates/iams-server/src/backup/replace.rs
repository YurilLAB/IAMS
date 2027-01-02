//! `iams replace-master-key`: go on with a new master key right here, and make every
//! instance stop trusting the old one.
//!
//! Whoever has a copy of the master key can sign and open whatever IAMS can, as long as there
//! is anybody who trusts it. So that has to end everywhere, and at once. The operators
//! approve it, and their order goes into the store: every key keeper that finds it there puts
//! on record that its master key doesn't count any more, and ends (see [`crate::orders`]).
//! Nothing starts with that key again.
//!
//! Then this does what somebody else would do with a backup, [`super::rekey`]: the old keys say
//! for the last time what is genuine, and everything is sealed and signed anew. All of it is
//! made in the folder `next`. The store gets it at one moment, and then the files change
//! places, so the machine may stop anywhere: the same command goes on, and IAMS doesn't start
//! before that. What was there before is kept in a folder of its own.
//!
//! The other instances wait like new ones. They get the new key once somebody has approved
//! them again, see [`crate::letters`].

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use iams_audit::{AuditLog, Event, Record};
use iams_core::{Clock, Contents, Portable, Store, SystemClock};
use iams_crypto::VerifyingKey;
use iams_crypto::hash;
use iams_oidc::authority::orders::{opened, sealed};
use iams_oidc::authority::records::is_genuine;
use iams_oidc::authority::{LocalAuthority, Signed};
use serde::{Deserialize, Serialize};

use super::rekey::BEFORE;
use super::rekey::{self, NewKey, Old};
use super::restore::{self, Sifted, failed};
use super::{AUDIT_LOG, Backup, How, MASTER_KEY, Whole, hex, names, portable_store, sync_folder};
use crate::config::Config;
use crate::keystore::{self, MasterKeyFrom};
use crate::operators::{self, Act, Gate, Operators, Pass, Standing};
use crate::orders::{is_revoked, revoked};
use crate::others::orders_in;
use crate::put_away::{self, APPROVED, NEXT};
use crate::runtime::{self, Held, KeySettings};
use crate::{enroll, when};

/// The keys in `next` are for that, and nobody has used them yet.
const PREPARED: &str = "prepared";
/// What people are to read when all of it is done.
const REPORT: &str = "report";
/// The store has everything. This says where the old files go.
const READY: &str = "ready";
/// They are there.
const MOVING: &str = "moving";
/// Nobody needs this any more.
const DONE: &str = "next.done";
/// What was in the store.
const STORE_BEFORE: &str = "store.before.json";
/// The others hear of it within some seconds. Then they finish what they are doing.
const GONE_WITHIN: Duration = Duration::from_secs(90);

fn text(e: &dyn std::fmt::Display) -> String {
    e.to_string()
}

/// What somebody wants.
#[derive(Debug, Clone, Default)]
pub struct Wanted {
    /// Since when somebody may have been in, and where the new key goes.
    pub how: How,
    /// Nobody was in. Only the key may have been seen by somebody.
    pub nobody_was_in: bool,
    /// What the log can't explain keeps counting.
    pub keep_unexplained: bool,
    /// Logs of other instances.
    pub logs: Vec<PathBuf>,
    /// What the operators have sent back.
    pub approvals: Vec<String>,
    /// Do it. Only if there are no operators.
    pub accept: bool,
    /// Don't wait until the others have ended.
    pub while_others_run: bool,
}

impl Wanted {
    /// What the approval is for, and what can't change once it was given.
    fn what(&self) -> String {
        let what = format!(
            "{:?} {:?} {}",
            self.how.intruder_since, self.how.new_master_key, self.keep_unexplained
        );
        hex(&hash::sha256(what.as_bytes()))
    }
}

/// What is there from the moment on from which the old key doesn't count.
#[derive(Debug, Serialize, Deserialize)]
struct Approved {
    /// See [`Wanted::what`].
    what: String,
    forget_passwords: bool,
    /// What the operators have signed.
    order: Option<String>,
}

/// The folder in which everything new is made.
struct Next(PathBuf);

impl Next {
    fn has(&self, name: &str) -> bool {
        self.0.join(name).exists()
    }

    fn write(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
        // All of it, or nothing.
        let (path, part) = (self.0.join(name), self.0.join("part"));
        keystore::remove_private(&part).map_err(|e| text(&e))?;
        keystore::write_private(&part, bytes).map_err(|e| text(&e))?;
        fs::rename(&part, &path).map_err(failed(&path))?;
        sync_folder(&self.0)
    }

    fn read(&self, name: &str) -> Result<String, String> {
        let path = self.0.join(name);
        fs::read_to_string(&path).map_err(failed(&path))
    }

    fn approved(&self) -> Result<Option<Approved>, String> {
        if !self.has(APPROVED) {
            return Ok(None);
        }
        let approved = serde_json::from_str(&self.read(APPROVED)?);
        approved.map(Some).map_err(|e| text(&e))
    }

    /// Everything but the keys that the approval is for.
    fn clear(&self) -> Result<(), String> {
        let keep = [APPROVED, PREPARED, MASTER_KEY, "keeper.key"];
        for entry in fs::read_dir(&self.0).map_err(failed(&self.0))? {
            let path = entry.map_err(failed(&self.0))?.path();
            if keep.iter().any(|name| path.ends_with(name)) {
                continue;
            }
            let removed = match path.is_dir() {
                true => fs::remove_dir_all(&path),
                false => fs::remove_file(&path),
            };
            removed.map_err(failed(&path))?;
        }
        Ok(())
    }

    /// The store has everything new. Let the files change places, and say what people should
    /// know. Can be done as often as somebody likes.
    fn finish(&self, data: &Path, say: &mut dyn FnMut(String)) -> Result<(), String> {
        if self.has(READY) {
            put_away::put_away(data, &self.read(READY)?)?;
            reached(Step::PutAway)?;
            let (from, to) = (self.0.join(READY), self.0.join(MOVING));
            fs::rename(&from, to).map_err(failed(&from))?;
            sync_folder(&self.0)?;
        }
        put_away::move_in(data, &[APPROVED, PREPARED, REPORT, MOVING])?;
        reached(Step::MovedIn)?;
        let report = self.read(REPORT)?;
        // At one moment: what is left of this folder would say that there is something to do.
        let done = data.join(DONE);
        if done.exists() {
            fs::remove_dir_all(&done).map_err(failed(&done))?;
        }
        fs::rename(&self.0, &done).map_err(failed(&self.0))?;
        sync_folder(data)?;
        fs::remove_dir_all(&done).map_err(failed(&done))?;
        say(report);
        Ok(())
    }
}

/// Where a test lets the machine stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Approved,
    Ordered,
    Signed,
    Filled,
    Ready,
    PutAway,
    MovedIn,
}

#[cfg(test)]
thread_local! {
    static STOPS_AT: std::cell::Cell<Option<Step>> = const { std::cell::Cell::new(None) };
}

fn reached(step: Step) -> Result<(), String> {
    #[cfg(test)]
    if STOPS_AT.get() == Some(step) {
        STOPS_AT.set(None);
        return Err(format!("stopped: {step:?}"));
    }
    let _ = step;
    Ok(())
}

/// Everything that is needed for it.
struct Here<'a> {
    cfg: &'a Config,
    from: MasterKeyFrom,
    /// Where the new key is.
    to: MasterKeyFrom,
    wanted: &'a Wanted,
    held: Held,
    keeper: std::sync::Arc<LocalAuthority>,
    /// The only one that is open for long. Another one would look like another instance.
    store: std::sync::Arc<dyn Whole>,
    next: Next,
    /// The settings, for what is in `next`.
    there: Config,
}

/// Do it. `say` gets what somebody should read.
pub async fn replace_master_key(
    cfg: &Config,
    from: MasterKeyFrom,
    wanted: &Wanted,
    say: &mut dyn FnMut(String),
) -> Result<(), String> {
    let data = &cfg.server.data_dir;
    let next = Next(data.join(NEXT));
    if next.has(READY) || next.has(MOVING) {
        return next.finish(data, say);
    }
    let new = wanted.how.new_master_key.clone();
    let new = new.unwrap_or(NewKey::InDataFolder);
    match wanted.how.intruder_since {
        Some(since) if since > SystemClock.now() => {
            return Err("--intruder-since is a time to come".into());
        }
        None if !wanted.nobody_was_in => {
            return Err(
                "nothing was changed. Say with --intruder-since since when somebody else may have \
                 been in, in any of the machines: then what they have added doesn't count any \
                 more. A new key alone would give all of it a new signature. If nobody was in, and \
                 only the key may have been seen by somebody, say --nobody-was-in"
                    .into(),
            );
        }
        _ => {}
    }
    // This waits for the server to be gone.
    let settings = KeySettings::of_a_command(cfg, from.clone());
    let (held, keeper) = runtime::open_keys(settings).map_err(|e| text(&e))?;
    if held.signed != Signed::Completely {
        return Err("start the server first: it still has to prepare the store".into());
    }
    let mut there = cfg.clone();
    there.server.data_dir.clone_from(&next.0);
    // Who they are is for the log to say, and not for the file, which somebody may have changed.
    there.operators = None;
    let here = Here {
        cfg,
        to: new.from(&from)?,
        from,
        wanted,
        held,
        keeper,
        store: portable_store(cfg).await?,
        next,
        there,
    };
    let Some((pass, forget_passwords)) = here.ask(&new, say).await? else {
        return Ok(());
    };
    here.carry_out(&new, &pass, forget_passwords, say).await?;
    drop(here.held);
    here.next.finish(data, say)
}

impl Here<'_> {
    async fn read(&self) -> Result<Backup, String> {
        let mut live = Backup::live(self.cfg, &self.from, &self.keeper).await?;
        for path in &self.wanted.logs {
            let copy = fs::read(path).map_err(failed(path))?;
            let added = live.add_log(&copy);
            added.map_err(|e| format!("{}: {e}", path.display()))?;
        }
        Ok(live)
    }

    /// What the new master key is known by.
    fn installation(&self) -> Result<(String, VerifyingKey), String> {
        let secrets = keystore::load_secrets(&self.next.0, &self.to).map_err(|e| text(&e))?;
        let key = secrets.records.verifying_key().clone();
        Ok((secrets.installation(), key))
    }

    fn act(&self, installation: &str, forget_passwords: bool) -> Result<Act, String> {
        // The identity may have been copied with the key.
        let me = match enroll::is_needed(self.cfg) {
            true => Some(enroll::identity(&self.there)?),
            false => None,
        };
        let act = Act::of_new_key(installation, &self.installation()?.0, me.as_ref());
        let act = match self.wanted.how.intruder_since {
            Some(since) => act.about("since", since),
            None => act,
        };
        let act = match forget_passwords {
            true => act.about("passwords", "forgotten"),
            false => act,
        };
        Ok(match self.wanted.keep_unexplained {
            true => act.about("unexplained", "kept"),
            false => act,
        })
    }

    /// Whether the other instances hear what the operators say.
    fn is_heard(&self, operators: Option<&Operators>) -> bool {
        operators.is_some() && runtime::hears_orders(self.cfg)
    }

    /// Show what would happen, and get somebody's approval. After this, the old key is worth
    /// nothing, and there is no way back. Nothing if nobody has said yes yet.
    async fn ask(
        &self,
        new: &NewKey,
        say: &mut dyn FnMut(String),
    ) -> Result<Option<(Pass, bool)>, String> {
        let (wanted, now) = (self.wanted, SystemClock.now());
        let live = self.read().await?;
        let log = live.newest_log();
        let old = live.secrets.installation();
        let gate = Gate::new(log, &self.cfg.server.issuer);
        if let Some(approved) = self.next.approved()? {
            if approved.what != wanted.what() {
                return Err(
                    "the master key is being replaced already: run the same command again, with \
                     the same times and options"
                        .into(),
                );
            }
            let pass = match &approved.order {
                Some(order) => gate.again(&self.act(&old, approved.forget_passwords)?, order)?,
                None if Standing::of(log).operators.is_some() => {
                    return Err(format!(
                        "the operators haven't approved what is in {}: move that folder away, and \
                         run this again",
                        self.next.0.display()
                    ));
                }
                None => Pass::nobody(),
            };
            self.is_on_record(log, &pass, now)?;
            say("Going on where it has stopped.".into());
            // That gives nobody any power, so nobody has to approve it.
            let forget = approved.forget_passwords || wanted.how.forget_passwords;
            return Ok(Some((pass, forget)));
        }
        if is_revoked(log) {
            return Err("the master key of this data folder was replaced already".into());
        }

        let zone = runtime::time_zone(self.cfg);
        say(live.describe_now(wanted.how.intruder_since, now, &zone));
        let kept = live.unexplained_but_kept(wanted.how.intruder_since);
        if !kept.is_empty() && !wanted.keep_unexplained {
            return Err(format!(
                "nothing was changed: {} are signed with the master key, but the log doesn't say \
                 that IAMS has done that: {}. Give the logs of all other instances with --log. If \
                 somebody may have been in, say since when with --intruder-since. If you know where \
                 all of them come from, run this again with --keep-unexplained",
                kept.len(),
                names(kept),
            ));
        }
        self.has_logs(&live, wanted.how.forget_passwords).await?;
        let standing = Standing::of(log);
        let operators = standing.operators.as_ref();
        if !self.is_heard(operators) && !wanted.while_others_run {
            runtime::nobody_else_runs(self.store.as_ref()).await?;
        }
        if enroll::is_needed(self.cfg) {
            enroll::counts(self.cfg, &self.from, self.store.as_ref()).await?;
        }
        operators::are_everywhere(log, self.store.as_ref(), &self.keeper, now).await?;
        if operators.is_none() && !wanted.accept {
            say(
                "Nothing was changed yet. Then everybody has to sign in again. Run this again with \
                 --accept to do it."
                    .into(),
            );
            return Ok(None);
        }

        keystore::ensure_private_dir(&self.next.0).map_err(|e| text(&e))?;
        let is_ours = self.next.has(PREPARED);
        new.check(is_ours)?;
        if !is_ours {
            self.next.write(PREPARED, b"")?;
        }
        new.make()?;
        let act = self.act(&old, wanted.how.forget_passwords)?;
        let pass = match operators {
            Some(_) => gate.pass(act, &wanted.approvals, now)?,
            None => Pass::nobody(),
        };
        let approved = Approved {
            what: wanted.what(),
            forget_passwords: wanted.how.forget_passwords,
            order: pass.order(),
        };
        let approved = serde_json::to_vec(&approved).map_err(|e| text(&e))?;
        self.next.write(APPROVED, &approved)?;
        reached(Step::Approved)?;
        self.is_on_record(log, &pass, now)?;
        Ok(Some((pass, wanted.how.forget_passwords)))
    }

    /// From then on, nothing starts with the old key here.
    fn is_on_record(&self, log: &[Record], pass: &Pass, now: u64) -> Result<(), String> {
        if is_revoked(log) {
            return Ok(());
        }
        pass.record(&self.held.audit, now)?;
        self.held
            .audit
            .record(now, revoked(pass))
            .map(drop)
            .map_err(|e| text(&e))
    }

    /// If somebody was in, they may know what was typed since, and only the log of each
    /// instance says what that was.
    async fn has_logs(&self, live: &Backup, forget_passwords: bool) -> Result<(), String> {
        let Some(since) = self.wanted.how.intruder_since.filter(|_| !forget_passwords) else {
            return Ok(());
        };
        let ends = self.store.audit_ends().await.map_err(|e| text(&e))?;
        let mut logs = live.others.clone();
        logs.push(live.newest_log().to_vec());
        let missing = self.keeper.other_logs(&logs, &ends);
        let missing: Vec<_> = missing.iter().filter(|(.., at)| *at >= since).collect();
        if missing.is_empty() {
            return Ok(());
        }
        let zone = runtime::time_zone(self.cfg);
        let list = missing.iter().map(|(name, records, at)| {
            format!(
                "\n  {name}, with {records} records on {}",
                when::describe(*at, &zone)
            )
        });
        Err(format!(
            "there are other instances whose audit logs aren't here, or not to their end:{}\nWhoever \
             was in may know the passwords that were typed there, and only those logs say whose they \
             are. Stop IAMS at each of them, so that nothing is added any more, copy audit.jsonl from \
             the data folder there to this machine, and run this again with --log and the copy. Or run it with --forget-passwords: then nobody can go on \
             with their password",
            list.collect::<String>()
        ))
    }

    async fn carry_out(
        &self,
        new: &NewKey,
        pass: &Pass,
        forget_passwords: bool,
        say: &mut dyn FnMut(String),
    ) -> Result<(), String> {
        let store = self.store.as_ref();
        let (_, key) = self.installation()?;
        let there = store.contents().await.map_err(|e| text(&e))?;
        if !is_anew(&there, &key) {
            self.stop_the_others(pass, say).await?;
            self.sign_anew(new, pass, forget_passwords, store).await?;
        }
        reached(Step::Filled)?;
        let name = put_away::name(SystemClock.now());
        self.next.write(READY, name.as_bytes())?;
        reached(Step::Ready)
    }

    /// Tell them, if they listen, and wait until they are gone.
    async fn stop_the_others(
        &self,
        pass: &Pass,
        say: &mut dyn FnMut(String),
    ) -> Result<(), String> {
        let store: &dyn Store = self.store.as_ref();
        if let Some(order) = pass.order().filter(|_| runtime::hears_orders(self.cfg)) {
            let secrets = keystore::load_existing_secrets(&self.cfg.server.data_dir, &self.from);
            let seal = secrets.map_err(|e| text(&e))?.seal;
            let there = orders_in(store).await.map_err(|e| text(&e))?;
            if !opened(&seal, &there).contains(&order) {
                let order = sealed(&seal, &order);
                let given = store.give_order(&order, SystemClock.now()).await;
                given.map_err(|e| text(&e))?;
            }
            say(
                "Every other instance hears now that the master key doesn't count any more, and \
                 ends."
                    .into(),
            );
        }
        reached(Step::Ordered)?;
        if self.wanted.while_others_run {
            return Ok(());
        }
        let began = Instant::now();
        loop {
            let others = store.others_here().await.map_err(|e| text(&e))?;
            if others.is_empty() {
                return Ok(());
            }
            if began.elapsed() >= GONE_WITHIN {
                return Err(format!(
                    "something is still using the database, from {}. If it is an instance of IAMS, \
                     stop it there. If it is nothing of yours, somebody has the password of the \
                     database: change it. Then run this again, and it goes on here. If that one has \
                     to go on, say --while-others-run",
                    others.join(", ")
                ));
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    /// Nobody changes anything any more. Everything goes from the old key to the new one.
    async fn sign_anew(
        &self,
        new: &NewKey,
        pass: &Pass,
        forget_passwords: bool,
        store: &dyn Portable,
    ) -> Result<(), String> {
        // The others may have gone on for hours since somebody has asked for the approval.
        let live = self.read().await?;
        self.has_logs(&live, forget_passwords).await?;
        let (data, now) = (&self.cfg.server.data_dir, SystemClock.now());
        let how = How {
            forget_passwords,
            new_master_key: Some(new.clone()),
            ..self.wanted.how.clone()
        };
        let sifted = restore::sift_live(&live, how.intruder_since, self.wanted.keep_unexplained);
        let before = serde_json::to_vec(&live.contents).map_err(|e| text(&e))?;
        let path = data.join(STORE_BEFORE);
        keystore::remove_private(&path).map_err(|e| text(&e))?;
        keystore::write_private(&path, &before).map_err(|e| text(&e))?;

        self.next.clear()?;
        let (contents, held) = rekey::sign_anew(&live, &self.there, &self.to, &sifted, &how)?;
        self.begin_the_log(&held.audit, live.newest_log(), pass, now)?;
        // What the store has must be in the log, or it would be older than the store.
        let log = self.next.0.join(AUDIT_LOG);
        let synced = fs::File::open(&log).and_then(|log| log.sync_all());
        synced.map_err(failed(&log))?;
        let old = self.next.0.join(BEFORE);
        fs::remove_dir_all(&old).map_err(failed(&old))?;
        let report = self.report(&live, new, &sifted, &contents, &how, now);
        self.next.write(REPORT, report.as_bytes())?;
        reached(Step::Signed)?;
        let replaced = store.replace(contents).await;
        replaced.map_err(|e| {
            format!(
                "cannot change what the store has, and nothing in it was changed: {e}. Once that \
                 works, run this again, and it goes on here"
            )
        })
    }

    /// Whose approval counts from now on, and whose it had.
    fn begin_the_log(
        &self,
        audit: &AuditLog,
        log: &[Record],
        pass: &Pass,
        now: u64,
    ) -> Result<(), String> {
        let record = |event: Event| audit.record(now, event).map(drop).map_err(|e| text(&e));
        if let Some(event) = pass.event() {
            record(event)?;
        }
        let Some(operators) = Standing::of(log).operators else {
            return Ok(());
        };
        let operators = match enroll::is_needed(self.cfg) {
            // No order from before that counts any more.
            true => {
                let only = BTreeSet::from([enroll::identity(&self.there)?]);
                operators.only_here(only, now)
            }
            false => operators,
        };
        record(operators::set_by_new_key(&operators, pass))
    }

    fn report(
        &self,
        live: &Backup,
        new: &NewKey,
        sifted: &Sifted,
        contents: &Contents,
        how: &How,
        now: u64,
    ) -> String {
        let mut says = format!(
            "ok: IAMS has a new master key here, and the old one is worth nothing any more. Nobody \
             is signed in. {} account(s) are switched off, and {} record(s) were left out.\n",
            sifted.off(),
            sifted.left_out(),
        );
        says.push_str(&restore::says(live, self.cfg, sifted, contents, how));
        says.push_str(&restore::who_else_can_open(live, self.cfg, how));
        let old = Old::Here {
            folder: put_away::name(now),
        };
        says.push_str(&rekey::says(live, self.cfg, new, contents, how, &old));
        says
    }
}

/// Whether an earlier attempt has done that: it gives the store everything at one moment, and
/// nobody else has the new key.
fn is_anew(there: &Contents, key: &VerifyingKey) -> bool {
    there.users.iter().any(|u| is_genuine(key, u))
        || there.roles.iter().any(|r| is_genuine(key, r))
        || there.clients.iter().any(|c| is_genuine(key, c))
}

#[cfg(test)]
mod tests {
    use iams_core::password::PasswordHasher;
    use iams_crypto::operator::OperatorSecret;

    use super::*;
    use crate::isolation::Outside;

    const ALL: [Step; 7] = [
        Step::Approved,
        Step::Ordered,
        Step::Signed,
        Step::Filled,
        Step::Ready,
        Step::PutAway,
        Step::MovedIn,
    ];

    struct Machine {
        cfg: Config,
        _folder: tempfile::TempDir,
    }

    impl Machine {
        /// One that has run.
        async fn new(more: &str) -> Self {
            let folder = tempfile::tempdir().unwrap();
            let data = folder.path().join("data");
            let hash = PasswordHasher::new(64, 1, 1).unwrap().hash("first");
            let settings = format!(
                "[server]\nissuer = \"http://localhost:1\"\ndata_dir = {data:?}\nisolation = \
                 \"off\"\n[security]\nadmin_require_mfa = false\nbreached_passwords = \
                 \"off\"\n{more}[[tenants]]\nslug = \"acme\"\nname = \"Acme\"\n[[tenants.roles]]\nname = \
                 \"boss\"\npermissions = [\"iams:*\"]\n[[tenants.users]]\nusername = \
                 \"alice\"\npassword_hash = {:?}\nroles = [\"boss\"]\n",
                hash.unwrap()
            );
            let mut cfg = Config::parse(&settings).unwrap();
            let sec = &mut cfg.security;
            (sec.argon2_memory_kib, sec.argon2_iterations) = (64, 1);
            let one = Self {
                cfg,
                _folder: folder,
            };
            one.start().await.unwrap();
            one
        }

        fn data(&self) -> &Path {
            &self.cfg.server.data_dir
        }

        async fn start(&self) -> Result<(), String> {
            let one = std::num::NonZeroUsize::MIN;
            let settings = KeySettings::new(&self.cfg, MasterKeyFrom::Folder, one);
            let (held, _) = runtime::open_keys(settings).map_err(|e| text(&e))?;
            let outside = Outside::Here(Box::default());
            let running = runtime::build(&self.cfg, held, outside, None, one).await;
            running.map(drop).map_err(|e| text(&e))
        }

        async fn replace(&self, wanted: &Wanted) -> Result<String, String> {
            let mut said = String::new();
            let mut say = |line: String| said = format!("{said}{line}\n");
            replace_master_key(&self.cfg, MasterKeyFrom::Folder, wanted, &mut say).await?;
            Ok(said)
        }

        fn key(&self) -> Vec<u8> {
            fs::read(self.data().join(MASTER_KEY)).unwrap()
        }

        async fn contents(&self) -> Contents {
            let store = portable_store(&self.cfg).await.unwrap();
            store.contents().await.unwrap()
        }

        /// Everything is there, with the new key, and nothing is left of the work.
        async fn has_gone_on(&self, before: &[u8]) {
            assert_ne!(self.key(), before);
            let from = MasterKeyFrom::Folder;
            let secrets = keystore::load_existing_secrets(self.data(), &from).unwrap();
            let there = self.contents().await;
            let key = secrets.records.verifying_key();
            assert_eq!((there.users.len(), there.roles.len()), (1, 1));
            assert!(is_genuine(key, &there.users[0]) && is_genuine(key, &there.roles[0]));
            assert!(there.users[0].password_hash.is_some());
            for name in [NEXT, DONE] {
                assert!(!self.data().join(name).exists(), "{name}");
            }
            let old = self.data().join(put_away::name(SystemClock.now()));
            assert_eq!(fs::read(old.join(MASTER_KEY)).unwrap(), before);
            for name in [AUDIT_LOG, STORE_BEFORE, "signing", "records.signed"] {
                assert!(old.join(name).exists(), "{name}");
                assert!(!old.join(format!("{name}.2")).exists(), "{name}");
            }
            self.start().await.unwrap();
        }
    }

    fn accept() -> Wanted {
        Wanted {
            nobody_was_in: true,
            accept: true,
            ..Wanted::default()
        }
    }

    /// The machine may stop anywhere, also twice. The same command goes on, IAMS doesn't start
    /// before that, and nothing is lost.
    #[tokio::test]
    async fn it_goes_on_wherever_it_has_stopped() {
        for (n, first) in ALL.into_iter().enumerate() {
            let mut later: Vec<_> = ALL.into_iter().skip(n).map(Some).chain([None]).collect();
            // Those come once.
            later.retain(|s| *s != Some(first) || ![Step::Approved, Step::Ready].contains(&first));
            for second in later {
                let one = Machine::new("").await;
                let before = one.key();
                for stop in [Some(first), second].into_iter().flatten() {
                    STOPS_AT.set(Some(stop));
                    let stopped = one.replace(&accept()).await;
                    assert_eq!(stopped, Err(format!("stopped: {stop:?}")));
                    let why = one.start().await.unwrap_err();
                    assert!(why.contains("being replaced here"), "{stop:?}: {why}");
                }
                let said = one.replace(&accept()).await.unwrap();
                assert!(said.contains("has a new master key"), "{said}");
                one.has_gone_on(&before).await;
            }
        }
    }

    /// Whatever was approved goes on, and nothing else.
    #[tokio::test]
    async fn what_was_approved_does_not_change_on_the_way() {
        let operator = OperatorSecret::generate();
        let operators = format!("[operators]\nkeys = [\"{}\"]\n", operator.public());
        let one = Machine::new(&operators).await;
        let before = one.key();
        // Nobody gets around them.
        let asked = one.replace(&accept()).await.unwrap_err();
        let request = asked
            .split_whitespace()
            .find(|w| w.starts_with("iams_request_"));
        let now = SystemClock.now();
        let approval = operators::approve(request.unwrap(), &operator, now).unwrap();
        let with = |change: &dyn Fn(&mut Wanted)| {
            let mut wanted = Wanted {
                approvals: vec![approval.clone()],
                ..accept()
            };
            change(&mut wanted);
            wanted
        };
        // They have read something else.
        let others: [&dyn Fn(&mut Wanted); 3] = [
            &|w| w.keep_unexplained = true,
            &|w| w.how.forget_passwords = true,
            &|w| {
                w.nobody_was_in = false;
                w.how.intruder_since = Some(now);
            },
        ];
        for other in others {
            let refused = one.replace(&with(other)).await.unwrap_err();
            assert!(refused.contains("approved"), "{refused}");
            one.start().await.unwrap();
        }
        assert_eq!(one.key(), before);

        STOPS_AT.set(Some(Step::Ordered));
        one.replace(&with(&|_| ())).await.unwrap_err();
        for other in [others[0], others[2]] {
            let refused = one.replace(&with(other)).await.unwrap_err();
            assert!(refused.contains("being replaced already"), "{refused}");
        }
        // By now, the approval is used, and nobody has to type it again. Somebody may have
        // thought of more in the meantime that takes something away.
        let mut wanted = accept();
        wanted.how.forget_passwords = true;
        one.replace(&wanted).await.unwrap();
        let alice = one.contents().await.users.remove(0);
        assert!(alice.password_hash.is_none());
        one.start().await.unwrap();

        // Whoever looks at the logs finds whose approval it had.
        let old = one.data().join(put_away::name(now)).join(AUDIT_LOG);
        let logs = [old, one.data().join(AUDIT_LOG)];
        let read = |path: &PathBuf| {
            iams_audit::parse_jsonl(&*fs::read(path).unwrap())
                .unwrap()
                .0
        };
        let [old, new] = [read(&logs[0]), read(&logs[1])];
        for log in [&old, &new] {
            let standing = Standing::of(log);
            assert_eq!(standing.operators.as_ref(), one.cfg.operators().as_ref());
            assert!(
                standing.unapproved.is_empty(),
                "{:?} {log:#?}",
                standing.unapproved
            );
            let approved = log.iter().filter(|r| r.action == "system.approved");
            assert_eq!(approved.count(), 1);
        }
        assert!(is_revoked(&old) && !is_revoked(&new));
        assert_eq!(new[0].action, "system.master_key_replaced");
    }

    /// Whoever goes on may not know all that somebody else has typed.
    #[tokio::test]
    async fn what_takes_something_away_is_not_forgotten_on_the_way() {
        let one = Machine::new("").await;
        let mut wanted = accept();
        wanted.how.forget_passwords = true;
        STOPS_AT.set(Some(Step::Approved));
        one.replace(&wanted).await.unwrap_err();
        one.replace(&accept()).await.unwrap();
        let alice = one.contents().await.users.remove(0);
        assert!(alice.password_hash.is_none());
    }

    #[tokio::test]
    async fn somebody_else_can_not_go_on_with_it() {
        let operator = OperatorSecret::generate();
        let operators = format!("[operators]\nkeys = [\"{}\"]\n", operator.public());
        let one = Machine::new(&operators).await;
        // They can write to the folder, but they can't sign.
        let next = Next(one.data().join(NEXT));
        keystore::ensure_private_dir(&next.0).unwrap();
        let approved = Approved {
            what: accept().what(),
            forget_passwords: false,
            order: None,
        };
        let approved = serde_json::to_vec(&approved).unwrap();
        next.write(APPROVED, &approved).unwrap();
        let refused = one.replace(&accept()).await.unwrap_err();
        assert!(refused.contains("haven't approved"), "{refused}");
        fs::remove_dir_all(&next.0).unwrap();
        one.start().await.unwrap();
    }
}
