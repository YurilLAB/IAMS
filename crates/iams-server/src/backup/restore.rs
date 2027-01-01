//! Go on from a backup, in an empty folder and an empty store.
//!
//! It never writes over anything, so whoever restores by mistake loses nothing. If it
//! is interrupted, the same command goes on. Until it is done, IAMS doesn't start.

use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use iams_audit::{Event, Outcome, Record};
use iams_core::model::User;
use iams_core::{Clock, Contents, Portable, SystemClock};
use iams_crypto::VerifyingKey;
use iams_crypto::locked::PublicHalf;
use iams_oidc::authority::compared::{self, Finding, Kind};
use iams_oidc::authority::records::is_genuine;
use iams_oidc::authority::{LocalAuthority, held_until};
use iams_oidc::defence::BACKUP_RESTORED;

use super::rekey::{self, NewKey, Old};
use super::{AUDIT_LOG, Backup, MASTER_KEY, SIGNING, hex, portable_store, sync_folder};
use crate::config::{Backend, Config};
use crate::confine::store_dir;
use crate::keystore::{self, MasterKeyFrom};
use crate::operators::{Operators, Standing, set_by_restore};
use crate::runtime::{self, KeySettings, RESTORING};
use crate::{administrators, enroll, when};

/// A new disk has this folder, and nothing in it.
const LOST_AND_FOUND: &str = "lost+found";

/// How to go on from a backup.
#[derive(Debug, Clone, Default)]
pub struct How {
    /// What was made or changed at this time or later may be the work of somebody else:
    /// those accounts are switched off, and everything else is left out.
    pub intruder_since: Option<u64>,
    /// Somebody else may have the old master key.
    pub new_master_key: Option<NewKey>,
    /// Then they may know every password, too. Nobody can go on with theirs.
    pub forget_passwords: bool,
    /// From now on, the operators in the configuration file approve commands, whoever did
    /// before.
    pub operators_anew: bool,
}

/// Go on from this backup. The settings have the master key in `configured`. Says what
/// else the operator should know.
pub async fn restore(
    backup: &Backup,
    cfg: &Config,
    configured: MasterKeyFrom,
    how: &How,
) -> Result<String, String> {
    let (data, since) = (&cfg.server.data_dir, how.intruder_since);
    let (master_key, has_key_elsewhere) = match &how.new_master_key {
        Some(new) => (new.from(&configured)?, true),
        None => {
            let is_same = is_the_same_key(backup, &configured)?;
            (configured, is_same)
        }
    };
    let mut operators = whose_approval(backup, cfg, how)?;
    if enroll::is_needed(cfg) && cfg.server.keeper_key.is_some() {
        // Better now than in the middle of it.
        enroll::identity(cfg)?;
    }
    let begun = Begun::here(backup, data, how)?;
    if let Some(new) = &how.new_master_key {
        new.check(begun.is_there)?;
    }
    if !begun.is_there && cfg.storage.backend == Backend::File {
        // To open this store is to make a folder for it.
        begun.write()?;
    }
    let store = portable_store(cfg).await?;
    let there = store.contents().await.map_err(|e| e.to_string())?;
    let key = match how.new_master_key {
        None => Some(backup.secrets.records.verifying_key().clone()),
        // An earlier attempt has made it, or nothing is signed with it.
        Some(_) => {
            let secrets = keystore::load_existing_secrets(data, &master_key).ok();
            secrets.map(|s| s.records.verifying_key().clone())
        }
    };
    let is_filled =
        begun.is_there && !there.is_empty() && key.is_some_and(|key| is_ours(&there, backup, &key));
    if !is_filled && !there.is_empty() {
        return Err(
            "there is something in the store already. This never writes over anything: restore \
             into an empty database (or another storage.schema)"
                .into(),
        );
    }
    let sifted = sift(backup, since);
    if !is_filled {
        begun.write()?;
    }
    let sync_log = || {
        let path = data.join(AUDIT_LOG);
        let synced = fs::File::open(&path).and_then(|log| log.sync_all());
        synced.map_err(failed(&path))
    };
    let (contents, held) = match &how.new_master_key {
        Some(new) if !is_filled => {
            clear(data)?;
            new.make()?;
            let (contents, held) = rekey::sign_anew(backup, cfg, &master_key, &sifted, how)?;
            (Some(contents), held)
        }
        Some(_) => (None, rekey::open(cfg, &master_key)?.0),
        None => {
            if !is_filled {
                clear(data)?;
                write_files(backup, data, !has_key_elsewhere)?;
            }
            let mut settings = KeySettings::of_a_command(cfg, master_key);
            // One for each account would take long, and only the end matters here.
            settings.audit_fsync = false;
            let opened = runtime::open_restored_keys(settings);
            let (held, authority) = opened.map_err(|e| e.to_string())?;
            let contents = match is_filled {
                true => None,
                false => Some(without_what_was_taken(backup, &authority, &sifted)?),
            };
            (contents, held)
        }
    };
    if let Some(contents) = contents {
        // What the store has must be in the log, or it would be older than the store.
        sync_log()?;
        fill(store.as_ref(), contents).await?;
    }

    let there = store.contents().await.map_err(|e| e.to_string())?;
    let is_anew = how.new_master_key.is_some();
    if !is_anew {
        // Whatever the log has and the backup doesn't: the operator knows that now.
        for event in compared::accepted(&backup.history().compare(&there)) {
            let recorded = held.audit.record(SystemClock.now(), event);
            recorded.map_err(|e| e.to_string())?;
        }
    }
    let mut event = Event::new("system", BACKUP_RESTORED, Outcome::Success)
        .target(&backup.digest)
        .detail("made_at", backup.about.made_at)
        .detail("switched_off", sifted.off.len())
        .detail("left_out", sifted.left_out);
    if let Some(since) = since {
        event = event.detail("intruder_since", since);
    }
    if is_anew {
        event = event.detail("master_key", "new");
    }
    let recorded = held.audit.record(SystemClock.now(), event);
    recorded.map_err(|e| e.to_string())?;
    if enroll::is_needed(cfg) {
        // Those from before are gone, and the key of this one is new. Whoever restores a
        // backup has everything anyway.
        let only = BTreeSet::from([enroll::identity(cfg)?]);
        operators = operators.or_else(|| cfg.operators());
        operators = operators.map(|all| all.only_here(only, SystemClock.now()));
    }
    let mut to_do = None;
    if let Some(operators) = operators {
        // Right after that. Nowhere else it would count without an approval.
        let event = set_by_restore(&operators);
        let recorded = held.audit.record(SystemClock.now(), event);
        recorded.map_err(|e| e.to_string())?;
        to_do = administrators::what_to_do(&operators);
    }
    sync_log()?;
    let mut says = says(backup, cfg, &sifted, &there, how);
    if let Some(to_do) = to_do {
        says.push_str(&format!("\n{to_do}\n"));
    }
    says.push_str(&who_else_can_open(backup, cfg, how));
    if let Some(new) = &how.new_master_key {
        rekey::tidy_up(backup, data)?;
        says.push_str(&rekey::says(backup, cfg, new, &there, how, &Old::Backup));
    }
    fs::remove_file(&begun.mark).map_err(failed(&begun.mark))?;
    sync_folder(data)?;
    Ok(says)
}

/// Who approves commands from now on, if that has to go on record. An intruder who could
/// write to the log may have named themselves, and somebody who can only change the
/// configuration file must not get any further with a backup.
fn whose_approval(backup: &Backup, cfg: &Config, how: &How) -> Result<Option<Operators>, String> {
    let log = backup.newest_log();
    let before = |r: &&Record| how.intruder_since.is_none_or(|since| r.ts < since);
    let until: Vec<_> = log.iter().take_while(before).cloned().collect();
    let (then, now) = (Standing::of(&until).operators, Standing::of(log).operators);
    // Which instances there are changes in any case, see above.
    let wanted = cfg.operators().map(|wanted| wanted.beside(then.as_ref()));
    let of = |all: Option<&Operators>| all.map_or_else(|| "none".into(), Operators::in_full);
    if wanted != then && !how.operators_anew {
        return Err(format!(
            "nothing was restored: the operators of this installation were {}{}. The configuration \
             file here has {}. If those are the right ones from now on, run this again with \
             --operators-anew",
            of(then.as_ref()),
            match how.intruder_since {
                Some(_) => ", going by what the log said before somebody else may have been in",
                None => "",
            },
            of(wanted.as_ref())
        ));
    }
    // With a new master key there is a new log, which knows of nobody.
    let now = now.filter(|_| how.new_master_key.is_none());
    if wanted.is_none() && (then.is_some() || now.is_some()) {
        return Err(
            "nothing was restored: there were operators, and without any, whoever is at the \
             machine could use every command. Name some under [operators]"
                .into(),
        );
    }
    Ok(wanted.filter(|wanted| now.as_ref() != Some(wanted)))
}

pub(super) fn failed(path: &Path) -> impl Fn(std::io::Error) -> String + use<> {
    let path = path.display().to_string();
    move |e| format!("{path}: {e}")
}

/// Whether this machine has the master key somewhere else than in the data folder. Then
/// it has to be the right one.
fn is_the_same_key(backup: &Backup, from: &MasterKeyFrom) -> Result<bool, String> {
    match from.get().map_err(|e| e.to_string())? {
        None => Ok(false),
        Some(key) if *key == *backup.master_key => Ok(true),
        Some(_) => Err(format!(
            "here, the master key comes from {from}, and it is another one than that of the \
             backup. Take that setting out for now: then the master key of the backup goes into \
             the data folder"
        )),
    }
}

/// An attempt to restore, which leaves a mark in the data folder until it is done.
struct Begun {
    mark: std::path::PathBuf,
    /// Which backup, and how.
    what: String,
    /// Whether an earlier attempt has left it.
    is_there: bool,
}

impl Begun {
    /// Look for one. Fails if there is anything else.
    fn here(backup: &Backup, data: &Path, how: &How) -> Result<Self, String> {
        let is_something = |name: &std::ffi::OsStr| name != LOST_AND_FOUND;
        let logs = backup.others.iter().chain([&backup.longer]);
        let logs = logs.filter_map(|log| log.last().map(|r| r.mac.as_str()));
        let logs: Vec<_> = logs.collect();
        let how = format!("{how:?} {logs:?}");
        let how = hex(&iams_crypto::hash::sha256(how.as_bytes()));
        let begun = Self {
            mark: data.join(RESTORING),
            what: format!("{} {how}\n", backup.digest),
            is_there: false,
        };
        let entries = match fs::read_dir(data) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(begun),
            entries => {
                let names = entries.map_err(failed(data))?.flatten();
                names.filter(|e| is_something(&e.file_name())).count()
            }
        };
        match fs::read_to_string(&begun.mark) {
            Ok(there) if there == begun.what => Ok(Self {
                is_there: true,
                ..begun
            }),
            // The machine has stopped in the middle of the very first step.
            Ok(there) if entries == 1 && begun.what.starts_with(&there) => {
                fs::remove_file(&begun.mark).map_err(failed(&begun.mark))?;
                Ok(begun)
            }
            Ok(_) => Err(format!(
                "another backup is half restored in {}, or this one with other logs or another \
                 time: run that command again, or empty the folder and the store",
                data.display()
            )),
            Err(_) if entries > 0 => Err(format!(
                "{} isn't empty. This never writes over anything: move away what is there. If \
                 somebody has broken in, you will want to look at it later",
                data.display()
            )),
            Err(_) => Ok(begun),
        }
    }

    fn write(&self) -> Result<(), String> {
        if self.mark.exists() {
            return Ok(());
        }
        let folder = self.mark.parent().unwrap_or(&self.mark);
        keystore::ensure_private_dir(folder).map_err(|e| e.to_string())?;
        keystore::write_private(&self.mark, self.what.as_bytes()).map_err(|e| e.to_string())?;
        sync_folder(folder)
    }
}

/// Whether an earlier attempt has filled the store with this backup.
fn is_ours(there: &Contents, backup: &Backup, key: &VerifyingKey) -> bool {
    let tenants = |all: &Contents| all.tenants.iter().map(|t| t.id).collect::<BTreeSet<_>>();
    there.unreadable == 0
        && tenants(there) == tenants(&backup.contents)
        && there.users.iter().all(|u| is_genuine(key, u))
        && there.roles.iter().all(|r| is_genuine(key, r))
        && there.clients.iter().all(|c| is_genuine(key, c))
}

/// Take away what an earlier attempt has left.
fn clear(data: &Path) -> Result<(), String> {
    for entry in fs::read_dir(data).map_err(failed(data))? {
        let entry = entry.map_err(failed(data))?;
        let (path, kind) = (entry.path(), entry.file_type());
        let name = entry.file_name();
        if name == RESTORING || name == LOST_AND_FOUND || path == store_dir(data) {
            continue;
        }
        let removed = match kind.map_err(failed(&path))?.is_dir() {
            true => fs::remove_dir_all(&path),
            false => fs::remove_file(&path),
        };
        removed.map_err(failed(&path))?;
    }
    Ok(())
}

/// Everything but the store.
pub(super) fn write_files(
    backup: &Backup,
    data: &Path,
    with_master_key: bool,
) -> Result<(), String> {
    let signing = data.join(SIGNING.trim_end_matches('/'));
    keystore::ensure_private_dir(&signing).map_err(|e| e.to_string())?;
    // Whoever has read the backup has seen to it that no name leads anywhere else.
    let files = backup
        .files
        .iter()
        .map(|(name, content)| (&**name, &***content));
    let key = keystore::print_master_key(&backup.master_key);
    let key = with_master_key.then(|| (MASTER_KEY, key.as_bytes()));
    for (name, content) in files.chain(key) {
        keystore::write_private(&data.join(name), content).map_err(|e| e.to_string())?;
    }
    sync_folder(&signing)?;
    sync_folder(data)
}

/// What becomes of the backup when it is restored.
pub(super) struct Sifted {
    /// What goes into the store.
    contents: Contents,
    /// IDs of accounts that nobody can use until somebody enables them.
    off: BTreeSet<String>,
    left_out: usize,
}

impl Sifted {
    pub(super) fn off(&self) -> usize {
        self.off.len()
    }

    pub(super) fn left_out(&self) -> usize {
        self.left_out
    }
}

fn sift(backup: &Backup, since: Option<u64>) -> Sifted {
    sift_by(backup, since, Vec::new())
}

/// The same for what is there now. Nobody is asked any more, so what the log can't explain
/// doesn't count, unless somebody has said that it does.
pub(super) fn sift_live(live: &Backup, since: Option<u64>, keep_unexplained: bool) -> Sifted {
    let more = match keep_unexplained {
        true => Vec::new(),
        false => live.not_explained(since),
    };
    sift_by(live, since, more)
}

fn sift_by(backup: &Backup, since: Option<u64>, more: Vec<Finding>) -> Sifted {
    let mut contents = backup.genuine();
    let mut suspects = since.map_or_else(Vec::new, |since| {
        backup.history().signed_since(since, &contents)
    });
    suspects.extend(more);
    let of = |kind| -> BTreeSet<String> {
        let all = suspects.iter().filter(|f| f.kind == kind);
        all.map(|f| f.id.clone()).collect()
    };
    let (roles, clients) = (of(Kind::Role), of(Kind::Application));
    let count = |c: &Contents| c.users.len() + c.roles.len() + c.clients.len();
    contents
        .roles
        .retain(|r| !roles.contains(&r.id.to_string()));
    contents.clients.retain(|c| !clients.contains(&c.client_id));
    Sifted {
        left_out: count(&backup.contents) - count(&contents),
        off: of(Kind::Account),
        contents,
    }
}

pub(super) fn without_what_was_taken(
    backup: &Backup,
    authority: &LocalAuthority,
    sifted: &Sifted,
) -> Result<Contents, String> {
    for log in &backup.others {
        authority.learn_from(log).map_err(|e| e.to_string())?;
    }
    let mut contents = sifted.contents.clone();
    for user in &mut contents.users {
        let switch_off = sifted.off.contains(&user.id.to_string());
        let restored = authority.restored(user.clone(), switch_off);
        *user = restored.map_err(|e| format!("account {:?}: {e}", user.username))?;
    }
    Ok(contents)
}

async fn fill(store: &dyn Portable, contents: Contents) -> Result<(), String> {
    let filled = store.fill(contents).await;
    filled.map_err(|e| format!("cannot fill the store: {e}"))
}

/// Who else can open what is backed up from now on. An intruder may have added themselves,
/// and would get every master key that there ever is.
pub(super) fn who_else_can_open(backup: &Backup, cfg: &Config, how: &How) -> String {
    let keys = cfg.backup.iter().flat_map(|b| &b.recovery_keys);
    let before = |at| how.intruder_since.is_none_or(|since| at < since);
    let made = backup.made().filter(|r| before(r.ts));
    let mut known: BTreeSet<_> = made
        .filter_map(|r| r.details.get("to"))
        .flat_map(|to| to.split(", "))
        .collect();
    if before(backup.about.made_at) {
        known.extend(backup.made_for.iter().map(String::as_str));
    }
    let new = keys.map(PublicHalf::name);
    let new: Vec<_> = new.filter(|key| !known.contains(key.as_str())).collect();
    if new.is_empty() {
        return String::new();
    }
    format!(
        "Nothing here shows that backups were made for the recovery key(s) {} {}. Whoever has \
         one of them can open every backup from now on, and has everything then. If it isn't \
         yours, take it out of the configuration file before you make another one.\n",
        new.join(", "),
        match how.intruder_since {
            Some(_) => "before somebody was in",
            None => "until now",
        }
    )
}

pub(super) fn says(
    backup: &Backup,
    cfg: &Config,
    sifted: &Sifted,
    there: &Contents,
    how: &How,
) -> String {
    let mut says = String::new();
    if backup.about.issuer != cfg.server.issuer {
        says.push_str(&format!(
            "warning: the backup is of {:?}, and the issuer here is {:?}. Applications have to \
             know that, and passkeys only work under the name that they were made for.\n",
            backup.about.issuer, cfg.server.issuer
        ));
    }
    let users = sifted.contents.users.iter();
    let users = users.filter(|u| !sifted.off.contains(&u.id.to_string()));
    let admins =
        |users: &[User]| super::administrators(users, &sifted.contents.roles, SystemClock.now());
    let on: Vec<_> = users.cloned().collect();
    // Only a new master key can have taken that away.
    let has_way_in = |u: &User| {
        let there = there.users.iter().find(|t| t.username == u.username);
        there.is_some_and(|t| t.password_hash.is_some() || !t.mfa.passkeys.is_empty())
    };
    let can: Vec<_> = on.iter().filter(|u| has_way_in(u)).cloned().collect();
    if admins(&on).is_empty() {
        says.push_str(
            "warning: there is no administrator who can sign in. Once you are sure of one of \
             them, run `iams enable-account NAME`, or `iams let-in NAME` if they need a new \
             password as well.\n",
        );
    } else if admins(&can).is_empty() {
        says.push_str(&format!(
            "warning: there is no administrator who can sign in, because none of them has a \
             password or a passkey that counts: {}. `iams let-in NAME` makes a link with which one of \
             them chooses a password.\n",
            super::names(admins(&on)),
        ));
    }
    let (log, rules, now) = (backup.newest_log(), &cfg.security, SystemClock.now());
    // With a new master key, there is a new log, which knows of no alarm. Whoever set it off
    // is in neither of them.
    if how.new_master_key.is_none()
        && let Some(until) = held_until(log, rules.alarm_hold_secs, rules.alarms_since, now)
    {
        says.push_str(&format!(
            "warning: there was an alarm shortly before, so until {} no administrator can create \
             an account, give a role or change an application. Once you know what it was, end \
             that with alarms_since in [security]. `iams enable-account` works all the same.\n",
            when::describe(until, &runtime::time_zone(cfg)),
        ));
    }
    if cfg.audit_collector.is_some() {
        says.push_str(
            "The collector of the audit log takes nothing from here until it knows the new key of \
             this instance: put what `iams collector instance` prints here into its [[instances]], \
             best with another name, and start it again.\n",
        );
    }
    says
}
