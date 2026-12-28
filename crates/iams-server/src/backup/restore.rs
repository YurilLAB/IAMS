//! Go on from a backup, in an empty folder and an empty store.
//!
//! It never writes over anything, so whoever restores by mistake loses nothing. If it
//! is interrupted, the same command goes on. Until it is done, IAMS doesn't start.

use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use iams_audit::{Event, Outcome};
use iams_core::{Clock, Contents, Portable, SystemClock};
use iams_oidc::authority::compared::{self, Kind};
use iams_oidc::authority::records::is_genuine;
use iams_oidc::authority::{LocalAuthority, held_until};
use iams_oidc::defence::BACKUP_RESTORED;

use super::{AUDIT_LOG, Backup, MASTER_KEY, SIGNING, hex, portable_store, sync_folder};
use crate::config::{Backend, Config};
use crate::confine::store_dir;
use crate::keystore::{self, MasterKeyFrom};
use crate::runtime::{self, KeySettings, RESTORING};
use crate::when;

/// A new disk has this folder, and nothing in it.
const LOST_AND_FOUND: &str = "lost+found";

/// Go on from this backup. What was made or changed at `since` or later may be the work
/// of somebody else: those accounts are switched off, and everything else is left out.
/// Says what else the operator should know.
pub async fn restore(
    backup: &Backup,
    cfg: &Config,
    master_key: MasterKeyFrom,
    since: Option<u64>,
) -> Result<String, String> {
    let data = &cfg.server.data_dir;
    let has_key_elsewhere = is_the_same_key(backup, &master_key)?;
    let begun = Begun::here(backup, data, since)?;
    if !begun.is_there && cfg.storage.backend == Backend::File {
        // To open this store is to make a folder for it.
        begun.write()?;
    }
    let store = portable_store(cfg).await?;
    let there = store.contents().await.map_err(|e| e.to_string())?;
    let is_filled = begun.is_there && !there.is_empty() && is_ours(&there, backup);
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
        write_files(backup, data, !has_key_elsewhere)?;
    }
    let mut settings = KeySettings::of_a_command(cfg, master_key);
    // One for each account would take long, and only the end matters here.
    settings.audit_fsync = false;
    let (held, authority) = runtime::open_restored_keys(settings).map_err(|e| e.to_string())?;
    let sync_log = || {
        let path = data.join(AUDIT_LOG);
        let synced = fs::File::open(&path).and_then(|log| log.sync_all());
        synced.map_err(failed(&path))
    };
    if !is_filled {
        let contents = without_what_was_taken(backup, &authority, &sifted)?;
        // What the store has must be in the log, or it would be older than the store.
        sync_log()?;
        fill(store.as_ref(), contents).await?;
    }

    // Whatever the log has and the backup doesn't: the operator knows that now.
    let there = store.contents().await.map_err(|e| e.to_string())?;
    for event in compared::accepted(&backup.history().compare(&there)) {
        let recorded = held.audit.record(SystemClock.now(), event);
        recorded.map_err(|e| e.to_string())?;
    }
    let event = Event::new("system", BACKUP_RESTORED, Outcome::Success)
        .target(&backup.digest)
        .detail("made_at", backup.about.made_at)
        .detail("switched_off", sifted.off.len())
        .detail("left_out", sifted.left_out);
    let event = match since {
        Some(since) => event.detail("intruder_since", since),
        None => event,
    };
    let recorded = held.audit.record(SystemClock.now(), event);
    recorded.map_err(|e| e.to_string())?;
    sync_log()?;
    fs::remove_file(&begun.mark).map_err(failed(&begun.mark))?;
    sync_folder(data)?;
    Ok(says(backup, cfg, &sifted))
}

fn failed(path: &Path) -> impl Fn(std::io::Error) -> String + use<> {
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
    fn here(backup: &Backup, data: &Path, since: Option<u64>) -> Result<Self, String> {
        let is_something = |name: &std::ffi::OsStr| name != LOST_AND_FOUND;
        let logs = backup.others.iter().chain([&backup.longer]);
        let logs = logs.filter_map(|log| log.last().map(|r| r.mac.as_str()));
        let logs: Vec<_> = logs.collect();
        let how = format!("{since:?} {logs:?}");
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
fn is_ours(there: &Contents, backup: &Backup) -> bool {
    let key = backup.secrets.records.verifying_key();
    let tenants = |all: &Contents| all.tenants.iter().map(|t| t.id).collect::<BTreeSet<_>>();
    there.unreadable == 0
        && tenants(there) == tenants(&backup.contents)
        && there.users.iter().all(|u| is_genuine(key, u))
        && there.roles.iter().all(|r| is_genuine(key, r))
        && there.clients.iter().all(|c| is_genuine(key, c))
}

/// Everything but the store. What an earlier attempt has left goes first.
fn write_files(backup: &Backup, data: &Path, with_master_key: bool) -> Result<(), String> {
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
struct Sifted {
    /// What goes into the store.
    contents: Contents,
    /// IDs of accounts that nobody can use until somebody enables them.
    off: BTreeSet<String>,
    left_out: usize,
}

fn sift(backup: &Backup, since: Option<u64>) -> Sifted {
    let mut contents = backup.genuine();
    let suspects = since.map_or_else(Vec::new, |since| {
        backup.history().signed_since(since, &contents)
    });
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

fn without_what_was_taken(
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

fn says(backup: &Backup, cfg: &Config, sifted: &Sifted) -> String {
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
    let users: Vec<_> = users.cloned().collect();
    if super::administrators(&users, &sifted.contents.roles, SystemClock.now()).is_empty() {
        says.push_str(
            "warning: there is no administrator who can sign in. Once you are sure of one of \
             them, run `iams enable-account NAME`.\n",
        );
    }
    let (log, rules, now) = (backup.newest_log(), &cfg.security, SystemClock.now());
    if let Some(until) = held_until(log, rules.alarm_hold_secs, rules.alarms_since, now) {
        says.push_str(&format!(
            "warning: there was an alarm shortly before, so until {} no administrator can create \
             an account, give a role or change an application. Once you know what it was, end \
             that with alarms_since in [security]. `iams enable-account` works all the same.\n",
            when::describe(until, &runtime::time_zone(cfg)),
        ));
    }
    says
}
