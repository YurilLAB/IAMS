//! Backups that somebody can rely on after a break-in.
//!
//! A backup is one file with everything that IAMS needs to go on somewhere else: the
//! store, the keys, the audit log and the settings. It is locked for recovery keys
//! whose secret halves are kept away from this machine (see [`iams_crypto::locked`]).
//! So whoever takes over the machine can't read earlier backups, or change them. But
//! they can make false ones from then on. That is what the digest is for: the audit
//! log has it, and so has every copy of the log that has left the machine.
//!
//! ```text
//! {"version":1,"made_at":...,"parts":[{"name":"master.key","bytes":44},...]}
//! <the parts, one after the other>
//! ```
//!
//! Who is signed in is not in there. Whoever restores a backup ends all of that.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use iams_audit::{End, Fit, Outline, Record};
use iams_core::model::{Role, User};
use iams_core::{Clock, Contents, Portable, SystemClock, rbac};
use iams_crypto::locked::{self, PublicHalf, RecoveryKey};
use iams_crypto::{b64, hash, random};
use iams_oidc::authority::compared::{Difference, Finding, History, Kind};
use iams_oidc::authority::records::{genuine_in, is_genuine};
use iams_oidc::authority::{BACKUP_MADE, BackupMade, LocalAuthority};
use jiff::tz::TimeZone;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::config::{Backend, Config};
use crate::keystore::{self, MasterKeyFrom, Secrets};
use crate::operators::Standing;
use crate::{passphrase, runtime, when};

mod rekey;
mod replace;
mod restore;

pub use rekey::NewKey;
pub use replace::{Wanted, replace_master_key};
pub use restore::{How, restore};

const PURPOSE: &str = "backup";
const VERSION: u32 = 1;

pub(crate) const MASTER_KEY: &str = "master.key";
const AUDIT_LOG: &str = "audit.jsonl";
const STORE: &str = "store";
/// The configuration file.
const SETTINGS: &str = "iams.toml";
pub(crate) const SIGNING: &str = "signing/";
/// Files of the data folder that are taken along as they are, if they are there. Not
/// since when unused days are counted: after a while without IAMS, nobody would have
/// used their account in time.
const AS_THEY_ARE: [&str; 2] = ["records.signed", "config.created"];
/// While a backup is being made, the log goes on.
const JUST_NOW_SECS: u64 = 60;
/// Names in one line.
const MOST_NAMES: usize = 20;

#[derive(Debug, Serialize, Deserialize)]
struct About {
    version: u32,
    made_at: u64,
    /// Which version of IAMS.
    made_by: String,
    issuer: String,
    /// Where the audit log ended.
    log_end: Option<End>,
    parts: Vec<Part>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Part {
    name: String,
    bytes: usize,
}

/// Whether a backup may have a part of this name. Anybody can make a file that looks
/// like a backup, and most of these become files.
pub(crate) fn is_part(name: &str) -> bool {
    let is_key = |file: &str| {
        let stem = file.strip_suffix(".json").unwrap_or_default();
        !stem.is_empty()
            && stem
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    };
    [MASTER_KEY, AUDIT_LOG, STORE, SETTINGS].contains(&name)
        || AS_THEY_ARE.contains(&name)
        || name.strip_prefix(SIGNING).is_some_and(is_key)
}

/// A store that answers every question, and can be taken along as a whole.
pub trait Whole: iams_core::store::Store + Portable {}

impl<T: iams_core::store::Store + Portable> Whole for T {}

/// The store that the settings name, to take everything along or put it back.
pub async fn portable_store(cfg: &Config) -> Result<Arc<dyn Whole>, String> {
    let store: Arc<dyn Whole> = match cfg.storage.backend {
        Backend::File => {
            let store = runtime::open_file_store(&cfg.server.data_dir);
            Arc::new(store.map_err(|e| e.to_string())?)
        }
        Backend::Postgres => {
            let database = runtime::open_database(cfg, None).await;
            Arc::new(database.map_err(|e| e.to_string())?)
        }
    };
    Ok(store)
}

/// The files with keys for signing tokens: how they are called in a backup, and what is in
/// them.
pub(crate) fn signing_keys(data: &Path) -> Result<Vec<(String, Vec<u8>)>, String> {
    let signing = data.join("signing");
    let folder = fs::read_dir(&signing).map_err(|e| format!("{}: {e}", signing.display()))?;
    let mut keys = Vec::new();
    for entry in folder {
        let path = entry.map_err(|e| e.to_string())?.path();
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let name = format!("{SIGNING}{name}");
        if is_part(&name) {
            let key = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            keys.push((name, key));
        }
    }
    Ok(keys)
}

/// A backup that was just made.
#[derive(Debug)]
pub struct Made {
    /// Where it is.
    pub path: PathBuf,
    /// For the audit log.
    pub noted: BackupMade,
    /// What is in it, and what is wrong with that.
    pub says: String,
}

/// Everything that IAMS needs, as it is at one moment.
struct Along {
    about: About,
    parts: Vec<(String, Vec<u8>)>,
    secrets: Secrets,
    log: Vec<Record>,
    /// Rows of the store that aren't in it.
    unreadable: usize,
}

async fn take_along(
    cfg: &Config,
    master_key: &MasterKeyFrom,
    settings: String,
    now: u64,
) -> Result<Along, String> {
    let data = &cfg.server.data_dir;
    let master = keystore::existing_master_key(data, master_key).map_err(|e| e.to_string())?;
    let secrets = Secrets::derive(&master).map_err(|e| e.to_string())?;
    // First the store, then the log. Whatever happens in between is in the log.
    let contents = portable_store(cfg).await?.contents().await;
    let contents = contents.map_err(|e| format!("cannot read the store: {e}"))?;
    let path = runtime::audit_path(data);
    let mut log = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    // The last line may be half written.
    log.truncate(end_of(&log));
    let read = read_log(&log, &secrets).map_err(|e| {
        format!("the audit log is broken ({e}); find out who has done that before you go on")
    });
    let (records, outline) = read?;
    let store = serde_json::to_vec(&contents).map_err(|e| e.to_string())?;
    let mut parts = vec![
        (
            MASTER_KEY.to_string(),
            keystore::print_master_key(&master).as_bytes().to_vec(),
        ),
        (STORE.into(), store),
        (AUDIT_LOG.into(), log),
        (SETTINGS.into(), settings.into_bytes()),
    ];
    for name in AS_THEY_ARE {
        let path = data.join(name);
        if path.exists() {
            let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            parts.push((name.into(), bytes));
        }
    }
    parts.extend(signing_keys(data)?);
    let about = About {
        version: VERSION,
        made_at: now,
        made_by: env!("CARGO_PKG_VERSION").into(),
        issuer: cfg.server.issuer.clone(),
        log_end: outline.end(),
        parts: Vec::new(),
    };
    Ok(Along {
        about,
        parts,
        secrets,
        log: records,
        unreadable: contents.unreadable,
    })
}

/// Make a backup. The server can go on in the meantime. `to` is a file that doesn't
/// exist yet, or a folder, and `settings` the text of the configuration file.
pub async fn make(
    cfg: &Config,
    master_key: &MasterKeyFrom,
    settings: String,
    to: &Path,
) -> Result<Made, String> {
    let keys = cfg.backup.as_ref().map(|b| &b.recovery_keys[..]);
    let keys = keys.ok_or(
        "there is no [backup] section with recovery_keys. Make a recovery key with `iams backup \
         new-key`, best on another machine",
    )?;
    let now = SystemClock.now();
    let Along {
        about,
        parts,
        secrets,
        log,
        unreadable,
    } = take_along(cfg, master_key, settings, now).await?;
    if let Some(there) = Standing::of(&log).operators {
        let others = keys.iter().filter(|key| !there.may_open_backups(key));
        let others: Vec<_> = others.map(PublicHalf::name).collect();
        if !others.is_empty() {
            return Err(format!(
                "no backup was made: the operators haven't approved the recovery key(s) {}, and \
                 whoever has one of them could open it and would have everything, the master key as \
                 well. If they are yours, use `iams operator change`. If not, somebody has got at \
                 the configuration file",
                others.join(", ")
            ));
        }
    }
    let unlocked = pack(about, &parts)?;
    drop(parts);
    let locked = locked::lock(PURPOSE, keys, &unlocked).ok_or("cannot lock the backup")?;

    // As somebody would find it one day.
    let zone = runtime::time_zone(cfg);
    let mut backup = Backup::read(&unlocked, &locked)?;
    backup.unreadable = unreadable;
    let mut says = backup.describe_contents(&zone);
    says.push_str(&backup.describe_problems(None, now, &zone));

    let path = if to.is_dir() {
        to.join(file_name(now))
    } else {
        to.to_path_buf()
    };
    write_new(&path, &locked)?;
    let noted = BackupMade {
        digest: backup.digest.clone(),
        at: now,
        bytes: locked.len() as u64,
        to: keys.iter().map(PublicHalf::name).collect(),
    };
    keystore::note_backup(&cfg.server.data_dir, &noted.line(&secrets.seal)).map_err(|e| {
        format!(
            "the backup is in {}, but the audit log won't have it: {e}",
            path.display()
        )
    })?;
    Ok(Made { path, noted, says })
}

/// `iams-20261228-053000.backup`, which sorts by time.
fn file_name(now: u64) -> String {
    let at = i64::try_from(now).ok();
    let at = at.and_then(|s| jiff::Timestamp::from_second(s).ok());
    let at = at.map(|t| t.to_zoned_datetime(TimeZone::UTC));
    let at = at.map(|t| t.strftime("%Y%m%d-%H%M%S").to_string());
    format!("iams-{}.backup", at.unwrap_or_else(|| now.to_string()))
}

/// Write a file as a whole or not at all, never over another one, and make sure that
/// the disk has kept it.
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let failed = |path: &Path| {
        let path = path.display().to_string();
        move |e: std::io::Error| format!("{path}: {e}")
    };
    let taken = || format!("{} is there already", path.display());
    if path.exists() {
        return Err(taken());
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    // What was left of an earlier attempt is not in the way.
    let part = format!(".{name}.{}.part", b64::encode(*random::bytes::<6>()));
    let part = path.with_file_name(part);
    let write = || {
        keystore::write_private(&part, bytes).map_err(|e| e.to_string())?;
        let there = fs::read(&part).map_err(failed(&part))?;
        // A disk that fails likes to do that when it matters.
        if hash::sha256(&there) != hash::sha256(bytes) {
            return Err(format!("{} is not what was written", part.display()));
        }
        // Unlike renaming, this fails if there is one by now. Not every file system
        // can do it.
        match fs::hard_link(&part, path) {
            Ok(()) => Ok(()),
            Err(_) if path.exists() => Err(taken()),
            Err(_) => fs::rename(&part, path).map_err(failed(path)),
        }
    };
    let written = write();
    let _ = fs::remove_file(&part);
    written?;
    let folder = path.parent().filter(|p| !p.as_os_str().is_empty());
    sync_folder(folder.unwrap_or(Path::new(".")))
}

/// Make sure that the disk knows which files there are.
pub(crate) fn sync_folder(folder: &Path) -> Result<(), String> {
    #[cfg(unix)]
    fs::File::open(folder)
        .and_then(|f| f.sync_all())
        .map_err(|e| format!("{}: {e}", folder.display()))?;
    #[cfg(not(unix))]
    let _ = folder;
    Ok(())
}

fn pack(mut about: About, parts: &[(String, Vec<u8>)]) -> Result<Zeroizing<Vec<u8>>, String> {
    let all = parts.iter();
    about.parts = all
        .map(|(name, content)| Part {
            name: name.clone(),
            bytes: content.len(),
        })
        .collect();
    let first = serde_json::to_vec(&about).map_err(|e| e.to_string())?;
    let bytes = parts
        .iter()
        .map(|(_, content)| content.len())
        .sum::<usize>();
    // All at once, or copies would stay behind while this grows.
    let mut packed = Zeroizing::new(Vec::with_capacity(first.len() + 1 + bytes));
    packed.extend_from_slice(&first);
    packed.push(b'\n');
    for (_, content) in parts {
        packed.extend_from_slice(content);
    }
    Ok(packed)
}

/// Take it apart. Everything has to be accounted for.
fn unpack(packed: &[u8]) -> Option<(About, BTreeMap<String, &[u8]>)> {
    let end = packed.iter().position(|b| *b == b'\n')?;
    let about: About = serde_json::from_slice(&packed[..end]).ok()?;
    let mut rest = &packed[end + 1..];
    let mut parts = BTreeMap::new();
    for part in &about.parts {
        let (content, after) = rest.split_at_checked(part.bytes)?;
        rest = after;
        if !is_part(&part.name) || parts.insert(part.name.clone(), content).is_some() {
            return None;
        }
    }
    rest.is_empty().then_some((about, parts))
}

/// The records of a log, which must be whole, and where it ended.
fn read_log(log: &[u8], secrets: &Secrets) -> Result<(Vec<Record>, Outline), String> {
    let (records, _) = iams_audit::parse_jsonl(log).map_err(|e| e.to_string())?;
    let verified = secrets
        .audit_key
        .with(|key| iams_audit::verify(key, &records));
    verified.map_err(|e| e.to_string())?;
    let outline = Outline::of(&records);
    Ok((records, outline))
}

/// A backup that has been opened, and that is whole.
#[derive(Debug)]
pub struct Backup {
    about: About,
    /// SHA-256 of the file.
    digest: String,
    master_key: Zeroizing<Vec<u8>>,
    secrets: Secrets,
    contents: Contents,
    /// Rows that somebody else has put into the tables. Only known where it is made.
    unreadable: usize,
    log: Vec<Record>,
    /// What becomes files again.
    files: BTreeMap<String, Zeroizing<Vec<u8>>>,
    settings: Zeroizing<Vec<u8>>,
    /// More of the same log, from somewhere else. It begins like that of the backup.
    longer: Vec<Record>,
    /// Logs of other instances.
    others: Vec<Vec<Record>>,
    /// Names of the recovery keys that open it.
    made_for: Vec<String>,
    /// Nobody has made one: this is what there is here now.
    is_live: bool,
    /// What another instance has signed, going by its mark.
    of_others: BTreeSet<(Kind, String)>,
}

impl Backup {
    /// Open the file `locked` with a recovery key. Fails unless it is exactly as it was
    /// made and everything in it fits together.
    pub fn open(locked: &[u8], key: &RecoveryKey) -> Result<Self, String> {
        let packed = locked::unlock(PURPOSE, key, locked).map_err(|e| e.to_string())?;
        Self::read(&packed, locked)
    }

    fn read(packed: &[u8], locked: &[u8]) -> Result<Self, String> {
        let newer = |line: &[u8]| {
            let about: serde_json::Value = serde_json::from_slice(line).ok()?;
            (about["version"].as_u64()? > u64::from(VERSION)).then_some(about["made_by"].clone())
        };
        let first = packed.split(|b| *b == b'\n').next().unwrap_or_default();
        if let Some(by) = newer(first) {
            return Err(format!(
                "this takes a newer version of IAMS: {by} has made it"
            ));
        }
        let broken = |what: &str| format!("this backup can't be used: {what}");
        let (about, mut parts) =
            unpack(packed).ok_or_else(|| broken("it isn't put together as IAMS does it"))?;
        let mut take = |name: &str| {
            let part = parts.remove(name);
            part.ok_or_else(|| broken(&format!("it has no {name}")))
        };
        let master_key = std::str::from_utf8(take(MASTER_KEY)?).ok();
        let master_key = master_key.and_then(keystore::parse_master_key);
        let master_key = master_key.ok_or_else(|| broken("its master key is none"))?;
        let secrets = Secrets::derive(&master_key).map_err(|e| broken(&e.to_string()))?;
        let contents = serde_json::from_slice(take(STORE)?);
        let contents: Contents =
            contents.map_err(|e| broken(&format!("its store is none: {e}")))?;
        let raw = take(AUDIT_LOG)?;
        let (log, outline) =
            read_log(raw, &secrets).map_err(|e| broken(&format!("its audit log: {e}")))?;
        if outline.end() != about.log_end {
            return Err(broken("its audit log ends somewhere else than it should"));
        }
        let settings = Zeroizing::new(take(SETTINGS)?.to_vec());
        let mut files: BTreeMap<_, _> = parts
            .into_iter()
            .map(|(name, content)| (name, Zeroizing::new(content.to_vec())))
            .collect();
        for (name, key) in files.iter().filter(|(name, _)| name.starts_with(SIGNING)) {
            let key = keystore::read_key(key, &secrets);
            key.map_err(|e| broken(&format!("{name}: {e}")))?;
        }
        files.insert(AUDIT_LOG.into(), Zeroizing::new(raw.to_vec()));
        Ok(Self {
            digest: hex(&hash::sha256(locked)),
            about,
            master_key,
            secrets,
            contents,
            unreadable: 0,
            log,
            files,
            settings,
            longer: Vec::new(),
            made_for: locked::made_for(locked),
            others: Vec::new(),
            is_live: false,
            of_others: BTreeSet::new(),
        })
    }

    /// What there is here now, as if somebody had made a backup and opened it again. `keeper`
    /// knows the other instances.
    async fn live(
        cfg: &Config,
        master_key: &MasterKeyFrom,
        keeper: &LocalAuthority,
    ) -> Result<Self, String> {
        let now = SystemClock.now();
        let along = take_along(cfg, master_key, String::new(), now).await?;
        let packed = pack(along.about, &along.parts)?;
        let mut live = Self::read(&packed, &packed)?;
        live.is_live = true;
        live.unreadable = along.unreadable;
        let Contents {
            users,
            roles,
            clients,
            ..
        } = &live.contents;
        let users = users.iter().filter(|u| keeper.has_made(*u));
        let roles = roles.iter().filter(|r| keeper.has_made(*r));
        let clients = clients.iter().filter(|c| keeper.has_made(*c));
        let users = users.map(|u| (Kind::Account, u.id.to_string()));
        let roles = roles.map(|r| (Kind::Role, r.id.to_string()));
        let clients = clients.map(|c| (Kind::Application, c.client_id.clone()));
        live.of_others = users.chain(roles).chain(clients).collect();
        Ok(live)
    }

    /// The configuration file.
    pub fn settings(&self) -> &[u8] {
        &self.settings
    }

    /// SHA-256 of the file, as the audit log has it.
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// Go by this copy of an audit log as well: a later one of the same log, or that of
    /// another instance with the same store. Says which it was.
    pub fn add_log(&mut self, copy: &[u8]) -> Result<String, String> {
        // It may have been copied while the server was writing.
        let copy = &copy[..end_of(copy)];
        let (records, outline) = read_log(copy, &self.secrets).map_err(|e| {
            format!("it isn't a log of the IAMS that this backup is from, or it was changed: {e}")
        })?;
        let Some(end) = outline.end() else {
            return Err("there is nothing in it".into());
        };
        let known = self.about.log_end.as_ref();
        let mut fit = known.map_or(Fit::AnotherLog, |known| outline.fits(known));
        if matches!(fit, Fit::Yes | Fit::CutOff(_)) {
            // One of the two has to be the start of the other, also if there is another
            // later copy.
            let other = Outline::of(self.newest_log());
            let agree = other.fits(&end) == Fit::Yes
                || other
                    .end()
                    .is_some_and(|other| outline.fits(&other) == Fit::Yes);
            if !agree {
                fit = Fit::Rewritten;
            }
        }
        match fit {
            Fit::Yes => {
                let more = records.len() - self.log.len().min(records.len());
                if self.newest_log().len() < records.len() {
                    let copy = Zeroizing::new(copy.to_vec());
                    self.files.insert(AUDIT_LOG.into(), copy);
                    self.longer = records;
                }
                Ok(format!(
                    "goes on after the backup, with {more} more record(s)"
                ))
            }
            Fit::CutOff(_) => Ok(
                "is from before the backup, which has a later copy of it; it changes nothing"
                    .into(),
            ),
            Fit::Rewritten => Err(format!(
                "this log ({end}) begins like that of the backup, but then disagrees with it, or \
                 with another copy, about what has happened. Somebody who has the master key has \
                 made one of them up: find out which before you go on"
            )),
            Fit::AnotherLog => {
                self.others.push(records);
                Ok("is the log of another instance; what was taken away there counts, too".into())
            }
        }
    }

    /// The newest copy of the log.
    fn newest_log(&self) -> &[Record] {
        if self.longer.is_empty() {
            &self.log
        } else {
            &self.longer
        }
    }

    fn history(&self) -> History {
        let mut history = History::default();
        history.add(self.newest_log());
        self.others.iter().for_each(|log| history.add(log));
        history
    }

    /// Whether a log that goes on after this backup says nothing about it.
    pub fn is_unknown(&self) -> bool {
        self.longer.len() > self.log.len() && !self.is_on_record()
    }

    /// Whether it is what whoever restores it thinks it is, and they have thought of
    /// everything. The error says what is missing.
    pub fn is_what(&self, said: &Said) -> Result<(), String> {
        let digest = said.digest.as_deref().map(|digest| {
            let digest = digest.trim().to_ascii_lowercase();
            digest
                .strip_prefix("sha256:")
                .unwrap_or(&digest)
                .to_string()
        });
        if let Some(digest) = digest {
            if digest != self.digest {
                return Err(format!(
                    "nothing was restored: this backup has another digest, {}. Somebody may have \
                     put it in the place of the real one",
                    self.digest
                ));
            }
        } else if !said.not_on_record {
            if self.is_unknown() {
                return Err(
                    "nothing was restored: the log goes on after this backup, and says nothing \
                     about it. Whoever was on the machine could have made a false one. If you \
                     know where it comes from, run this again with --not-on-record"
                        .into(),
                );
            }
            // Whoever has got hold of the master key can write a log that says anything.
            let was_in = said.new_master_key || said.intruder_since.is_some();
            if was_in || !self.is_on_record() {
                return Err(format!(
                    "nothing was restored: nothing here shows that this is the real backup. The \
                     public half of a recovery key is enough to make one that looks like yours, \
                     with an account of somebody else in it{}. This one has the digest\n\n    \
                     {}\n\nCompare it with what `iams backup create` said when you made it, or with \
                     a mail from IAMS{}. If it is the same, run this again with --digest and what \
                     you have found there. If there is nothing to compare it with, and you know \
                     where the file was all the time, use --not-on-record instead",
                    match was_in {
                        true => ", and the master key for a log that vouches for it",
                        false => "",
                    },
                    self.digest,
                    match was_in {
                        true => " from before the break-in",
                        false => "",
                    },
                ));
            }
        }
        if said.new_master_key && said.intruder_since.is_none() && !said.nobody_was_in {
            return Err(
                "nothing was restored: a new master key alone doesn't take back what an intruder \
                 has done. Say with --intruder-since from when on somebody else may have been in, \
                 earlier rather than later. If nobody was, and the key was only seen by somebody, \
                 say --nobody-was-in"
                    .into(),
            );
        }
        Ok(())
    }

    /// What is signed with the master key, although the log doesn't say that IAMS has done
    /// that, and would count again after restoring this with `since`.
    pub fn unexplained_but_kept(&self, since: Option<u64>) -> Vec<String> {
        self.not_explained(since).iter().map(called).collect()
    }

    fn not_explained(&self, since: Option<u64>) -> Vec<Finding> {
        let (genuine, history) = (self.genuine(), self.history());
        // What others have signed before this moment is on record here, if they are there.
        let until = self.is_live.then_some(u64::MAX);
        let mut all = history.unexplained(&genuine, until);
        all.retain(|f| !self.of_others.contains(&(f.kind, f.id.clone())));
        if since.is_some() {
            let suspects = history.unexplained(&genuine, since);
            let suspects: BTreeSet<_> = suspects.iter().map(|f| (f.kind, &*f.id)).collect();
            all.retain(|f| !suspects.contains(&(f.kind, &*f.id)));
        }
        all
    }

    fn made(&self) -> impl Iterator<Item = &Record> + Clone {
        let logs = self.others.iter().map(Vec::as_slice);
        let logs = logs.chain([self.newest_log()]).flatten();
        logs.filter(|r| r.action == BACKUP_MADE)
    }

    fn is_on_record(&self) -> bool {
        let mut made = self.made();
        made.any(|r| r.target.as_deref() == Some(&*self.digest))
    }

    /// The contents without what IAMS has not written.
    fn genuine(&self) -> Contents {
        genuine_in(self.secrets.records.verifying_key(), self.contents.clone())
    }

    /// Accounts, roles and applications that IAMS has not written. They count for
    /// nothing, there as here.
    fn foreign(&self) -> Vec<String> {
        let key = self.secrets.records.verifying_key();
        let Contents {
            users,
            roles,
            clients,
            ..
        } = &self.contents;
        let users = users.iter().filter(|u| !is_genuine(key, *u));
        let roles = roles.iter().filter(|r| !is_genuine(key, *r));
        let clients = clients.iter().filter(|c| !is_genuine(key, *c));
        users
            .map(|u| format!("account {:?}", u.username))
            .chain(roles.map(|r| format!("role {:?}", r.name)))
            .chain(clients.map(|c| format!("application {:?}", c.name)))
            .collect()
    }

    /// Everything there is to say about it.
    pub fn describe(&self, since: Option<u64>, now: u64, zone: &TimeZone) -> String {
        let mut says = self.describe_origin(now, zone);
        says.push_str(&self.describe_contents(zone));
        says.push_str(&self.describe_problems(since, now, zone));
        says.push_str(&self.describe_changes(since, zone));
        says
    }

    fn describe_origin(&self, now: u64, zone: &TimeZone) -> String {
        let About {
            made_at,
            made_by,
            issuer,
            ..
        } = &self.about;
        let mut says = String::new();
        let _ = writeln!(
            says,
            "made:         {}, {} ago, by IAMS {} for {issuer:?}",
            when::describe(*made_at, zone),
            age(now.saturating_sub(*made_at)),
            made_by.escape_debug(),
        );
        if *made_at > now {
            let _ = writeln!(
                says,
                "warning:      that is in the future; is the clock right?"
            );
        }
        let _ = writeln!(says, "digest:       {}", self.digest);
        let when = |r: &Record| {
            let at = r.details.get("made_at").and_then(|at| at.parse().ok());
            at.unwrap_or(r.ts)
        };
        if self.longer.is_empty() && self.others.is_empty() {
            says.push_str(
                "              Compare the digest with the audit log (system.backup_made), or \
                 with what `iams backup create` said then. Whoever had the machine could make a \
                 false backup, but not one with that digest.\n",
            );
        } else if self.is_on_record() {
            says.push_str("              The log says that this one was made.\n");
        } else {
            says.push_str(
                "warning:      the log says nothing about a backup with this digest. If it goes on \
                 after the backup, somebody may have made a false one.\n",
            );
        }
        let newer = self.made().filter(|r| when(r) > *made_at);
        if let Some(latest) = newer.clone().max_by_key(|r| when(r)) {
            let _ = writeln!(
                says,
                "              There are {} newer ones, the last {} ({})",
                newer.count(),
                when::describe(when(latest), zone),
                latest.target.as_deref().unwrap_or("?"),
            );
        }
        says
    }

    fn describe_contents(&self, zone: &TimeZone) -> String {
        let Contents {
            tenants,
            users,
            roles,
            clients,
            ..
        } = &self.contents;
        let mut says = String::new();
        let on = users.iter().filter(|u| u.is_active()).count();
        let _ = writeln!(
            says,
            "contents:     {} organisation(s), {} account(s) of which {} are off, {} role(s), {} \
             application(s)",
            tenants.len(),
            users.len(),
            users.len() - on,
            roles.len(),
            clients.len(),
        );
        let admins = administrators(users, roles, self.about.made_at);
        let _ = writeln!(says, "can change it: {}", names(admins));
        if let (Some(end), Some(last)) = (&self.about.log_end, self.log.last()) {
            let _ = writeln!(
                says,
                "audit log:    whole, {} record(s) until {}; it ends at {end}",
                end.records(),
                when::describe(last.ts, zone),
            );
        }
        if self.files.keys().all(|name| !name.starts_with(SIGNING)) {
            says.push_str("warning:      there is no key for tokens in it\n");
        }
        says
    }

    /// What was wrong before the backup was made, or since.
    fn describe_problems(&self, since: Option<u64>, now: u64, zone: &TimeZone) -> String {
        let mut says = String::new();
        let foreign = self.foreign();
        if !foreign.is_empty() {
            let _ = writeln!(
                says,
                "warning:      IAMS has not written {} of them, and ignores them: {}",
                foreign.len(),
                names(foreign),
            );
        }
        if self.unreadable > 0 {
            let _ = writeln!(
                says,
                "warning:      {} row(s) in the tables are nothing that IAMS knows; they are not \
                 in the backup",
                self.unreadable,
            );
        }
        // What was wrong then. Later logs have more to say, see below.
        let mut history = History::default();
        history.add(&self.log);
        let until = now.min(self.about.made_at).saturating_sub(JUST_NOW_SECS);
        let settled = |f: &Finding| f.versions.iter().any(|v| v.at <= until);
        let found: Vec<_> = history.compare(&self.contents);
        let found = found.into_iter().filter(settled);
        let (gone, older): (Vec<_>, Vec<_>) = found
            .filter(|f| f.what != Difference::NeverSeen)
            .partition(|f| f.what == Difference::Gone);
        if !gone.is_empty() {
            let _ = writeln!(
                says,
                "warning:      {} were gone from the store by then, although IAMS never deletes \
                 any: {}",
                gone.len(),
                names(gone.iter().map(called)),
            );
        }
        if !older.is_empty() {
            let _ = writeln!(
                says,
                "warning:      {} in the store were older than the audit log says. Either \
                 somebody has put back an older version, or a change couldn't be saved:",
                older.len(),
            );
            self.list(&mut says, &older, zone);
        }
        let (genuine, history) = (self.genuine(), self.history());
        let unexplained = history.unexplained(&genuine, None);
        if !unexplained.is_empty() {
            // That is so every day if there are several instances.
            let (word, who) = match self.others.is_empty() && history.has_company() {
                true => ("not certain: ", "Another instance has, or"),
                false => ("warning:     ", "If there is no other instance,"),
            };
            let _ = writeln!(
                says,
                "{word} {} are signed with the master key, but the log doesn't say that IAMS has \
                 signed them. {who} somebody else who has the master key, and then it has to be \
                 replaced: `iams backup restore --new-master-key`. (A machine that loses power can lose the last lines of the log as well.) \
                 `iams backup check` can tell if it gets the logs of all instances with --log: {}",
                unexplained.len(),
                names(unexplained.iter().map(called)),
            );
        }
        if let Some(since) = since {
            let spared = self.unexplained_but_kept(Some(since));
            if !spared.is_empty() {
                let _ = writeln!(
                    says,
                    "              {} of them were there before {}, so they count as the work of \
                     another instance, and stay as they are. If you aren't sure of that, give an \
                     earlier time, or the logs of the others: {}",
                    spared.len(),
                    when::describe(since, zone),
                    names(spared),
                );
            }
        }
        let uncertain = history.uncertain(&genuine, since);
        if uncertain > 0 {
            let _ = writeln!(
                says,
                "not certain:  {uncertain} were there before IAMS began to write down which \
                 versions there are, or before a time that you can be sure of: nobody can tell \
                 whether somebody else has signed them",
            );
        }
        says
    }

    /// What has happened since the backup, and what somebody may have done in it.
    fn describe_changes(&self, since: Option<u64>, zone: &TimeZone) -> String {
        let mut says = String::new();
        let known = self.about.log_end.map_or(0, |end| end.records());
        if self.longer.is_empty() && self.others.is_empty() {
            says.push_str(
                "since then:   unknown. If there is a later copy of the audit log anywhere, pass \
                 it with --log: IAMS then takes away again what was taken away since, and says \
                 what else is missing.\n",
            );
        } else {
            let last = self.newest_log().last().map_or(0, |r| r.ts);
            let more = (self.newest_log().len() as u64).saturating_sub(known);
            let _ = writeln!(
                says,
                "since then:   {more} more record(s) in the log, until {}",
                when::describe(last, zone),
            );
            let before = {
                let mut history = History::default();
                history.add(&self.log);
                history.compare(&self.contents)
            };
            let mut new = self.history().compare(&self.contents);
            // That was so before.
            new.retain(|f| !before.contains(f));
            let (missing, older): (Vec<_>, Vec<_>) =
                new.into_iter().partition(|f| f.what != Difference::Older);
            if !missing.is_empty() {
                let _ = writeln!(
                    says,
                    "missing:      {} were made since, and have to be made again:",
                    missing.len(),
                );
                self.list(&mut says, &missing, zone);
            }
            if !older.is_empty() {
                let _ = writeln!(
                    says,
                    "older:        {} were changed since. What was taken away is taken away again: \
                     disabled accounts, roles, sign-ins, used recovery codes. An application that \
                     has got a new secret since needs another one: the old one stays worthless. \
                     Everything else is as it was at the time of the backup, also if it was \
                     replaced because somebody else had it: passwords, passkeys, authenticator \
                     apps.",
                    older.len(),
                );
                self.list(&mut says, &older, zone);
            }
        }
        says.push_str(&self.describe_suspects(since, zone));
        says
    }

    /// The same for what is there now.
    fn describe_now(&self, since: Option<u64>, now: u64, zone: &TimeZone) -> String {
        let mut says = self.describe_contents(zone);
        says.push_str(&self.describe_problems(since, now, zone));
        says.push_str(&self.describe_suspects(since, zone));
        says
    }

    fn describe_suspects(&self, since: Option<u64>, zone: &TimeZone) -> String {
        let mut says = String::new();
        if let Some(since) = since {
            let recent = self.history().signed_since(since, &self.genuine());
            let _ = writeln!(
                says,
                "suspicious:   {} of them were made or changed in the time since {}, or the \
                 log knows nothing about them. Accounts will be switched off, and the others left \
                 out:",
                recent.len(),
                when::describe(since, zone),
            );
            self.list(&mut says, &recent, zone);
        }
        says
    }

    fn list(&self, says: &mut String, found: &[Finding], zone: &TimeZone) {
        for finding in found {
            let _ = write!(says, "  {}", called(finding));
            if finding.name.is_some() {
                let _ = write!(says, " ({})", finding.id.escape_debug());
            }
            if finding.what == Difference::Unexplained {
                says.push_str(": signed with the master key, but the log doesn't say so");
            } else if finding.versions.is_empty() {
                says.push_str(": the log doesn't say by whom, or what was changed");
            }
            for v in &finding.versions {
                let mut users = self.contents.users.iter();
                let by = users.find(|u| u.id.to_string() == v.by);
                let by = by.map_or_else(
                    || v.by.escape_debug().to_string(),
                    |u| format!("{:?}", u.username),
                );
                let _ = write!(
                    says,
                    "\n      {}, by {by}: {}",
                    when::describe(v.at, zone),
                    v.changes.escape_debug()
                );
            }
            says.push('\n');
        }
    }
}

/// Where the last whole line ends.
fn end_of(log: &[u8]) -> usize {
    log.iter().rposition(|b| *b == b'\n').map_or(0, |at| at + 1)
}

/// Everybody who can change something in IAMS itself.
fn administrators(users: &[User], roles: &[Role], now: u64) -> Vec<String> {
    let is_admin = |u: &&User| {
        let mut has = roles.iter().filter(|r| u.has_role(r.id, now));
        u.is_active() && has.any(rbac::is_for_admins)
    };
    let found = users.iter().filter(is_admin);
    found.map(|u| format!("{:?}", u.username)).collect()
}

fn called(finding: &Finding) -> String {
    match &finding.name {
        Some(name) => format!("{} {name:?}", finding.kind),
        None => format!("{} {}", finding.kind, finding.id.escape_debug()),
    }
}

/// Some of them. Names are other people's input.
pub(crate) fn names(all: impl IntoIterator<Item = String>) -> String {
    let mut all: Vec<_> = all.into_iter().collect();
    let more = all.len().saturating_sub(MOST_NAMES);
    all.truncate(MOST_NAMES);
    match (all.is_empty(), more) {
        (true, _) => "nobody".into(),
        (_, 0) => all.join(", "),
        (_, more) => format!("{} and {more} more", all.join(", ")),
    }
}

/// "3 days", in the largest unit that isn't too coarse.
fn age(secs: u64) -> String {
    let (n, unit) = match secs {
        0..120 => (secs, "second(s)"),
        120..7_200 => (secs / 60, "minutes"),
        7_200..172_800 => (secs / 3600, "hours"),
        _ => (secs / 86_400, "days"),
    };
    format!("{n} {unit}")
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// What whoever restores a backup says about it.
#[derive(Debug, Clone, Default)]
pub struct Said {
    /// Its digest, from somewhere else.
    pub digest: Option<String>,
    /// They know where it comes from, although nothing here says so.
    pub not_on_record: bool,
    /// It gets a new master key.
    pub new_master_key: bool,
    /// Since when somebody else may have been in.
    pub intruder_since: Option<u64>,
    /// Never.
    pub nobody_was_in: bool,
}

/// Make a recovery key. The secret half goes into a new file, and the public half is
/// for the configuration. The file takes the passphrase to be read, if there is one.
pub fn new_key(output: &Path, passphrase: Option<&str>) -> Result<PublicHalf, String> {
    let key = RecoveryKey::generate();
    let (public, mut secret) = (key.public(), key.to_text());
    if let Some(passphrase) = passphrase {
        secret = Zeroizing::new(passphrase::lock(&secret, passphrase)?);
    }
    let text = Zeroizing::new(format!(
        "# A recovery key of IAMS: opens every backup that was made for it, and whoever has\n\
         # both has everything. Keep it away from the machine that IAMS runs on, and away\n\
         # from the backups: on paper in a safe, for example.\n\
         #\n\
         # Name: {}\n\
         # Public half: {public}\n\
         {}\n",
        public.name(),
        *secret,
    ));
    keystore::write_private(output, text.as_bytes()).map_err(|e| e.to_string())?;
    Ok(public)
}

/// Read such a file. The secret half alone is enough, if somebody has typed it in. `ask`
/// for the passphrase if it takes one.
pub fn read_key(
    text: &str,
    ask: impl FnOnce() -> Result<Zeroizing<String>, String>,
) -> Result<RecoveryKey, String> {
    RecoveryKey::from_text(&passphrase::read(text, ask)?)
        .ok_or_else(|| "this is not a recovery key, or it has a mistake in it".into())
}
