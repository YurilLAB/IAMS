//! Go on from a backup with a new master key.
//!
//! Whoever was root on a machine may have a copy of the old one. With that they can sign
//! accounts of their own and open what is sealed, wherever it is by now, so a backup that
//! is restored as it was lets them in again. Here, the old keys do one last thing: they
//! say what is genuine, and what was taken away. Then everything is sealed and signed
//! anew, and nothing that comes from the old ones counts any more.
//!
//! This only happens on the way out of a backup. The old folder and the old database stay
//! as they are, so nothing is lost if it goes wrong, and somebody can look into them.

use std::collections::BTreeSet;
use std::fs;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use iams_audit::{Event, Outcome};
use iams_core::model::{ClientKind, User};
use iams_core::{Clock, Contents, SystemClock};
use iams_crypto::{hash, random};
use iams_oidc::authority::compared::passwords_typed_since;
use iams_oidc::authority::{Authority, LocalAuthority, Proof};
use iams_oidc::defence::MASTER_KEY_REPLACED;

use super::restore::{Sifted, failed, without_what_was_taken, write_files};
use super::{AUDIT_LOG, Backup, How, hex, names, sync_folder, write_new};
use crate::config::Config;
use crate::enroll;
use crate::keystore::{self, MasterKeyFrom};
use crate::policies;
use crate::runtime::{self, Hashing, Held, KeySettings};
use crate::takeback::unknown_secret;
use crate::when;

/// The old folder is here until everything is done.
pub(super) const BEFORE: &str = "before";
/// What IAMS has created from its settings.
const CREATED: &str = "config.created";

/// Where a new master key goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NewKey {
    /// Into the data folder, as `master.key`.
    InDataFolder,
    /// Into this file. The operator puts it where the settings say.
    To(PathBuf),
}

impl NewKey {
    /// Where it can be read while the backup is being restored. `configured` is where
    /// the settings have the master key.
    pub(super) fn from(&self, configured: &MasterKeyFrom) -> Result<MasterKeyFrom, String> {
        match self {
            Self::To(path) => Ok(MasterKeyFrom::File(path.clone())),
            Self::InDataFolder if *configured == MasterKeyFrom::Folder => Ok(MasterKeyFrom::Folder),
            Self::InDataFolder => Err(format!(
                "here, the master key comes from {configured}, and only you can put a new one \
                 there. Say with --new-key-to which file it should go to for now"
            )),
        }
    }

    /// It never writes over another file, unless that `is_ours`.
    pub(super) fn check(&self, is_ours: bool) -> Result<(), String> {
        match self {
            Self::To(path) if path.exists() && !is_ours => {
                Err(format!("{} is there already", path.display()))
            }
            _ => Ok(()),
        }
    }

    /// Make one, unless an interrupted attempt has done that. In the data folder, it
    /// comes with the first use.
    pub(super) fn make(&self) -> Result<(), String> {
        let Self::To(path) = self else {
            return Ok(());
        };
        if path.exists() {
            return Ok(());
        }
        let key = keystore::print_master_key(&*random::bytes::<32>());
        write_new(path, key.as_bytes())
    }
}

/// Where what belongs to the old key is.
pub(super) enum Old {
    /// In a backup, and on a machine that nobody is to use any more.
    Backup,
    /// Here, in this folder in the data folder.
    Here { folder: String },
}

/// Everything in the backup that counts, under a new master key. The folder has nothing
/// but the mark in it.
pub(super) fn sign_anew(
    backup: &Backup,
    cfg: &Config,
    from: &MasterKeyFrom,
    sifted: &Sifted,
    how: &How,
) -> Result<(Contents, Held), String> {
    let data = &cfg.server.data_dir;
    let before = data.join(BEFORE);
    let text = |e: &dyn std::fmt::Display| e.to_string();
    write_files(backup, &before, true)?;
    let mut settings = KeySettings::of_a_command(cfg, MasterKeyFrom::Folder);
    settings.data_dir.clone_from(&before);
    settings.audit_fsync = false;
    let (_, old) = runtime::open_restored_keys(settings).map_err(|e| text(&e))?;
    let contents = without_what_was_taken(backup, &old, sifted)?;

    // Nothing that was created from the settings is created again.
    if let Some(created) = backup.files.get(CREATED) {
        keystore::write_private(&data.join(CREATED), created).map_err(|e| text(&e))?;
    }
    let (held, new) = open(cfg, from)?;
    let ask: &dyn Authority = new.as_ref();
    ask.nothing_to_sign().map_err(|e| text(&e))?;
    let log = backup.files.get(AUDIT_LOG).map_or(&[][..], |log| log);
    let event = Event::new("system", MASTER_KEY_REPLACED, Outcome::Success)
        .detail("records", backup.newest_log().len())
        .detail("until", backup.newest_log().last().map_or(0, |r| r.ts))
        .detail("sha256", hex(&hash::sha256(log)));
    let recorded = held.audit.record(SystemClock.now(), event);
    recorded.map_err(|e| text(&e))?;

    let known = known_passwords(backup, how.intruder_since);
    let mut anew = Contents {
        tenants: contents.tenants,
        ..Contents::default()
    };
    for role in contents.roles {
        let name = role.name.clone();
        let role = ask.sign_role(role, Proof::Setup);
        let role = role.map_err(|e| format!("role {name:?}: {e}"))?;
        anew.roles.push(role);
    }
    for user in contents.users {
        let name = user.username.clone();
        let is_known = how.forget_passwords || known.contains(&user.id.to_string());
        let user = old.hand_over(user, &new, is_known);
        let user = user.map_err(|e| format!("account {name:?}: {e}"))?;
        anew.users.push(user);
    }
    let hasher = Hashing::new(cfg, NonZeroUsize::MIN).hasher();
    let hasher = hasher.map_err(|e| text(&e))?;
    for client in contents.clients {
        let name = client.name.clone();
        let client = old.hand_over_client(client, &new, || unknown_secret(&hasher));
        let client = client.map_err(|e| format!("application {name:?}: {e}"))?;
        anew.clients.push(client);
    }
    Ok((anew, held))
}

/// The folder with the new keys, which are made if there are none yet.
pub(super) fn open(
    cfg: &Config,
    from: &MasterKeyFrom,
) -> Result<(Held, Arc<LocalAuthority>), String> {
    let mut settings = KeySettings::new(cfg, from.clone(), NonZeroUsize::MIN);
    settings.audit_fsync = false;
    runtime::open_restored_keys(settings).map_err(|e| e.to_string())
}

/// Accounts whose password somebody else may know, because it was typed on that machine.
fn known_passwords(backup: &Backup, since: Option<u64>) -> BTreeSet<String> {
    let Some(since) = since else {
        return BTreeSet::new();
    };
    let logs = backup.others.iter().map(Vec::as_slice);
    let logs = logs.chain([backup.newest_log()]);
    logs.flat_map(|log| passwords_typed_since(log, since))
        .collect()
}

/// Keep the old audit log, and nothing else of the old folder.
pub(super) fn tidy_up(backup: &Backup, data: &Path) -> Result<(), String> {
    let before = data.join(BEFORE);
    let (from, to) = (before.join(AUDIT_LOG), data.join(old_log(backup)));
    if from.exists() {
        // As it was in the backup, without what the old keys have done just now.
        let log = backup.files.get(AUDIT_LOG).map_or(&[][..], |log| log);
        if to.exists() {
            fs::remove_file(&to).map_err(failed(&to))?;
        }
        keystore::write_private(&to, log).map_err(|e| e.to_string())?;
        sync_folder(data)?;
    }
    if before.exists() {
        fs::remove_dir_all(&before).map_err(failed(&before))?;
    }
    sync_folder(data)
}

fn old_log(backup: &Backup) -> String {
    let until = backup.newest_log().last().map_or(0, |r| r.ts);
    format!("audit-until-{}.jsonl", when::day(until))
}

/// What the operator should know, and do.
pub(super) fn says(
    backup: &Backup,
    cfg: &Config,
    to: &NewKey,
    there: &Contents,
    how: &How,
    old: &Old,
) -> String {
    let mut says = String::new();
    let mut say = |text: String| {
        says.push_str("- ");
        says.push_str(&text);
        says.push('\n');
    };
    if let NewKey::To(path) = to {
        say(format!(
            "The new master key is in {}. Put it where IAMS gets it from, keep one copy \
             somewhere safe that is not this machine, and delete this file. IAMS doesn't start \
             without it.",
            path.display()
        ));
    }
    let users = |is_one: &dyn Fn(&&User) -> bool| -> Vec<String> {
        let found = there.users.iter().filter(|u| u.is_active());
        found
            .filter(is_one)
            .map(|u| format!("{:?}", u.username))
            .collect()
    };
    // Whoever has no way in at all is waiting for an invitation.
    let had_password = |id| {
        let before = backup.contents.users.iter().find(|u| u.id == id);
        before.is_some_and(|u| u.password_hash.is_some())
    };
    let to_invite = users(&|u| u.is_waiting_for_owner() && had_password(u.id));
    if !to_invite.is_empty() {
        say(format!(
            "{} account(s) have no password any more, because somebody else may know it, or because \
             it can't be opened. Invite their owners, who then choose a new one: {}",
            to_invite.len(),
            names(to_invite),
        ));
    }
    if !how.forget_passwords {
        let typed = match how.intruder_since {
            Some(_) => {
                "Passwords that nobody has typed in that time, going by the audit log, are the same \
                 as before."
            }
            None => {
                "Passwords are the same as before. If somebody was on the old machine, say since \
                 when with --intruder-since: whatever was typed since then doesn't count any more."
            }
        };
        say(format!(
            "{typed} Whoever has the old key and a copy of the store can try out guesses at home, \
             and weak passwords don't last long. To be sure, use --forget-passwords: then only \
             passkeys are left, and everybody else is to be invited."
        ));
    }
    let apps = users(&|u| u.mfa.totp.is_some());
    if !apps.is_empty() {
        say(format!(
            "{} have an authenticator app, and whoever had the old key and the store can make the \
             same codes. Their passwords still protect them. Ask them to set up the app again, or \
             a passkey: {}",
            apps.len(),
            names(apps),
        ));
    }
    let policies = policies::for_new_browsers(
        cfg.tenants.iter().flat_map(|t| &t.policies),
        None,
        cfg.security.new_sign_in_method_wait_secs,
    );
    if let Some(policies) = policies {
        say(policies);
    }
    let clients = there.clients.iter();
    let with_secret = clients.filter(|c| matches!(c.kind, ClientKind::Confidential { .. }));
    let with_secret: Vec<_> = with_secret.map(|c| format!("{:?}", c.name)).collect();
    if !with_secret.is_empty() {
        say(format!(
            "{} application(s) have a secret that was shown to the old machine with every \
             request. Give them new ones: {}.{}",
            with_secret.len(),
            names(with_secret),
            match old {
                Old::Backup => {
                    " If one has got another secret or key after the backup, going by the logs, or \
                     its secret can't be opened, it doesn't get in before that."
                }
                Old::Here { .. } => "",
            },
        ));
    }
    let with_saml = there.clients.iter().filter(|c| c.saml().is_some());
    let with_saml: Vec<_> = with_saml.map(|c| format!("{:?}", c.name)).collect();
    if !with_saml.is_empty() {
        say(format!(
            "{} application(s) only know SAML, and each has another certificate now. Nobody gets in \
             there before it has that, and the old one is still good there until you take it out. \
             The console shows the new ones: {}.{}",
            with_saml.len(),
            names(with_saml),
            match old {
                Old::Backup => {
                    " If its settings have changed after the backup, going by the logs, it only \
                     hears people's IDs until you set the rest again."
                }
                Old::Here { .. } => "",
            },
        ));
    }
    if cfg.server.signing_agent().is_some() {
        say(
            "Tokens are signed by an agent, and that has the same key as before. If somebody could \
             use it from the old machine, make a new one there."
                .into(),
        );
    }
    say("Decoys that you have left somewhere are of no use any more: make new ones. (Accounts that \
         are decoys still are.) Old backups have the old key in them: make a new one now."
        .into());
    match old {
        Old::Backup => say(format!(
            "The old audit log is in {}. Only the old key can say that it is whole, so keep it \
             together with this backup.",
            old_log(backup)
        )),
        Old::Here { folder } => say(format!(
            "What was here before is in the folder {folder} of the data folder: the old keys, the \
             old audit log, and what was in the store. Copy it to where nobody else gets at it. Once \
             you know what has happened, delete it here.",
        )),
    }
    match old {
        Old::Here { .. } if enroll::is_needed(cfg) => say(
            "All other instances have ended, or do so at their next start, and wait like new ones. \
             Each says in its log which key it has. For those that nobody else was in, run `iams \
             instance add` here with these keys: then they get the new master key by themselves. \
             Set the others up anew first."
                .into(),
        ),
        Old::Here { .. } if cfg.storage.is_alone() => {}
        _ => say(
            "Set up other instances anew, with the new master key and the folder signing. Those \
             with the old key must never use this store."
                .into(),
        ),
    }
    if cfg.back.is_some() {
        say(
            "The connection to each machine in front has a new key as well. `iams link-key \
             data/link.key` shows it: put it into front.toml there."
                .into(),
        );
    }
    say(
        "Change everything else that the old machine knew: the passwords of the database and the \
         mail server, the key of its certificate, and the tokens of systems that say who works \
         with you."
            .into(),
    );
    says
}
