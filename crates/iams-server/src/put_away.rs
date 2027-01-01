//! The data folder after its master key was replaced.
//!
//! What was there goes to `before-20270101` next to the new files. Nothing is deleted:
//! somebody will want to know what has happened, and only the old key can say that the old
//! audit log is whole. Each step can be done again, so the machine may stop at any moment.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};

use crate::backup::{MASTER_KEY, sync_folder};
use crate::confine::store_dir;
use crate::keystore;
use crate::when;

/// Where the new files are made.
pub const NEXT: &str = "next";
const BEFORE: &str = "before-";
/// In there from the moment on from which the old key doesn't count any more, until
/// everything is where it belongs.
pub const APPROVED: &str = "approved";
/// A new disk has this folder, and nothing in it.
const LOST_AND_FOUND: &str = "lost+found";

fn failed(path: &Path) -> impl Fn(std::io::Error) -> String + use<> {
    let path = path.display().to_string();
    move |e| format!("{path}: {e}")
}

/// Whether `iams replace-master-key` has begun, and was interrupted.
pub fn is_half_done(data: &Path) -> bool {
    // Rather once too often than not at all.
    let mark = data.join(NEXT).join(APPROVED);
    mark.try_exists().unwrap_or(true)
}

/// How the folder is called that gets what was there until now.
pub fn name(now: u64) -> String {
    format!("{BEFORE}{}", when::day(now))
}

/// What has nothing to do with the master key, or was put away before.
fn stays(data: &Path, name: &OsStr) -> bool {
    name == NEXT
        || name == LOST_AND_FOUND
        || data.join(name) == store_dir(data)
        || name.to_string_lossy().starts_with(BEFORE)
}

fn names(folder: &Path) -> Result<Vec<OsString>, String> {
    let entries = fs::read_dir(folder).map_err(failed(folder))?;
    let names = entries.map(|e| e.map(|e| e.file_name()).map_err(failed(folder)));
    names.collect()
}

/// Move everything that belongs to the old master key to the folder `to`. Says where that is.
pub fn put_away(data: &Path, to: &str) -> Result<PathBuf, String> {
    let to = data.join(to);
    keystore::ensure_private_dir(&to).map_err(|e| e.to_string())?;
    let mut names = names(data)?;
    names.retain(|name| !stays(data, name));
    // The key goes last. As long as it is there, whoever goes on after an interruption finds
    // out again that it doesn't count any more.
    names.sort_by_key(|name| name == MASTER_KEY);
    for name in names {
        // There may be something from earlier that day.
        let free = (1..).map(|n| match n {
            1 => to.join(&name),
            n => to.join(format!("{}.{n}", name.to_string_lossy())),
        });
        let free = free.into_iter().find(|path| !path.exists());
        let (from, free) = (data.join(&name), free.unwrap_or_else(|| to.join(&name)));
        fs::rename(&from, free).map_err(failed(&from))?;
    }
    sync_folder(&to)?;
    sync_folder(data)?;
    Ok(to)
}

/// Move what was made in `next` to where it counts, but for what has one of these names.
pub fn move_in(data: &Path, but: &[&str]) -> Result<(), String> {
    let next = data.join(NEXT);
    let mut names = names(&next)?;
    names.retain(|name| !but.iter().any(|but| name == but));
    for name in names {
        let from = next.join(&name);
        fs::rename(&from, data.join(&name)).map_err(failed(&from))?;
    }
    sync_folder(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(folder: &Path) -> Vec<String> {
        let mut names: Vec<_> = names(folder)
            .unwrap()
            .into_iter()
            .map(|n| n.into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn everything_old_goes_and_nothing_is_lost() {
        let folder = tempfile::tempdir().unwrap();
        let data = folder.path();
        let write = |name: &str, what: &str| fs::write(data.join(name), what).unwrap();
        for folder in ["signing", "store", "next", "lost+found", "before-20260101"] {
            fs::create_dir(data.join(folder)).unwrap();
        }
        for name in ["master.key", "audit.jsonl", "keeper.key", "signing/a.json"] {
            write(name, "old");
        }
        let to = put_away(data, "before-20270101").unwrap();
        let stay = [
            "before-20260101",
            "before-20270101",
            "lost+found",
            "next",
            "store",
        ];
        assert_eq!(all(data), stay);
        assert_eq!(
            all(&to),
            ["audit.jsonl", "keeper.key", "master.key", "signing"]
        );

        // Once more on the same day.
        write("master.key", "newer");
        put_away(data, "before-20270101").unwrap();
        assert_eq!(fs::read(to.join("master.key")).unwrap(), b"old");
        assert_eq!(fs::read(to.join("master.key.2")).unwrap(), b"newer");

        write("next/master.key", "new");
        write("next/approved", "this");
        fs::create_dir(data.join("next/signing")).unwrap();
        move_in(data, &["approved"]).unwrap();
        assert_eq!(fs::read(data.join("master.key")).unwrap(), b"new");
        assert!(data.join("signing").is_dir());
        assert_eq!(all(&data.join("next")), ["approved"]);
        // There is nothing left to do.
        move_in(data, &["approved"]).unwrap();
    }

    /// Whoever goes on after that has to find out again that the key doesn't count any more.
    #[test]
    fn the_key_is_there_until_everything_else_has_gone() {
        let folder = tempfile::tempdir().unwrap();
        let data = folder.path();
        // There is one of this name already, and no longer one fits.
        let long = "x".repeat(255);
        fs::create_dir(data.join("before-20270101")).unwrap();
        for name in ["master.key", "audit.jsonl", &long] {
            fs::write(data.join(name), "old").unwrap();
        }
        fs::write(data.join("before-20270101").join(&long), "older").unwrap();
        put_away(data, "before-20270101").unwrap_err();
        assert!(data.join("master.key").exists());
        fs::remove_file(data.join(&long)).unwrap();
        put_away(data, "before-20270101").unwrap();
        assert!(!data.join("master.key").exists());
    }
}
