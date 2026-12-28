//! Who else can get at the files that IAMS trusts, and whom they belong to.

use std::path::Path;

/// Go on as the user whom the data belongs to, if root has started this. The
/// service runs as that user, and couldn't open what root leaves behind. It also
/// decides what is in the folder: root would follow every link there.
///
/// Call it before there is a second thread. Says who it is now.
#[cfg(target_os = "linux")]
pub fn act_for_owner(data_dir: &Path) -> Result<Option<u32>, String> {
    use rustix::process::{Gid, Resource, Uid, geteuid, getrlimit};
    use rustix::thread::{set_thread_groups, set_thread_res_gid, set_thread_res_uid};

    if !geteuid().is_root() {
        return Ok(None);
    }
    let owner = owner(data_dir).map_err(|e| format!("{}: {e}", data_dir.display()))?;
    let (user, group) = (Uid::from_raw(owner.0), Gid::from_raw(owner.1));
    if user.is_root() {
        return Ok(None);
    }
    let threads = std::fs::read_dir("/proc/self/task").map(Iterator::count);
    if threads.is_ok_and(|n| n > 1) {
        return Err("only possible with a single thread".into());
    }
    // `harden` has locked all memory. With a limit on that, only the powers of
    // root stand between this process and running out of it.
    if getrlimit(Resource::Memlock).current.is_some() {
        let _ = rustix::mm::munlockall();
    }
    set_thread_groups(&[])
        .and_then(|()| set_thread_res_gid(group, group, group))
        .and_then(|()| set_thread_res_uid(user, user, user))
        .map_err(|e| {
            format!(
                "{} belongs to the user with ID {}, and root can't go on as that user here ({e}); \
                 start this command as that user",
                data_dir.display(),
                owner.0
            )
        })?;
    Ok(Some(owner.0))
}

/// Whom a folder belongs to: the first one on the way there who has put a link
/// of their own in place, or else whoever owns the folder itself.
#[cfg(target_os = "linux")]
fn owner(path: &Path) -> std::io::Result<(u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    use std::path::PathBuf;

    // As many as the kernel follows.
    const MOST_LINKS: usize = 40;
    let mut path = std::path::absolute(path)?;
    'links: for _ in 0..=MOST_LINKS {
        let mut way = PathBuf::new();
        for part in path.components() {
            way.push(part);
            let found = std::fs::symlink_metadata(&way)?;
            if found.is_symlink() {
                if found.uid() != 0 {
                    return Ok((found.uid(), found.gid()));
                }
                let rest = path.strip_prefix(&way).unwrap_or(Path::new(""));
                let folder = way.parent().unwrap_or(Path::new("/"));
                path = folder.join(std::fs::read_link(&way)?).join(rest);
                continue 'links;
            }
        }
        let found = std::fs::symlink_metadata(&path)?;
        return Ok((found.uid(), found.gid()));
    }
    Err(std::io::Error::other("too many links"))
}

/// Go on as the user whom the data belongs to, if root has started this.
#[cfg(not(target_os = "linux"))]
pub fn act_for_owner(_: &Path) -> Result<Option<u32>, String> {
    Ok(None)
}

/// Look at the configuration file and the data folder. Private files that
/// other users can read are closed to them. Returns what the administrator
/// should know.
#[cfg(target_os = "linux")]
pub fn check(config: &Path, data_dir: &Path) -> Vec<String> {
    use std::fs::{self, Permissions};
    use std::io::ErrorKind;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let me = rustix::process::geteuid().as_raw();
    let mut found = Vec::new();

    // Whoever can change these can make themselves an administrator.
    let folder = config.parent().filter(|p| !p.as_os_str().is_empty());
    for path in [Some(config), folder.or(Some(Path::new(".")))] {
        let Some((path, meta)) = path.and_then(|p| Some((p, fs::metadata(p).ok()?))) else {
            continue;
        };
        let (mode, owner) = (meta.mode(), meta.uid());
        // In a folder like /tmp, nobody can replace the files of others.
        let shared = meta.is_dir() && mode & 0o1000 != 0;
        if mode & 0o002 != 0 && !shared {
            found.push(format!(
                "every user of this machine can change {}, and with it who is an administrator; \
                 run: chmod o-w {0}",
                path.display()
            ));
        }
        if owner != me && owner != 0 {
            found.push(format!(
                "{} belongs to another user (ID {owner}), who can change it, and with it who is \
                 an administrator; it should belong to root",
                path.display()
            ));
        }
    }

    let keys = fs::read_dir(data_dir.join("signing"));
    let keys = keys.into_iter().flatten().flatten().map(|e| e.path());
    let private = [
        "",
        "master.key",
        "audit.jsonl",
        "records.signed",
        "config.created",
        "unused.since",
        "guesses",
        "backups.made",
        "outside",
        "outside/key",
        "outside/next",
        "store.json",
        "store/store.json",
    ]
    .iter()
    .map(|name| data_dir.join(name))
    .chain(keys);
    for path in private {
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if meta.uid() != me && meta.uid() != 0 {
            found.push(format!(
                "{} belongs to another user (ID {}), who can read and replace it",
                path.display(),
                meta.uid()
            ));
        }
        let open = if meta.is_dir() {
            fs::read_dir(&path).map(drop)
        } else {
            fs::File::open(&path).map(drop)
        };
        if meta.uid() == 0 && open.is_err_and(|e| e.kind() == ErrorKind::PermissionDenied) {
            found.push(format!(
                "{} belongs to root, perhaps because root has used a command of an earlier \
                 version, and IAMS can't open it; run: chown -R {me} {}",
                path.display(),
                data_dir.display()
            ));
        }
        if meta.mode() & 0o077 != 0 {
            let closed = Permissions::from_mode(meta.mode() & 0o700);
            found.push(match fs::set_permissions(&path, closed) {
                Ok(()) => format!(
                    "{} was open to other users of this machine and is now closed to them; if \
                     one of them may have read it, create new keys",
                    path.display()
                ),
                Err(e) => format!(
                    "{} is open to other users of this machine and can't be closed: {e}",
                    path.display()
                ),
            });
        }
    }
    found
}

/// Look at the configuration file and the data folder.
#[cfg(not(target_os = "linux"))]
pub fn check(_: &Path, _: &Path) -> Vec<String> {
    Vec::new()
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn whoever_puts_a_link_in_place_is_the_owner() {
        use std::os::unix::fs::{MetadataExt, chown, lchown, symlink};
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().canonicalize().unwrap();
        let (data, link, second) = (real.join("data"), real.join("link"), real.join("second"));
        fs::create_dir(&data).unwrap();
        symlink("link/../data", &second).unwrap();
        symlink(&data, &link).unwrap();
        let me = fs::metadata(&data).unwrap();
        let me = (me.uid(), me.gid());
        for path in [&data, &link, &second, &link.join("..")] {
            assert_eq!(owner(path).unwrap(), me, "{}", path.display());
        }
        assert!(owner(&real.join("none")).is_err());
        symlink("circle", real.join("circle")).unwrap();
        if me.0 == 0 {
            chown(&data, Some(7), Some(8)).unwrap();
            assert_eq!(owner(&second).unwrap(), (7, 8));
            lchown(&link, Some(5), Some(6)).unwrap();
            assert_eq!(owner(&second).unwrap(), (5, 6));
            assert_eq!(owner(&link).unwrap(), (5, 6));
            assert_eq!(owner(&data).unwrap(), (7, 8));
            assert!(owner(&real.join("circle")).is_err());
        }
    }

    #[test]
    fn files_open_to_others_are_reported_and_closed() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("iams.toml");
        let data = dir.path().join("data");
        fs::write(&config, "").unwrap();
        fs::create_dir_all(data.join("signing")).unwrap();
        let mode = |p: &Path, m| fs::set_permissions(p, Permissions::from_mode(m)).unwrap();
        let files = ["master.key", "audit.jsonl", "signing/1.json"].map(|f| data.join(f));
        for f in &files {
            fs::write(f, "").unwrap();
            mode(f, 0o600);
        }
        mode(&config, 0o644);
        mode(&data, 0o700);
        assert_eq!(check(&config, &data), Vec::<String>::new());

        for f in files.iter().chain([&data]) {
            mode(f, 0o755);
            let found = check(&config, &data);
            assert_eq!(found.len(), 1, "{found:?}");
            assert!(found[0].contains(f.to_str().unwrap()), "{found:?}");
            let now = fs::metadata(f).unwrap().permissions().mode();
            assert_eq!(now & 0o777, 0o700);
            assert!(check(&config, &data).is_empty());
        }

        for path in [&config, &dir.path().to_path_buf()] {
            let before = fs::metadata(path).unwrap().permissions();
            mode(path, 0o777);
            let found = check(&config, &data);
            assert_eq!(found.len(), 1, "{found:?}");
            assert!(found[0].contains("chmod o-w"), "{found:?}");
            fs::set_permissions(path, before).unwrap();
        }
    }
}
