//! Who else can get at the files that IAMS trusts.

use std::path::Path;

/// Look at the configuration file and the data folder. Private files that
/// other users can read are closed to them. Returns what the administrator
/// should know.
#[cfg(target_os = "linux")]
pub fn check(config: &Path, data_dir: &Path) -> Vec<String> {
    use std::fs::{self, Permissions};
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
