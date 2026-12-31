//! The file system that the porter gets on kernels without Landlock. It takes
//! a process with a single thread, which tests usually aren't, so this program
//! starts itself once per case, with Landlock out of sight.
//!
//! As root it runs every case twice, also as an ordinary user.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[cfg(target_os = "linux")]
#[path = "common/old_kernel.rs"]
mod old_kernel;

#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
fn main() {
    linux::main();
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::BTreeSet;
    use std::fs::{self, File};
    use std::io::ErrorKind;
    use std::os::unix::fs::{MetadataExt, chown, symlink};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use iams_server::confine::{Confinement, Needs, Role, confine};
    use rustix::fs::{StatVfsMountFlags, statvfs};
    use rustix::mount::{MountFlags, mount};

    use super::old_kernel;

    const ORDINARY_USER: u32 = 65534;
    const CASE: &str = "IAMS_TEST_CASE";

    type Case = (&'static str, fn(PathBuf));
    const CASES: &[Case] = &[
        (
            "only_the_database_can_be_reached",
            only_the_database_can_be_reached,
        ),
        ("only_what_is_needed_is_there", only_what_is_needed_is_there),
        ("names_keep_their_meaning", names_keep_their_meaning),
        ("disks_below_a_folder", disks_below_a_folder),
        ("an_open_folder_is_a_way_out", an_open_folder_is_a_way_out),
        (
            "without_permission_nothing_changes",
            without_permission_nothing_changes,
        ),
    ];

    fn root() -> bool {
        fs::metadata("/proc/self").unwrap().uid() == 0
    }

    pub fn main() {
        if let Ok(name) = std::env::var(CASE) {
            let case = CASES.iter().find(|(n, _)| *n == name).unwrap();
            return case.1(std::env::current_dir().unwrap());
        }
        let ordinary_user = root().then_some(ORDINARY_USER);
        let mut users = Vec::new();
        if old_kernel::own_root_is_allowed(ordinary_user) {
            users.push(ordinary_user);
        }
        if root()
            && Command::new("unshare")
                .args(["-m", "true"])
                .status()
                .is_ok_and(|s| s.success())
        {
            users.push(None);
        }
        let mut failed = 0;
        let mut try_all = |cases: &[Case], kernel: &str| {
            for user in &users {
                for (name, _) in cases {
                    let who = if user.is_some() || !root() {
                        "a user"
                    } else {
                        "root"
                    };
                    let ok = run(name, *user);
                    let ok = if ok { "ok" } else { "FAILED" };
                    println!("{name} as {who}{kernel}: {ok}");
                    failed += u32::from(ok != "ok");
                }
            }
        };
        // Landlock leaves out services, so one goes with the other.
        try_all(&CASES[..1], " with Landlock");
        old_kernel::hide_landlock();
        try_all(CASES, "");
        assert_eq!(failed, 0, "failed");
        if root() && users.contains(&ordinary_user) {
            iams_core::conformance::observed("unprivileged-mount-namespace");
        }
        if root() && users.contains(&None) {
            iams_core::conformance::observed("root-mount-namespace");
        }
    }

    fn run(name: &str, user: Option<u32>) -> bool {
        let dir = tempfile::tempdir().unwrap();
        // It may be somewhere that only root can go.
        let program = dir.path().join("program");
        fs::copy(std::env::current_exe().unwrap(), &program).unwrap();
        let home = dir.path().join("home");
        fs::create_dir(&home).unwrap();
        let mut command = Command::new(program);
        command.env_clear().env(CASE, name).current_dir(&home);
        if let Some(user) = user {
            for path in [dir.path(), &home] {
                chown(path, Some(user), Some(user)).unwrap();
            }
            command.uid(user).gid(user);
        }
        command.status().unwrap().success()
    }

    fn needs(read: &[&Path], write: &[&Path]) -> Needs {
        let all = |paths: &[&Path]| paths.iter().map(|p| p.to_path_buf()).collect();
        Needs {
            role: Role::Porter,
            read: all(read),
            write: all(write),
            connect: Vec::new(),
            services: Vec::new(),
            ends: None,
        }
    }

    fn confined(needs: &Needs) {
        let all = Confinement {
            whole: true,
            powers: true,
            files: true,
            connections: false,
            services: true,
            calls: true,
        };
        assert_eq!(confine(needs).unwrap(), all);
    }

    fn names(folder: impl AsRef<Path>) -> BTreeSet<String> {
        let entries = fs::read_dir(folder).unwrap();
        let name = |e: std::io::Result<fs::DirEntry>| e.unwrap().file_name().into_string();
        entries.map(|e| name(e).unwrap()).collect()
    }

    fn failure<T: std::fmt::Debug>(result: std::io::Result<T>) -> ErrorKind {
        result.unwrap_err().kind()
    }

    fn only_what_is_needed_is_there(home: PathBuf) {
        let [lists, data] = ["lists", "data"].map(|d| home.join(d));
        let store = data.join("store");
        fs::create_dir_all(&store).unwrap();
        fs::create_dir(&lists).unwrap();
        let [list, kept, key] = [
            lists.join("pwned.list"),
            store.join("store.json"),
            data.join("master.key"),
        ];
        for file in [&list, &kept, &key] {
            fs::write(file, "text").unwrap();
        }
        let top = Path::new("/").join(home.components().nth(1).unwrap());
        let program_folder = home.parent().unwrap().to_path_buf();
        confined(&needs(&[&lists, Path::new("/dev/null")], &[&store]));

        // Everything it needs.
        assert_eq!(fs::read(&list).unwrap(), b"text");
        fs::write("/dev/null", "x").unwrap();
        let new = store.join("store.tmp");
        fs::write(&new, "new text").unwrap();
        fs::rename(&new, &kept).unwrap();
        File::open(&store).unwrap().sync_all().unwrap();
        assert_eq!(fs::read(&kept).unwrap(), b"new text");

        // The files are its own, and still it can't change them.
        for change in [
            &list,
            &lists.join("another"),
            &data.join("new"),
            &home.join("new"),
        ] {
            assert_eq!(
                failure(fs::write(change, "x")),
                ErrorKind::ReadOnlyFilesystem
            );
        }
        assert_eq!(
            failure(fs::write("/new", "x")),
            ErrorKind::ReadOnlyFilesystem
        );
        // What it writes can't be run.
        let flags = statvfs(&store).unwrap().f_flag;
        assert!(flags.contains(StatVfsMountFlags::NOEXEC | StatVfsMountFlags::NOSUID));

        // There is nothing else, whichever way it is looked for.
        assert_eq!(failure(File::open(&key)), ErrorKind::NotFound);
        assert_eq!(names(&data), ["store".into()].into());
        assert_eq!(names(&home), ["data".into(), "lists".into()].into());
        assert_eq!(names(&program_folder), ["home".into()].into());
        for up in ["/", "../../../../../../../..", "/dev/../.."] {
            let here: BTreeSet<_> = names(up).into_iter().map(|n| format!("/{n}")).collect();
            assert_eq!(
                here,
                ["/dev".into(), top.display().to_string()].into(),
                "{up}"
            );
        }
        assert_eq!(names("/dev"), ["null".into()].into());
    }

    fn only_the_database_can_be_reached(home: PathBuf) {
        let [database, other] = ["database", "other"].map(|d| home.join(d));
        let services = [&database, &other].map(|folder| {
            fs::create_dir(folder).unwrap();
            UnixListener::bind(folder.join("socket")).unwrap()
        });
        fs::create_dir("lists").unwrap();
        fs::write("lists/file", "text").unwrap();
        let limits = confine(&Needs {
            services: vec![database.clone()],
            ..needs(&[&home.join("lists")], &[])
        });
        let limits = limits.unwrap();
        assert!(limits.files && limits.calls);
        // On older kernels there may be services that have no file.
        assert!(limits.services || !limits.connections);
        UnixStream::connect(database.join("socket")).unwrap();
        let refused = UnixStream::connect(other.join("socket"));
        assert_eq!(failure(refused), ErrorKind::NotFound);
        assert_eq!(fs::read("lists/file").unwrap(), b"text");
        drop(services);
    }

    fn names_keep_their_meaning(home: PathBuf) {
        for folder in ["real/deep", "settings", "elsewhere"] {
            fs::create_dir_all(home.join(folder)).unwrap();
        }
        fs::write("real/deep/file", "text").unwrap();
        fs::write("elsewhere/other", "text").unwrap();
        // A chain of links, relative and absolute, outside and inside of
        // folders it needs.
        symlink("../first", "settings/file").unwrap();
        symlink(home.join("second"), "first").unwrap();
        symlink("real", "second").unwrap();
        symlink("settings/./../elsewhere/other", "one").unwrap();
        symlink("circle", "circle").unwrap();
        let settings = home.join("settings");
        confined(&needs(
            &[
                &settings,
                Path::new("settings/file/deep"),
                Path::new("one"),
                Path::new("circle"),
                Path::new("/does/not/exist"),
            ],
            &[],
        ));
        assert_eq!(std::env::current_dir().unwrap(), home);
        for name in [
            "settings/file/deep/file",
            "first/deep/file",
            "second/deep/file",
            "one",
        ] {
            assert_eq!(fs::read(name).unwrap(), b"text", "{name}");
            assert_eq!(fs::read(home.join(name)).unwrap(), b"text", "{name}");
        }
        let expected = ["elsewhere", "first", "one", "real", "second", "settings"];
        // A link to nowhere is as good as none.
        assert!(names(".").is_subset(&expected.map(String::from).into()));
        assert_eq!(names("elsewhere"), ["other".into()].into());
    }

    fn disks_below_a_folder(home: PathBuf) {
        if !root() {
            return;
        }
        // Only for this process.
        #[allow(deprecated, reason = "there is only one thread")]
        rustix::thread::unshare(rustix::thread::UnshareFlags::NEWNS).unwrap();
        let private = rustix::mount::MountPropagationFlags::PRIVATE
            | rustix::mount::MountPropagationFlags::REC;
        rustix::mount::mount_change("/", private).unwrap();
        for folder in ["lists/a disk", "store/disk"] {
            fs::create_dir_all(folder).unwrap();
            mount("test", folder, "tmpfs", MountFlags::NODEV, None).unwrap();
            fs::write(Path::new(folder).join("file"), "text").unwrap();
        }
        confined(&needs(&[&home.join("lists")], &[&home.join("store")]));
        let file = Path::new("lists/a disk/file");
        assert_eq!(fs::read(file).unwrap(), b"text");
        assert_eq!(failure(fs::write(file, "x")), ErrorKind::ReadOnlyFilesystem);
        fs::write("store/disk/file", "x").unwrap();
        let flags = statvfs("store/disk").unwrap().f_flag;
        assert!(flags.contains(StatVfsMountFlags::NOEXEC | StatVfsMountFlags::NODEV));
    }

    fn an_open_folder_is_a_way_out(home: PathBuf) {
        fs::create_dir("lists").unwrap();
        fs::write("key", "text").unwrap();
        let open = File::open("lists").unwrap();
        let limits = confine(&needs(&[&home.join("lists")], &[])).unwrap();
        // It is better to say so than to rely on it.
        assert!(!limits.files);
        assert_eq!(fs::read("key").unwrap(), b"text");
        drop(open);
    }

    fn without_permission_nothing_changes(home: PathBuf) {
        use seccompiler::{SeccompAction, SeccompFilter, TargetArch, apply_filter};
        fs::create_dir("store").unwrap();
        fs::write("key", "text").unwrap();
        // As in a container, or under systemd's SystemCallFilter.
        let filter = SeccompFilter::new(
            [(libc::SYS_pivot_root, vec![])].into(),
            SeccompAction::Allow,
            SeccompAction::Errno(1),
            TargetArch::try_from(std::env::consts::ARCH).unwrap(),
        );
        let program: seccompiler::BpfProgram = filter.unwrap().try_into().unwrap();
        apply_filter(&program).unwrap();
        let limits = confine(&needs(&[], &[&home.join("store")])).unwrap();
        assert!(!limits.files && limits.calls && limits.powers);
        assert_eq!(fs::read("key").unwrap(), b"text");
        assert_eq!(fs::read(home.join("key")).unwrap(), b"text");
        fs::write("store/file", "text").unwrap();
        assert!(Path::new("/proc/self/fd").exists());
    }
}
