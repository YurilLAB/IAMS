//! Limits files on systems without Landlock: the process gets a file system of
//! its own, which starts out empty and is given only what it needs. The keys
//! aren't refused to it, they are nowhere to be found.
//!
//! This is what containers are made of (user and mount namespaces), so it works
//! on kernels far older than Landlock, without root, and without help from
//! anybody. Some systems don't allow it, and containers usually don't.
//!
//! Compared with Landlock: what the process writes it can also read, but the
//! kernel won't run it. Everything it may only read is read-only for it, even
//! if the files are its own.

use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::ffi::OsStringExt;
use std::path::{Component, Path, PathBuf};

use rustix::mount::{
    MountFlags, MountPropagationFlags, UnmountFlags, mount, mount_bind_recursive, mount_change,
    mount_remount, unmount,
};
use rustix::process::{
    DumpableBehavior, Resource, dumpable_behavior, getegid, geteuid, getrlimit, pivot_root,
    set_dumpable_behavior,
};
use rustix::thread::{CapabilitySet, UnshareFlags, capabilities};

use super::Needs;

/// Where the new root is put together. It exists everywhere, and none of what
/// the process needs is in it.
const SITE: &str = "/proc";

/// As many as the kernel follows.
const MAX_LINKS: usize = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Access {
    Read,
    Write,
}

/// What the new root consists of.
#[derive(Debug, Default, PartialEq, Eq)]
struct Plan {
    /// Real files and folders, which keep their place.
    shown: BTreeMap<PathBuf, Access>,
    /// Links on the way there, and where they lead.
    links: BTreeMap<PathBuf, PathBuf>,
}

impl Plan {
    fn of(needs: &Needs, folder: &Path) -> Self {
        let mut plan = Self::default();
        for path in needs.read.iter().chain(&needs.services) {
            if let Some(real) = plan.follow(&folder.join(path)) {
                plan.shown.entry(real).or_insert(Access::Read);
            }
        }
        for path in &needs.write {
            if let Some(real) = plan.follow(&folder.join(path)) {
                plan.shown.insert(real, Access::Write);
            }
        }
        // What is in a folder comes with it.
        let all = plan.shown.clone();
        plan.shown.retain(|path, access| {
            let around = path.ancestors().skip(1).find_map(|p| all.get(p));
            around.is_none_or(|a| a < access)
        });
        let links = std::mem::take(&mut plan.links).into_iter();
        plan.links = links.filter(|(at, _)| plan.access(at).is_none()).collect();
        plan
    }

    /// What `path` really is. Remembers the links on the way.
    fn follow(&mut self, path: &Path) -> Option<PathBuf> {
        let parts = |p: &Path| -> VecDeque<_> {
            let parts = p.components();
            parts.map(|c| c.as_os_str().to_os_string()).collect()
        };
        let mut real = PathBuf::from("/");
        let mut rest = parts(path);
        let (mut links, mut followed) = (BTreeMap::new(), 0);
        while let Some(part) = rest.pop_front() {
            match Path::new(&part).components().next()? {
                Component::RootDir => real = "/".into(),
                Component::ParentDir => {
                    real.pop();
                }
                Component::Normal(name) => {
                    let next = real.join(name);
                    if fs::symlink_metadata(&next).ok()?.is_symlink() {
                        let to = fs::read_link(&next).ok()?;
                        let mut further = parts(&to);
                        further.append(&mut rest);
                        rest = further;
                        links.insert(next, to);
                        followed += 1;
                        if followed > MAX_LINKS {
                            return None;
                        }
                    } else {
                        real = next;
                    }
                }
                _ => {}
            }
        }
        self.links.append(&mut links);
        Some(real)
    }

    /// What may be done with the files at `path`.
    fn access(&self, path: &Path) -> Option<Access> {
        path.ancestors().find_map(|p| self.shown.get(p)).copied()
    }
}

/// Leave every file behind that isn't in `needs`. Call it with a single thread,
/// and before giving up the powers of root.
///
/// If this fails, nothing has been gained, but the process works as before.
pub(super) fn enter(needs: &Needs) -> Result<(), String> {
    let folder = std::env::current_dir().map_err(|e| format!("current folder: {e}"))?;
    let plan = Plan::of(needs, &folder);
    if plan.shown.contains_key(Path::new("/")) {
        return Err("it may read the whole system".into());
    }
    leave_no_way_back()?;
    own_mounts().map_err(|e| format!("namespaces: {e}"))?;
    // It will be out of sight, but it is only filled in when it is read.
    let mut mounts = File::open("/proc/self/mountinfo").map_err(|e| format!("mounts: {e}"))?;

    let site = Path::new(SITE);
    let empty = MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
    mount("iams", site, "tmpfs", empty, c"mode=755").map_err(|e| format!("a new root: {e}"))?;
    let furnished = furnish(&plan, site, &folder)
        .map_err(|(path, e)| format!("{}: {e}", path.display()))
        .and_then(|()| {
            restrict(&plan, site, &mut mounts).map_err(|e| format!("read-only files: {e}"))
        });
    let entered = furnished.and_then(|()| {
        let moved = || -> io::Result<()> {
            std::env::set_current_dir(site)?;
            // Puts the old root on top of the new one, and then takes it away.
            pivot_root(".", ".")?;
            unmount(".", UnmountFlags::DETACH)?;
            mount_remount("/", MountFlags::BIND | MountFlags::RDONLY | empty, c"")?;
            Ok(())
        };
        moved().map_err(|e| format!("changing the root: {e}"))
    });
    if entered.is_err() {
        let _ = unmount(site, UnmountFlags::DETACH);
    }
    // Relative names in the settings mean what they meant before.
    std::env::set_current_dir(&folder).map_err(|e| format!("{}: {e}", folder.display()))?;
    entered
}

/// Whoever holds an open folder can walk from it to every other.
fn leave_no_way_back() -> Result<(), String> {
    let open = fs::read_dir("/proc/self/fd").map_err(|e| format!("open files: {e}"))?;
    let open: Vec<_> = open.flatten().map(|e| e.path()).collect();
    // The one just used for this is closed by now.
    if let Some(folder) = open.iter().find(|p| p.is_dir()) {
        let name = fs::read_link(folder).unwrap_or_default();
        return Err(format!("the folder {} is open", name.display()));
    }
    Ok(())
}

/// Get mounts that nobody else sees.
fn own_mounts() -> io::Result<()> {
    let have = capabilities(None)?.effective;
    if have.contains(CapabilitySet::SYS_ADMIN) {
        unshare(UnshareFlags::NEWNS)?;
    } else if geteuid().is_root() {
        // Files that belong to others would become useless to it.
        return Err(io::Error::other("root without its powers can't have any"));
    } else if have.contains(CapabilitySet::IPC_LOCK)
        && getrlimit(Resource::Memlock).current.is_some()
    {
        // This power would be gone, and the next bit of memory refused.
        return Err(io::Error::other(
            "locking memory depends on CAP_IPC_LOCK; allow it with LimitMEMLOCK=infinity instead",
        ));
    } else {
        own_users()?;
    }
    // Disks that are attached or taken away later still are, here as well.
    Ok(mount_change(
        "/",
        MountPropagationFlags::DOWNSTREAM | MountPropagationFlags::REC,
    )?)
}

/// Become somebody who may arrange mounts, though only their own. The process
/// keeps its user and group.
fn own_users() -> io::Result<()> {
    let (user, group) = (geteuid().as_raw(), getegid().as_raw());
    unshare(UnshareFlags::NEWUSER | UnshareFlags::NEWNS)?;
    // A process that is closed to others can't write these about itself. It is
    // opened for this moment, as it was when it started.
    let before = dumpable_behavior()?;
    set_dumpable_behavior(DumpableBehavior::Dumpable)?;
    let written = fs::write("/proc/self/setgroups", "deny")
        .and_then(|()| fs::write("/proc/self/uid_map", format!("{user} {user} 1")))
        .and_then(|()| fs::write("/proc/self/gid_map", format!("{group} {group} 1")));
    set_dumpable_behavior(before)?;
    written
}

#[allow(
    deprecated,
    reason = "what makes it unsafe is separating the tables of open files, which this doesn't"
)]
fn unshare(what: UnshareFlags) -> io::Result<()> {
    Ok(rustix::thread::unshare(what)?)
}

/// `path` while the new root is still at `site`.
fn at(site: &Path, path: &Path) -> PathBuf {
    site.join(path.strip_prefix("/").unwrap_or(path))
}

/// Put everything in its place.
fn furnish(plan: &Plan, site: &Path, folder: &Path) -> Result<(), (PathBuf, io::Error)> {
    let attempt =
        |path: &Path, how: &dyn Fn() -> io::Result<()>| how().map_err(|e| (path.to_path_buf(), e));
    // From the outside in, so that the inner one stays visible.
    for path in plan.shown.keys() {
        let to = at(site, path);
        attempt(path, &|| {
            let is_folder = fs::metadata(path)?.is_dir();
            if !to.exists() {
                fs::create_dir_all(if is_folder { &to } else { parent(&to) })?;
                if !is_folder {
                    File::create_new(&to)?;
                }
            }
            Ok(mount_bind_recursive(path, &to)?)
        })?;
    }
    for (link, target) in &plan.links {
        let to = at(site, link);
        attempt(link, &|| {
            fs::create_dir_all(parent(&to))?;
            std::os::unix::fs::symlink(target, &to)
        })?;
    }
    // Empty, unless it is one of the above. As a real path it has no links.
    if plan.access(folder).is_none() {
        attempt(folder, &|| fs::create_dir_all(at(site, folder)))?;
    }
    Ok(())
}

fn parent(path: &Path) -> &Path {
    path.parent().unwrap_or(path)
}

/// Nothing can be changed except where it has to be, and nothing that was
/// written there can be run.
fn restrict(plan: &Plan, site: &Path, mounts: &mut File) -> io::Result<()> {
    let mut list = Vec::new();
    mounts.read_to_end(&mut list)?;
    // The same place can be listed twice; only the last one can be seen.
    let places: BTreeMap<_, _> = parse(&list).collect();
    for (place, mut flags) in places {
        let Ok(path) = place.strip_prefix(site) else {
            continue;
        };
        flags |= match plan.access(&Path::new("/").join(path)) {
            Some(Access::Write) => MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
            Some(Access::Read) => MountFlags::NOSUID | MountFlags::RDONLY,
            None => continue,
        };
        mount_remount(&place, MountFlags::BIND | flags, c"")
            .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", place.display())))?;
    }
    Ok(())
}

/// Places and options from `/proc/self/mountinfo`. Options have to be
/// repeated: leaving one out would be an attempt to switch it off.
fn parse(list: &[u8]) -> impl Iterator<Item = (PathBuf, MountFlags)> {
    list.split(|b| *b == b'\n').filter_map(|line| {
        let mut fields = line.split(|b| *b == b' ').skip(4);
        let place = unescape(fields.next()?);
        let options = fields.next()?.split(|b| *b == b',');
        let flags = options.map(|o| match o {
            b"ro" => MountFlags::RDONLY,
            b"nosuid" => MountFlags::NOSUID,
            b"nodev" => MountFlags::NODEV,
            b"noexec" => MountFlags::NOEXEC,
            b"nosymfollow" => MountFlags::NOSYMFOLLOW,
            _ => MountFlags::empty(),
        });
        Some((place, flags.fold(MountFlags::empty(), |all, f| all | f)))
    })
}

/// Spaces and the like are written as three octal digits.
fn unescape(field: &[u8]) -> PathBuf {
    let mut out = Vec::with_capacity(field.len());
    let mut rest = field;
    while let [first, after @ ..] = rest {
        rest = after;
        if let (
            [b'\\'],
            [
                a @ b'0'..=b'3',
                b @ b'0'..=b'7',
                c @ b'0'..=b'7',
                after @ ..,
            ],
        ) = (&[*first], after)
        {
            out.push((a - b'0') << 6 | (b - b'0') << 3 | (c - b'0'));
            rest = after;
        } else {
            out.push(*first);
        }
    }
    OsString::from_vec(out).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    /// Everything else is tested with real processes, in `tests/own_root.rs`.
    #[test]
    fn only_what_is_needed_is_planned() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().canonicalize().unwrap();
        for folder in ["data/store/old", "lists", "far"] {
            fs::create_dir_all(home.join(folder)).unwrap();
        }
        symlink("../far", home.join("lists/link")).unwrap();
        symlink("lists", home.join("other")).unwrap();
        let needs = Needs {
            // One is in another, one is written to, and one isn't there.
            read: ["other", "lists/link", "data/store/old", "none"]
                .map(Into::into)
                .into(),
            write: vec![home.join("data/store")],
            ..Needs::of_keeper()
        };
        let expected = Plan {
            shown: [
                (home.join("data/store"), Access::Write),
                (home.join("far"), Access::Read),
                (home.join("lists"), Access::Read),
            ]
            .into(),
            // The other link is inside a folder that is shown.
            links: [(home.join("other"), "lists".into())].into(),
        };
        assert_eq!(Plan::of(&needs, &home), expected);

        // Read all of it, but still write only where it has to.
        let needs = Needs {
            read: vec![home.clone()],
            ..needs
        };
        let plan = Plan::of(&needs, &home);
        assert_eq!(
            plan.access(&home.join("data/master.key")),
            Some(Access::Read)
        );
        assert_eq!(plan.access(&home.join("data/store/x")), Some(Access::Write));
        assert_eq!(plan.access(home.parent().unwrap()), None);
    }

    #[test]
    fn the_list_of_mounts_is_understood() {
        let list = b"\
            22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/root rw\n\
            90 22 0:44 / /srv/a\\040b\\134c ro,nosuid,nodev,noexec - tmpfs x rw,size=1k\n\
            cut short";
        let found: Vec<_> = parse(list).collect();
        let options =
            MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
        assert_eq!(
            found,
            [
                (PathBuf::from("/"), MountFlags::empty()),
                (PathBuf::from("/srv/a b\\c"), options),
            ]
        );
    }
}
