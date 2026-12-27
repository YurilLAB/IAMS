//! Keeps passwords and keys from leaving memory in ways this program would
//! never see: the operating system writes memory to disk when a program crashes
//! and when space runs short, and lets other programs of the same user look at
//! it.
//!
//! Inside the program, [`iams_crypto::Secret`] wipes secrets when they are
//! dropped, and the `iams` binary wipes *all* memory it gives back, because
//! copies also pass through the HTTP, JSON and form parsers.

/// How well the memory of this process is protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Protection {
    /// No crash dumps, and only root can look into the process.
    pub private: bool,
    /// Never written to swap space.
    pub locked: bool,
}

/// Protect the memory of this process as far as the system allows. Call this
/// first thing, before there are any secrets.
#[cfg(target_os = "linux")]
pub fn protect_memory() -> Protection {
    use rustix::mm::{MlockAllFlags, mlockall};
    use rustix::process::{
        DumpableBehavior, Resource, Rlimit, getrlimit, set_dumpable_behavior, setrlimit,
    };
    use rustix::thread::{CapabilitySet, capabilities};
    let only = |n| Rlimit {
        current: n,
        maximum: n,
    };
    let no_dumps = setrlimit(Resource::Core, only(Some(0))).is_ok();
    let private = set_dumpable_behavior(DumpableBehavior::NotDumpable).is_ok() && no_dumps;
    // Running into a limit later would end the process, so lock everything or
    // nothing. The limit doesn't apply with `CAP_IPC_LOCK`: whoever drops that
    // later has to unlock the memory first, unless there is no limit.
    let _ = setrlimit(Resource::Memlock, only(None));
    let unlimited = getrlimit(Resource::Memlock).current.is_none()
        || capabilities(None).is_ok_and(|c| c.effective.contains(CapabilitySet::IPC_LOCK));
    let locked = unlimited
        && mlockall(MlockAllFlags::CURRENT | MlockAllFlags::FUTURE | MlockAllFlags::ONFAULT)
            .is_ok();
    Protection { private, locked }
}

/// Protect the memory of this process as far as the system allows.
#[cfg(not(target_os = "linux"))]
pub fn protect_memory() -> Protection {
    Protection {
        private: false,
        locked: false,
    }
}

/// More than IAMS ever needs.
const ENOUGH_FILES: u64 = 16_384;

/// Let this process open as many files and connections as it is allowed to.
/// Unless told otherwise, systems begin with 1,024. Says how many there can be.
#[cfg(target_os = "linux")]
pub fn open_more_files() -> Option<u64> {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    let now = getrlimit(Resource::Nofile);
    let most = now.maximum.unwrap_or(ENOUGH_FILES).min(ENOUGH_FILES);
    let wanted = Rlimit {
        current: Some(most),
        maximum: now.maximum,
    };
    match now.current {
        Some(few) if few < most && setrlimit(Resource::Nofile, wanted).is_ok() => Some(most),
        current => Some(current.unwrap_or(most)),
    }
}

/// Let this process open as many files and connections as it is allowed to.
#[cfg(not(target_os = "linux"))]
pub fn open_more_files() -> Option<u64> {
    None
}

/// Whether this machine has swap space.
pub fn has_swap() -> bool {
    // One line of headings, then one for each swap area.
    std::fs::read_to_string("/proc/swaps").is_ok_and(|s| s.lines().count() > 1)
}
