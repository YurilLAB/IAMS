//! Takes away from a running process everything it has no more use for, so
//! that whoever finds a hole in it is stuck inside.
//!
//! This happens once, after files are open and addresses bound, and before
//! there is a second thread; every later thread inherits it, and nothing can
//! undo it. Three parts of the operating system work together:
//!
//! * capabilities, the powers of root, are given up;
//! * **Landlock** decides which files can be opened, and which TCP ports
//!   connected to. Where the kernel is too old for it, the process gets a file
//!   system of its own with nothing else in it (see `own_root`);
//! * **seccomp** decides which system calls exist at all (see `syscalls`).

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
use rustix::process::Pid;
use rustix::thread::CapabilitySet;

use crate::config::{Backend, BreachedPasswordsMode, Config, EmailConfig};

pub mod attempts;
#[cfg(target_os = "linux")]
mod own_root;
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]
mod syscalls;
/// 32-bit processors have a different set of calls, which nobody has gone
/// through yet. IAMS runs there, and says that this limit is missing.
#[cfg(all(
    target_os = "linux",
    not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    ))
))]
mod syscalls {
    pub(super) fn limit(_: &super::Needs) -> Result<bool, String> {
        Ok(false)
    }
}

/// The processes IAMS consists of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Role {
    /// Answers the internet.
    Server,
    /// Holds the store, and talks to other machines (see [`crate::porter`]).
    Porter,
    /// Holds the keys and the audit log (see [`crate::keeper`]).
    Keeper,
}

/// What a process needs once it is running. It gets nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Needs {
    /// Which process this is.
    pub role: Role,
    /// Files, and folders with everything in them, that it reads.
    pub read: Vec<PathBuf>,
    /// Folders in which it creates and replaces files. It can't read them
    /// back: what can be written can't be read, and so not run.
    pub write: Vec<PathBuf>,
    /// TCP ports it connects to.
    pub connect: Vec<u16>,
    /// Folders with the sockets of services on this machine that it connects to.
    /// Usually there are none.
    pub services: Vec<PathBuf>,
    /// A process that the key keeper ends by its number, because the system has no handles.
    pub ends: Option<Pid>,
}

/// What the C library and TLS read while the porter runs: name service
/// settings and plug-ins, certificates. Folders, because these files are often
/// replaced as a whole, for example by a DHCP client.
const SYSTEM: &[&str] = &[
    "/dev/null",
    "/dev/urandom",
    "/etc",
    "/gnu/store",
    "/lib",
    "/lib64",
    "/nix/store",
    "/opt/etc/ssl",
    "/run/NetworkManager",
    "/run/connman",
    "/run/netconfig",
    "/run/resolvconf",
    "/run/systemd/resolve",
    "/usr",
    "/var/lib/ca-certificates",
];

/// Name service settings that may be links to a place of their own. Under
/// Windows (WSL), for example, the first one is in `/mnt/wsl`.
const LINKS: &[&str] = &["/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf"];

/// Knows the addresses of names that end in `.local`. The C library asks it.
const LOCAL_NAMES: &str = "/run/avahi-daemon";

/// DNS, for answers that don't fit into a UDP packet.
const DNS: u16 = 53;

/// Where the file store lives, away from the keys and the audit log.
pub fn store_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("store")
}

/// The folder that `path` is in.
fn folder(path: &Path) -> PathBuf {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// The folder that a link leads to, unless that is one of [`SYSTEM`] already.
fn linked_folder(link: &Path) -> Option<PathBuf> {
    let folder = link.canonicalize().ok()?.parent()?.to_path_buf();
    let known = SYSTEM.iter().any(|s| folder.starts_with(s));
    // Never the whole system.
    (!known && folder.parent().is_some()).then_some(folder)
}

impl Needs {
    /// The process that holds the keys needs nothing: it only answers over
    /// connections it already has.
    pub fn of_keeper() -> Self {
        Self::nothing(Role::Keeper)
    }

    /// Whether the socket file at `path` is in a folder that it has to see.
    pub fn can_connect(&self, path: &Path) -> bool {
        let whole = |path: &Path| path.canonicalize().unwrap_or_else(|_| path.into());
        // The file may be a link itself, or not be there while its folder is.
        let places = [whole(path), whole(&folder(path))];
        let mut services = self.services.iter().map(|service| whole(service));
        services.any(|service| places.iter().any(|place| place.starts_with(&service)))
    }

    /// The process that answers the internet needs nothing, either, except for
    /// whoever comes in through the listeners it already has.
    pub fn of_server() -> Self {
        Self::nothing(Role::Server)
    }

    fn nothing(role: Role) -> Self {
        Self {
            role,
            read: Vec::new(),
            write: Vec::new(),
            connect: Vec::new(),
            services: Vec::new(),
            ends: None,
        }
    }

    /// The process that holds the store and talks to other machines. Without a
    /// porter, the server is that, too.
    pub fn of_porter(cfg: &Config) -> Self {
        let mut read: Vec<PathBuf> = SYSTEM.iter().map(PathBuf::from).collect();
        read.extend(LINKS.iter().filter_map(|l| linked_folder(Path::new(l))));
        read.extend(cfg.server.isolation_read.iter().cloned());
        for var in ["SSL_CERT_FILE", "SSL_CERT_DIR"] {
            read.extend(std::env::var_os(var).iter().flat_map(|v| paths(v)));
        }
        let mut connect = vec![DNS];
        let mut write = Vec::new();
        let mut services = Vec::new();
        let mut names = Vec::new();
        let host = |url: Option<&url::Url>| Some(url?.host_str()?.to_string());
        let sec = &cfg.security;
        if let Some(list) = &sec.breached_passwords_file {
            // Its folder, so that a newer list can be moved into place. It may
            // also be a link to somewhere else.
            read.push(folder(list));
            read.extend(list.canonicalize().map(|l| folder(&l)));
        } else if sec.breached_passwords == BreachedPasswordsMode::Online {
            let url = url::Url::parse(&sec.breached_passwords_url).ok();
            names.extend(host(url.as_ref()));
            connect.extend(url.and_then(|u| u.port_or_known_default()));
        }
        if let Some(collector) = &cfg.audit_collector {
            let url = url::Url::parse(&collector.url).ok();
            names.extend(host(url.as_ref()));
            connect.extend(url.and_then(|u| u.port_or_known_default()));
        }
        connect.extend(&cfg.server.app_ports);
        let uses_web = connect.len() > 1;
        if uses_web && let Some(proxy) = ureq::Proxy::try_from_env() {
            names.push(proxy.host().to_string());
            connect.push(proxy.port());
        }
        if let Some(email) = &cfg.email {
            names.push(email.smtp_host.clone());
            connect.push(email.port());
        }
        match cfg.storage.backend {
            Backend::File => write.push(store_dir(&cfg.server.data_dir)),
            Backend::Postgres => {
                let url = std::env::var(&cfg.storage.database_url_env).unwrap_or_default();
                if let Ok(db) = iams_store_postgres::connection(&url) {
                    for (name, port) in db.hosts {
                        names.push(name);
                        connect.push(port);
                    }
                    read.extend(db.files);
                    services.extend(db.socket);
                }
            }
        }
        let is_local = |name: &String| name.trim_end_matches('.').ends_with(".local");
        if names.iter().any(is_local) && Path::new(LOCAL_NAMES).exists() {
            services.push(LOCAL_NAMES.into());
        }
        connect.sort_unstable();
        connect.dedup();
        Self {
            role: Role::Porter,
            read,
            write,
            connect,
            services,
            ends: None,
        }
    }

    /// A collector of audit logs. It has its files open, to add to them, and replaces only
    /// what is in `signed`. It is like a porter: it sends mail.
    pub fn of_collector(signed: &Path, email: Option<&EmailConfig>) -> Self {
        let mut needs = Self {
            write: vec![signed.into()],
            ..Self::nothing(Role::Porter)
        };
        if let Some(email) = email {
            needs.read = SYSTEM.iter().map(PathBuf::from).collect();
            let links = LINKS.iter().filter_map(|l| linked_folder(Path::new(l)));
            needs.read.extend(links);
            for var in ["SSL_CERT_FILE", "SSL_CERT_DIR"] {
                let set = std::env::var_os(var);
                needs.read.extend(set.iter().flat_map(|v| paths(v)));
            }
            needs.connect = vec![DNS, email.port()];
        }
        needs
    }

    /// Whether one of the folders it can read also holds `path`.
    pub fn can_read(&self, path: &Path) -> bool {
        let real = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
        let path = real(path);
        self.read.iter().any(|r| path.starts_with(real(r)))
    }
}

/// The paths in a variable. An empty one would stand for the current folder, and
/// with that for everything if a service manager starts IAMS in `/`.
fn paths(variable: &OsStr) -> Vec<PathBuf> {
    let paths = std::env::split_paths(variable);
    paths.filter(|p| !p.as_os_str().is_empty()).collect()
}

/// Which limits are in force.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts, not a state"
)]
pub struct Confinement {
    /// Every thread is covered.
    pub whole: bool,
    /// The powers of root are gone, except where they are needed.
    pub powers: bool,
    /// Files, by Landlock or a file system of its own.
    pub files: bool,
    /// TCP connections, by Landlock.
    pub connections: bool,
    /// Sockets of other services on this machine: there are none at all, by
    /// seccomp, or only those it needs, by a file system of its own.
    pub services: bool,
    /// System calls, by seccomp.
    pub calls: bool,
}

impl Confinement {
    /// Nothing is limited.
    pub const NONE: Self = Self {
        whole: false,
        powers: false,
        files: false,
        connections: false,
        services: false,
        calls: false,
    };

    /// What someone inside the process could still do, and why.
    pub fn gaps(&self) -> Vec<&'static str> {
        [
            (
                self.files,
                "read and change every file this user can (limiting that needs Linux 5.13 with \
                 Landlock switched on or, on older ones, permission to use user namespaces)",
            ),
            (
                self.connections,
                "connect to every TCP port (limiting that needs Linux 6.7 with Landlock switched \
                 on)",
            ),
            (
                self.services,
                "connect to every service on this machine that has a socket file (if IAMS needs \
                 one of them, such as the database, limiting that needs Linux 6.12 with Landlock \
                 switched on, and permission to use user namespaces)",
            ),
            (
                self.calls,
                "start programs and use every system call (limiting that needs seccomp, on \
                 x86-64, ARM64 or RISC-V)",
            ),
            (
                self.powers,
                "use the powers of root that it was started with",
            ),
            (
                self.whole,
                "use threads that were started before the limits were set",
            ),
        ]
        .into_iter()
        .filter_map(|(limited, gap)| (!limited).then_some(gap))
        .collect()
    }
}

/// Confine this process to `needs`, for good. Call it while there is only one
/// thread. Limits this system doesn't have are left out; see the result.
#[cfg(target_os = "linux")]
pub fn confine(needs: &Needs) -> Result<Confinement, String> {
    // By now, every process has read its keys, and won't read any more.
    iams_crypto::clear_stack();
    let threads = std::fs::read_dir("/proc/self/task").map(Iterator::count);
    let whole = threads.is_ok_and(|n| n == 1);
    Ok(Confinement {
        whole,
        ..confine_thread(needs)?
    })
}

/// Confine the calling thread, and those it starts, to `needs`.
#[cfg(target_os = "linux")]
pub fn confine_thread(needs: &Needs) -> Result<Confinement, String> {
    // Right after an old kernel has started, it may have no random numbers yet,
    // and libraries turn to a file that is out of reach later. Wait for them.
    let _ = iams_crypto::random::bytes::<1>();
    let keep = capabilities_needed(needs);
    // Each of these counts by itself, so one that fails doesn't stop the rest.
    // seccomp comes last, because it takes away the calls the others need.
    let own_root = || {
        // It takes, and may bring, powers that are given up right afterwards.
        own_root::enter(needs)
            .inspect_err(|e| tracing::debug!("a file system of its own: {e}"))
            .is_ok()
    };
    // Landlock doesn't know the sockets of services. If the process has to get
    // to one of them, the others have to be out of sight, which is only possible
    // before Landlock has its say.
    let out_of_sight = !needs.services.is_empty() && own_root();
    let Landlock {
        mut files,
        mut connections,
        scopes,
    } = limit_files_and_ports(needs).map_err(|e| format!("Landlock: {e}"))?;
    files |= out_of_sight;
    if !files && needs.role == Role::Porter && needs.services.is_empty() {
        files = own_root();
    }
    let powers = keep
        .and_then(drop_capabilities)
        .inspect_err(|e| tracing::debug!("capabilities: {e}"))
        .is_ok();
    let calls = syscalls::limit(needs).map_err(|e| format!("seccomp: {e}"))?;
    let services = if needs.services.is_empty() {
        calls
    } else {
        out_of_sight && scopes
    };
    if needs.role != Role::Porter {
        // They have no calls at all for opening files and connections.
        files |= calls;
        connections |= calls;
    }
    Ok(Confinement {
        whole: false,
        powers,
        files,
        connections,
        services,
        calls,
    })
}

/// Confine this process to `needs`.
#[cfg(not(target_os = "linux"))]
pub fn confine(_: &Needs) -> Result<Confinement, String> {
    iams_crypto::clear_stack();
    Ok(Confinement::NONE)
}

/// The special powers of root that the process can't do without. Call it after
/// [`crate::harden::protect_memory`].
#[cfg(target_os = "linux")]
fn capabilities_needed(needs: &Needs) -> rustix::io::Result<CapabilitySet> {
    use rustix::process::{Resource, geteuid, getrlimit};
    use std::os::unix::fs::MetadataExt;

    let have = rustix::thread::capabilities(None)?.effective;
    let mut keep = CapabilitySet::empty();
    // Root without powers can only use its own files. If the data belongs to
    // somebody else, as it may in a container, that one power has to stay.
    let ours = |p: &PathBuf| std::fs::metadata(p).is_ok_and(|m| m.uid() == 0);
    if geteuid().is_root() && !needs.write.iter().all(ours) {
        keep |= have & CapabilitySet::DAC_OVERRIDE;
    }
    // `harden` has locked all memory, future memory included. With a limit on
    // that, only this power stands between the server and running out of it.
    if getrlimit(Resource::Memlock).current.is_some() {
        keep |= have & CapabilitySet::IPC_LOCK;
    }
    Ok(keep)
}

/// Give up all other powers of root, which a server may have even when it runs
/// as somebody else, for example to use port 443.
#[cfg(target_os = "linux")]
fn drop_capabilities(keep: CapabilitySet) -> rustix::io::Result<()> {
    use rustix::thread::{
        CapabilitySets, capabilities, clear_ambient_capability_set,
        remove_capability_from_bounding_set, set_capabilities,
    };

    let have = capabilities(None)?;
    if have.effective.contains(CapabilitySet::SETPCAP) {
        for power in CapabilitySet::all().iter().filter(|p| !keep.contains(*p)) {
            // Older systems don't know all of them.
            let _ = remove_capability_from_bounding_set(power);
        }
    }
    let _ = clear_ambient_capability_set();
    let sets = CapabilitySets {
        effective: keep,
        permitted: keep,
        inheritable: CapabilitySet::empty(),
    };
    // Often there is nothing to do, and a container may not even let us ask.
    if [have.effective, have.permitted, have.inheritable]
        == [sets.effective, sets.permitted, sets.inheritable]
    {
        return Ok(());
    }
    set_capabilities(None, sets)
}

/// What Landlock limits in this kernel.
#[cfg(target_os = "linux")]
struct Landlock {
    files: bool,
    /// TCP connections.
    connections: bool,
    /// Sockets that have a name but no file.
    scopes: bool,
}

#[cfg(target_os = "linux")]
fn limit_files_and_ports(needs: &Needs) -> Result<Landlock, landlock::RulesetError> {
    use landlock::{
        ABI, Access, AccessFs, AccessNet, LandlockStatus, NetPort, Ruleset, RulesetAttr,
        RulesetCreatedAttr, RulesetError, RulesetStatus, Scope, path_beneath_rules,
    };
    // The newest version this has been tested with. Older systems enforce the
    // part of it that they know.
    let abi = ABI::V6;
    let read = AccessFs::ReadFile | AccessFs::ReadDir;
    // Listing the folder is part of writing a renamed file to disk for good.
    let write = AccessFs::ReadDir
        | AccessFs::WriteFile
        | AccessFs::Truncate
        | AccessFs::MakeReg
        | AccessFs::RemoveFile;
    let ports = needs.connect.iter();
    let mut scopes = Scope::from_all(abi);
    if needs.role == Role::Keeper {
        // See `syscalls`.
        scopes.remove(Scope::Signal);
    }
    let status = Ruleset::default()
        .handle_access(AccessFs::from_all(abi))?
        .handle_access(AccessNet::from_all(abi))?
        .scope(scopes)?
        .create()?
        // Folders that don't exist here are left out.
        .add_rules(path_beneath_rules(&needs.read, read))?
        .add_rules(path_beneath_rules(&needs.write, write))?
        .add_rules(ports.map(|p| Ok::<_, RulesetError>(NetPort::new(*p, AccessNet::ConnectTcp))))?
        .restrict_self()?;
    let files = status.ruleset != RulesetStatus::NotEnforced;
    let since = |version| {
        let LandlockStatus::Available { effective_abi, .. } = status.landlock else {
            return false;
        };
        files && effective_abi >= version
    };
    Ok(Landlock {
        files,
        connections: since(ABI::V4),
        scopes: since(ABI::V6),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn needs(server: &str, rest: &str) -> Needs {
        let cfg = format!("[server]\nissuer = \"https://id.example.com\"\n{server}\n{rest}");
        Needs::of_porter(&Config::parse(&cfg).unwrap())
    }

    #[test]
    fn a_porter_gets_what_its_settings_call_for() {
        let n = needs(
            "data_dir = \"/srv/iams\"\nisolation_read = [\"/srv/ca\"]",
            "[email]\nsmtp_host = \"smtp.example.com\"\nfrom = \"a@b.example\"",
        );
        assert_eq!(n.write, [PathBuf::from("/srv/iams/store")]);
        for port in [53, 443, 587] {
            assert!(n.connect.contains(&port), "{port}: {n:?}");
        }
        assert!(n.read.contains(&"/srv/ca".into()));

        // A list of its own: no need to talk to Have I Been Pwned.
        let n = needs(
            "app_ports = []",
            "[security]\nbreached_passwords_file = \"/srv/lists/pwned.list\"\n\
             [storage]\nbackend = \"postgres\"\ndatabase_url_env = \"IAMS_NO_SUCH_VARIABLE\"",
        );
        assert!(!n.connect.contains(&443), "{n:?}");
        assert!(n.read.contains(&"/srv/lists".into()));
        assert!(n.write.is_empty());

        let off = "[security]\nbreached_passwords = \"off\"";
        assert_eq!(needs("app_ports = []", off).connect, [DNS]);
        // To tell applications who was signed out.
        assert!(needs("", off).connect.contains(&443));
        let n = needs("app_ports = [8443]", off);
        assert!(n.connect.contains(&8443) && !n.connect.contains(&443));
    }

    #[test]
    fn other_services_are_only_for_those_who_need_them() {
        let mail = |host| format!("[email]\nsmtp_host = \"{host}\"\nfrom = \"a@b.example\"");
        assert!(needs("", &mail("smtp.example.com")).services.is_empty());
        // Whoever has this service has names like that.
        let found = needs("", &mail("nas.local")).services;
        let expected = Path::new(LOCAL_NAMES)
            .exists()
            .then(|| PathBuf::from(LOCAL_NAMES));
        assert_eq!(found, Vec::from_iter(expected));
    }

    #[test]
    fn an_empty_variable_opens_nothing() {
        let found = |v: &str| paths(OsStr::new(v));
        assert!(found("").is_empty());
        assert_eq!(
            found("/srv/a::/srv/b:"),
            [Path::new("/srv/a"), "/srv/b".as_ref()]
        );
    }

    #[test]
    fn settings_may_be_links() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().canonicalize().unwrap().join("wsl");
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join("resolv.conf"), "").unwrap();
        let link = dir.path().join("link");
        let points_to = |target: &Path| {
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(target, &link).unwrap();
            linked_folder(&link)
        };
        assert_eq!(points_to(&real.join("resolv.conf")), Some(real.clone()));
        assert_eq!(points_to(Path::new("/etc/passwd")), None, "readable anyway");
        assert_eq!(points_to(Path::new("/")), None);
        assert_eq!(points_to(Path::new("/no/such/file")), None);
    }

    #[test]
    fn folders_that_give_the_keys_away_are_noticed() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir_all(dir.path().join("lists")).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&data, &link).unwrap();
        let with = |list: PathBuf| {
            let server = format!("data_dir = {data:?}");
            let list = format!("[security]\nbreached_passwords_file = {list:?}");
            needs(&server, &list).can_read(&data.join("master.key"))
        };
        assert!(!with(dir.path().join("lists/pwned.list")));
        assert!(with(dir.path().join("pwned.list")));
        assert!(with(data.join("pwned.list")));
        assert!(with(link.join("pwned.list")));
    }
}
