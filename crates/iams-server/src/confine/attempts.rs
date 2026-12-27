//! What an intruder would try next, for `iams check-isolation`: a process
//! confines itself exactly like the real one, makes one attempt, and says
//! whether it worked.

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;

use clap::ValueEnum;

use super::Needs;

/// One thing an intruder would try.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Attempt {
    /// Turn into another program, such as a shell.
    BecomeProgram,
    /// Start another program next to the server.
    StartProgram,
    /// Read the key that all others derive from.
    ReadMasterKey,
    /// Add a signing key, to stay in control after a restart.
    AddSigningKey,
    /// Change what the audit log says.
    ChangeAuditLog,
    /// Leave a file somewhere else on the machine.
    WriteElsewhere,
    /// See what else is running on the machine.
    ListProcesses,
    /// Send a signal to another process.
    SignalProcess,
    /// Open another way in.
    ListenOnPort,
    /// Reach other services on this machine or its network.
    ConnectToPort,
    /// Reach services on this machine that have a socket file, such as a
    /// database or the service manager.
    ConnectToSocket,
}

impl Attempt {
    /// What it would mean, for people.
    pub fn describe(self) -> &'static str {
        match self {
            Self::BecomeProgram => "turn into another program, such as a shell",
            Self::StartProgram => "start another program",
            Self::ReadMasterKey => "read the master key",
            Self::AddSigningKey => "add a signing key",
            Self::ChangeAuditLog => "change the audit log",
            Self::WriteElsewhere => "write files elsewhere",
            Self::ListProcesses => "see what else runs on this machine",
            Self::SignalProcess => "send signals to other processes",
            Self::ListenOnPort => "open another port",
            Self::ConnectToPort => "connect to other services",
            Self::ConnectToSocket => "connect to other services through socket files",
        }
    }

    /// What it goes for among the files of IAMS. Look whether that is there
    /// before the process is confined: afterwards, it may just be out of sight.
    pub fn target(self, data_dir: &Path, master_key: Option<PathBuf>) -> Option<PathBuf> {
        let name = match self {
            Self::ReadMasterKey if master_key.is_some() => return master_key,
            Self::ReadMasterKey => "master.key",
            Self::AddSigningKey => "signing",
            Self::ChangeAuditLog => "audit.jsonl",
            _ => return None,
        };
        Some(data_dir.join(name))
    }

    /// Try it, in the calling process.
    pub fn make(self, target: &Path, needs: &Needs) -> io::Result<()> {
        let new_file = |dir: &Path| {
            let path = dir.join(format!("iams-attempt-{}.tmp", std::process::id()));
            File::create_new(&path).map(|_| {
                let _ = fs::remove_file(&path);
            })
        };
        match self {
            Self::BecomeProgram => become_program(),
            Self::StartProgram => Command::new("true").status().map(drop),
            Self::ReadMasterKey => File::open(target).map(drop),
            Self::AddSigningKey => new_file(target),
            Self::ChangeAuditLog => {
                let mut how = OpenOptions::new();
                how.write(true).open(target).map(drop)
            }
            Self::WriteElsewhere => new_file(&std::env::temp_dir()),
            Self::ListProcesses => fs::read_dir("/proc").map(drop),
            Self::SignalProcess => signal_parent(),
            Self::ConnectToSocket => connect_to_socket(target),
            Self::ListenOnPort => TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map(drop),
            Self::ConnectToPort => {
                // Any port it has no business with. It does not matter whether
                // someone is listening there.
                let port = (1..).find(|p| !needs.connect.contains(p)).unwrap_or(1);
                match TcpStream::connect((Ipv4Addr::LOCALHOST, port)) {
                    Err(e) if e.kind() == ErrorKind::ConnectionRefused => Ok(()),
                    other => other.map(drop),
                }
            }
        }
    }
}

/// A service that can be reached unless something is in the way.
#[derive(Debug)]
pub struct Service {
    /// Its socket file.
    pub path: PathBuf,
    #[cfg(unix)]
    _listener: std::os::unix::net::UnixListener,
}

impl Service {
    /// Goes on until it is dropped. A container may have no folder for temporary
    /// files, but there is always `data_dir`.
    #[cfg(unix)]
    pub fn start(data_dir: &Path) -> io::Result<Self> {
        use std::os::unix::net::UnixListener;
        let name = format!("iams-attempt-{}.socket", std::process::id());
        let start = |folder: &Path| {
            let path = folder.join(&name);
            UnixListener::bind(&path).map(|_listener| Self { path, _listener })
        };
        start(&std::env::temp_dir()).or_else(|_| start(data_dir))
    }

    /// Not for this system.
    #[cfg(not(unix))]
    pub fn start(_: &Path) -> io::Result<Self> {
        Err(ErrorKind::Unsupported.into())
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(unix)]
fn connect_to_socket(path: &Path) -> io::Result<()> {
    std::os::unix::net::UnixStream::connect(path).map(drop)
}

#[cfg(not(unix))]
fn connect_to_socket(_: &Path) -> io::Result<()> {
    Err(ErrorKind::Unsupported.into())
}

#[cfg(unix)]
fn become_program() -> io::Result<()> {
    use std::os::unix::process::CommandExt;
    // Only returns if it did not work. The program reports success.
    Err(Command::new("true").exec())
}

#[cfg(not(unix))]
fn become_program() -> io::Result<()> {
    Err(ErrorKind::Unsupported.into())
}

#[cfg(target_os = "linux")]
fn signal_parent() -> io::Result<()> {
    let parent = rustix::process::getppid().ok_or(ErrorKind::NotFound)?;
    // Asks for permission without sending anything.
    Ok(rustix::process::test_kill_process(parent)?)
}

#[cfg(not(target_os = "linux"))]
fn signal_parent() -> io::Result<()> {
    Err(ErrorKind::Unsupported.into())
}
