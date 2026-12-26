//! Start-up in the order that isolation needs: hand the keys to the keeper,
//! open what has to be opened, and only then give up the right to open more.

use std::num::NonZeroUsize;

use iams_core::MemoryStore;

use crate::config::{Backend, Config, Isolation, MasterKey};
use crate::confine::{self, Confinement, Needs};
use crate::keystore;
use crate::runtime::{self, Held, KeySettings, StartupError};

#[cfg(target_os = "linux")]
use crate::keeper;

/// Everything that is opened before the server is confined.
#[derive(Debug)]
pub struct Opened {
    /// Keys and audit log, or the connection to the keeper.
    pub held: Held,
    /// The file store, if configured.
    pub file_store: Option<MemoryStore>,
    /// Tells the keeper about an orderly end.
    pub farewell: Farewell,
    #[cfg(target_os = "linux")]
    keeper: Option<keeper::Process>,
    /// What is missing in the separation of the keys.
    gaps: Vec<String>,
}

/// Says goodbye to the keeper when dropped, so that it can tell an orderly end
/// from a crash. Keep it until nothing is left to be recorded.
#[derive(Debug)]
pub struct Farewell(#[cfg(target_os = "linux")] Option<keeper::Client>);

impl Drop for Farewell {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(keeper) = &self.0 {
            keeper.goodbye();
        }
    }
}

/// Open keys, audit log and file store. Unless isolation is off, a process of
/// its own keeps the first two.
/// Checks so many `passwords_at_once`.
pub fn open(cfg: &Config, passwords_at_once: NonZeroUsize) -> Result<Opened, StartupError> {
    let mut gaps = Vec::new();
    let credential = keystore::credential(cfg.server.master_key == MasterKey::Credential)?;
    let settings = KeySettings::new(cfg, credential, passwords_at_once);
    #[cfg(target_os = "linux")]
    if cfg.server.isolation != Isolation::Off {
        match keeper::hire(&settings) {
            Ok(hired) => {
                let client = hired.client;
                return Ok(Opened {
                    held: hired.held,
                    // If the next line fails, this tells the keeper.
                    farewell: Farewell(Some(client)),
                    file_store: file_store(cfg)?,
                    keeper: Some(hired.process),
                    gaps: hired.gaps,
                });
            }
            Err(keeper::HireError::Startup(e)) => return Err(StartupError::Other(e)),
            Err(e) => gaps.push(format!("copy its keys and change the audit log ({e})")),
        }
    }
    let (held, _) = runtime::open_keys(settings)?;
    Ok(Opened {
        held,
        farewell: Farewell(
            #[cfg(target_os = "linux")]
            None,
        ),
        file_store: file_store(cfg)?,
        #[cfg(target_os = "linux")]
        keeper: None,
        gaps,
    })
}

fn file_store(cfg: &Config) -> Result<Option<MemoryStore>, StartupError> {
    (cfg.storage.backend == Backend::File)
        .then(|| runtime::open_file_store(&cfg.server.data_dir))
        .transpose()
}

/// Give up everything the running server has no use for. Call this after
/// binding addresses, and before starting any thread.
pub fn enter(cfg: &Config, opened: &mut Opened) -> Result<(), StartupError> {
    if cfg.server.isolation == Isolation::Off {
        tracing::warn!(
            "isolation is off: whoever finds a hole in IAMS gets its keys, its audit log and \
             everything else this user can reach"
        );
        return Ok(());
    }
    let mut problems = Vec::new();
    #[cfg(target_os = "linux")]
    if rustix::process::geteuid().is_root() {
        problems.push(
            "it runs as root; give it a user of its own (deploy/ has a systemd unit and a \
             container file that do)"
                .to_string(),
        );
    }
    let needs = Needs::of_server(cfg);
    if needs.can_read(&cfg.server.data_dir.join("master.key")) {
        problems.push(format!(
            "it has to read a folder that contains data_dir ({}), and with it the keys; keep \
             data_dir away from /etc and /usr, and breached_passwords_file in a folder of its own",
            cfg.server.data_dir.display()
        ));
    }
    let limits = match confine::confine(&needs) {
        Ok(limits) => limits,
        Err(e) if cfg.server.isolation == Isolation::On => {
            tracing::warn!("cannot isolate the server: {e}");
            Confinement::NONE
        }
        Err(e) => return Err(StartupError::Other(e)),
    };
    // The keeper usually has the same ones.
    let own = limits.gaps().into_iter().map(str::to_string);
    let gaps: std::collections::BTreeSet<_> = own.chain(opened.gaps.drain(..)).collect();
    let could = |gap| format!("whoever takes it over could {gap}");
    problems.extend(gaps.into_iter().map(could));

    #[cfg(target_os = "linux")]
    if let Some(keeper) = opened.keeper.take() {
        // From here on, threads are fine.
        let watched = keeper.watch();
        watched.map_err(|e| StartupError::Other(format!("cannot watch the key keeper: {e}")))?;
    }
    if problems.is_empty() {
        tracing::info!("the server is isolated and its keys are kept by another process");
    } else if cfg.server.isolation == Isolation::Require {
        return Err(StartupError::Other(format!(
            "server.isolation is \"require\", but the server can't be isolated completely: {}",
            problems.join("; ")
        )));
    }
    for problem in problems {
        tracing::warn!("the server is not completely isolated: {problem}");
    }
    Ok(())
}
