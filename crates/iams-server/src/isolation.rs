//! Start-up in the order that isolation needs: hand the keys to the keeper,
//! open what has to be opened, and only then give up the right to open more.

#[cfg(target_os = "linux")]
use std::io;
use std::num::NonZeroUsize;

use iams_core::MemoryStore;

use crate::config::{BackConfig, Config, Isolation};
use crate::confine::{self, Confinement, Needs};
use crate::keystore::MasterKeyFrom;
use crate::runtime::{self, Held, KeySettings, StartupError};

#[cfg(target_os = "linux")]
use crate::{checks::PublicKeys, keeper, porter};

/// Everything that is opened before the server is confined.
#[derive(Debug)]
pub struct Opened {
    /// Keys and audit log, or the connection to the keeper.
    pub held: Held,
    /// The store, and everything on other machines.
    pub outside: Outside,
    /// Tells the keeper about an orderly end.
    pub farewell: Farewell,
    #[cfg(target_os = "linux")]
    keeper: Option<keeper::Process>,
    /// Keys, audit log and store are on another machine.
    #[cfg(target_os = "linux")]
    is_front: bool,
    /// What is missing in the separation of the keys.
    gaps: Vec<String>,
}

/// Who has the store, sends mail and looks up passwords.
#[derive(Debug)]
pub enum Outside {
    /// The server itself. It has opened the file store already, if there is one.
    Here(Box<Option<MemoryStore>>),
    /// Another process.
    #[cfg(target_os = "linux")]
    Porter(porter::Hired),
}

/// Says goodbye to the keeper when dropped, so that it can tell an orderly end
/// from a crash. Keep it until nothing is left to be recorded.
#[derive(Debug)]
pub struct Farewell(#[cfg(target_os = "linux")] Option<keeper::Client>);

#[cfg(target_os = "linux")]
impl Farewell {
    /// The connection to the keeper, if there is one.
    pub fn keeper(&self) -> Option<&keeper::Client> {
        self.0.as_ref()
    }
}

impl Drop for Farewell {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(keeper) = &self.0 {
            keeper.goodbye();
        }
    }
}

/// Open keys, audit log and file store. Unless isolation is off, a process of
/// its own keeps the first two, and another one the store, if [`porter::launch`]
/// has started it.
/// Checks so many `passwords_at_once`.
pub fn open(
    cfg: &Config,
    passwords_at_once: NonZeroUsize,
    with_porter: bool,
) -> Result<Opened, StartupError> {
    if cfg.server.scan_errands && !with_porter {
        return Err(StartupError::Other(
            "screening requires a separate porter".into(),
        ));
    }
    let mut gaps = Vec::new();
    let master_key = MasterKeyFrom::configured(&cfg.server)?;
    let settings = KeySettings::new(cfg, master_key, passwords_at_once);
    #[cfg(target_os = "linux")]
    if cfg.server.isolation != Isolation::Off {
        let failed = |e: io::Error| StartupError::Other(format!("cannot start the porter: {e}"));
        let waiting = with_porter.then(|| Ok((porter::line()?, introduce()?)));
        let (porter, for_keeper) = match waiting.transpose().map_err(failed)? {
            Some((line, (introduction, for_keeper))) => {
                (Some((line, introduction)), Some(for_keeper))
            }
            None => (None, None),
        };
        let fronts = cfg.back.as_ref().map(BackConfig::all).unwrap_or_default();
        match keeper::hire(&settings, for_keeper, &fronts) {
            Ok(hired) => {
                // If the next lines fail, this tells the keeper.
                let farewell = Farewell(Some(hired.client));
                gaps.extend(hired.gaps);
                let outside = match porter {
                    Some((line, introduction)) => {
                        let keys = PublicKeys::of(&hired.held.records, &hired.held.keys);
                        let met = porter::meet(line, introduction, keys).map_err(failed)?;
                        let mut porter = met.map_err(StartupError::Other)?;
                        if cfg.server.scan_errands {
                            porter.screen().map_err(failed)?;
                        }
                        gaps.extend(porter.gaps.iter().cloned());
                        Outside::Porter(porter)
                    }
                    None => Outside::Here(Box::new(runtime::file_store(cfg)?)),
                };
                return Ok(Opened {
                    held: hired.held,
                    farewell,
                    outside,
                    keeper: Some(hired.process),
                    is_front: false,
                    gaps,
                });
            }
            // It holds what this process doesn't have, so nobody can stand in.
            Err(e @ keeper::HireError::Unavailable(_)) if with_porter => {
                return Err(StartupError::Other(e.to_string()));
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
        outside: Outside::Here(Box::new(runtime::file_store(cfg)?)),
        #[cfg(target_os = "linux")]
        keeper: None,
        #[cfg(target_os = "linux")]
        is_front: false,
        gaps,
    })
}

/// Of a server that has got its connections from another machine (see [`crate::link`]).
#[cfg(target_os = "linux")]
pub fn from_afar(held: Held, porter: porter::Hired) -> Opened {
    Opened {
        held,
        outside: Outside::Porter(porter),
        // The back machine sees for itself when a front goes.
        farewell: Farewell(None),
        keeper: None,
        is_front: true,
        gaps: Vec::new(),
    }
}

/// Connections between keeper and porter: the ends of each.
#[cfg(target_os = "linux")]
fn introduce() -> io::Result<(porter::Introduction, keeper::Porter)> {
    let (audit, line) = std::os::unix::net::UnixStream::pair()?;
    let (from_porter, output) = io::pipe()?;
    let introduction = porter::Introduction {
        audit: audit.into(),
        output,
    };
    let for_keeper = keeper::Porter {
        output: from_porter,
        line,
    };
    Ok((introduction, for_keeper))
}

/// What the porter can reach only because it is next to something that it needs.
fn too_close(cfg: &Config, porter: &Needs) -> Vec<String> {
    let mut problems = Vec::new();
    if porter.can_read(&cfg.server.data_dir.join("master.key")) {
        problems.push(format!(
            "it has to read a folder that contains data_dir ({}), and with it the keys; keep \
             data_dir away from /etc and /usr, and breached_passwords_file in a folder of its own",
            cfg.server.data_dir.display()
        ));
    }
    if let Some(key) = &crate::keystore::keeper_key(&cfg.server)
        && porter.can_read(key)
    {
        problems.push(format!(
            "it has to read the folder that server.keeper_key ({}) is in, and could pass for this \
             key keeper elsewhere; keep the file away from /etc and /usr, next to data_dir",
            key.display()
        ));
    }
    if let Some(agent) = &cfg.server.signing_agent
        && porter.can_connect(agent)
    {
        problems.push(format!(
            "it has to reach other services in the folder of the signing agent ({}), and could \
             have it sign anything; give the agent a folder of its own",
            agent.display()
        ));
    }
    problems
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
    #[cfg(target_os = "linux")]
    let is_front = opened.is_front;
    #[cfg(not(target_os = "linux"))]
    let is_front = false;
    let outside = Needs::of_porter(cfg);
    if !is_front {
        problems.extend(too_close(cfg, &outside));
    }
    let needs = match &opened.outside {
        Outside::Here(_) => {
            #[cfg(target_os = "linux")]
            opened
                .gaps
                .push("take the passwords for the database and the mail server".into());
            outside
        }
        #[cfg(target_os = "linux")]
        Outside::Porter(_) => Needs::of_server(),
    };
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
    if problems.is_empty() && is_front {
        tracing::info!("the server is isolated, and there are no keys on this machine");
    } else if problems.is_empty() {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_have_folders_of_their_own() {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        for folder in ["data", "agent", "db", "lists"] {
            std::fs::create_dir(path(folder)).unwrap();
        }
        let problems = |agent: &str, reads: &str, connects: &str| {
            let (data, agent) = (path("data"), path(agent));
            let key = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU";
            let cfg = format!(
                "[server]\nissuer = \"https://id.example.com\"\ndata_dir = {data:?}\n\
                 signing_agent = {agent:?}\nsigning_key = \"{key}\""
            );
            let cfg = Config::parse(&cfg).unwrap();
            let porter = Needs {
                read: vec![path(reads)],
                services: vec![path(connects)],
                ..Needs::of_porter(&cfg)
            };
            too_close(&cfg, &porter)
        };
        assert!(problems("agent/agent.sock", "lists", "db").is_empty());
        let agent = problems("db/agent.sock", "lists", "db");
        assert!(agent[0].contains("give the agent a folder of its own") && agent.len() == 1);
        let data = problems("agent/agent.sock", "data", "db");
        assert!(data[0].contains("keep data_dir away from") && data.len() == 1);
        // The key that tells this key keeper from others is a file of its own.
        let with_key = |key: &str| {
            use iams_crypto::{keeper::KeeperSecret, operator::OperatorSecret};
            let (data, key) = (path("data"), path(key));
            let cfg = format!(
                "[server]\nissuer = \"https://id.example.com\"\ndata_dir = {data:?}\n\
                 keeper_key = {key:?}\n[storage]\nbackend = \"postgres\"\n\
                 [operators]\nkeys = [\"{}\"]\nkeepers = [\"{}\"]",
                OperatorSecret::generate().public(),
                KeeperSecret::generate().public(),
            );
            let cfg = Config::parse(&cfg).unwrap();
            let porter = Needs {
                read: vec![path("lists")],
                ..Needs::of_porter(&cfg)
            };
            too_close(&cfg, &porter)
        };
        std::fs::write(path("lists/keeper.key"), "").unwrap();
        std::fs::write(path("data/keeper.key"), "").unwrap();
        assert!(with_key("data/keeper.key").is_empty());
        let key = with_key("lists/keeper.key");
        assert!(key[0].contains("server.keeper_key") && key.len() == 1);
        // By way of a link.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(path("db"), path("link")).unwrap();
            assert_eq!(problems("link/agent.sock", "lists", "db").len(), 1);
            assert_eq!(problems("db/agent.sock", "lists", "link").len(), 1);
            std::fs::write(path("db/real.sock"), "").unwrap();
            std::os::unix::fs::symlink(path("db/real.sock"), path("agent/one.sock")).unwrap();
            assert_eq!(problems("agent/one.sock", "lists", "db").len(), 1);
        }
    }
}
