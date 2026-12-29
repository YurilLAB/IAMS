//! Internal Linux voting-only process. Provisioning is a separate, trusted
//! launch input. There is deliberately no command to replace the active
//! snapshot over the vote socket and no access to normal server configuration.
use super::{
    Context, Domain, Operators, Snapshot, Voter,
    issuer::{Issuance, Policy},
    membership::Certificate,
};
use crate::{
    confine::{self, Needs},
    keystore,
    link::votes,
};
use iams_core::{Clock, SystemClock};
use iams_crypto::{b64, hash::sha256, keeper::vote::Checkpoint};
use rustix::fs::OFlags;
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{self, Read},
    os::{
        fd::AsFd,
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            net::UnixStream,
        },
    },
    path::Path,
};
use zeroize::Zeroizing;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Facts {
    Grant(Box<Snapshot>),
    Issuer(Box<Policy>),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provision {
    pub domain: Domain,
    pub recorded: Operators,
    pub initial: Certificate,
    pub facts: Facts,
    pub checkpoint: Option<Checkpoint>,
}

fn refused() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

impl Provision {
    /// The launch supervisor must obtain this pin independently of the relay.
    pub fn pin(&self) -> io::Result<String> {
        let bytes = Zeroizing::new(serde_json::to_vec(self).map_err(|_| refused())?);
        Ok(b64::encode(sha256(&*bytes)))
    }

    fn read(mut input: impl Read, pin: &str) -> io::Result<Self> {
        let mut n = [0; 2];
        input.read_exact(&mut n)?;
        let mut buf = Zeroizing::new(vec![0; usize::from(u16::from_be_bytes(n))]);
        input.read_exact(&mut buf)?;
        if b64::encode(sha256(&*buf)) != pin {
            return Err(refused());
        }
        let provision: Self = serde_json::from_slice(&buf).map_err(|_| refused())?;
        if provision.pin()? != pin {
            return Err(refused());
        }
        Ok(provision)
    }
}

fn journal(path: &Path) -> io::Result<File> {
    let file = File::options()
        .read(true)
        .append(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.mode() & 0o077 != 0
        || meta.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(refused());
    }
    Ok(file)
}

pub fn run(key: &Path, log: &Path, pin: &str) -> io::Result<()> {
    let _ = rustix::thread::set_name(c"iams-voter");
    let input = Provision::read(io::stdin(), pin)?;
    let key = keystore::keeper_secret(key, Some(&input.recorded)).map_err(|_| refused())?;
    let file = journal(log)?;
    // Opening and locking are startup privileges. Parse the journal only
    // after the keeper profile has taken them away.
    file.try_lock().map_err(io::Error::from)?;
    let line = UnixStream::from(io::stdout().as_fd().try_clone_to_owned()?);
    line.peer_addr()?;
    let protected = confine::confine(&Needs::of_keeper()).map_err(|_| refused())?;
    if !protected.gaps().is_empty() {
        return Err(refused());
    }
    let now = SystemClock.now();
    if input.initial.transition.to != input.domain
        || !input
            .initial
            .verifies(None, &input.recorded, &input.recorded, now)
    {
        return Err(refused());
    }
    let voter = Voter::load_locked(key, file, input.checkpoint.as_ref())?;
    match input.facts {
        Facts::Grant(facts) => {
            let view = facts
                .verify(&input.domain, &input.recorded, now)
                .ok_or_else(refused)?;
            votes::private(line, voter, Context::Grants(&view))
        }
        Facts::Issuer(policy) => {
            let issuer =
                Issuance::new(input.domain, input.recorded, *policy).ok_or_else(refused)?;
            votes::private(line, voter, Context::Issuer(&issuer))
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    #[test]
    fn a_voter_never_makes_a_missing_journal_or_follows_a_link() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal");
        let alias = dir.path().join("alias");
        assert!(journal(&path).is_err());
        keystore::write_private(&path, b"").unwrap();
        assert!(journal(&path).is_ok());
        symlink(&path, &alias).unwrap();
        assert!(journal(&alias).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(journal(&path).is_err());
    }
}
