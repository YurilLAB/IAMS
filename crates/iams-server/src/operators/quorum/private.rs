//! Internal Linux voting-only process. Provisioning is a separate, trusted
//! launch input. There is deliberately no command to replace the active
//! snapshot over the vote socket and no access to normal server configuration.
use super::{
    Context, Domain, Operators, Snapshot, Voter,
    issuer::{Issuance, Policy},
    membership::lease::Lease,
};
use crate::{
    confine::{self, Needs},
    keystore,
    link::votes,
};
use iams_core::{Clock, SystemClock};
use iams_crypto::{
    b64,
    hash::sha256,
    keeper::vote::{Checkpoint, Ready},
};
use rustix::fs::OFlags;
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{self, Read, Write},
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
    /// Pin, expected domain and challenge originate at the trusted supervisor.
    pub root: [u8; 32],
    pub challenge: [u8; 32],
    pub lease: Lease,
    pub facts: Facts,
    pub checkpoint: Option<Checkpoint>,
}

fn refused() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

impl Provision {
    /// The launch supervisor must obtain this pin independently of the relay.
    pub fn pin(&self) -> io::Result<String> {
        self.digest().map(b64::encode)
    }

    pub(super) fn digest(&self) -> io::Result<[u8; 32]> {
        let bytes = Zeroizing::new(serde_json::to_vec(self).map_err(|_| refused())?);
        if bytes.len() > usize::from(u16::MAX) {
            return Err(refused());
        }
        Ok(sha256(&*bytes))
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

pub(super) fn journal(path: &Path) -> io::Result<File> {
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

/// Have a journal for oneself, or not at all.
pub(super) fn lock(file: &File) -> io::Result<()> {
    file.try_lock().map_err(io::Error::from)?;
    // Until then, somebody may have put a shorter one in its place.
    match file.metadata()?.nlink() {
        1 => Ok(()),
        _ => Err(refused()),
    }
}

pub fn run(key: &Path, log: &Path, pin: &str) -> io::Result<()> {
    let _ = rustix::thread::set_name(c"iams-voter");
    // Service managers signal the entire group. Whoever started this one says when it ends.
    crate::keeper::ignore_signals().map_err(|_| refused())?;
    let mut supervisor = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    supervisor.peer_addr()?;
    let budget = Some(std::time::Duration::from_secs(5));
    supervisor.set_read_timeout(budget)?;
    supervisor.set_write_timeout(budget)?;
    let mut challenge = [0; 32];
    supervisor.read_exact(&mut challenge)?;
    let input = Provision::read(&mut supervisor, pin)?;
    let key = keystore::keeper_secret(key, Some(&input.recorded)).map_err(|_| refused())?;
    let file = journal(log)?;
    // Opening and locking are startup privileges. Parse the journal only
    // after the keeper profile has taken them away.
    lock(&file)?;
    let line = UnixStream::from(io::stdout().as_fd().try_clone_to_owned()?);
    line.peer_addr()?;
    let line = super::wire::Wire::new(line)?;
    let protected = confine::confine(&Needs::of_keeper()).map_err(|_| refused())?;
    if !protected.gaps().is_empty() {
        return Err(refused());
    }
    let now = SystemClock.now();
    if !input.lease.active(
        input.root,
        &input.domain,
        &input.recorded,
        input.challenge,
        now,
    ) {
        return Err(refused());
    }
    let window = input.lease.issued..input.lease.until;
    let voter = Voter::load_locked(key, file, input.checkpoint.as_ref())?;
    let expected = input.domain.clone();
    let start = move |context: Context<'_>| {
        let now = SystemClock.now();
        if !window.contains(&now)
            || voter.head.as_ref().is_some_and(|h| h.at > now)
            || voter.last_domain().is_some_and(|prior| {
                prior.cluster != expected.cluster
                    || prior.epoch > expected.epoch
                    || (prior.epoch == expected.epoch && prior != &expected)
            })
            || !context.roster().contains(&voter.key.public())
        {
            return Err(refused());
        }
        let pin = b64::decode(pin)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(refused)?;
        let ready = Ready::confirm(&voter.key, pin, challenge, now).ok_or_else(refused)?;
        let bytes = serde_json::to_vec(&ready).map_err(|_| refused())?;
        supervisor.write_all(
            &u16::try_from(bytes.len())
                .map_err(|_| refused())?
                .to_be_bytes(),
        )?;
        supervisor.write_all(&bytes)?;
        supervisor.shutdown(std::net::Shutdown::Both)?;
        drop(supervisor);
        votes::private(line, voter, context, window, input.root)
    };
    match input.facts {
        Facts::Grant(facts) => {
            let view = facts
                .verify(&input.domain, &input.recorded, now)
                .ok_or_else(refused)?;
            start(Context::Grants(&view))
        }
        Facts::Issuer(policy) => {
            let issuer =
                Issuance::new(input.domain, input.recorded, *policy).ok_or_else(refused)?;
            start(Context::Issuer(&issuer))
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
        // Two at once, and one that has been replaced since it was opened.
        let [first, second] = [0; 2].map(|_| journal(&path).unwrap());
        lock(&first).unwrap();
        assert!(lock(&second).is_err());
        drop(first);
        let new = dir.path().join("new");
        keystore::write_private(&new, b"").unwrap();
        std::fs::rename(&new, &path).unwrap();
        assert!(lock(&second).is_err());
        lock(&journal(&path).unwrap()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(journal(&path).is_err());
    }
}
