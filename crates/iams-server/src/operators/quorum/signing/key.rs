//! These keys are provisioned on the signing host only. No server TOML,
//! master key, signing agent, backup recovery or automatic key creation.
use super::*;
use rustix::fs::OFlags;
use std::{
    fs::File,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Purpose {
    Records,
    Tokens,
    Ordering,
}
impl Purpose {
    fn tag(self) -> &'static [u8] {
        match self {
            Self::Records => b"iams quorum record signer v1\0",
            Self::Tokens => b"iams quorum oidc signer v1\0",
            Self::Ordering => b"iams quorum decision service v1\0",
        }
    }
}

/// A one-time operation on the independent signing host. Only the
/// verification key can be printed. A service start never calls this.
pub fn create(path: &Path, purpose: Purpose) -> io::Result<String> {
    let key = SigningKey::generate(Algorithm::EdDSA);
    let mut data = Zeroizing::new(purpose.tag().to_vec());
    data.reserve_exact(32);
    data.extend_from_slice(&key.secret_bytes().ok_or_else(invalid)?);
    crate::keystore::write_private(path, &data).map_err(|_| invalid())?;
    Ok(b64::encode(key.verifying_key().to_bytes()))
}

pub(super) fn open(path: &Path) -> io::Result<(File, Purpose, SigningKey)> {
    let mut file = File::options()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.len() > 96
        || meta.nlink() != 1
        || meta.mode() & 0o077 != 0
        || meta.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(invalid());
    }
    file.try_lock().map_err(io::Error::from)?;
    let mut data = Zeroizing::new(Vec::with_capacity(97));
    (&mut file).take(97).read_to_end(&mut data)?;
    for purpose in [Purpose::Records, Purpose::Tokens, Purpose::Ordering] {
        if let Some(seed) = data.strip_prefix(purpose.tag()) {
            let secret =
                SigningKey::from_secret_bytes(Algorithm::EdDSA, seed).map_err(|_| invalid())?;
            return Ok((file, purpose, secret));
        }
    }
    Err(invalid())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn only_one_private_purpose_and_owner() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("executor");
        assert!(open(&path).is_err());
        let public = create(&path, Purpose::Records).unwrap();
        assert!(create(&path, Purpose::Tokens).is_err());
        let (lock, purpose, key) = open(&path).unwrap();
        assert_eq!(purpose, Purpose::Records);
        assert_eq!(public, b64::encode(key.verifying_key().to_bytes()));
        assert!(open(&path).is_err());
        drop(lock);
        assert!(open(&path).is_ok());
        let alias = dir.path().join("alias");
        symlink(&path, &alias).unwrap();
        assert!(open(&alias).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(open(&path).is_err());
        let wrong = dir.path().join("wrong");
        crate::keystore::write_private(&wrong, &[0; 32]).unwrap();
        assert!(open(&wrong).is_err());
    }
}
