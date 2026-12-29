//! The network endpoint of a voting-only host. Start with one inherited,
//! already listening TCP socket and one private voter socket. No server
//! configuration, address resolution, outbound connects or keeper key.
use super::{LinkKey, Peer, invalid, relay};
use crate::confine::{self, Needs};
use iams_crypto::b64;
use rustix::fs::OFlags;
use std::{
    fs::File,
    io::{self, Read},
    os::{
        fd::AsFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
};
use zeroize::Zeroizing;

fn load(path: &Path, expected: Peer) -> io::Result<LinkKey> {
    // Existing link-key format. Never generate or replace an identity.
    let file = File::options()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.len() > 64
        || meta.nlink() != 1
        || meta.mode() & 0o077 != 0
        || meta.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(invalid());
    }
    let mut text = Zeroizing::new(String::with_capacity(65));
    file.take(65).read_to_string(&mut text)?;
    let mut key = Zeroizing::new([0; 32]);
    let bytes = Zeroizing::new(b64::decode(text.trim()).ok_or_else(invalid)?);
    if bytes.len() != 32 || text.len() > 64 {
        return Err(invalid());
    }
    key.copy_from_slice(&bytes);
    let key = LinkKey(key);
    if key.public() != expected {
        return Err(invalid());
    }
    Ok(key)
}

pub fn run(path: &Path, local: String, coordinator: String) -> io::Result<()> {
    let _ = rustix::thread::set_name(c"iams-vote-relay");
    let own = Peer::try_from(local).map_err(|_| invalid())?;
    let remote = Peer::try_from(coordinator).map_err(|_| invalid())?;
    if own == remote {
        return Err(invalid());
    }
    let key = load(path, own)?;
    let private = std::os::unix::net::UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    private.peer_addr()?;
    private.set_nonblocking(true)?;
    let public = std::net::TcpListener::from(io::stdout().as_fd().try_clone_to_owned()?);
    public.local_addr()?;
    public.set_nonblocking(true)?;
    let control = std::os::unix::net::UnixStream::from(io::stderr().as_fd().try_clone_to_owned()?);
    control.peer_addr()?;
    control.set_nonblocking(true)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let confinement = confine::confine(&Needs::of_server()).map_err(|_| invalid())?;
    if !confinement.gaps().is_empty() {
        return Err(invalid());
    }
    runtime.block_on(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut control = tokio::net::UnixStream::from_std(control)?;
        let public = tokio::net::TcpListener::from_std(public)?;
        let private = tokio::net::UnixStream::from_std(private)?;
        // One fixed liveness byte. Closing the supervisor's end stops
        // this relay, without carrying any application or voting messages.
        control.write_all(&[1]).await?;
        let mut end = [0; 1];
        tokio::select! {
            result=relay(public, &key, remote, private)=>result,
            stop=control.read(&mut end)=>if stop?==0 {Ok(())} else {Err(invalid())},
        }
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    #[test]
    fn relay_requires_an_existing_pinned_link_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("local");
        let wrong = LinkKey::generate().public();
        assert!(load(&path, wrong).is_err());
        assert!(!path.exists());
        let own = LinkKey::open(&path).unwrap().public();
        assert!(load(&path, wrong).is_err());
        assert_eq!(load(&path, own).unwrap().public(), own);
        let alt = dir.path().join("alias");
        std::os::unix::fs::symlink(&path, &alt).unwrap();
        assert!(load(&alt, own).is_err());
    }
}
