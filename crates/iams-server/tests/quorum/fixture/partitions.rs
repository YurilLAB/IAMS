//! A bounded, opaque loopback fault injector. It cannot terminate TLS.
//! Cut specific connections or delay their establishment. All resulting
//! votes still come from real processes and traverse the pinned transport.
use super::*;
use iams_server::link::votes::{Network, Remote};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
};

/// The only supervisor message is one readiness byte. Closing our
/// end stops the relay and waits for it to release the private socket.
pub(super) struct Relay {
    process: Child,
    control: UnixStream,
}
impl Relay {
    pub fn launch(
        listener: TcpListener,
        line: &UnixStream,
        coordinator: iams_server::link::Peer,
    ) -> (Self, iams_server::link::Peer) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("transport");
        let local = iams_server::link::LinkKey::open(&path).unwrap().public();
        let (mut control, boot) = UnixStream::pair().unwrap();
        control
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut process = Command::new(env!("CARGO_BIN_EXE_iams"))
            .arg("vote-relay")
            .arg("--key")
            .arg(&path)
            .args([
                "--local",
                &local.to_string(),
                "--coordinator",
                &coordinator.to_string(),
            ])
            .env_clear()
            .stdin(OwnedFd::from(line.try_clone().unwrap()))
            .stdout(OwnedFd::from(listener.into_std().unwrap()))
            .stderr(OwnedFd::from(boot))
            .spawn()
            .unwrap();
        let mut message = [0; 1];
        if control.read_exact(&mut message).is_err() || message != [1] {
            let _ = control.shutdown(std::net::Shutdown::Both);
            let _ = process.kill();
            panic!("relay startup failed {:?}", process.wait().unwrap());
        }
        (Self { process, control }, local)
    }
}
impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.control.shutdown(std::net::Shutdown::Both);
        let status = self.process.wait();
        if !std::thread::panicking() {
            assert!(status.unwrap().success());
        }
    }
}
pub(super) struct Connections {
    relays: Vec<Relay>,
    pub servers: JoinSet<io::Result<()>>,
    pub remotes: [Remote; 5],
    pub network: Arc<Network>,
    pub faults: Faults,
}

impl Connections {
    pub fn pids(&self) -> impl Iterator<Item = u32> + '_ {
        self.relays.iter().map(|r| r.process.id())
    }
    pub async fn shutdown(&mut self) {
        self.servers.shutdown().await;
        self.relays.clear();
    }
    pub fn new(
        relays: Vec<Relay>,
        servers: JoinSet<io::Result<()>>,
        remotes: Vec<Remote>,
        delays: [Arc<AtomicU32>; 5],
    ) -> Self {
        let remotes: [_; 5] = remotes.try_into().unwrap();
        let network = Arc::new(Network::new(remotes.clone()).unwrap());
        let mut repeated = remotes.clone();
        repeated[3] = remotes[0].clone();
        assert!(Network::new(repeated).is_err());
        Self {
            relays,
            servers,
            remotes,
            network,
            faults: Faults { delays },
        }
    }
}
pub(super) async fn path(
    servers: &mut JoinSet<io::Result<()>>,
    to: SocketAddr,
    delay: Arc<AtomicU32>,
) -> SocketAddr {
    let ingress = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = ingress.local_addr().unwrap();
    servers.spawn(async move {
        let mut work = JoinSet::new();
        loop {
            let (mut from, _) = ingress.accept().await?;
            while work.try_join_next().is_some() {}
            let ms = delay.load(Ordering::SeqCst);
            if ms == u32::MAX || work.len() >= 8 {
                continue;
            }
            work.spawn(async move {
                if ms != 0 {
                    tokio::time::sleep(Duration::from_millis(ms.into())).await
                }
                let mut to = TcpStream::connect(to).await?;
                from.set_nodelay(true)?;
                to.set_nodelay(true)?;
                tokio::io::copy_bidirectional(&mut from, &mut to).await
            });
        }
    });
    address
}

#[derive(Clone, Debug)]
pub(super) struct Faults {
    delays: [Arc<AtomicU32>; 5],
}
impl Faults {
    pub fn select(&self, mask: u8) {
        for (i, delay) in self.delays.iter().enumerate() {
            delay.store(
                if mask & (1 << i) == 0 { u32::MAX } else { 0 },
                Ordering::SeqCst,
            )
        }
    }
    pub fn reachable(&self, n: usize) {
        self.select(0b11111 << (5 - n))
    }
    pub fn delay(&self, i: usize, ms: u32) {
        self.delays[i].store(ms, Ordering::SeqCst)
    }
}
