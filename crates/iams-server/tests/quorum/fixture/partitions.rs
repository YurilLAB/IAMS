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

pub(super) struct Connections {
    pub servers: JoinSet<io::Result<()>>,
    pub remotes: [Remote; 5],
    pub network: Arc<Network>,
    pub delays: [Arc<AtomicU32>; 5],
}

impl Connections {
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
    pub fn new(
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
            servers,
            remotes,
            network,
            delays,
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
