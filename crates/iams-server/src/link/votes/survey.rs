//! Health uses its own negotiated protocol. One survey per collector,
//! at most five short connections, no application or voting requests.
use super::{ANSWER, Network, PROBE, Presence, Probe, Remote, STATUS, get, invalid, name, put};
use crate::operators::quorum::readiness::{Proof, Survey};
use iams_core::{Clock, SystemClock};
use std::{io, time::Duration};
use tokio::{net::TcpStream, task::JoinSet, time::timeout};

impl Remote {
    async fn observe(&self, probe: Probe) -> io::Result<Option<Presence>> {
        let socket = TcpStream::connect(self.address).await?;
        socket.set_nodelay(true)?;
        let mut line = self.status.connect(name()?, socket).await?;
        if line.get_ref().1.alpn_protocol() != Some(STATUS) {
            return Err(invalid());
        }
        put(&mut line, &probe, PROBE).await?;
        get(&mut line, ANSWER).await
    }
}

impl Network {
    /// After asking the orderer for a fresh observation, obtain independent
    /// voter responses bound to that exact receipt. Verify the returned
    /// survey under the trusted profile before displaying any result.
    pub async fn survey(&self, proof: &Proof) -> io::Result<Survey> {
        let _slot = self
            .surveying
            .try_acquire()
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        let started = SystemClock.now();
        let probe = proof.probe(started).ok_or_else(invalid)?;
        let mut replies = self
            .peers
            .each_ref()
            .map(|peer| (peer.identity.clone(), None));
        let mut tasks = JoinSet::new();
        for (i, peer) in self.peers.iter().cloned().enumerate() {
            tasks.spawn(async move { (i, peer.observe(probe).await.ok().flatten()) });
        }
        // Bound the whole round. Keep completed responses on timeout and
        // cancel stragglers. A missing voter can never contribute a reply.
        let _ = timeout(Duration::from_secs(2), async {
            while let Some(result) = tasks.join_next().await {
                if let Ok((i, reply)) = result {
                    replies[i].1 = reply;
                }
            }
        })
        .await;
        tasks.abort_all();
        let now = SystemClock.now();
        if now < started {
            return Err(invalid());
        }
        Survey::collect(proof, replies, now).ok_or_else(invalid)
    }
}
