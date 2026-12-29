//! Distinct endpoints for the trusted supervisor and the grant Porter.
//! A submission has no configuration or application payload field.
use super::*;
use std::sync::Arc;
use tokio::sync::Mutex;

pub struct Control(Option<Wire>);
impl std::fmt::Debug for Control {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Control").finish_non_exhaustive()
    }
}
impl Control {
    pub fn start(socket: UnixStream, plan: &Plan, password: &str) -> io::Result<Self> {
        let mut line = Wire::new(socket)?;
        line.send(&(plan, password), MAX)?;
        if !line.receive::<bool>(5)? {
            return Err(invalid());
        }
        Ok(Self(Some(line)))
    }
    fn exchange<T: serde::de::DeserializeOwned + Serialize>(
        &mut self,
        command: Command,
        max: usize,
    ) -> io::Result<T> {
        let mut line = self.0.take().ok_or_else(invalid)?;
        line.start();
        line.send(&command, 32)?;
        let reply = line.receive(max)?;
        self.0 = Some(line);
        Ok(reply)
    }
    pub fn status(&mut self) -> io::Result<Status> {
        self.exchange(Command::Status, 512)
    }
    /// Only the installed session can be held. No release command exists.
    pub fn hold(&mut self) -> io::Result<Digest> {
        self.exchange(Command::Hold, 160)
    }
}

#[derive(Clone)]
pub struct Submit(Arc<Mutex<Option<Wire>>>);
impl std::fmt::Debug for Submit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Submit").finish_non_exhaustive()
    }
}
impl Submit {
    pub fn new(socket: UnixStream) -> io::Result<Self> {
        Ok(Self(Arc::new(Mutex::new(Some(Wire::new(socket)?)))))
    }

    /// The readiness proof is never accepted as a vote or a reservation.
    /// A concurrent submission takes precedence over this observation.
    pub fn observe(&self, challenge: Digest) -> io::Result<Option<Proof>> {
        let mut slot = self.0.try_lock().map_err(|_| io::ErrorKind::WouldBlock)?;
        let mut line = slot.take().ok_or_else(invalid)?;
        line.start();
        line.send(&Work::Observe(challenge), 256)?;
        let proof = line.receive(4096)?;
        *slot = Some(line);
        Ok(proof)
    }

    /// No unbounded worker queue, no resynchronization after a partial
    /// exchange. The consumer must still verify the signed completion.
    pub async fn submit(&self, digest: Digest, votes: &[Vote]) -> io::Result<ResultOfGrant> {
        let mut slot = self
            .0
            .clone()
            .try_lock_owned()
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        if votes.len() > 5 {
            return Err(invalid());
        }
        let votes = votes.to_vec();
        tokio::task::spawn_blocking(move || {
            let mut line = slot.take().ok_or_else(invalid)?;
            line.start();
            line.send(&Work::Commit(digest, votes), 8192)?;
            let reply = line.receive(2048)?;
            *slot = Some(line);
            Ok(reply)
        })
        .await
        .map_err(|_| invalid())?
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::io::Write;

    #[test]
    fn invalid_control_reply_closes_the_channel() {
        let (mut peer, local) = UnixStream::pair().unwrap();
        let mut control = Control(Some(Wire::new(local).unwrap()));
        peer.write_all(&[0, 2, b'4', b'2']).unwrap();
        assert!(control.status().is_err());
        assert!(control.0.is_none());
        assert!(control.hold().is_err());
    }
}
