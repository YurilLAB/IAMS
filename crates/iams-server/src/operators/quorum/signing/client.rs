//! Supervisor and orderer ends of the inherited signer sockets. No
//! "sign these bytes" capability. Both protocols have strict frame bounds.
use super::*;
use crate::operators::quorum::order::{
    Challenge, RecordSigner,
    tokens::{Reservation, TokenSigner},
};
use iams_crypto::VerifyingKey;
use iams_oidc::authority::release::{Ordered, Signed};
use serde::de::DeserializeOwned;
use std::sync::Mutex;

/// A one-use launch exchange between the independent signing supervisor
/// and its child. Never hand this channel to an application server.
pub struct Launch {
    line: Wire,
    challenge: Digest,
}
impl std::fmt::Debug for Launch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Launch").finish_non_exhaustive()
    }
}
impl Launch {
    pub fn new(socket: UnixStream, expected: &VerifyingKey) -> io::Result<Self> {
        let mut line = Wire::new(socket)?;
        let (public, challenge): (Vec<u8>, Digest) = line.receive(512)?;
        if expected.alg() != Algorithm::EdDSA
            || public != expected.to_bytes()
            || challenge == [0; 32]
        {
            return Err(invalid());
        }
        Ok(Self { line, challenge })
    }
    pub fn challenge(&self) -> Digest {
        self.challenge
    }
    pub fn install(mut self, lease: &Lease, purpose: &Material) -> io::Result<()> {
        self.line.send(&(lease, purpose), MAX)?;
        if !self.line.receive::<bool>(5)? {
            return Err(invalid());
        }
        Ok(())
    }
}

/// One bounded in-flight exchange. A framing failure, disconnect or
/// timeout permanently drops the line, including any late response.
pub struct Channel {
    public: VerifyingKey,
    slot: Mutex<Option<Wire>>,
}
impl std::fmt::Debug for Channel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Channel").finish_non_exhaustive()
    }
}
impl Channel {
    pub fn new(socket: UnixStream, public: VerifyingKey) -> io::Result<Self> {
        Ok(Self {
            public,
            slot: Mutex::new(Some(Wire::new(socket)?)),
        })
    }
    pub(crate) fn observe(&self, r: &Request, observation: &Observation) -> Option<Vec<u8>> {
        self.health(RecordWork::Observe(
            Box::new(r.clone()),
            Box::new(observation.clone()),
        ))
    }

    pub(crate) fn observe_issuer(&self, observation: &Observation) -> Option<Vec<u8>> {
        self.health(TokenWork::<()>::Observe(Box::new(observation.clone())))
    }

    fn health(&self, request: impl Serialize) -> Option<Vec<u8>> {
        let mut slot = self.slot.try_lock().ok()?;
        let mut line = slot.take()?;
        line.start();
        line.send(&request, MAX).ok()?;
        let result = line.receive::<Option<Vec<u8>>>(512).ok()?;
        *slot = Some(line);
        result
    }
    fn exchange<T: Serialize, R: DeserializeOwned + Serialize>(
        &self,
        question: &impl Serialize,
        reserve: impl FnOnce(Digest) -> Option<T>,
    ) -> Option<(R, T)> {
        let mut slot = self.slot.try_lock().ok()?;
        let mut line = slot.take()?;
        line.start();
        line.send(question, MAX).ok()?;
        let Some(nonce) = line.receive::<Option<Digest>>(160).ok()? else {
            *slot = Some(line);
            return None;
        };
        if nonce == [0; 32] {
            return None;
        }
        let receipt = reserve(nonce);
        line.send(&receipt, RECEIPT).ok()?;
        let result: Option<R> = line.receive(MAX).ok()?;
        *slot = Some(line);
        result.zip(receipt)
    }
}

impl RecordSigner for Channel {
    fn public(&self) -> &VerifyingKey {
        &self.public
    }
    fn issue(
        &self,
        r: &Request,
        votes: &[Vote],
        reserve: Challenge<'_>,
    ) -> Option<(Card, Receipt)> {
        self.exchange(
            &RecordWork::Sign(Box::new(r.clone()), votes.to_vec()),
            reserve,
        )
    }
}

impl TokenSigner for Channel {
    fn public(&self) -> &VerifyingKey {
        &self.public
    }
    fn sign(
        &self,
        e: &Evidence,
        votes: &[Vote],
        bodies: &Bodies,
        reserve: Reservation<'_>,
    ) -> Option<(Signed, Ordered)> {
        self.exchange(&TokenWork::Sign((e, votes, bodies)), reserve)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn no_reuse_after_transport_failure_or_concurrent_exchange() {
        let key = SigningKey::generate(Algorithm::EdDSA);
        let (socket, peer) = UnixStream::pair().unwrap();
        let channel = Channel::new(socket, key.verifying_key().clone()).unwrap();
        let ask = || channel.exchange::<bool, bool>(&true, |_| panic!("unexpected reservation"));
        let busy = channel.slot.lock().unwrap();
        assert!(ask().is_none());
        assert!(busy.is_some());
        drop(busy);
        drop(peer);
        assert!(ask().is_none());
        assert!(channel.slot.lock().unwrap().is_none());
        assert!(ask().is_none());
    }
}
