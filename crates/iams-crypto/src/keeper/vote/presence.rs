//! Short-lived, read-only voter responses. The challenged value commits
//! to the signed observation of the orderer and signer. The service pin
//! is derived by the voter from its own enrolled, lease-checked state.
use super::{KeeperKey, KeeperSecret, Signature, Signer, VerifyingKey};
use crate::b64;
use serde::{Deserialize, Serialize};

/// This answers a diagnostic challenge. It is neither a startup proof
/// nor an endorsement. The end of the window is exclusive.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Presence {
    at: u64,
    until: u64,
    signature: String,
}

impl std::fmt::Debug for Presence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Presence").finish_non_exhaustive()
    }
}

impl Presence {
    const LIFE: u64 = 5;
    /// Its clock may be ahead of the others. It can vote all the same, and the challenge says
    /// that the answer is a new one.
    const AHEAD: u64 = 2;

    fn message(
        key: &KeeperKey,
        service: [u8; 32],
        proof: [u8; 32],
        at: u64,
        until: u64,
    ) -> Vec<u8> {
        [
            b"iams voter presence v1\0".as_slice(),
            &key.0,
            &service,
            &proof,
            &at.to_be_bytes(),
            &until.to_be_bytes(),
        ]
        .concat()
    }

    pub fn confirm(
        key: &KeeperSecret,
        service: [u8; 32],
        proof: [u8; 32],
        now: u64,
        lease_end: u64,
    ) -> Option<Self> {
        if service == [0; 32] || proof == [0; 32] || now >= lease_end {
            return None;
        }
        let until = lease_end.min(now.checked_add(Self::LIFE)?);
        let message = Self::message(&key.public(), service, proof, now, until);
        Some(Self {
            at: now,
            until,
            signature: b64::encode(key.0.sign(&message).to_bytes()),
        })
    }

    /// Return the last bound on this observation only after full verification.
    pub fn verifies(
        &self,
        key: &KeeperKey,
        service: [u8; 32],
        proof: [u8; 32],
        checked: u64,
        now: u64,
    ) -> Option<u64> {
        if service == [0; 32]
            || proof == [0; 32]
            || !(checked..=now.saturating_add(Self::AHEAD)).contains(&self.at)
            || now >= self.until
            || self.until - self.at > Self::LIFE
            || self.signature.len() != 86
        {
            return None;
        }
        let key_bytes = VerifyingKey::from_bytes(&key.0).ok()?;
        let signature = Signature::from_slice(&b64::decode(&self.signature)?).ok()?;
        let message = Self::message(key, service, proof, self.at, self.until);
        key_bytes.verify_strict(&message, &signature).ok()?;
        Some(self.until)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::super::{Ballot, Ready, Vote};
    use super::*;

    #[test]
    fn presence_is_bound_to_the_service_observation_key_and_lease() {
        let secret = KeeperSecret::generate();
        let public = secret.public();
        let service = [2; 32];
        let proof = [3; 32];
        let response = Presence::confirm(&secret, service, proof, 21, 24).unwrap();
        let check =
            |key, service, proof, then, now| response.verifies(key, service, proof, then, now);
        assert_eq!(check(&public, service, proof, 20, 21), Some(24));
        assert_eq!(check(&public, service, proof, 21, 23), Some(24));
        assert_eq!(check(&public, service, proof, 20, 24), None);
        assert_eq!(check(&public, service, proof, 22, 23), None);
        // Its clock is ahead of ours. A little is no reason to miss it.
        assert_eq!(check(&public, service, proof, 19, 20), Some(24));
        assert_eq!(check(&public, service, proof, 18, 19), Some(24));
        assert_eq!(check(&public, service, proof, 18, 18), None);
        assert_eq!(check(&public, proof, service, 20, 21), None);
        assert_eq!(check(&public, service, [4; 32], 20, 21), None);
        assert_eq!(
            check(&KeeperSecret::generate().public(), service, proof, 20, 21),
            None
        );
        let mut changed = response.clone();
        changed.until += 1;
        assert_eq!(changed.verifies(&public, service, proof, 20, 21), None);
        let fresh = Presence::confirm(&secret, service, proof, 21, 99).unwrap();
        assert_eq!(fresh.verifies(&public, service, proof, 20, 25), Some(26));
        assert_eq!(fresh.verifies(&public, service, proof, 20, 26), None);
        assert!(Presence::confirm(&secret, [0; 32], proof, 21, 24).is_none());
        assert!(Presence::confirm(&secret, service, [0; 32], 21, 24).is_none());
        assert!(Presence::confirm(&secret, service, proof, 21, 21).is_none());
        assert!(Presence::confirm(&secret, service, proof, u64::MAX - 1, u64::MAX).is_none());
    }

    #[test]
    fn a_health_response_cannot_bootstrap_or_approve_work() {
        let secret = KeeperSecret::generate();
        let public = secret.public();
        let response = Presence::confirm(&secret, [2; 32], [3; 32], 12, 15).unwrap();
        let signature = b64::decode(&response.signature).unwrap();
        let startup = Ready {
            at: 12,
            signature: signature.clone(),
        };
        assert!(!startup.verifies(&public, [2; 32], [3; 32], 11, 12));
        let vote = Vote {
            signer: public.to_string(),
            ballot: Ballot {
                digest: [3; 32],
                epoch: 1,
                expires: 15,
            },
            yes: true,
            signature,
        };
        assert!(!vote.authentic(&public));
        let mut changed = response;
        let ready = Ready::confirm(&secret, [2; 32], [3; 32], 12).unwrap();
        changed.signature = b64::encode(ready.signature);
        assert_eq!(changed.verifies(&public, [2; 32], [3; 32], 11, 12), None);
    }
}
