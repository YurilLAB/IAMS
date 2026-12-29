//! Read-only observations. A relay may suppress responses but cannot make
//! another identity answer. Only the live worker proof supplies the roster
//! digest, checked against the supervisor's independently pinned profile.
use super::{Digest, Domain, Profile, Proof, Scope, fingerprint};
use crate::operators::quorum::{Context, Voter};
use iams_crypto::keeper::{
    KeeperKey,
    vote::{Presence, Roster},
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Probe {
    // Only the commitment goes to the voters, never the action or proof.
    pub(crate) observe: Digest,
}

fn pin(scope: Scope, root: Digest, domain: &Domain) -> Option<Digest> {
    fingerprint(&("iams voter service v1", scope, root, domain))
}

impl Voter {
    pub(crate) fn presence(
        &self,
        context: Context<'_>,
        root: Digest,
        probe: Probe,
        now: u64,
        end: u64,
    ) -> Option<Presence> {
        if !self.healthy
            || !self.has_room()
            || self.head.as_ref().is_some_and(|head| head.at > now)
            || !context.roster().contains(&self.key.public())
        {
            return None;
        }
        let (scope, domain, end) = match context {
            Context::Grants(v) => {
                if !v.live.contains(&now) || now < v.since {
                    return None;
                }
                (Scope::Grant, &v.domain, end.min(v.live.end).min(v.until))
            }
            Context::Issuer(v) => (Scope::Issuer, &v.domain, end),
        };
        Presence::confirm(
            &self.key,
            pin(scope, root, domain)?,
            probe.observe,
            now,
            end,
        )
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    identity: String,
    response: Option<Presence>,
}

/// A bounded public management receipt. Absence can mean an outage, delay
/// or refusal. Verification never converts this into an authorization.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Survey {
    proof: Proof,
    members: [Member; 5],
}

impl std::fmt::Debug for Survey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Survey").finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report {
    pub epoch: u64,
    pub until: u64,
    /// Number of distinct signatures verified. None means the caller
    /// supplied only the original orderer and signer proof.
    pub responding: Option<usize>,
}

impl Proof {
    pub(crate) fn probe(&self, now: u64) -> Option<Probe> {
        self.observation.fresh(now).then_some(Probe {
            observe: fingerprint(self)?,
        })
    }

    fn report(&self, profile: &Profile, nonce: Digest, now: u64) -> Option<Report> {
        let (epoch, until) = self.verify_scope(
            profile.scope,
            profile.root,
            profile.domain,
            profile.startup,
            nonce,
            now,
        )?;
        Some(Report {
            epoch,
            until,
            responding: None,
        })
    }

    fn responder(&self, who: &KeeperKey, reply: &Presence, now: u64) -> Option<u64> {
        let a = &self.observation;
        reply.verifies(
            who,
            pin(a.scope, a.root, &a.domain)?,
            self.probe(now)?.observe,
            a.checked,
            now,
        )
    }
}

impl Survey {
    pub(crate) fn collect(
        proof: &Proof,
        mut replies: [(KeeperKey, Option<Presence>); 5],
        now: u64,
    ) -> Option<Self> {
        proof.probe(now)?;
        replies.sort_by(|a, b| a.0.cmp(&b.0));
        let roster = Roster::new(replies.each_ref().map(|r| r.0.clone()))?;
        if roster.digest() != proof.observation.domain.roster {
            return None;
        }
        let members = replies.map(|(key, response)| Member {
            identity: key.to_string(),
            response: response.filter(|r| proof.responder(&key, r, now).is_some()),
        });
        Some(Self {
            proof: proof.clone(),
            members,
        })
    }

    /// The profile, nonce and clock come from the management client.
    /// Verify every supplied response even if the relay already did so.
    pub fn verify(&self, profile: &Profile, nonce: Digest, now: u64) -> Option<Report> {
        let mut report = self.proof.report(profile, nonce, now)?;
        let mut count = 0;
        let mut keys = Vec::<KeeperKey>::with_capacity(5);
        for member in &self.members {
            let key = member.identity.parse::<KeeperKey>().ok()?;
            if key.to_string() != member.identity || keys.last().is_some_and(|prev| prev >= &key) {
                return None;
            }
            if let Some(reply) = &member.response {
                let expiry = self.proof.responder(&key, reply, now)?;
                report.until = report.until.min(expiry);
                count += 1;
            }
            keys.push(key);
        }
        let roster = Roster::new(keys.try_into().ok()?)?;
        if roster.digest() != self.proof.observation.domain.roster {
            return None;
        }
        report.responding = Some(count);
        Some(report)
    }
}

impl Profile {
    pub(super) fn report_bytes(&self, bytes: &[u8], nonce: Digest, now: u64) -> Option<Report> {
        if let Ok(proof) = serde_json::from_slice::<Proof>(bytes) {
            if serde_json::to_vec(&proof).ok()? != bytes {
                return None;
            }
            return proof.report(self, nonce, now);
        }
        let survey: Survey = serde_json::from_slice(bytes).ok()?;
        if serde_json::to_vec(&survey).ok()? != bytes {
            return None;
        }
        survey.verify(self, nonce, now)
    }
}

#[cfg(test)]
mod tests;
