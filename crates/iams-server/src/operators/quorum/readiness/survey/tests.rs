#![allow(clippy::unwrap_used)]
use super::super::{Lease, Observation};
use super::*;
use iams_core::ManualClock;
use iams_crypto::{Algorithm, SigningKey, b64, hash::sha256, keeper::KeeperSecret};

struct Case {
    keys: [KeeperSecret; 5],
    profile: Profile,
    proof: Proof,
    nonce: Digest,
    service: Digest,
}

impl Case {
    fn new() -> Self {
        Self::at(100)
    }

    fn at(now: u64) -> Self {
        let keys = std::array::from_fn(|_| KeeperSecret::generate());
        let roster = Roster::new(keys.each_ref().map(KeeperSecret::public)).unwrap();
        let signer = SigningKey::generate(Algorithm::EdDSA);
        let order = SigningKey::generate(Algorithm::EdDSA);
        let executor = signer.verifying_key().to_bytes();
        let domain = Domain {
            cluster: [1; 16],
            epoch: 9,
            policy: [2; 32],
            roster: roster.digest(),
            executor: sha256(&executor),
            ordering: order.verifying_key().to_bytes().try_into().unwrap(),
        };
        let profile = Profile {
            scope: Scope::Issuer,
            root: [3; 32],
            domain: Lease::domain_pin(&domain).unwrap(),
            startup: [4; 32],
        };
        let nonce = [5; 32];
        let observation = Observation::issuer(&domain, profile.root, nonce, now, now + 10).unwrap();
        let signature = observation
            .sign_issuer(&signer, &domain, profile.root, &(now - 1..now + 10), now)
            .unwrap();
        let proof = Proof::complete(
            observation,
            profile.startup,
            executor,
            signature,
            &order,
            now,
        )
        .unwrap();
        let service = pin(Scope::Issuer, profile.root, &domain).unwrap();
        Self {
            keys,
            profile,
            proof,
            nonce,
            service,
        }
    }

    fn replies(&self) -> [(KeeperKey, Option<Presence>); 5] {
        let challenge = self.proof.probe(101).unwrap().observe;
        self.keys.each_ref().map(|k| {
            (
                k.public(),
                Presence::confirm(k, self.service, challenge, 101, 104),
            )
        })
    }

    fn report(&self, value: &impl Serialize, now: u64) -> Option<Report> {
        let encoded = serde_json::to_vec(value).unwrap();
        assert!(encoded.len() < 4096);
        self.profile.report(
            &encoded[..],
            &b64::encode(self.nonce),
            &ManualClock::new(now),
        )
    }
}

#[test]
fn five_distinct_members_and_a_shorter_lease_bound_the_report() {
    let c = Case::new();
    let mut replies = c.replies();
    let survey = Survey::collect(&c.proof, replies.clone(), 101).unwrap();
    assert_eq!(
        c.report(&c.proof, 101),
        Some(Report {
            epoch: 9,
            until: 105,
            responding: None
        })
    );
    assert_eq!(
        c.report(&survey, 101),
        Some(Report {
            epoch: 9,
            until: 104,
            responding: Some(5)
        })
    );
    // Their clocks are a second ahead of that of whoever asks. They are there all the same.
    assert_eq!(c.report(&survey, 100).unwrap().responding, Some(5));
    assert!(c.report(&survey, 104).is_none());
    assert!(survey.verify(&c.profile, [9; 32], 102).is_none());
    assert!(Survey::collect(&c.proof, replies.clone(), 105).is_none());
    replies[1].1 = replies[0].1.clone();
    replies[0].1 = None;
    let three = Survey::collect(&c.proof, replies.clone(), 101).unwrap();
    assert_eq!(c.report(&three, 101).unwrap().responding, Some(3));
    replies[2].1 = None;
    let two = Survey::collect(&c.proof, replies.clone(), 101).unwrap();
    assert_eq!(c.report(&two, 101).unwrap().responding, Some(2));
    let none = Survey::collect(&c.proof, replies.clone().map(|(k, _)| (k, None)), 101).unwrap();
    assert_eq!(
        c.report(&none, 101),
        Some(Report {
            epoch: 9,
            until: 105,
            responding: Some(0)
        })
    );
    replies[4].0 = KeeperSecret::generate().public();
    assert!(Survey::collect(&c.proof, replies.clone(), 101).is_none());
    replies[4].0 = replies[3].0.clone();
    assert!(Survey::collect(&c.proof, replies, 101).is_none());
}

#[test]
fn a_relay_cannot_mix_identities_or_substitute_a_proof_or_profile() {
    let c = Case::new();
    let mut survey = Survey::collect(&c.proof, c.replies(), 101).unwrap();
    assert_eq!(format!("{survey:?}"), "Survey { .. }");
    let mut profile = c.profile;
    profile.scope = Scope::Grant;
    assert!(survey.verify(&profile, c.nonce, 102).is_none());
    for change in 0..9 {
        let mut altered = survey.clone();
        match change {
            0 => altered.members[0] = altered.members[1].clone(),
            1 => altered.members[2].response = altered.members[1].response.clone(),
            2 => altered.members.swap(1, 2),
            3 => altered.members[3].identity = KeeperSecret::generate().public().to_string(),
            4 => altered.proof.observation.domain.epoch += 1,
            5 => altered.proof.observation.domain.roster[0] ^= 1,
            6 => altered.proof.startup[0] ^= 1,
            7 => altered.proof.order_signature[0] ^= 1,
            _ => altered.proof.signer_signature[0] ^= 1,
        }
        assert!(c.report(&altered, 102).is_none());
    }
    // An authenticated live voter answering a different worker proof.
    let who = &mut survey.members[0];
    let key = c
        .keys
        .iter()
        .find(|k| k.public().to_string() == who.identity)
        .unwrap();
    who.response = Presence::confirm(key, c.service, [4; 32], 101, 104);
    assert!(c.report(&survey, 101).is_none());
    let challenge = c.proof.probe(101).unwrap().observe;
    survey.members[0].response = Presence::confirm(key, [1; 32], challenge, 101, 104);
    assert!(c.report(&survey, 101).is_none());
}

#[tokio::test]
async fn a_stalled_survey_holds_one_slot_and_never_authorizes_work() {
    use crate::link::{
        LinkKey,
        votes::{Network, Remote},
    };
    use iams_core::{Clock, SystemClock};
    use std::{io, time::Duration};
    use tokio::net::TcpListener;

    // Hold a real connection open before the first TLS response. No
    // assumption about which of the five tasks the scheduler runs first.
    let stalled = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = LinkKey::generate();
    let c = Case::at(SystemClock.now());
    let network = Network::new(c.keys.each_ref().map(|k| {
        Remote::new(
            &client,
            stalled.local_addr().unwrap(),
            LinkKey::generate().public(),
            k.public(),
        )
        .unwrap()
    }))
    .unwrap();
    let pending = network.survey(&c.proof);
    tokio::pin!(pending);
    let _socket = tokio::select! {
        result = &mut pending => panic!("expected a pending survey, got {result:?}"),
        connected = stalled.accept() => connected.unwrap(),
    };
    let busy = network.survey(&c.proof).await.unwrap_err();
    assert_eq!(busy.kind(), io::ErrorKind::WouldBlock);
    let survey = tokio::time::timeout(Duration::from_secs(4), pending)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        c.report(&survey, SystemClock.now()).unwrap().responding,
        Some(0)
    );
    let counts = network.counts();
    assert_eq!(
        (
            counts.in_flight,
            counts.completed,
            counts.denied,
            counts.busy
        ),
        (0, 0, 0, 0)
    );
}

#[test]
fn metrics_distinguish_no_survey_from_no_responses_and_never_reveal_the_proof() {
    let c = Case::new();
    let challenge = b64::encode(c.nonce);
    let metrics = |bytes: &[u8], challenge: &str, now| {
        c.profile.metrics(bytes, challenge, &ManualClock::new(now))
    };
    let proof = serde_json::to_vec(&c.proof).unwrap();
    let plain = metrics(&proof, &challenge, 101).unwrap();
    assert!(plain.contains("iams_quorum_voters_surveyed{scope=\"oidc_issuer\"} 0\n"));
    assert!(!plain.contains("responding_voters") && !plain.contains("threshold_observed"));
    for n in 0..=5 {
        let mut replies = c.replies();
        for (_, vote) in &mut replies[n..] {
            *vote = None;
        }
        let survey = Survey::collect(&c.proof, replies, 101).unwrap();
        let bytes = serde_json::to_vec(&survey).unwrap();
        let text = metrics(&bytes, &challenge, 101).unwrap();
        let observed: Vec<_> = text.lines().filter(|s| !s.starts_with('#')).collect();
        let expiry = if n == 0 { 105 } else { 104 };
        assert_eq!(observed.len(), 8);
        for (name, value) in [
            ("active_epoch", 9),
            ("eligible_voters", 5),
            ("required_approvals", 3),
            ("observation_expires_seconds", expiry),
            ("voters_surveyed", 1),
            ("responding_voters", n as u64),
            ("threshold_observed", u64::from(n >= 3)),
        ] {
            assert!(observed.contains(
                &format!("iams_quorum_{name}{{scope=\"oidc_issuer\"}} {value}").as_str()
            ));
        }
        assert!(observed.contains(&"iams_keeper_quorum_enforced 0"));
        assert!(text.len() < 2048);
        for pin in [
            c.nonce,
            c.profile.root,
            c.profile.domain,
            c.profile.startup,
            c.service,
        ] {
            assert!(!text.contains(&b64::encode(pin)));
        }
        for key in &c.keys {
            assert!(!text.contains(&key.public().to_string()));
        }
        assert!(metrics(&bytes, &challenge, expiry).is_none());
        assert!(metrics(&bytes, &b64::encode([7; 32]), 101).is_none());
    }
    assert!(metrics(br#"{"responding_voters":5}"#, &challenge, 101).is_none());
}
