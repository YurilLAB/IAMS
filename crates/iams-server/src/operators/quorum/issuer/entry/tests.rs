//! Use real signatures and synthetic records in the unconfined test
//! process so the component checks stay visible to coverage tooling.
//! The process fixture separately checks confinement and live effects.
#![allow(clippy::unwrap_used)]
use super::*;
use crate::operators::quorum::{
    Domain,
    membership::{self, Certificate, Transition, lease::Installed},
};
use iams_core::{
    model::{Card, ClientKind, OAuthClient, TotpEnrollment, User},
    password::PasswordHasher,
};
use iams_crypto::{keeper::KeeperSecret, operator::OperatorSecret, random};
use iams_oidc::authority::records::Record;
use std::sync::OnceLock;

pub(super) const CALLBACK: &str = "https://portal.example/return";
pub(super) const ISSUER: &str = "https://id.example";

pub(super) struct Personal {
    pub(super) enrollment: Enrollment,
    pub(super) material: Material,
    pub(super) user: User,
    pub(super) client: OAuthClient,
    pub(super) plan: Plan,
    pub(super) view: Issuance,
    pub(super) ordering: SigningKey,
}

fn credential() -> String {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| {
        PasswordHasher::recommended()
            .hash("disposable test input")
            .unwrap()
    })
    .clone()
}

fn card(record: &impl Record, key: &SigningKey, serial: u64) -> Card {
    Card {
        serial,
        signature: b64::encode(key.try_sign(&record.message(serial)).unwrap()),
        mark: None,
    }
}

impl Personal {
    pub(super) fn sign(&self, record: &mut impl Record) {
        let card = card(
            record,
            &signing(&self.material.records).unwrap(),
            record.card().serial + 1,
        );
        *record.card_mut() = card;
    }

    pub(super) fn new() -> Self {
        let material = Material {
            evidence: *random::bytes(),
            records: *random::bytes(),
            seal: *random::bytes(),
            typing: *random::bytes(),
            decoys: *random::bytes(),
            audit: *random::bytes(),
        };
        let records = signing(&material.records).unwrap();
        let tenant = TenantId::generate();
        let now = SystemClock.now();
        let mut user = User::new(tenant, "alice".into(), now);
        user.password_hash = Some(credential());
        user.mfa.totp = Some(TotpEnrollment {
            sealed_secret: "fixture".into(),
            last_used_step: None,
            enrolled_at: now,
            counts_from: 0,
        });
        user.card = card(&user, &records, now);
        let mut client = OAuthClient {
            client_id: "portal".into(),
            tenant_id: tenant,
            name: "Portal".into(),
            kind: ClientKind::Confidential {
                secret_hash: credential(),
            },
            redirect_uris: vec![CALLBACK.into()],
            allowed_scopes: ["openid".to_string(), "offline_access".to_string()].into(),
            backchannel_logout_uri: None,
            networks: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            own_sign_in: false,
            created_at: now,
            card: Card::default(),
        };
        client.card = card(&client, &records, now);

        let keys: [_; 5] = std::array::from_fn(|_| KeeperSecret::generate());
        let operator = OperatorSecret::generate();
        let mut operators = Operators::new(vec![operator.public()], 1).unwrap();
        operators.keepers = keys.iter().map(KeeperSecret::public).collect();
        let ordering = SigningKey::generate(Algorithm::EdDSA);
        let ephemeral = || public(&SigningKey::generate(Algorithm::EdDSA)).unwrap();
        let enrollment = Enrollment {
            cluster: *random::bytes(),
            operators: operators.clone(),
            ordering: public(&ordering).unwrap(),
            signer: ephemeral(),
            issuer: ISSUER.into(),
            tenant,
            subject: user.id,
            client: client.client_id.clone(),
            client_digest: fingerprint(&client).unwrap(),
            redirect: sha256(CALLBACK),
            audit_head: None,
        };
        let policy = enrollment.policy(&material, ephemeral()).unwrap();
        let domain = Domain {
            cluster: enrollment.cluster,
            epoch: 1,
            policy: policy.digest(&operators).unwrap(),
            roster: membership::roster(&operators).unwrap().digest(),
            executor: sha256(enrollment.signer),
            ordering: enrollment.ordering,
        };
        let transition = Transition {
            from: None,
            to: domain,
            issued: now,
            expires: now + 30,
            id: *random::bytes(),
        };
        let initial = Installed {
            recorded: operators,
            at: now,
            certificate: Certificate {
                operators: vec![operator.sign(&transition.bytes())],
                old: vec![],
                new: keys
                    .iter()
                    .map(|k| transition.ballot().sign(k, true))
                    .collect(),
                transition,
            },
        };
        let plan = Plan {
            root: initial.pin().unwrap(),
            startup: *random::bytes(),
            lease: Lease::bootstrap(initial, &ordering, *random::bytes(), now + 60).unwrap(),
            policy,
            signer: enrollment.signer,
        };
        let view = plan.view().unwrap();
        Self {
            enrollment,
            material,
            user,
            client,
            plan,
            view,
            ordering,
        }
    }
}

#[test]
fn enrollment_pins_each_independent_key_and_the_current_verified_plan() {
    let mut c = Personal::new();
    let pin = c.enrollment.pin(&c.material).unwrap();
    assert!(c.enrollment.permits(&c.plan, &c.plan.policy, &c.view));
    let initial = c.plan.pin().unwrap();
    for change in 0..7 {
        let mut plan = c.plan.clone();
        match change {
            0 => plan.root[0] ^= 1,
            1 => plan.signer[0] ^= 1,
            2 => plan.policy.client_digest[0] ^= 1,
            3 => plan.lease.until += 1,
            4 => plan.startup = [0; 32],
            5 => plan.lease.history.clear(),
            _ => plan.policy.subject = UserId::generate(),
        }
        assert_ne!(plan.pin().unwrap(), initial);
        assert!(plan.view().is_none());
    }
    c.enrollment.subject = UserId::generate();
    assert_ne!(c.enrollment.pin(&c.material).unwrap(), pin);
    let different = c.enrollment.policy(&c.material, c.plan.policy.run).unwrap();
    assert!(!c.enrollment.permits(&c.plan, &different, &c.view));
    c.material.audit = c.material.evidence;
    assert!(c.enrollment.pin(&c.material).is_err());
    c.material.audit = [0; 32];
    assert!(c.enrollment.pin(&c.material).is_err());
    assert_eq!(format!("{:?}", c.material), "Material { .. }");
    assert_eq!(format!("{:?}", c.plan), "Plan { .. }");
}

#[test]
fn the_issuer_accepts_only_a_canonical_origin() {
    for origin in [ISSUER, "http://127.0.0.1:8989", "http://localhost:9000"] {
        let cfg = config(origin).unwrap();
        assert_eq!(cfg.issuer, origin);
        assert!(cfg.app_ports.is_empty());
    }
    for invalid in [
        "http://id.example",
        "https://id.example/",
        "https://id.example:443",
        "https://user@id.example",
        "https://id.example/x",
        "https://id.example?extra",
        "https://id.example#extra",
        "file:///tmp",
        "not an origin",
    ] {
        assert!(config(invalid).is_err(), "{invalid}");
    }
}
