//! All inputs carry valid signatures, even when the factor verifier
//! attests to a different account from the one the operators enrolled.
#![allow(clippy::unwrap_used)]
use super::*;
use iams_crypto::{keeper::KeeperSecret, operator::OperatorSecret};

#[test]
fn three_votes_cannot_widen_the_personal_issuer_policy() {
    let keys: [_; 5] = std::array::from_fn(|_| KeeperSecret::generate());
    let mut ops = Operators::new(vec![OperatorSecret::generate().public()], 1).unwrap();
    ops.keepers = keys.iter().map(KeeperSecret::public).collect();
    let key = || SigningKey::generate(Algorithm::EdDSA);
    let public = |key: &SigningKey| key.verifying_key().to_bytes().try_into().unwrap();
    let verifier = key();
    let state = key();
    let policy = Policy {
        tenant: TenantId::generate(),
        subject: UserId::generate(),
        client: "portal".into(),
        client_digest: [4; 32],
        issuer: "https://issuer.example".into(),
        redirect: [2; 32],
        verifier: public(&verifier),
        records: public(&key()),
        run: public(&key()),
    };
    let domain = Domain {
        cluster: [1; 16],
        epoch: 1,
        policy: policy.digest(&ops).unwrap(),
        roster: membership::roster(&ops).unwrap().digest(),
        ordering: public(&state),
        executor: sha256(public(&key())),
    };
    let view = Issuance::new(domain.clone(), ops.clone(), policy.clone()).unwrap();
    let mut other = policy.clone();
    other.subject = UserId::generate();
    assert!(Issuance::new(domain.clone(), ops, other.clone()).is_none());
    let initial = Statement {
        domain,
        id: [1; 16],
        tenant: policy.tenant,
        subject: policy.subject,
        revision: 7,
        card: [4; 32],
        issuer: sha256(policy.issuer.as_bytes()),
        client: sha256(policy.client.as_bytes()),
        methods: vec!["pwd".into(), "otp".into(), "mfa".into()],
        scopes: vec!["openid".into(), "offline_access".into()],
        authenticated: 490,
        issued: 500,
        expires: 530,
        input: [1; 32],
        output: [2; 32],
        sealed: [3; 32],
        valid_until: 560,
        flow: Flow::Login {
            redirect: policy.redirect,
            pkce: [4; 32],
            nonce: None,
        },
    };
    let approved = |statement: Statement| {
        let ballot = statement.ballot();
        let signature =
            verifier.sign(&[b"iams credential verifier v1\0".as_slice(), &ballot.digest].concat());
        let e = Evidence::certify(
            Attestation {
                statement,
                signature,
            },
            500,
            &state,
        )
        .unwrap();
        let votes: Vec<_> = keys[2..].iter().map(|key| ballot.sign(key, true)).collect();
        assert!(view.roster.approves(ballot, &votes, 500));
        assert!(e.factors.authentic(&view.verifier));
        view.permits(&e, &votes, 500)
    };
    assert!(approved(initial.clone()));
    for field in 0..7 {
        let mut p = initial.clone();
        match field {
            0 => p.subject = other.subject,
            1 => p.tenant = TenantId::generate(),
            2 => p.scopes.push("iams:admin".into()),
            3 => p.methods.truncate(1),
            4 => p.valid_until += 1,
            5 => p.client = [8; 32],
            _ => {
                p.flow = Flow::Login {
                    redirect: [9; 32],
                    pkce: [4; 32],
                    nonce: None,
                }
            }
        }
        assert!(!approved(p), "policy field {field}");
    }
}
