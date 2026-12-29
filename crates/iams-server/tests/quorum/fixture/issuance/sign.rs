//! The disposable JWT key is created after confinement and never leaves.
//! stdin is used once, for the independently supplied installation.
//! The bidirectional signing socket knows one narrowly typed operation.
use super::*;
use iams_crypto::VerifyingKey;
use iams_server::operators::quorum::issuer::Issuer;
use iams_server::operators::quorum::order::tokens::Reservation;

pub(crate) fn signer() {
    let _protected = iams_server::harden::protect_memory();
    let mut line = UnixStream::from(io::stdout().as_fd().try_clone_to_owned().unwrap());
    assert!(confine(&Needs::of_keeper()).unwrap().gaps().is_empty());
    let key = SigningKey::generate(Algorithm::EdDSA);
    send(&mut line, &key.verifying_key().to_bytes()).unwrap();
    let (domain, ops, certificate, policy): (Domain, Operators, Certificate, Policy) =
        receive(&mut io::stdin()).unwrap();
    assert_eq!(certificate.transition.to, domain);
    assert!(certificate.verifies(None, &ops, &ops, SystemClock.now()));
    let issuer = Issuer::new(key, Issuance::new(domain, ops, policy).unwrap()).unwrap();
    while let Ok((e, votes, bodies)) = receive::<(Evidence, Vec<Vote>, Bodies)>(&mut line) {
        let mut challenged = false;
        let result = issuer.sign(&e, &votes, &bodies, |nonce| {
            challenged = true;
            send(&mut line, &Some(nonce)).ok()?;
            receive(&mut line).ok()?
        });
        if challenged {
            send(&mut line, &result.map(|(pair, _)| pair)).unwrap();
        } else {
            assert!(result.is_none());
            send(&mut line, &None::<Digest>).unwrap();
        }
    }
}

impl TokenSigner for Signer {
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
        let mut line = self.line.lock().unwrap();
        send(&mut *line, &(e, votes, bodies)).unwrap();
        let challenge = receive::<Option<Digest>>(&mut *line).unwrap()?;
        let receipt = reserve(challenge);
        send(&mut *line, &receipt).unwrap();
        let signed: Option<Signed> = receive(&mut *line).unwrap();
        signed.zip(receipt)
    }
}
