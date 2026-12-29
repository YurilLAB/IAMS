//! Disposable signing process. Only the verification key leaves this process.
//! It pins one before-state and a fixed set of authorized alternatives at
//! startup. The runtime protocol cannot provide keys, messages or user records.
use super::*;
use iams_core::model::Card;
use iams_crypto::{SigningKey, VerifyingKey};
use iams_oidc::authority::records::Record;
use std::sync::Mutex;

pub(super) fn run() {
    let _protection = iams_server::harden::protect_memory();
    let mut line = UnixStream::from(io::stdout().as_fd().try_clone_to_owned().unwrap());
    assert!(confine(&Needs::of_keeper()).unwrap().gaps().is_empty());
    let key = SigningKey::generate(Algorithm::EdDSA);
    send(&mut line, &key.verifying_key().to_bytes()).unwrap();
    let (domain, user, ops, snapshots, certificate): (
        Domain,
        User,
        Operators,
        Vec<Snapshot>,
        Certificate,
    ) = receive(&mut io::stdin()).unwrap();
    assert_eq!(domain.executor, sha256(key.verifying_key().to_bytes()));
    assert_eq!(certificate.transition.to, domain);
    assert!(certificate.verifies(None, &ops, &ops, SystemClock.now()));
    let views = snapshots
        .into_iter()
        .map(|snapshot| {
            let view = snapshot.verify(&domain, &ops, SystemClock.now()).unwrap();
            (view, snapshot.access.role)
        })
        .collect::<Vec<_>>();
    // PostgreSQL owns the durable resource-version reservation. Refuse
    // even a second valid bundle for this one snapshot in this process.
    let mut issued: Option<([u8; 32], Card)> = None;
    while let Ok((request, votes)) = receive::<(Request, Vec<Vote>)>(&mut line) {
        let challenge: [u8; 32] = *random::bytes();
        send(&mut line, &challenge).unwrap();
        let Ok(receipt) = receive::<Option<Receipt>>(&mut line) else {
            break;
        };
        let Some(receipt) = receipt else {
            send(&mut line, &None::<Card>).unwrap();
            continue;
        };
        let now = SystemClock.now();
        let next = views.iter().find_map(|(view, role)| {
            view.release(&request, &votes, now, &user, role, (&receipt, &challenge))
        });
        let card = next.and_then(|next| {
            let digest = request.proposal.ballot().digest;
            if let Some((previous, card)) = &issued {
                return (*previous == digest).then(|| card.clone());
            }
            let serial = user.card.serial.checked_add(1)?.max(now);
            let signature = b64::encode(key.try_sign(&next.message(serial)).ok()?);
            let signed = Card {
                serial,
                signature,
                mark: None,
            };
            issued = Some((digest, signed.clone()));
            Some(signed)
        });
        send(&mut line, &card).unwrap();
    }
}

pub(super) struct Signer {
    pub(super) child: Child,
    pub(super) line: Mutex<UnixStream>,
    pub public: VerifyingKey,
}
impl Signer {
    pub fn start() -> Self {
        Self::with_mode("--signer")
    }
    pub(super) fn with_mode(mode: &str) -> Self {
        let (mut line, other) = UnixStream::pair().unwrap();
        line.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        line.set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .arg(mode)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(OwnedFd::from(other))
            .spawn()
            .unwrap();
        let bytes: Vec<u8> = receive(&mut line).unwrap();
        let public = VerifyingKey::from_bytes(Algorithm::EdDSA, &bytes).unwrap();
        Self {
            child,
            line: Mutex::new(line),
            public,
        }
    }
    pub fn provision(&mut self, site: &Site, other: &Snapshot) {
        send(
            &mut self.child.stdin.take().unwrap(),
            &(
                &site.request.proposal.domain,
                &site.user,
                &site.ops,
                [&site.snapshot, other],
                &site.certificate,
            ),
        )
        .unwrap();
    }
    pub fn issue(
        &self,
        r: &Request,
        votes: &[Vote],
        reserve: impl FnOnce([u8; 32]) -> Option<Receipt>,
    ) -> Option<(Card, Receipt)> {
        let mut line = self.line.lock().unwrap();
        send(&mut *line, &(r, votes)).unwrap();
        let challenge = receive(&mut *line).unwrap();
        let receipt = reserve(challenge);
        send(&mut *line, &receipt).unwrap();
        let card: Option<Card> = receive(&mut *line).unwrap();
        card.zip(receipt)
    }
}
impl Drop for Signer {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self
            .line
            .get_mut()
            .unwrap()
            .shutdown(std::net::Shutdown::Both);
        let _ = self.child.wait();
    }
}
