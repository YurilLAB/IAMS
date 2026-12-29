//! Disposable signing host for the local fixture. The harness generates
//! neither key in its own address space. Real deployments require a
//! separate administrator, filesystem and host for this launch protocol.
use super::*;
use iams_core::model::Card;
use iams_crypto::{SigningKey, VerifyingKey};
use iams_oidc::authority::release::{Bodies, Ordered, Signed};
use iams_server::operators::quorum::{
    issuer::Evidence,
    order::{
        RecordSigner,
        tokens::{Reservation, TokenSigner},
    },
    signing::{Channel, Launch, Material},
};

pub(super) struct Signer {
    dir: tempfile::TempDir,
    active: std::sync::Mutex<Option<(Child, Channel)>>,
    pub public: VerifyingKey,
}
impl Signer {
    pub fn start() -> Self {
        Self::new("records")
    }
    pub fn issuer() -> Self {
        Self::new("tokens")
    }
    fn new(purpose: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("executor");
        let output = Command::new(env!("CARGO_BIN_EXE_iams"))
            .env_clear()
            .args(["quorum-key", "--purpose", purpose])
            .arg(&key)
            .output()
            .unwrap();
        assert!(output.status.success() && output.stderr.is_empty());
        let bytes = b64::decode(std::str::from_utf8(&output.stdout).unwrap().trim()).unwrap();
        let public = VerifyingKey::from_bytes(Algorithm::EdDSA, &bytes).unwrap();
        Self {
            dir,
            active: Default::default(),
            public,
        }
    }
    pub fn pid(&self) -> u32 {
        self.active.lock().unwrap().as_ref().unwrap().0.id()
    }

    fn start_child(&self, lease: &Lease, root: [u8; 32]) -> (Child, Launch, UnixStream) {
        let (line, other) = UnixStream::pair().unwrap();
        let (control, boot) = UnixStream::pair().unwrap();
        let domain = &lease.history.last().unwrap().certificate.transition.to;
        let child = Command::new(env!("CARGO_BIN_EXE_iams"))
            .env_clear()
            .args(["quorum-signer", "--key"])
            .arg(self.dir.path().join("executor"))
            .args([
                "--root",
                &b64::encode(root),
                "--domain",
                &b64::encode(Lease::domain_pin(domain).unwrap()),
            ])
            .stdin(OwnedFd::from(boot))
            .stdout(OwnedFd::from(other))
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let launch = Launch::new(control, &self.public).unwrap();
        (child, launch, line)
    }
    // Never extend the register's lease in the fixture. Issue a separately
    // challenged proof with the exact same installation and end.
    fn current(lease: &Lease, key: &SigningKey, launch: &Launch) -> Lease {
        Lease::bootstrap(
            lease.history[0].clone(),
            key,
            launch.challenge(),
            lease.until,
        )
        .unwrap()
    }
    pub fn install(&self, lease: &Lease, key: &SigningKey, material: Material) -> UnixStream {
        let mut active = self.active.lock().unwrap();
        assert!(active.is_none());
        let (child, launch, line) = self.start_child(lease, lease.history[0].pin().unwrap());
        let proof = Self::current(lease, key, &launch);
        launch.install(&proof, &material).unwrap();
        let endpoint = line.try_clone().unwrap();
        *active = Some((child, Channel::new(line, self.public.clone()).unwrap()));
        endpoint
    }
    pub fn remote(&self, site: &Site, key: &SigningKey) -> (Child, UnixStream) {
        let lease = &site.lease;
        let (child, launch, line) = self.start_child(lease, lease.history[0].pin().unwrap());
        let proof = Self::current(lease, key, &launch);
        launch
            .install(
                &proof,
                &Material::Records {
                    before: Box::new(site.user.clone()),
                    options: vec![site.snapshot.clone()],
                },
            )
            .unwrap();
        (child, line)
    }
    pub fn provision(&self, site: &Site, other: &Snapshot, key: &SigningKey) {
        self.install(
            &site.lease,
            key,
            Material::Records {
                before: Box::new(site.user.clone()),
                options: vec![site.snapshot.clone(), other.clone()],
            },
        );
    }
    pub fn rejected(&self, site: &Site, key: &SigningKey) {
        let lease = &site.lease;
        let material = Material::Records {
            before: Box::new(site.user.clone()),
            options: vec![site.snapshot.clone()],
        };
        for wrong in [true, false] {
            let pin = if wrong {
                [1; 32]
            } else {
                lease.history[0].pin().unwrap()
            };
            let (child, launch, _line) = self.start_child(lease, pin);
            let proof = if wrong {
                Self::current(lease, key, &launch)
            } else {
                lease.clone()
            };
            assert!(launch.install(&proof, &material).is_err());
            let output = child.wait_with_output().unwrap();
            assert!(!output.status.success());
            assert_eq!(output.stderr, b"error: signer stopped\n");
        }
    }
    pub fn issue(
        &self,
        r: &Request,
        votes: &[Vote],
        reserve: impl FnOnce([u8; 32]) -> Option<Receipt> + Send,
    ) -> Option<(Card, Receipt)> {
        self.active
            .try_lock()
            .ok()?
            .as_ref()?
            .1
            .issue(r, votes, Box::new(reserve))
    }
    pub fn stop(&self) {
        let current = self.active.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some((mut child, line)) = current {
            drop(line);
            assert!(child.wait().unwrap().success());
        }
    }
}
impl Drop for Signer {
    fn drop(&mut self) {
        self.stop()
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
        self.active
            .try_lock()
            .ok()?
            .as_ref()?
            .1
            .sign(e, votes, bodies, reserve)
    }
}
