//! Disposable, on-host process supervisor. The parent provisions the
//! synthetic database and checks persisted results. Each worker receives
//! only its own password. The operation channel never carries configuration.
use super::*;
use iams_server::{
    keystore::write_private,
    operators::quorum::{
        order::{
            activation::LaunchRecord,
            process::Database,
            tokens::process::{Client, Control, Plan},
        },
        signing::Material,
    },
};
use sqlx_postgres::PgConnectOptions;

impl Installation {
    pub(super) async fn plan(
        &self,
        pool: &PgPool,
        url: &str,
        schema: &str,
        access: &rights::Access,
        retry: Option<[u8; 32]>,
    ) -> Plan {
        let opts = url.parse::<PgConnectOptions>().unwrap();
        let database = Database {
            address: opts.get_host().parse().unwrap(),
            port: opts.get_port(),
            name: opts.get_database().unwrap().to_string(),
            schema: schema.into(),
            writer: if retry.is_some() {
                access.order.writer.clone()
            } else {
                access.store.writer.clone()
            },
        };
        let installed = query(&format!("SELECT published,proof FROM {schema}.startup"))
            .fetch_one(pool)
            .await
            .unwrap();
        let startup = installed
            .get::<Json<LaunchRecord>, _>("proof")
            .0
            .anchor(installed.get::<i64, _>("published") as u64)
            .unwrap();
        let Facts::Issuer(policy) = &self.provision.facts else {
            panic!("issuer fixture")
        };
        Plan {
            database,
            roles: access.policy.clone(),
            signer: self.signer.public.to_bytes(),
            lease: self.provision.lease.clone(),
            root: self.provision.root,
            startup,
            policy: *policy.clone(),
            retry,
            subject: None,
        }
    }
    pub(super) async fn worker(
        &self,
        pool: &PgPool,
        url: &str,
        schema: &str,
        access: &rights::Access,
        journal: &UnixStream,
    ) -> (Child, Control, UnixStream, Plan) {
        let key = self.dir.path().join("ordering");
        let mut bytes = Zeroizing::new(b"iams quorum decision service v1\0".to_vec());
        bytes.extend_from_slice(&self.order.secret_bytes().unwrap());
        write_private(&key, &bytes).unwrap();
        let retry = random::bytes::<32>();
        let plan = self
            .plan(pool, url, schema, access, Some(sha256(retry.as_slice())))
            .await;
        // Only this fixture retains a duplicate for *sequential* negative
        // probes against the real JWT signer between issuer requests.
        let channel = self.signer.install(
            &plan.lease,
            &self.order,
            Material::Tokens(Box::new(plan.policy.clone())),
        );
        let (app, work) = UnixStream::pair().unwrap();
        let (control, boot) = UnixStream::pair().unwrap();
        let child = Command::new(crate::IAMS)
            .env_clear()
            .args(["token-orderer", "--key"])
            .arg(&key)
            .arg(format!("--pin={}", plan.pin().unwrap()))
            .stdin(OwnedFd::from(channel))
            .stdout(OwnedFd::from(work))
            .stderr(OwnedFd::from(boot))
            .spawn()
            .unwrap();
        assert!(
            Control::start(
                control.try_clone().unwrap(),
                &plan,
                &access.order.password,
                &[0; 32],
                journal
            )
            .is_err()
        );
        let mut monitor =
            Control::start(control, &plan, &access.order.password, &retry, journal).unwrap();
        let status = monitor.status().unwrap();
        assert!(
            status.lease_current
                && status.epoch == 1
                && status.prepared == 0
                && status.released == 0
        );
        (child, monitor, app, plan)
    }
}

use iams_server::operators::quorum::order::tokens::process::credentials::Supervisor;

pub(super) fn credential_porter(
    plan: &Plan,
    access: &rights::Access,
    probes: bool,
    journal: UnixStream,
) -> (Supervisor, UnixStream) {
    let launch = |p: &Plan| {
        Supervisor::launch(
            Path::new(crate::IAMS),
            p,
            &access.store.password,
            journal.try_clone().unwrap(),
        )
    };
    if probes {
        let mut wrong = plan.clone();
        wrong.startup[0] ^= 1;
        assert!(launch(&wrong).is_err());
        let mut wrong = plan.clone();
        wrong.database.writer = access.order.writer.clone();
        assert!(launch(&wrong).is_err());
        for malformed in [true, false] {
            let (mut monitor, mut app) = launch(plan).unwrap();
            assert_eq!(monitor.status().unwrap().accepted, 0);
            app.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            if malformed {
                app.write_all(&[255; 4]).unwrap();
            } else {
                app.write_all(&17u32.to_le_bytes()).unwrap();
                app.write_all(&0u64.to_le_bytes()).unwrap();
                app.write_all(b"\x04pingnull").unwrap();
            }
            assert_eq!(app.read(&mut [0; 1]).unwrap(), 0);
            assert!(monitor.stop().is_err());
            assert_eq!(
                monitor.scan_failure(),
                Some((if malformed { "invalid" } else { "transport" }, 0))
            );
        }
    }
    let (mut monitor, app) = launch(plan).unwrap();
    let health = monitor.status().unwrap();
    assert!(health.lease_current && health.epoch == 1);
    assert_eq!((health.accepted, health.refused, health.alarms), (0, 0, 0));
    (monitor, app)
}

pub(super) async fn evidence(
    mut plan: Plan,
    subject: UserId,
    credentials: UnixStream,
    access: &rights::Access,
    split: bool,
    reporter: UnixStream,
) -> (Supervisor, iams_server::errands::Client) {
    plan.database.writer = access.auth.writer.clone();
    plan.subject = Some(UserId::generate());
    assert!(
        Supervisor::evidence(
            Path::new(crate::IAMS),
            &plan,
            &access.auth.password,
            credentials.try_clone().unwrap(),
            reporter.try_clone().unwrap(),
        )
        .is_err()
    );
    plan.subject = Some(subject);
    let (mut monitor, app) = Supervisor::evidence(
        Path::new(crate::IAMS),
        &plan,
        &access.auth.password,
        credentials,
        reporter,
    )
    .unwrap();
    let status = monitor.status().unwrap();
    assert!(status.epoch == 1 && status.lease_current && status.accepted == 0);
    app.set_nonblocking(true).unwrap();
    let line = tokio::net::UnixStream::from_std(app).unwrap();
    let client = iams_server::errands::Client::with_screening(
        line,
        Some(iams_server::errands::ONE_BY_ONE),
        |_| {},
    );
    let client = if split {
        super::super::ordering::through_back(client).await
    } else {
        client
    };
    (monitor, client)
}

/// A substituted collector can read an attestation and return any bytes.
/// A boolean and a syntactically valid list with two distinct signatures
/// must both stop at the verifier, before even contacting the release API.
pub(super) fn untrusted(
    plan: &Provision,
    view: &Issuance,
    signer: &Signer,
    order: &Arc<Client>,
    factors: &Attestation,
    votes: &[Vote],
) {
    for flag in [true, false] {
        let (line, mut other) = UnixStream::pair().unwrap();
        other
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        let gate = Gate::new(
            plan.root,
            &plan.lease,
            view.clone(),
            signer.public.clone(),
            order.clone(),
            line,
        )
        .unwrap();
        std::thread::scope(|scope| {
            let peer = scope.spawn(|| {
                let proof: iams_server::operators::quorum::issuer::Evidence =
                    receive(&mut other).unwrap();
                assert!(proof.factors == *factors);
                if flag {
                    send(&mut other, &true).unwrap();
                } else {
                    send(&mut other, &[&votes[0], &votes[1], &votes[1]]).unwrap();
                }
            });
            assert!(gate.authorize(factors, None).is_none());
            peer.join().unwrap();
        });
    }
}
