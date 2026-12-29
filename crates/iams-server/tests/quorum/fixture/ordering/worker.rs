//! The owner provisions and observes the disposable schema. Only the
//! confined child opens the restricted grant login for a real submission.
use super::*;
use approval::{
    activation::LaunchRecord,
    process::{Control, Database, Plan},
};
use iams_server::keystore::write_private;
use sqlx_postgres::PgConnectOptions;

pub(super) struct Worker {
    pub control: Control,
    pub app: UnixStream,
    pub startup: [u8; 32],
    pub profile: std::path::PathBuf,
    child: Child,
    signer: Child,
}
impl Worker {
    pub fn config(site: &Site, startup: [u8; 32]) -> String {
        format!(
            r#"[server]
keeper_quorum = true
scan_errands = true
isolation = "require"

[quorum_grants]
version = 1
enrollment = "{}"
domain = "{}"
startup = "{}"
"#,
            b64::encode(site.lease.history[0].pin().unwrap()),
            b64::encode(Lease::domain_pin(&site.request.proposal.domain).unwrap()),
            b64::encode(startup)
        )
    }

    pub async fn launch(
        order: &Order,
        site: &Site,
        url: &str,
        login: &rights::Login,
        dir: &Path,
        head: [u8; 32],
    ) -> Self {
        let key = dir.join("ordering");
        let log = dir.join("holds");
        if head == [0; 32] {
            let mut bytes = Zeroizing::new(b"iams quorum decision service v1\0".to_vec());
            bytes.extend_from_slice(&order.key.secret_bytes().unwrap());
            write_private(&key, &bytes).unwrap();
            write_private(&log, b"").unwrap();
        }
        let opts = url.parse::<PgConnectOptions>().unwrap();
        let database = Database {
            address: opts.get_host().parse().unwrap(),
            port: opts.get_port(),
            name: opts.get_database().unwrap().to_string(),
            schema: order.schema.clone(),
            writer: login.writer.clone(),
        };
        let installed = query(&format!(
            "SELECT published,proof FROM {}.startup",
            order.schema
        ))
        .fetch_one(&order.pool)
        .await
        .unwrap();
        let startup = installed
            .get::<Json<LaunchRecord>, _>("proof")
            .0
            .anchor(installed.get::<i64, _>("published") as u64)
            .unwrap();
        let profile = dir.join("grants.toml");
        std::fs::write(&profile, Self::config(site, startup)).unwrap();
        let plan = Plan {
            database,
            signer: order.signer.public.to_bytes(),
            lease: site.lease.clone(),
            request: site.request.clone(),
            snapshot: site.snapshot.clone(),
            root: site.lease.history[0].pin().unwrap(),
            startup,
            holds: head,
        };
        let (mut signer, channel) = order.signer.remote(site, &order.key);
        let (app, work) = UnixStream::pair().unwrap();
        let (control, boot) = UnixStream::pair().unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_iams"))
            .env_clear()
            .arg("grant-orderer")
            .arg("--key")
            .arg(key)
            .arg("--holds")
            .arg(log)
            .arg(format!("--pin={}", plan.pin().unwrap()))
            .stdin(OwnedFd::from(channel))
            .stdout(OwnedFd::from(work))
            .stderr(OwnedFd::from(boot))
            .spawn()
            .unwrap();
        let mut control = Control::start(control, &plan, &login.password).unwrap_or_else(|e| {
            let _ = child.kill();
            let _ = signer.kill();
            let _ = signer.wait();
            panic!(
                "grant worker launch rejected: {:?} {:?}",
                e.kind(),
                child.wait().unwrap()
            );
        });
        let status = control.status().unwrap();
        assert!(status.lease_current);
        assert_eq!(status.epoch, 1);
        assert_eq!(status.held, head != [0; 32]);
        assert_eq!((status.commits, status.recorded, status.denied), (0, 0, 0));
        Self {
            control,
            app,
            startup,
            profile,
            child,
            signer,
        }
    }
    pub fn pids(&self) -> [u32; 2] {
        [self.child.id(), self.signer.id()]
    }
    pub fn stop(mut self) {
        drop(self.control);
        let status = self.child.wait().unwrap();
        assert!(status.success(), "orderer {status}");
        let status = self.signer.wait().unwrap();
        assert!(status.success(), "signer {status}");
    }
}
