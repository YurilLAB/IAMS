//! The owner provisions and observes the disposable schema. Only the
//! confined child opens the restricted grant login for a real submission.
use super::*;
use approval::{
    ResultOfGrant, Unavailable,
    activation::LaunchRecord,
    process::{Control, Database, Plan, Submit},
};
use iams_server::keystore::write_private;
use sqlx_postgres::PgConnectOptions;
use std::sync::{
    Mutex,
    atomic::{AtomicU64, Ordering},
};

pub(super) struct Remote {
    pub submit: Submit,
    pub outcome: Mutex<Option<Outcome>>,
    pub alarms: AtomicU64,
}
#[async_trait::async_trait]
impl Executor for Remote {
    async fn commit(
        &self,
        _view: &View,
        r: &Request,
        votes: &[Vote],
    ) -> Result<ResultOfGrant, Unavailable> {
        let result = self
            .submit
            .submit(r.proposal.ballot().digest, votes)
            .await
            .map_err(|_| Unavailable)?;
        *self.outcome.lock().unwrap() = Some(match &result {
            ResultOfGrant::Committed(_) => Outcome::Committed,
            ResultOfGrant::Recorded(_) => Outcome::Recorded,
            ResultOfGrant::Denied => Outcome::Denied,
        });
        Ok(result)
    }
    fn alarm(&self, _: &'static str) {
        self.alarms.fetch_add(1, Ordering::Relaxed);
    }
}
pub(super) struct Worker {
    pub control: Control,
    pub remote: Arc<Remote>,
    child: Child,
    signer: Child,
}
impl Worker {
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
        let remote = Arc::new(Remote {
            submit: Submit::new(app).unwrap(),
            outcome: Default::default(),
            alarms: Default::default(),
        });
        Self {
            control,
            remote,
            child,
            signer,
        }
    }
    pub fn stop(mut self) {
        drop(self.control);
        let status = self.child.wait().unwrap();
        assert!(status.success(), "orderer {status}");
        let status = self.signer.wait().unwrap();
        assert!(status.success(), "signer {status}");
    }
}
