//! The normal token worker and JWT signer have stopped. The supervisor
//! has retained the public plan and the head of a pending refusal. Exercise
//! the termination executor on its own restricted PostgreSQL connection.
use super::*;
use iams_server::operators::quorum::{
    issuer::end,
    order::tokens::process::{Control, Plan},
};

pub(super) struct Scenario<'a> {
    pub key_file: &'a Path,
    pub plan: &'a Plan,
    pub owner: &'a PgPool,
    pub url: &'a str,
    pub access: &'a rights::Access,
    pub view: &'a Issuance,
    pub key: &'a SigningKey,
    pub operator: &'a OperatorSecret,
    pub links: &'a partitions::Connections,
}
impl Scenario<'_> {
    fn worker(&self, pin: &str) -> (Child, std::io::Result<Control>) {
        let (socket, channel) = UnixStream::pair().unwrap();
        let child = Command::new(crate::IAMS)
            .env_clear()
            .args(["token-orderer", "--recovery-only", "--key"])
            .arg(self.key_file)
            .arg(format!("--pin={pin}"))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(OwnedFd::from(channel))
            .spawn()
            .unwrap();
        (
            child,
            Control::recover(socket, self.plan, &self.access.order.password),
        )
    }

    fn start(&self, pin: &str) -> (Child, Control) {
        let (mut bad, start) = self.worker(&self.plan.pin().unwrap());
        assert!(start.is_err());
        assert!(!bad.wait().unwrap().success());
        let (child, start) = self.worker(pin);
        let mut worker = start.unwrap();
        assert!(worker.observe(*random::bytes()).unwrap().is_none());
        let status = worker.status().unwrap();
        let last = self.plan.lease.history.last().unwrap();
        assert!(status.lease_current && status.epoch == last.certificate.transition.to.epoch);
        assert_eq!((status.prepared, status.released), (0, 0));
        let (mut duplicate, start) = self.worker(pin);
        assert!(start.is_err());
        assert!(!duplicate.wait().unwrap().success());
        (child, worker)
    }
    async fn check_plan(&self, pool: &PgPool, pin: &str) {
        let plan = self.plan;
        let key = self.key;
        let wrong = self.access.store.pool(self.url).await;
        assert!(plan.termination(&wrong, key, pin).await.is_none());
        wrong.close().await;
        let wrong = SigningKey::generate(Algorithm::EdDSA);
        assert!(plan.termination(pool, &wrong, pin).await.is_none());
        assert!(plan.termination(pool, key, "wrong").await.is_none());
        let mut changed = plan.clone();
        changed.lease.until = SystemClock.now();
        assert!(
            changed
                .termination(pool, key, &changed.recovery_pin().unwrap())
                .await
                .is_none()
        );
        changed = plan.clone();
        changed.startup[0] ^= 1;
        assert!(
            changed
                .termination(pool, key, &changed.recovery_pin().unwrap())
                .await
                .is_none()
        );
    }
    async fn unchanged(&self, id: [u8; 16]) {
        let schema = &self.plan.database.schema;
        let before = query(&format!(
            "SELECT (SELECT count(*) FROM {schema}.identifiers WHERE id=$1) AS consumed,
            (SELECT count(*) FROM {schema}.releases WHERE end_id IS NOT NULL) AS ends,
            (SELECT count(*) FROM {schema}.refresh_tokens WHERE revoked) AS revoked,
            (SELECT count(*) FROM {schema}.refresh_families WHERE ended) AS ended"
        ))
        .bind(id.as_slice())
        .fetch_one(self.owner)
        .await
        .unwrap();
        for field in ["consumed", "ends", "revoked", "ended"] {
            assert_eq!(before.get::<i64, _>(field), 0);
        }
    }
    pub async fn finish(self, journal: &mut family::Supervisor) {
        let pending = journal.checkpoint().unwrap();
        assert_eq!(pending.pending, 1);
        assert!(!pending.reporter_ready);
        let family = pending.first.unwrap();
        let plan = self.plan;
        let pin = plan.recovery_pin().unwrap();
        let (mut child, mut worker) = self.start(&pin);
        let key = self.key;
        let schema = &plan.database.schema;
        let pool = self.access.order.pool(self.url).await;
        self.check_plan(&pool, &pin).await;
        let end = plan.termination(&pool, key, &pin).await.unwrap();
        assert!(end.recorded_end(family).await.unwrap().is_none());
        assert!(
            end.propose_end([0; 32], *random::bytes())
                .await
                .unwrap()
                .is_none()
        );
        let id = *random::bytes();
        let draft = worker.propose_end(family, id).unwrap().unwrap();
        let local = end.propose_end(family, id).await.unwrap().unwrap();
        assert!(local.verified(self.view, SystemClock.now()));
        assert_eq!(local.change.before, draft.change.before);
        assert!(draft.verified(self.view, SystemClock.now()));
        assert_eq!(draft.change.before.code, end::CodeState::Used);
        assert!(draft.change.before.refresh.as_ref().unwrap().consumed);

        let mut request = end::Request {
            draft,
            approvals: Vec::new(),
        };
        let ask = |r: &end::Request| Question::EndFamily(Box::new(r.clone()));
        let links = self.links;
        links.faults.reachable(2);
        assert!(links.remotes[4].question(&ask(&request)).await.is_none());
        request
            .approvals
            .push(self.operator.sign(&request.draft.change.bytes()));
        let q = ask(&request);
        let collect = || links.network.ask(Context::Issuer(self.view), &q);
        assert_eq!(collect().await.unwrap_err(), Stop::Insufficient);
        links.faults.reachable(3);
        let votes = collect().await.unwrap().votes;
        assert_eq!(votes.len(), 3);
        assert!(
            end.end_family(&request, &votes[..2])
                .await
                .unwrap()
                .is_none()
        );
        assert!(worker.end_family(&request, &votes[..2]).unwrap().is_none());
        self.unchanged(id).await;
        let mut altered = request.clone();
        altered.draft.change.id[0] ^= 1;
        assert!(end.end_family(&altered, &votes).await.unwrap().is_none());

        // Only the fixture owner can simulate a register restoration
        // after launch. Existing sessions must notice this at commit.
        for (table, field, delta) in [
            ("startup", "published", 1_i64),
            ("fence", "leased_until", -1),
        ] {
            let sql = format!("UPDATE {schema}.{table} SET {field}={field}+$1 WHERE singleton");
            for offset in [delta, -delta] {
                assert_eq!(
                    query(&sql)
                        .bind(offset)
                        .execute(self.owner)
                        .await
                        .unwrap()
                        .rows_affected(),
                    1
                );
                if offset == delta {
                    assert!(worker.end_family(&request, &votes).unwrap().is_none());
                    assert!(plan.termination(&pool, key, &pin).await.is_none());
                    assert!(
                        end.propose_end(family, *random::bytes())
                            .await
                            .unwrap()
                            .is_none()
                    );
                    assert!(end.end_family(&request, &votes).await.unwrap().is_none());
                }
            }
        }
        assert_eq!(journal.pending().unwrap(), 1);
        self.unchanged(id).await;

        // Duplicate final deliveries over distinct sessions must reach
        // one terminal state. Only the fixture retains a copy of this key.
        let (copy, approval) = (request.clone(), votes.clone());
        let remote = tokio::task::spawn_blocking(move || {
            let receipt = worker.end_family(&copy, &approval).unwrap().unwrap();
            assert_eq!(worker.status().unwrap().released, 0);
            receipt
        });
        let written = end.end_family(&request, &votes).await.unwrap().unwrap();
        assert_eq!(remote.await.unwrap().signature, written.signature);
        assert!(child.wait().unwrap().success());
        assert!(written.authentic(self.view, SystemClock.now()));
        // No acknowledgement made it to the journal. Recover independently
        // on a fresh login and accept only the original signed decision.
        pool.close().await;
        let again = self.access.order.pool(self.url).await;
        let second = plan.termination(&again, key, &pin).await.unwrap();
        let recorded = second.recorded_end(family).await.unwrap().unwrap();
        assert_eq!(recorded.signature, written.signature);
        assert!(recorded.authentic(self.view, SystemClock.now()));
        assert_eq!(
            second
                .end_family(&request, &votes)
                .await
                .unwrap()
                .unwrap()
                .signature,
            recorded.signature
        );
        assert!(
            second
                .propose_end(family, *random::bytes())
                .await
                .unwrap()
                .is_none()
        );
        let mut invalid = recorded.clone();
        invalid.votes.pop();
        assert!(journal.reconcile(self.view, &invalid).unwrap().is_none());
        assert_eq!(journal.pending().unwrap(), 1);
        let next = journal.reconcile(self.view, &recorded).unwrap().unwrap();
        assert_ne!(next, pending.head);
        assert_eq!(journal.reconcile(self.view, &written).unwrap(), Some(next));
        assert_eq!(journal.pending().unwrap(), 0);
        assert_eq!(journal.hold(family).unwrap(), next);
        again.close().await;
    }
}
