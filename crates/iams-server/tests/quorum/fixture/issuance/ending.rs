//! A single local refusal can be reconciled once a majority returns.
//! Also exercise a second worker with no local hold, so the authoritative
//! database decision must independently prevent a grant.
use super::*;
use iams_crypto::keeper::vote::Ballot;
use iams_oidc::authority::release::{Flow, Statement};
use iams_server::operators::quorum::{issuer::end, order::tokens::process::Control};

#[derive(Serialize, serde::Deserialize)]
#[serde(untagged)]
pub(super) enum Recorded {
    Issue(Box<Statement>),
    End(Box<end::Change>),
}
impl Recorded {
    pub(super) fn ballot(&self) -> Ballot {
        match self {
            Self::Issue(s) => s.ballot(),
            Self::End(c) => c.ballot(),
        }
    }
}

pub(super) struct Case<'a> {
    pub view: &'a Issuance,
    pub operator: &'a OperatorSecret,
    pub order: &'a mut Control,
    pub holds: &'a mut family::Supervisor,
    pub links: &'a partitions::Connections,
    pub pool: &'a PgPool,
    pub schema: &'a str,
}
impl Case<'_> {
    pub(super) async fn end(self, p: &Statement) -> ([u8; 32], [u8; 32], bool) {
        let (family, code_only) = match p.flow {
            Flow::Redeem(pair) => (pair.family, true),
            Flow::Refresh(pair) => (pair.family, false),
            Flow::Login { .. } => panic!("expected redemption or refresh"),
        };
        let order = self.order;
        let holds = self.holds;
        let links = self.links;
        let view = self.view;
        links.faults.reachable(0);
        // For a login without a refresh, start offline with a local hold.
        // For a live family leave this worker unaware until commit.
        if code_only {
            holds.hold(family).unwrap();
            assert_eq!(holds.pending().unwrap(), 1);
        }
        assert!(
            order
                .propose_end([0; 32], *random::bytes())
                .unwrap()
                .is_none()
        );
        assert!(order.recorded_end(family).unwrap().is_none());
        let draft = order
            .propose_end(family, *random::bytes())
            .unwrap()
            .unwrap();
        assert!(draft.verified(view, SystemClock.now()));
        assert_eq!(draft.change.before.code, end::CodeState::Used);
        assert_eq!(draft.change.before.refresh.is_none(), code_only);
        if let Some(g) = &draft.change.before.refresh {
            assert!(g.number >= 2 && g.consumed && g.last == p.input);
        }
        let mut r = end::Request {
            draft,
            approvals: Vec::new(),
        };
        links.faults.reachable(2);
        let ask = |r: &end::Request| Question::EndFamily(Box::new(r.clone()));
        assert!(links.remotes[4].question(&ask(&r)).await.is_none());
        r.approvals
            .push(self.operator.sign(&r.draft.change.bytes()));
        let mut changed = r.clone();
        changed.draft.change.before.code = end::CodeState::Inserted;
        changed.approvals = vec![self.operator.sign(&changed.draft.change.bytes())];
        assert!(links.remotes[4].question(&ask(&changed)).await.is_none());
        let q = ask(&r);
        let collect = || links.network.ask(Context::Issuer(view), &q);
        assert_eq!(collect().await.unwrap_err(), Stop::Insufficient);
        let sql = format!(
            "SELECT count(*) AS n FROM {}.releases WHERE end_id IS NOT NULL",
            self.schema
        );
        assert_eq!(
            query(&sql)
                .fetch_one(self.pool)
                .await
                .unwrap()
                .get::<i64, _>("n"),
            0
        );
        links.faults.reachable(3);
        let votes = collect().await.unwrap().votes;
        assert_eq!(votes.len(), 3);
        assert!(order.end_family(&r, &votes[..2]).unwrap().is_none());
        assert!(order.end_family(&changed, &votes).unwrap().is_none());
        assert_eq!(
            query(&sql)
                .fetch_one(self.pool)
                .await
                .unwrap()
                .get::<i64, _>("n"),
            0
        );
        if !code_only {
            // The owner simulates a change between the live read and the
            // final check. No transaction should still be holding a lock.
            let sql = format!(
                "UPDATE {}.refresh_families SET expires_at=expires_at+$1
                WHERE family_id=$2 AND NOT ended",
                self.schema
            );
            for offset in [1_i64, -1] {
                assert_eq!(
                    query(&sql)
                        .bind(offset)
                        .bind(b64::encode(family))
                        .execute(self.pool)
                        .await
                        .unwrap()
                        .rows_affected(),
                    1
                );
                if offset > 0 {
                    assert!(order.end_family(&r, &votes).unwrap().is_none());
                }
            }
        }
        let receipt = order.end_family(&r, &votes).unwrap().unwrap();
        assert!(receipt.authentic(view, SystemClock.now()));
        let recorded = order.recorded_end(family).unwrap().unwrap();
        assert!(recorded.authentic(view, SystemClock.now()));
        assert_eq!(recorded.signature, receipt.signature);
        assert!(order.recorded_end(p.output).unwrap().is_none());
        let retry = order.end_family(&r, &votes).unwrap().unwrap();
        assert_eq!(retry.signature, receipt.signature);
        assert!(order.end_family(&r, &votes[..2]).unwrap().is_none());
        assert!(
            order
                .propose_end(family, *random::bytes())
                .unwrap()
                .is_none()
        );
        assert_eq!(
            query(&sql)
                .fetch_one(self.pool)
                .await
                .unwrap()
                .get::<i64, _>("n"),
            1
        );
        let sql = format!("SELECT count(*) FILTER (WHERE NOT t.revoked OR NOT f.ended) AS live,
             count(*) AS total FROM {0}.refresh_tokens t JOIN {0}.refresh_families f USING(family_id)
             WHERE t.family_id=$1", self.schema);
        let row = query(&sql)
            .bind(b64::encode(family))
            .fetch_one(self.pool)
            .await
            .unwrap();
        assert_eq!(row.get::<i64, _>("live"), 0);
        assert_eq!(
            row.get::<i64, _>("total"),
            r.draft
                .change
                .before
                .refresh
                .as_ref()
                .map_or(0, |g| g.number as i64)
        );

        // The issuer has permission to terminate, never to undo it.
        for undo in [
            "UPDATE releases SET end_id=NULL,ending=NULL WHERE end_id IS NOT NULL",
            "UPDATE refresh_families SET ended=false WHERE ended",
            "UPDATE refresh_tokens SET revoked=false WHERE revoked",
        ]
        .into_iter()
        .take(if code_only { 1 } else { 3 })
        {
            let mut tx = self.pool.begin().await.unwrap();
            query(&format!("SET LOCAL search_path TO {}", self.schema))
                .execute(&mut *tx)
                .await
                .unwrap();
            query(&format!("SET LOCAL ROLE {}_issuer", self.schema))
                .execute(&mut *tx)
                .await
                .unwrap();
            let e = query(undo).execute(&mut *tx).await.unwrap_err();
            assert_eq!(
                e.as_database_error().and_then(|e| e.code()).as_deref(),
                Some("42501")
            );
            tx.rollback().await.unwrap();
        }
        // A different service can learn of the committed refusal while
        // offline. Reconciliation changes pending work only, never access.
        if !code_only {
            assert_eq!(holds.pending().unwrap(), 0);
            assert!(holds.reconcile(view, &receipt).unwrap().is_none());
            return ([0; 32], family, false);
        }
        let mut wrong = receipt.clone();
        wrong.signature[0] ^= 1;
        assert!(holds.reconcile(view, &wrong).unwrap().is_none());
        let mut wrong = receipt.clone();
        wrong.votes.pop();
        assert!(holds.reconcile(view, &wrong).unwrap().is_none());
        assert_eq!(holds.pending().unwrap(), 1);
        let confirmed = holds.reconcile(view, &recorded).unwrap().unwrap();
        assert_eq!(holds.reconcile(view, &receipt).unwrap(), Some(confirmed));
        assert_eq!(holds.pending().unwrap(), 0);
        assert_eq!(holds.hold(family).unwrap(), confirmed);
        (confirmed, family, true)
    }
}
