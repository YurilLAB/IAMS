//! One experimental Porter endpoint. The application can submit exactly one
//! candidate shape. It has no Store handle, key or generic dispatch fallback.
//! An independent orderer derives the actual record, checks its signature and
//! conditionally commits it. No signed record is returned to the application.
use super::{Errands, User, arguments, errands, result};
use crate::operators::quorum::{
    Request, View,
    order::{ResultOfGrant, Unavailable},
};
use iams_core::{Clock, StoreError, SystemClock};
use iams_crypto::keeper::vote::Vote;
use std::sync::Arc;

/// Deployment adapters must use a bounded, authenticated channel to the
/// ordering service. Only the test harness provides an adapter in this build.
#[async_trait::async_trait]
pub trait Executor: Send + Sync + 'static {
    async fn commit(
        &self,
        view: &View,
        r: &Request,
        votes: &[Vote],
    ) -> Result<ResultOfGrant, Unavailable>;
    fn alarm(&self, reason: &'static str);
}

/// One exact proposal and its evidence are supplied separately from the
/// scanner. The trusted view must come from the independent state verifier.
pub struct GrantPorter {
    executor: Arc<dyn Executor>,
    view: View,
    request: Request,
    votes: Vec<Vote>,
}

impl std::fmt::Debug for GrantPorter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrantPorter").finish_non_exhaustive()
    }
}

impl GrantPorter {
    pub fn new(
        executor: Arc<dyn Executor>,
        view: View,
        request: Request,
        votes: Vec<Vote>,
    ) -> Self {
        Self {
            executor,
            view,
            request,
            votes,
        }
    }

    async fn apply(&self, candidate: User) -> Result<(), StoreError> {
        let denied = || StoreError::Invalid("not approved".into());
        let r = &self.request;
        if !self.view.exact(&candidate) {
            self.executor.alarm("different grant");
            return Err(denied());
        }
        if !self.view.permits(r, &self.votes, SystemClock.now()) {
            return Err(denied());
        }
        let result = self.executor.commit(&self.view, r, &self.votes).await;
        let receipt = match result {
            Ok(ResultOfGrant::Committed(done) | ResultOfGrant::Recorded(done)) => done,
            _ => return Err(denied()),
        };
        // Never acknowledge an unauthenticated coordinator success.
        if receipt.card.is_none()
            || !receipt.authentic(&r.proposal.domain, &r.proposal)
            || !self.view.permits(r, &self.votes, SystemClock.now())
        {
            self.executor.alarm("invalid grant receipt");
            return Err(denied());
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl Errands for GrantPorter {
    async fn run(&self, name: &str, json: &[u8]) -> Option<errands::Bytes> {
        if name != "update_user" || !crate::scanner::schema(name, json) {
            self.executor.alarm("unexpected grant errand");
            return None;
        }
        let (candidate,) = arguments::<(User,)>(json)?;
        result(&self.apply(candidate).await)
    }
}
