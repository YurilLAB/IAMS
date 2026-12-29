//! One experimental Porter endpoint. The application can submit exactly one
//! candidate shape. It has no Store handle, key or generic dispatch fallback.
//! An independent orderer derives the actual record, checks its signature and
//! conditionally commits it. No signed record is returned to the application.
pub mod process;
use super::{Errands, User, arguments, errands, result};
use crate::link::votes::Network;
use crate::operators::quorum::{
    Context, Question, Request, View,
    order::{ResultOfGrant, Unavailable},
};
use iams_core::{Clock, StoreError, SystemClock};
use iams_crypto::keeper::vote::Vote;
use std::sync::Arc;

/// Deployment adapters must use a bounded, authenticated channel to the
/// ordering service. The standalone worker inherits a private submission socket.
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
    source: Source,
}
enum Source {
    Provided(Vec<Vote>),
    Collect(Arc<Network>),
    External(crate::link::votes::submission::Channel),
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
            source: Source::Provided(votes),
        }
    }
    /// The network must be shared. No voting until the complete candidate
    /// has passed the local state check and the collector accepts the proof.
    pub fn online(
        executor: Arc<dyn Executor>,
        view: View,
        request: Request,
        network: Arc<Network>,
    ) -> Self {
        Self {
            executor,
            view,
            request,
            source: Source::Collect(network),
        }
    }

    async fn apply(&self, candidate: User) -> Result<(), StoreError> {
        let denied = || StoreError::Invalid("not approved".into());
        let r = &self.request;
        if !self.view.exact(&candidate) {
            self.executor.alarm("different grant");
            return Err(denied());
        }
        let received;
        let external;
        let votes = match &self.source {
            Source::Provided(votes) => votes,
            Source::External(line) => {
                if !self.view.accepts(r, SystemClock.now()) {
                    return Err(denied());
                }
                external = line.collect(r).await.ok_or_else(denied)?;
                &external
            }
            Source::Collect(network) => {
                let q = Question::Grant(Box::new(r.clone()));
                received = network
                    .ask(Context::Grants(&self.view), &q)
                    .await
                    .map_err(|_| denied())?;
                &received.votes
            }
        };
        if !self.view.permits(r, votes, SystemClock.now()) {
            return Err(denied());
        }
        let result = self.executor.commit(&self.view, r, votes).await;
        let receipt = match result {
            Ok(ResultOfGrant::Committed(done) | ResultOfGrant::Recorded(done)) => done,
            _ => return Err(denied()),
        };
        // Never acknowledge an unauthenticated coordinator success.
        if receipt.card.is_none()
            || receipt.at > SystemClock.now()
            || !receipt.authentic(&r.proposal.domain, &r.proposal)
            || !self.view.permits(r, votes, SystemClock.now())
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
