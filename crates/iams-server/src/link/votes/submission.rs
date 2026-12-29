//! A replaceable network component for a single exact proposal. Only
//! the proposal digest crosses from the confined Porter to the collector.
//! Responses are untrusted, including those from the correct transport.
use super::{Context, Network, Question, Request, Vote, get, invalid, put};
use crate::operators::quorum::{
    View,
    issuer::{Evidence, Issuance},
};
use std::{io, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    net::UnixStream,
    sync::Mutex,
    time::timeout,
};

pub(crate) const BUNDLE: usize = 8192;
const DIGEST: usize = 160;
// Allow an entire four-second relay round plus bounded handoff.
pub(crate) const ROUND: Duration = Duration::from_secs(5);

impl Network {
    /// The OIDC collector receives a typed pair of independent attestations.
    /// It has no channel for token bodies, signing requests or credentials.
    pub async fn collect_issuer(&self, line: UnixStream, view: &Issuance) -> io::Result<()> {
        let mut line = BufReader::new(line);
        while !line.fill_buf().await?.is_empty() {
            let turn = async {
                let proof = get::<Evidence>(&mut line, super::QUESTION).await?;
                let question = Question::Issue(Box::new(proof));
                let votes = self
                    .ask(Context::Issuer(view), &question)
                    .await
                    .map(|v| v.votes)
                    .unwrap_or_default();
                put(&mut line, &votes, BUNDLE).await
            };
            timeout(ROUND, turn)
                .await
                .map_err(|_| io::ErrorKind::TimedOut)??;
        }
        Ok(())
    }

    /// This task holds the transport identity. No private voting key,
    /// protected records, application traffic or database credentials.
    pub async fn collect_grant(
        &self,
        line: UnixStream,
        view: &View,
        request: &Request,
    ) -> io::Result<()> {
        let question = Question::Grant(Box::new(request.clone()));
        let expected = request.proposal.ballot().digest;
        let mut line = BufReader::new(line);
        while !line.fill_buf().await?.is_empty() {
            let turn = async {
                if get::<[u8; 32]>(&mut line, DIGEST).await? != expected {
                    return Err(invalid());
                }
                let votes = self
                    .ask(Context::Grants(view), &question)
                    .await
                    .map(|v| v.votes)
                    .unwrap_or_default();
                put(&mut line, &votes, BUNDLE).await
            };
            timeout(ROUND, turn)
                .await
                .map_err(|_| io::ErrorKind::TimedOut)??;
        }
        Ok(())
    }
}

/// A partially read bundle cannot belong to another turn.
pub(crate) struct Channel(Mutex<Option<UnixStream>>);
impl Channel {
    pub(crate) fn new(line: UnixStream) -> Self {
        Self(Mutex::new(Some(line)))
    }
    pub(crate) async fn collect(&self, request: &Request) -> Option<Vec<Vote>> {
        let mut slot = self.0.try_lock().ok()?;
        let mut line = slot.take()?;
        let turn = async {
            put(&mut line, &request.proposal.ballot().digest, DIGEST).await?;
            get::<Vec<Vote>>(&mut line, BUNDLE).await
        };
        let votes = timeout(ROUND, turn).await.ok()?.ok()?;
        if votes.len() > 5 {
            return None;
        }
        *slot = Some(line);
        Some(votes)
    }
}
