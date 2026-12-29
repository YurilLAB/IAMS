//! The entire vote protocol. No variant is an application errand, generic
//! signature request, unsigned policy assertion or control-channel tunnel.
use super::{
    Ballot, Domain, Proposal, Request, View,
    holds::Session,
    revoke::{EndSession, Revocation},
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Question {
    Grant(Box<Request>),
    Revoke(Box<EndSession>),
}
impl Question {
    pub fn ballot(&self) -> Ballot {
        match self {
            Self::Grant(r) => r.proposal.ballot(),
            Self::Revoke(r) => r.change.ballot(),
        }
    }
    pub(super) fn accepts(&self, view: &View, now: u64) -> bool {
        match self {
            Self::Grant(r) => view.accepts(r, now),
            Self::Revoke(r) => r.accepts(view, now),
        }
    }
    pub(super) fn action(&self) -> Action {
        match self {
            Self::Grant(r) => Action::Grant(Box::new(r.proposal.clone())),
            Self::Revoke(r) => Action::Revoke(Box::new(r.change.clone())),
        }
    }
}

/// Only the statement is journaled. Its two disjoint schemas both reject
/// unknown fields. Keep compatibility with the initial grant journals.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub(super) enum Action {
    Grant(Box<Proposal>),
    Revoke(Box<Revocation>),
}
impl Action {
    pub fn domain(&self) -> &Domain {
        match self {
            Self::Grant(p) => &p.domain,
            Self::Revoke(p) => &p.domain,
        }
    }
    pub fn id(&self) -> [u8; 16] {
        match self {
            Self::Grant(p) => p.id,
            Self::Revoke(p) => p.id,
        }
    }
    pub fn issued(&self) -> u64 {
        match self {
            Self::Grant(p) => p.issued,
            Self::Revoke(p) => p.issued,
        }
    }
    pub fn ballot(&self) -> Ballot {
        match self {
            Self::Grant(p) => p.ballot(),
            Self::Revoke(p) => p.ballot(),
        }
    }
    pub fn excludes(&self, proposed: &Action, view: &View) -> bool {
        match (self, proposed) {
            (Self::Grant(old), Self::Grant(new)) => {
                old.grant.tenant == new.grant.tenant
                    && old.grant.target == new.grant.target
                    && old.grant.revision == new.grant.revision
            }
            (Self::Revoke(old), _) => old.session == Session::of(view),
            // A vote to end a session does not depend on an earlier grant.
            (Self::Grant(_), Self::Revoke(_)) => false,
        }
    }
}
