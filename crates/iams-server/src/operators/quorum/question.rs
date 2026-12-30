//! The entire vote protocol. No variant is an application errand, generic
//! signature request, unsigned policy assertion or control-channel tunnel.
use super::{
    Ballot, Domain, Proposal, Request, Roster, View,
    holds::Session,
    issuer::{Evidence, Issuance, end},
    revoke::{EndSession, Revocation},
};
use iams_oidc::authority::release::Statement;
use serde::{Deserialize, Serialize};

/// The pinned role controls the entire set of admissible question types.
#[derive(Clone, Copy, Debug)]
pub enum Context<'a> {
    Grants(&'a View),
    Issuer(&'a Issuance),
}
impl<'a> Context<'a> {
    pub fn roster(self) -> &'a Roster {
        match self {
            Self::Grants(v) => &v.roster,
            Self::Issuer(v) => &v.roster,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Question {
    Grant(Box<Request>),
    Revoke(Box<EndSession>),
    Issue(Box<Evidence>),
    EndFamily(Box<end::Request>),
}
impl Question {
    pub fn ballot(&self) -> Ballot {
        match self {
            Self::Grant(r) => r.proposal.ballot(),
            Self::Revoke(r) => r.change.ballot(),
            Self::Issue(e) => e.statement().ballot(),
            Self::EndFamily(r) => r.draft.change.ballot(),
        }
    }
    pub(super) fn accepts(&self, context: Context<'_>, now: u64) -> bool {
        match (self, context) {
            (Self::Grant(r), Context::Grants(v)) => v.accepts(r, now),
            (Self::Revoke(r), Context::Grants(v)) => r.accepts(v, now),
            (Self::Issue(e), Context::Issuer(v)) => v.accepts(e, now),
            (Self::EndFamily(r), Context::Issuer(v)) => r.accepts(v, now),
            _ => false,
        }
    }
    pub(super) fn action(&self) -> Action {
        match self {
            Self::Grant(r) => Action::Grant(Box::new(r.proposal.clone())),
            Self::Revoke(r) => Action::Revoke(Box::new(r.change.clone())),
            Self::Issue(e) => Action::Issue(Box::new(e.statement().clone())),
            Self::EndFamily(r) => Action::EndFamily(Box::new(r.draft.change.clone())),
        }
    }
}

/// Only the statement is journaled. Its disjoint schemas reject
/// unknown fields. Keep compatibility with the initial grant journals.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub(super) enum Action {
    Grant(Box<Proposal>),
    Revoke(Box<Revocation>),
    Issue(Box<Statement>),
    EndFamily(Box<end::Change>),
}
impl Action {
    pub fn domain(&self) -> &Domain {
        match self {
            Self::Grant(p) => &p.domain,
            Self::Revoke(p) => &p.domain,
            Self::Issue(p) => &p.domain,
            Self::EndFamily(p) => &p.domain,
        }
    }
    pub fn id(&self) -> [u8; 16] {
        match self {
            Self::Grant(p) => p.id,
            Self::Revoke(p) => p.id,
            Self::Issue(p) => p.id,
            Self::EndFamily(p) => p.id,
        }
    }
    pub fn issued(&self) -> u64 {
        match self {
            Self::Grant(p) => p.issued,
            Self::Revoke(p) => p.issued,
            Self::Issue(p) => p.issued,
            Self::EndFamily(p) => p.issued,
        }
    }
    pub fn ballot(&self) -> Ballot {
        match self {
            Self::Grant(p) => p.ballot(),
            Self::Revoke(p) => p.ballot(),
            Self::Issue(p) => p.ballot(),
            Self::EndFamily(p) => p.ballot(),
        }
    }
    pub fn excludes(&self, proposed: &Action, view: Context<'_>) -> bool {
        match (self, proposed) {
            (Self::Grant(old), Self::Grant(new)) => {
                old.grant.tenant == new.grant.tenant
                    && old.grant.target == new.grant.target
                    && old.grant.revision == new.grant.revision
            }
            (Self::Revoke(old), _) => {
                matches!(view,Context::Grants(v) if old.session==Session::of(v))
            }
            (Self::Issue(old), Self::Issue(new)) => {
                old.input == new.input || old.output == new.output
            }
            (Self::EndFamily(old), Self::Issue(new)) => old.family == super::issuer::family(new),
            (Self::EndFamily(old), Self::EndFamily(new)) => old.family == new.family,
            (Self::Grant(_), Self::Issue(_) | Self::EndFamily(_))
            | (Self::EndFamily(_), Self::Revoke(_) | Self::Grant(_))
            | (Self::Issue(_), _) => false,
            // A vote to end a session does not depend on an earlier grant.
            (Self::Grant(_), Self::Revoke(_)) => false,
        }
    }
}
