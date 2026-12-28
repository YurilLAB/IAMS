//! Other systems that say who works there: the personnel system of a company, or
//! its directory. They speak SCIM (RFC 7644), and each has a token.
//!
//! The system matters most when somebody leaves. Whoever has its token can do a lot
//! of harm all the same: switch off everybody, or make themselves an account that
//! other applications let in. So the authority itself decides what a source may do,
//! and it is little:
//!
//! * It touches no accounts but its own: those that it has made, or that an
//!   administrator has handed to it. Never one that is kept for emergencies.
//! * It switches them off, but not very many in an hour. It switches on again only
//!   those that it has switched off itself, and never an administrator.
//! * It gives nobody a role, a password or another way to sign in.
//! * New accounts have an address at one of the domains that it is there for, or
//!   none. It changes the address of an account that somebody has used already only
//!   if the configuration file says so, and never that of an administrator.
//!
//! Sources come from the configuration file, and are known before anybody can reach
//! the server. No administrator can add one, so neither can somebody who has the
//! sign-in of one.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

use iams_core::TenantId;
use iams_core::model::{Provisioned, Role, User, UserStatus};
use iams_core::network::Cidr;
use iams_core::rbac;
use iams_crypto::VerifyingKey;
use iams_crypto::hash;
use iams_crypto::issued::{self, Kind};
use serde::{Deserialize, Serialize};

use super::Refusal;
use super::records::{self, Change, is_genuine};

/// Administrators hear that early that a token is about to end, and then once a
/// week. Without it, those who leave keep their accounts.
const TELL_BEFORE_SECS: u64 = 21 * 24 * 60 * 60;
const TELL_AGAIN_SECS: u64 = 7 * 24 * 60 * 60;

/// A system that says who works there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source {
    /// What the configuration file calls it. No two have the same name, not even
    /// those of different organisations.
    pub name: String,
    /// The organisation that it is for.
    pub tenant: TenantId,
    /// Fingerprint of its token.
    pub token_hash: String,
    /// The token is good until this Unix time.
    pub expires: u64,
    /// The only networks that the token is good in. Everywhere, if there are none.
    pub networks: Vec<String>,
    /// New accounts have their address at one of these. `*` stands for all.
    pub email_domains: Vec<String>,
    /// So many accounts it can switch off in an hour.
    pub most_disabled: u32,
    /// Whether it changes the address of accounts that are in use.
    pub changes_addresses: bool,
}

impl Source {
    /// Whether accounts may have this address.
    pub fn may_use(&self, email: &str) -> bool {
        let domain = email.rsplit_once('@').map(|(_, domain)| domain);
        domain.is_some_and(|domain| {
            let mut domains = self.email_domains.iter();
            domains.any(|d| d == "*" || d.eq_ignore_ascii_case(domain))
        })
    }

    /// Whether it looks after `user`, and still wants to.
    pub fn looks_after(&self, user: &User) -> bool {
        self.is_of(user) && user.provisioned.as_ref().is_some_and(|p| !p.removed)
    }

    fn is_of(&self, user: &User) -> bool {
        let theirs = user.provisioned.as_ref();
        user.tenant_id == self.tenant && theirs.is_some_and(|p| p.source == self.name)
    }

    fn is_good_at(&self, address: Option<&str>) -> bool {
        if self.networks.is_empty() {
            return true;
        }
        let Some(ip) = address.and_then(|a| a.parse::<IpAddr>().ok()) else {
            return false;
        };
        let is_there = |n: &String| n.parse::<Cidr>().is_ok_and(|n| n.contains(ip));
        self.networks.iter().any(is_there)
    }
}

/// Whether `user` can change anything in IAMS itself, or could: a role that the
/// server doesn't show, or shows other than it was signed, may be one for that.
pub(super) fn may_be_admin(key: &VerifyingKey, user: &User, roles: &[Role], now: u64) -> bool {
    user.roles_at(now).any(|id| {
        let known = roles.iter().find(|r| r.id == *id && is_genuine(key, *r));
        known.is_none_or(rbac::is_for_admins)
    })
}

/// What became of a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Shown {
    /// It is good.
    Good(Source),
    /// It is right, but its time is over.
    Over(Source),
    /// It is right, but somebody has it who is somewhere else.
    Elsewhere(Source),
    /// Nobody has given it to anybody.
    Unknown,
}

/// All of them.
#[derive(Debug, Default)]
pub(super) struct Sources {
    all: Vec<Source>,
    /// When administrators heard that a token ends.
    told: HashMap<String, u64>,
}

impl Sources {
    pub(super) fn add(&mut self, source: Source) -> Result<(), Refusal> {
        let is_there = |s: &Source| s.name == source.name || s.token_hash == source.token_hash;
        if self.all.iter().any(is_there) {
            return Err(Refusal::Failed(
                "two sources of accounts have the same name or token".into(),
            ));
        }
        self.all.push(source);
        Ok(())
    }

    /// The one of this name in this organisation.
    pub(super) fn named(&self, name: &str, tenant: TenantId) -> Option<&Source> {
        let mut all = self.all.iter();
        all.find(|s| s.name == name && s.tenant == tenant)
    }

    /// Whose token that is, sent from `address`.
    pub(super) fn show(&self, token: &str, address: Option<&str>, now: u64) -> Shown {
        // Whatever the configuration file says, nobody can guess one of these.
        let whole = 0..token.len();
        let is_one = issued::at_start(token.as_bytes()) == Some((Kind::ProvisioningToken, whole));
        let fingerprint = hash::fingerprint(token);
        // Without looking at how much of it is right.
        let mut found = None;
        for source in &self.all {
            if hash::ct_eq(source.token_hash.as_bytes(), fingerprint.as_bytes()) {
                found = Some(source.clone());
            }
        }
        let Some(source) = found.filter(|_| is_one) else {
            return Shown::Unknown;
        };
        if !source.is_good_at(address) {
            return Shown::Elsewhere(source);
        }
        match now >= source.expires {
            true => Shown::Over(source),
            false => Shown::Good(source),
        }
    }

    /// Whether administrators should hear now that the token of `source` ends soon,
    /// or has ended. They do from here on.
    pub(super) fn should_tell(&mut self, source: &Source, now: u64) -> bool {
        let is_near = now.saturating_add(TELL_BEFORE_SECS) >= source.expires;
        let told = self.told.get(&source.name);
        let is_due = told.is_none_or(|at| {
            // Soon is one thing, and now another.
            let is_over_since = *at < source.expires && now >= source.expires;
            is_over_since || now >= at.saturating_add(TELL_AGAIN_SECS)
        });
        if is_near && is_due {
            self.told.insert(source.name.clone(), now);
        }
        is_near && is_due
    }
}

/// Whether `source` may make these `changes` to an account that exists.
pub(super) fn may_change(
    source: &Source,
    before: &User,
    after: &User,
    changes: &BTreeSet<Change>,
    is_admin: bool,
) -> Result<(), Refusal> {
    let too_far = |what: &str| {
        Err(Refusal::forbidden(format!(
            "have a source of accounts {what}"
        )))
    };
    // The server has just got to know whose it is.
    if !source.looks_after(before) || before.for_emergencies {
        return too_far("change one that isn't its own");
    }
    let (Some(was), Some(is)) = (&before.provisioned, &after.provisioned) else {
        return too_far("give one away");
    };
    if was.source != is.source {
        return too_far("give one away");
    }
    let has = |c: Change| changes.contains(&c);
    // What somebody else has switched off is not for the source to switch on.
    let by_it = was.switched_off || (before.is_active() && has(Change::Disabled));
    if (is.switched_off && !(by_it && after.status == UserStatus::Disabled))
        || (is.removed && !is.has_left)
        || (is.switched_off && !is.has_left)
        || (is.has_left && after.is_active())
    {
        return too_far("contradict itself");
    }
    for change in changes {
        let ok = match change {
            Change::Name | Change::Provisioned | Change::PreviousPasswordExpired => true,
            Change::Disabled => is.has_left,
            Change::SignedOut => has(Change::Disabled),
            Change::Enabled => was.switched_off && !is_admin,
            Change::Email => {
                !is_admin
                    && (before.has_no_owner_yet() || source.changes_addresses)
                    && after.email.as_deref().is_some_and(|e| source.may_use(e))
            }
            Change::LinksCut => has(Change::Email),
            _ => false,
        };
        if !ok {
            return too_far(&format!("do that: {change}"));
        }
    }
    Ok(())
}

/// Whether an administrator may have this instead of what an account has to do with
/// another system: nothing, a new start with one that there is, or that it was they
/// who have switched the account off.
pub(super) fn may_hand_over(sources: &Sources, before: &User, after: &User) -> bool {
    let Some(new) = &after.provisioned else {
        return true;
    };
    let is_fresh = *new == Provisioned::by(&new.source, new.external_id.clone())
        && sources.named(&new.source, after.tenant_id).is_some()
        && !after.for_emergencies;
    let off = before.provisioned.clone().map(|p| Provisioned {
        switched_off: false,
        ..p
    });
    is_fresh || (off.as_ref() == Some(new) && !after.is_active())
}

/// Whether `source` may make this account.
pub(super) fn may_create(source: &Source, user: &User) -> Result<(), Refusal> {
    let by_it = |has_left| Provisioned {
        has_left,
        switched_off: has_left,
        external_id: user
            .provisioned
            .as_ref()
            .and_then(|p| p.external_id.clone()),
        ..Provisioned::by(&source.name, None)
    };
    // Somebody who hasn't started yet has an account that is off.
    let is_off = user.status == UserStatus::Disabled;
    let without = User {
        provisioned: None,
        status: if is_off {
            UserStatus::Active
        } else {
            user.status
        },
        ..user.clone()
    };
    let is_new = records::is_blank(&without)
        && user.password_hash.is_none()
        && !user.for_emergencies
        && user.tenant_id == source.tenant
        && user.provisioned.as_ref() == Some(&by_it(is_off))
        && user.email.as_deref().is_none_or(|e| source.may_use(e));
    is_new.then_some(()).ok_or_else(|| {
        Refusal::forbidden("have a source of accounts make one that is more than new")
    })
}
