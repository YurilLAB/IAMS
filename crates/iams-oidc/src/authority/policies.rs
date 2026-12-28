//! Policies: rules of an organisation about who gets into what, and when, from where
//! and how.
//!
//! Roles say what somebody may do in IAMS itself. A policy looks at everything around
//! a sign-in: which application it is for, the time, the network, the computer, and by
//! what they have shown who they are. It only ever takes something away. Whatever no
//! policy is about goes on as it would without any, and if several are about the same
//! sign-in, all of them have to be met.
//!
//! * **They come from the configuration file**, and are known before anybody can reach
//!   the server. No administrator can change one, so neither can somebody who has the
//!   sign-in of one.
//! * **The authority decides**, for each code and for each token, so also whenever an
//!   application renews one. No token lasts longer than the hours that it was made in.
//! * **It goes by what it knows itself**: its own clock, roles that it has signed, how
//!   somebody has signed in and whether their account knows the browser. It has to
//!   believe the server about two things, the address and the certificate that the proxy
//!   has checked. A server that somebody else has taken over can lie about those.

use std::collections::BTreeSet;
use std::fmt;

use iams_core::hours::Hours;
use iams_core::model::User;
use iams_core::network;
use iams_core::{RoleId, TenantId, UserId};
use serde::{Deserialize, Serialize};

use super::Refusal;

/// A rule of an organisation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    /// What the configuration file calls it. People read this if it turns them away.
    pub name: String,
    /// Whose it is.
    pub tenant: TenantId,
    /// What it is about.
    pub to: Doors,
    /// Whom it is about: those with one of these roles. Everybody, if there are none.
    pub who: BTreeSet<RoleId>,
    /// But not these.
    pub except: BTreeSet<UserId>,
    /// What it takes.
    pub takes: Takes,
}

/// What people sign in to.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Doors {
    /// These applications.
    pub applications: BTreeSet<String>,
    /// Every application with which somebody administrates IAMS.
    pub administration: bool,
}

/// What it takes to get in. What isn't there doesn't matter.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Takes {
    /// One of these roles.
    pub roles: BTreeSet<RoleId>,
    /// An address in one of these networks.
    pub networks: Vec<String>,
    /// To come within these hours.
    pub hours: Option<Hours>,
    /// What kind of computer.
    pub device: Option<Device>,
    /// What kind of sign-in.
    pub sign_in: Option<SignIn>,
}

/// A kind of computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Device {
    /// With a browser that the account has known for a while.
    Known,
    /// With a certificate of the organisation, which the proxy has checked.
    Managed,
    /// With a browser whose key the owner of the account has confirmed by mail. Only
    /// the console for administrators can do that.
    Confirmed,
}

/// A kind of sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignIn {
    /// With something besides the password, or a passkey.
    SecondFactor,
    /// With a passkey.
    Passkey,
}

/// What is missing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Missing {
    /// They have none of the roles.
    Role,
    /// They are somewhere else.
    Network,
    /// It is closed. This is when it is open.
    Hours(String),
    /// It is the wrong kind of computer.
    Device(Device),
    /// They have to sign in in another way.
    SignIn(SignIn),
}

impl Missing {
    /// Whether it could be another answer if they signed in once more, right now.
    pub(super) fn is_about_signing_in(&self) -> bool {
        matches!(self, Self::SignIn(_) | Self::Device(Device::Known))
    }

    /// Nobody signs in again, or confirms anything, only to hear that they can't get in
    /// anyway. So of several things that are missing, people hear of the first of these.
    fn turn(&self) -> u8 {
        match self {
            Self::Device(Device::Confirmed) => 2,
            it if it.is_about_signing_in() => 1,
            _ => 0,
        }
    }
}

/// For the log.
impl fmt::Display for Missing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Role => "role",
            Self::Network => "network",
            Self::Hours(_) => "hours",
            Self::Device(Device::Known) => "known browser",
            Self::Device(Device::Managed) => "managed computer",
            Self::Device(Device::Confirmed) => "confirmed browser",
            Self::SignIn(SignIn::SecondFactor) => "second factor",
            Self::SignIn(SignIn::Passkey) => "passkey",
        })
    }
}

/// What is known about the computer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Computer {
    /// See [`Device::Known`].
    pub known: bool,
    /// See [`Device::Managed`].
    pub managed: bool,
}

/// Somebody at a door.
#[derive(Debug, Clone, Copy)]
pub(super) struct Visit<'a> {
    pub user: &'a User,
    /// The application.
    pub client: &'a str,
    /// Whether it is for administrating IAMS.
    pub for_admins: bool,
    /// How they have signed in, as in [`AccessClaims::amr`](crate::claims::AccessClaims::amr).
    pub amr: &'a [String],
    pub address: Option<&'a str>,
    pub computer: Computer,
    /// See [`Device::Confirmed`]. Nothing as long as the application hasn't shown its key,
    /// which it does when it asks for tokens.
    pub confirmed: Option<bool>,
    pub now: u64,
}

impl Visit<'_> {
    fn has_one_of(&self, roles: &BTreeSet<RoleId>) -> bool {
        roles.iter().any(|r| self.user.has_role(*r, self.now))
    }

    fn has_shown(&self, what: &[&str]) -> bool {
        what.iter().any(|m| self.amr.iter().any(|x| x == m))
    }
}

impl Policy {
    fn is_about(&self, visit: &Visit<'_>) -> bool {
        let Doors {
            applications,
            administration,
        } = &self.to;
        let to_all = applications.is_empty() && !administration;
        let to_this =
            to_all || applications.contains(visit.client) || (*administration && visit.for_admins);
        self.tenant == visit.user.tenant_id
            && to_this
            && (self.who.is_empty() || visit.has_one_of(&self.who))
            && !self.except.contains(&visit.user.id)
    }

    /// What is missing, what they can't change themselves first. Otherwise, how long
    /// that is so.
    fn check(&self, visit: &Visit<'_>) -> Result<u64, Missing> {
        let takes = &self.takes;
        if !takes.roles.is_empty() && !visit.has_one_of(&takes.roles) {
            return Err(Missing::Role);
        }
        if !takes.networks.is_empty() && !network::is_in(&takes.networks, visit.address) {
            return Err(Missing::Network);
        }
        let until = match &takes.hours {
            None => u64::MAX,
            Some(hours) => hours
                .open_until(visit.now)
                .ok_or_else(|| Missing::Hours(hours.to_string()))?,
        };
        let has_it = match takes.device {
            None => true,
            Some(Device::Known) => visit.computer.known,
            Some(Device::Managed) => visit.computer.managed,
            Some(Device::Confirmed) => visit.confirmed != Some(false),
        };
        if let Some(device) = takes.device.filter(|_| !has_it) {
            return Err(Missing::Device(device));
        }
        let has_it = match takes.sign_in {
            None => true,
            Some(SignIn::SecondFactor) => visit.has_shown(&["mfa"]),
            Some(SignIn::Passkey) => visit.has_shown(&["hwk", "swk"]),
        };
        match takes.sign_in {
            Some(sign_in) if !has_it => Err(Missing::SignIn(sign_in)),
            _ => Ok(until),
        }
    }
}

/// All of them.
#[derive(Debug, Default)]
pub(super) struct Policies {
    all: Vec<Policy>,
}

impl Policies {
    pub(super) fn add(&mut self, policy: Policy) -> Result<(), Refusal> {
        let same = |p: &Policy| (p.tenant, &p.name) == (policy.tenant, &policy.name);
        if self.all.iter().any(same) {
            return Err(Refusal::Failed("two policies have the same name".into()));
        }
        if policy.takes == Takes::default() {
            return Err(Refusal::Failed("a policy takes nothing".into()));
        }
        self.all.push(policy);
        Ok(())
    }

    /// Whether they get in, and then until when that is so. Otherwise, which policy is
    /// against it, and why.
    pub(super) fn check(&self, visit: &Visit<'_>) -> Result<u64, (String, Missing)> {
        let about = self.all.iter().filter(|p| p.is_about(visit));
        let mut until = u64::MAX;
        let mut against: Option<(String, Missing)> = None;
        for policy in about {
            match policy.check(visit) {
                Ok(end) => until = until.min(end),
                Err(missing) => {
                    let first = against.as_ref();
                    if first.is_none_or(|(_, before)| missing.turn() < before.turn()) {
                        against = Some((policy.name.clone(), missing));
                    }
                }
            }
        }
        against.map_or(Ok(until), Err)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// A Monday, ten o'clock in Sydney.
    const NOW: u64 = 1_798_412_400;

    fn set<T: Ord>(all: impl IntoIterator<Item = T>) -> BTreeSet<T> {
        all.into_iter().collect()
    }

    fn policy(user: &User, takes: Takes) -> Policy {
        Policy {
            name: "Payroll".into(),
            tenant: user.tenant_id,
            to: Doors::default(),
            who: BTreeSet::new(),
            except: BTreeSet::new(),
            takes,
        }
    }

    fn office_hours() -> Hours {
        Hours::new(&["Mon-Fri 07:00-19:00".into()], "Australia/Sydney").unwrap()
    }

    #[test]
    fn everything_it_takes_has_to_be_there() {
        let (finance, other) = (RoleId::generate(), RoleId::generate());
        let mut user = User::new(TenantId::generate(), "matilda".into(), 0);
        user.give_role(finance, None);
        let all = Takes {
            roles: set([finance]),
            networks: vec!["203.0.113.0/24".into()],
            hours: Some(office_hours()),
            device: Some(Device::Managed),
            sign_in: Some(SignIn::Passkey),
        };
        let mut policies = Policies::default();
        policies.add(policy(&user, all)).unwrap();
        let passkey = ["hwk".to_string(), "mfa".to_string()];
        let good = Visit {
            user: &user,
            client: "payroll",
            for_admins: false,
            amr: &passkey,
            address: Some("203.0.113.7"),
            computer: Computer {
                known: false,
                managed: true,
            },
            confirmed: None,
            now: NOW,
        };
        let evening = NOW + 9 * 3600;
        assert_eq!(policies.check(&good), Ok(evening));
        let why = |visit: Visit<'_>| {
            let (name, missing) = policies.check(&visit).unwrap_err();
            assert_eq!(name, "Payroll");
            missing
        };
        let mut stranger = user.clone();
        stranger.roles = set([other]);
        let mut formerly = user.clone();
        formerly.give_role(finance, Some(NOW));
        for user in [&stranger, &formerly] {
            assert_eq!(why(Visit { user, ..good }), Missing::Role);
        }
        for address in [None, Some("203.0.114.7"), Some("the office"), Some("")] {
            assert_eq!(why(Visit { address, ..good }), Missing::Network);
        }
        let closed = Missing::Hours("Mon-Fri 07:00-19:00 (Australia/Sydney)".into());
        assert_eq!(
            why(Visit {
                now: evening,
                ..good
            }),
            closed
        );
        let computer = Computer {
            known: true,
            managed: false,
        };
        let device = Missing::Device(Device::Managed);
        assert_eq!(why(Visit { computer, ..good }), device);
        let otp = ["pwd", "otp", "mfa"].map(String::from);
        let sign_in = Missing::SignIn(SignIn::Passkey);
        assert_eq!(why(Visit { amr: &otp, ..good }), sign_in);
    }

    #[test]
    fn a_browser_is_known_or_not_and_a_second_factor_shown_or_not() {
        let user = User::new(TenantId::generate(), "matilda".into(), 0);
        let mut policies = Policies::default();
        let takes = Takes {
            device: Some(Device::Known),
            sign_in: Some(SignIn::SecondFactor),
            ..Takes::default()
        };
        policies.add(policy(&user, takes)).unwrap();
        let check = |known: bool, amr: &[&str]| {
            let amr: Vec<String> = amr.iter().map(ToString::to_string).collect();
            let visit = Visit {
                user: &user,
                client: "wiki",
                for_admins: false,
                amr: &amr,
                address: None,
                computer: Computer {
                    known,
                    managed: true,
                },
                confirmed: None,
                now: NOW,
            };
            policies.check(&visit).map_err(|(_, missing)| missing)
        };
        assert_eq!(check(true, &["pwd", "otp", "mfa"]), Ok(u64::MAX));
        assert_eq!(check(true, &["swk", "mfa"]), Ok(u64::MAX));
        let second = Missing::SignIn(SignIn::SecondFactor);
        assert_eq!(check(true, &["pwd"]), Err(second));
        let known = Missing::Device(Device::Known);
        assert_eq!(check(false, &["pwd", "otp", "mfa"]), Err(known));
    }

    #[test]
    fn it_is_about_some_people_and_some_doors() {
        let contractor = RoleId::generate();
        let mut user = User::new(TenantId::generate(), "matilda".into(), 0);
        user.give_role(contractor, Some(NOW + 60));
        let shut = Takes {
            roles: set([RoleId::generate()]),
            ..Takes::default()
        };
        let is_shut = |change: &dyn Fn(&mut Policy), client: &str, for_admins: bool, now: u64| {
            let mut policy = policy(&user, shut.clone());
            change(&mut policy);
            let mut policies = Policies::default();
            policies.add(policy).unwrap();
            let visit = Visit {
                user: &user,
                client,
                for_admins,
                amr: &[],
                address: None,
                computer: Computer::default(),
                confirmed: None,
                now,
            };
            policies.check(&visit).is_err()
        };
        // Everything, if nothing is said about that.
        assert!(is_shut(&|_| {}, "payroll", false, NOW));
        assert!(is_shut(&|_| {}, "console", true, NOW));
        let payroll = |p: &mut Policy| p.to.applications = set(["payroll".to_string()]);
        assert!(is_shut(&payroll, "payroll", false, NOW));
        assert!(!is_shut(&payroll, "wiki", false, NOW));
        assert!(!is_shut(&payroll, "console", true, NOW));
        let admins = |p: &mut Policy| p.to.administration = true;
        assert!(is_shut(&admins, "console", true, NOW));
        assert!(!is_shut(&admins, "payroll", false, NOW));
        let both = |p: &mut Policy| {
            payroll(p);
            admins(p);
        };
        assert!(is_shut(&both, "payroll", false, NOW) && is_shut(&both, "console", true, NOW));
        // A role that has ended is none.
        let contractors = |p: &mut Policy| p.who = set([contractor]);
        assert!(is_shut(&contractors, "wiki", false, NOW));
        assert!(!is_shut(&contractors, "wiki", false, NOW + 60));
        assert!(!is_shut(
            &|p| p.who = set([RoleId::generate()]),
            "wiki",
            false,
            NOW
        ));
        assert!(!is_shut(&|p| p.except = set([user.id]), "wiki", false, NOW));
        assert!(is_shut(
            &|p| p.except = set([UserId::generate()]),
            "wiki",
            false,
            NOW
        ));
        // Other organisations have their own.
        assert!(!is_shut(
            &|p| p.tenant = TenantId::generate(),
            "wiki",
            false,
            NOW
        ));
    }

    #[test]
    fn all_of_them_count() {
        let user = User::new(TenantId::generate(), "matilda".into(), 0);
        let passkey = Takes {
            sign_in: Some(SignIn::Passkey),
            ..Takes::default()
        };
        let named = |name: &str, takes: Takes| Policy {
            name: name.into(),
            ..policy(&user, takes)
        };
        let mut policies = Policies::default();
        policies.add(named("strong", passkey.clone())).unwrap();
        for hours in ["Mon 08:00-18:00", "Mon 09:00-17:00", "Mon 00:00-24:00"] {
            let takes = Takes {
                hours: Some(Hours::new(&[hours.into()], "Australia/Sydney").unwrap()),
                ..Takes::default()
            };
            policies.add(named(hours, takes)).unwrap();
        }
        let visit = Visit {
            user: &user,
            client: "wiki",
            for_admins: false,
            amr: &["hwk".to_string()],
            address: None,
            computer: Computer::default(),
            confirmed: None,
            now: NOW,
        };
        assert_eq!(policies.check(&visit), Ok(NOW + 7 * 3600));
        // Whoever comes at the wrong time needn't sign in again to hear that.
        let with_password = Visit { amr: &[], ..visit };
        let why = |visit: Visit<'_>| policies.check(&visit).unwrap_err().0;
        assert_eq!(why(with_password), "strong");
        let late = Visit {
            now: NOW + 7 * 3600,
            ..with_password
        };
        assert_eq!(why(late), "Mon 09:00-17:00");
        // Nor does one get in the place of another.
        assert!(policies.add(named("strong", passkey)).is_err());
        assert!(policies.add(named("idle", Takes::default())).is_err());
    }

    /// Only an application that asks for tokens has shown its key. And nobody confirms
    /// anything, only to hear afterwards that it is closed.
    #[test]
    fn a_browser_is_confirmed_last() {
        let user = User::new(TenantId::generate(), "matilda".into(), 0);
        let takes = |takes: Takes| policy(&user, takes);
        let mut policies = Policies::default();
        let confirmed = Takes {
            device: Some(Device::Confirmed),
            ..Takes::default()
        };
        policies.add(takes(confirmed)).unwrap();
        let known = Takes {
            device: Some(Device::Known),
            hours: Some(office_hours()),
            ..Takes::default()
        };
        let known = Policy {
            name: "Known".into(),
            ..takes(known)
        };
        policies.add(known).unwrap();
        let check = |confirmed: Option<bool>, known: bool, now: u64| {
            let visit = Visit {
                user: &user,
                client: "console",
                for_admins: true,
                amr: &[],
                address: None,
                computer: Computer {
                    known,
                    managed: false,
                },
                confirmed,
                now,
            };
            policies.check(&visit).map(drop).map_err(|(_, m)| m)
        };
        assert_eq!(check(None, true, NOW), Ok(()));
        assert_eq!(check(Some(true), true, NOW), Ok(()));
        let missing = |device| Err(Missing::Device(device));
        assert_eq!(check(Some(false), true, NOW), missing(Device::Confirmed));
        assert_eq!(check(Some(false), false, NOW), missing(Device::Known));
        let evening = check(Some(false), false, NOW + 12 * 3600);
        assert!(matches!(evening, Err(Missing::Hours(_))));
    }
}
