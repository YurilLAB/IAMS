//! `[[tenants.policies]]`: rules of an organisation about who gets into what, and when,
//! from where and how. The key keeper decides, see [`iams_oidc::authority::policies`].

use std::collections::BTreeSet;
use std::fmt;

use axum::http::{HeaderMap, HeaderName, HeaderValue};
use iams_core::hours::Hours;
use iams_core::store::{Store, StoreError};
use iams_core::{RoleId, TenantId, validate};
use iams_oidc::authority::policies::{Device, Doors, Policy, SignIn, Takes};
use iams_oidc::authority::{Authority, Refusal};
use serde::{Deserialize, Serialize};

use crate::bootstrap::BootstrapError;
use crate::config::Config;

/// One of them.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySeed {
    /// What to call it. People read this if it turns them away.
    pub name: String,
    /// What it is about. Everybody and everything, if nothing is said.
    #[serde(default, rename = "for")]
    pub about: About,
    /// What it takes.
    #[serde(rename = "require")]
    pub takes: Requirements,
}

/// `for`
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct About {
    /// Client IDs.
    pub applications: Vec<String>,
    /// Administrating IAMS, with whichever application.
    pub administration: bool,
    /// Only people with one of these roles.
    pub roles: Vec<String>,
    /// Not these accounts.
    pub except: Vec<String>,
}

/// `require`
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Requirements {
    /// One of these roles.
    pub roles: Vec<String>,
    /// An address in one of these networks.
    pub networks: Vec<String>,
    /// Such as `Mon-Fri 07:00-19:00`.
    pub hours: Vec<String>,
    /// For the hours, such as `Australia/Sydney`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_zone: Option<String>,
    /// A kind of computer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<Device>,
    /// A kind of sign-in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sign_in: Option<SignIn>,
}

/// What the operator should know about policies if no browser is known any more: of `who`, or
/// of anybody.
pub fn for_new_browsers<'a>(
    policies: impl Iterator<Item = &'a PolicySeed>,
    who: Option<&str>,
    wait_secs: u64,
) -> Option<String> {
    let is_about = |p: &&PolicySeed| who.is_none_or(|who| !p.about.except.iter().any(|e| e == who));
    let kinds = [Device::Known, Device::Confirmed];
    let mut names: Vec<_> = policies
        .filter(is_about)
        .filter(|p| p.takes.device.is_some_and(|d| kinds.contains(&d)))
        .map(|p| format!("{:?}", p.name))
        .collect();
    if names.is_empty() {
        return None;
    }
    names.sort_unstable();
    names.dedup();
    Some(format!(
        "These policies take a browser that is known or confirmed, and no browser is any more: {}. A \
         new one is known {} hour(s) after the first sign-in, and confirming one takes an e-mail \
         address. Whoever has to get in before that needs an exception (for.except) until then.",
        names.join(", "),
        wait_secs.div_ceil(60 * 60),
    ))
}

impl Requirements {
    fn hours(&self) -> Result<Option<Hours>, String> {
        match (&self.hours[..], &self.time_zone) {
            ([], None) => Ok(None),
            ([], Some(_)) => Err("a time_zone needs hours".into()),
            (_, None) => Err("hours need a time_zone, e.g. \"Australia/Sydney\"".into()),
            (hours, Some(zone)) => Hours::new(hours, zone)
                .map(Some)
                .map_err(|e| format!("hours: {e}")),
        }
    }

    fn is_nothing(&self) -> bool {
        let Self {
            roles,
            networks,
            hours,
            time_zone: _,
            device,
            sign_in,
        } = self;
        let lists = [roles, networks, hours];
        lists.iter().all(|l| l.is_empty()) && device.is_none() && sign_in.is_none()
    }
}

/// What the rest of the settings allows.
#[derive(Debug, Clone, Copy)]
pub struct Setting {
    /// Whether anybody can have a passkey.
    pub has_passkeys: bool,
    /// Whether a proxy says which computers are managed.
    pub knows_managed: bool,
    /// Whether there is a console, and mail by which people can confirm their browser.
    pub can_confirm: bool,
}

impl PolicySeed {
    /// What is wrong with it.
    pub fn problem(&self, with: Setting) -> Option<String> {
        if validate::display_text("name", &self.name).as_ref() != Ok(&self.name) {
            return Some("give it a name that people can read".into());
        }
        let (about, takes) = (&self.about, &self.takes);
        for name in about.roles.iter().chain(&takes.roles) {
            if validate::slug(name).as_ref() != Ok(name) {
                return Some(format!("{name:?} can't be the name of a role"));
            }
        }
        for name in &about.except {
            if validate::username(name).as_ref() != Ok(name) {
                return Some(format!("{name:?} can't be a username"));
            }
        }
        if takes.is_nothing() {
            return Some(
                "require says nothing; it takes at least one of roles, networks, hours, device \
                 and sign_in"
                    .into(),
            );
        }
        if let Err(e) = validate::networks(&takes.networks) {
            return Some(e.to_string());
        }
        if let Err(e) = takes.hours() {
            return Some(e);
        }
        if takes.sign_in == Some(SignIn::Passkey) && !with.has_passkeys {
            return Some("it takes passkeys, and nobody can have one with these settings".into());
        }
        if takes.device == Some(Device::Confirmed) {
            if !with.can_confirm {
                return Some(
                    "people confirm the browser that they use the console with, by e-mail; that \
                     takes [console] and [email]"
                        .into(),
                );
            }
            if !about.administration || !about.applications.is_empty() {
                return Some(
                    "only the browser for the console can be confirmed, so it takes \
                     for.administration = true and no for.applications"
                        .into(),
                );
            }
        }
        if takes.device == Some(Device::Managed) && !with.knows_managed {
            return Some(
                "nobody says which computers are managed; that takes server.managed_device_header"
                    .into(),
            );
        }
        None
    }

    /// Allowed, but something to think about.
    pub fn weakness(&self) -> Option<String> {
        let About {
            applications,
            administration,
            except,
            ..
        } = &self.about;
        let to_admins = *administration || applications.is_empty();
        (to_admins && except.is_empty()).then(|| {
            format!(
                "the policy {:?} holds for administrators without exception; if they can't meet it \
                 one day, nobody can administrate IAMS until you change this file; name an \
                 account for emergencies in for.except",
                self.name
            )
        })
    }

    /// In words, for whoever wants to check it.
    pub fn describe(&self, now: u64) -> String {
        let About {
            applications,
            administration,
            roles,
            except,
        } = &self.about;
        let mut to = applications.clone();
        if *administration {
            to.push("the administration of IAMS".into());
        }
        if to.is_empty() {
            to.push("everything".into());
        }
        let who = match (&roles[..], &except[..]) {
            ([], []) => String::new(),
            (roles, except) => {
                let who = if roles.is_empty() {
                    "everybody".into()
                } else {
                    format!("people with the role {}", roles.join(" or "))
                };
                let but = (!except.is_empty()).then(|| format!(" but {}", except.join(", ")));
                format!(", for {who}{}", but.unwrap_or_default())
            }
        };
        let takes = &self.takes;
        let mut all = Vec::new();
        if !takes.roles.is_empty() {
            all.push(format!("the role {}", takes.roles.join(" or ")));
        }
        if !takes.networks.is_empty() {
            all.push(format!("an address in {}", takes.networks.join(" or ")));
        }
        if let Ok(Some(hours)) = takes.hours() {
            let is_open = hours.open_until(now).is_some();
            let is_open = if is_open { "open now" } else { "closed now" };
            all.push(format!("{hours}, {is_open}"));
        }
        match takes.device {
            Some(Device::Known) => all.push("a browser that the account knows".into()),
            Some(Device::Managed) => all.push("a managed computer".into()),
            Some(Device::Confirmed) => {
                all.push("the console, in a browser that they have confirmed by e-mail".into());
            }
            None => {}
        }
        match takes.sign_in {
            Some(SignIn::SecondFactor) => all.push("a second factor".into()),
            Some(SignIn::Passkey) => all.push("a passkey".into()),
            None => {}
        }
        format!(
            "policy {:?}: {}{who}: {}",
            self.name,
            to.join(", "),
            all.join("; ")
        )
    }
}

/// Tell the authority of all of them. It learns of them now or never. `again` if an
/// organisation may be another one than the last time.
pub async fn apply(
    store: &dyn Store,
    authority: &dyn Authority,
    cfg: &Config,
    again: bool,
) -> Result<Vec<(TenantId, PolicySeed)>, BootstrapError> {
    let mut all = Vec::new();
    for seed in &cfg.tenants {
        let slug = validate::slug(&seed.slug)?;
        let tenant = store.tenant_by_slug(&slug).await?;
        if let Some(tenant) = &tenant {
            authority.name_organisation(tenant.id, slug.clone(), again)?;
        }
        for p in &seed.policies {
            let Some(tenant) = &tenant else {
                tracing::warn!(policy = %p.name, "there is no organisation {slug}");
                continue;
            };
            let of = |e: &dyn fmt::Display| BootstrapError(format!("policy {:?}: {e}", p.name));
            let mut except = BTreeSet::new();
            for name in &p.about.except {
                match store.user_by_username(tenant.id, name).await? {
                    Some(user) => drop(except.insert(user.id)),
                    // Whoever gets an account of that name later is not the one that is
                    // meant.
                    None => tracing::warn!(
                        policy = %p.name,
                        "there is no account {name} to make an exception for; when there is one, \
                         start IAMS again"
                    ),
                }
            }
            for id in &p.about.applications {
                let client = store.client(id).await?;
                if client.is_none_or(|c| c.tenant_id != tenant.id) {
                    tracing::warn!(policy = %p.name, "{slug} has no application {id} yet");
                }
            }
            let policy = Policy {
                name: p.name.clone(),
                tenant: tenant.id,
                to: Doors {
                    applications: p.about.applications.iter().cloned().collect(),
                    administration: p.about.administration,
                },
                who: roles(store, tenant.id, &p.about.roles)
                    .await?
                    .map_err(|e| of(&e))?,
                except,
                takes: Takes {
                    roles: roles(store, tenant.id, &p.takes.roles)
                        .await?
                        .map_err(|e| of(&e))?,
                    networks: validate::networks(&p.takes.networks)?,
                    hours: p.takes.hours().map_err(|e| of(&e))?,
                    device: p.takes.device,
                    sign_in: p.takes.sign_in,
                },
            };
            let added = authority.add_policy(policy, slug.clone(), again);
            added.map_err(|e: Refusal| of(&e))?;
            all.push((tenant.id, p.clone()));
        }
    }
    Ok(all)
}

/// Their numbers. A name that leads nowhere is an error: a policy without it would be
/// another one.
async fn roles(
    store: &dyn Store,
    tenant: TenantId,
    names: &[String],
) -> Result<Result<BTreeSet<RoleId>, String>, StoreError> {
    let mut all = BTreeSet::new();
    for name in names {
        match store.role_by_name(tenant, name).await? {
            Some(role) => drop(all.insert(role.id)),
            None => return Ok(Err(format!("there is no role {name}"))),
        }
    }
    Ok(Ok(all))
}

/// By what a proxy says that it has checked the certificate of a computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedHeader {
    name: HeaderName,
    value: HeaderValue,
}

impl ManagedHeader {
    /// Such as `X-Client-Verify: SUCCESS`.
    pub fn parse(text: &str) -> Option<Self> {
        let (name, value) = text.split_once(':')?;
        let value = value.trim();
        let name: HeaderName = name.parse().ok()?;
        // Browsers and proxies send these for other reasons.
        let is_its_own =
            name.as_str().starts_with("x-") && !name.as_str().starts_with("x-forwarded");
        (is_its_own && !value.is_empty()).then_some(())?;
        Some(Self {
            name,
            value: value.parse().ok()?,
        })
    }

    /// Whether it is there. Only a proxy may say so, and only once: another one next to
    /// it could come from somebody who hopes that it is read first.
    pub fn is_in(&self, headers: &HeaderMap, from_proxy: bool) -> bool {
        let mut all = headers.get_all(&self.name).iter();
        from_proxy && all.next() == Some(&self.value) && all.next().is_none()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const WITH: Setting = Setting {
        has_passkeys: true,
        knows_managed: true,
        can_confirm: true,
    };

    fn seed(text: &str) -> Result<PolicySeed, toml::de::Error> {
        toml::from_str(text)
    }

    const PAYROLL: &str = r#"
        name = "Payroll"
        for.applications = ["payroll"]
        for.roles = ["staff"]
        for.except = ["glass"]
        require.roles = ["finance", "auditor"]
        require.networks = ["203.0.113.0/24"]
        require.hours = ["Mon-Fri 07:00-19:00"]
        require.time_zone = "Australia/Sydney"
        require.device = "managed"
        require.sign_in = "passkey"
    "#;

    #[test]
    fn they_can_be_read_by_people() {
        let payroll = seed(PAYROLL).unwrap();
        assert_eq!(payroll.problem(WITH), None);
        assert_eq!(payroll.weakness(), None);
        assert_eq!(
            payroll.describe(1_798_412_400),
            "policy \"Payroll\": payroll, for people with the role staff but glass: the role \
             finance or auditor; an address in 203.0.113.0/24; Mon-Fri 07:00-19:00 \
             (Australia/Sydney), open now; a managed computer; a passkey"
        );
        let all = seed("name = 'All'\nrequire.sign_in = 'second_factor'").unwrap();
        assert_eq!(all.problem(WITH), None);
        assert_eq!(
            all.describe(0),
            "policy \"All\": everything: a second factor"
        );
        assert!(all.weakness().unwrap().contains("for.except"));
        let admins = "name = 'A'\nfor.administration = true\nrequire.device = 'known'";
        let admins = seed(admins).unwrap();
        assert!(admins.weakness().is_some());
        assert!(
            admins
                .describe(0)
                .contains("the administration of IAMS: a browser")
        );
    }

    #[test]
    fn mistakes_are_not_ignored() {
        for (from, to) in [
            (
                "require.device = \"managed\"",
                "require.device = \"trusted\"",
            ),
            (
                "require.sign_in = \"passkey\"",
                "require.sign_in = \"password\"",
            ),
            ("for.roles", "for.role"),
            ("require.networks", "require.network"),
            ("name = \"Payroll\"", ""),
        ] {
            assert!(seed(&PAYROLL.replace(from, to)).is_err(), "{to}");
        }
        for (from, to, says) in [
            ("name = \"Payroll\"", "name = \"\"", "name"),
            ("\"staff\"", "\"the staff\"", "name of a role"),
            ("\"auditor\"", "\"\"", "name of a role"),
            ("\"glass\"", "\"Glass!\"", "username"),
            ("203.0.113.0/24", "203.0.113.9/24", "network"),
            ("203.0.113.0/24", "0.0.0.0/0", "internet"),
            ("Mon-Fri 07:00", "Mon-Fri 7:00", "hours"),
            ("Australia/Sydney", "Sydney", "time zone"),
            ("require.time_zone = \"Australia/Sydney\"", "", "time_zone"),
            ("require.hours = [\"Mon-Fri 07:00-19:00\"]", "", "hours"),
        ] {
            let text = PAYROLL.replace(from, to);
            assert_ne!(text, PAYROLL);
            let problem = seed(&text).unwrap().problem(WITH);
            assert!(
                problem.as_ref().is_some_and(|p| p.contains(says)),
                "{to}: {problem:?}"
            );
        }
        let nothing = seed("name = 'All'\nrequire = {}").unwrap();
        assert!(nothing.problem(WITH).unwrap().contains("nothing"));
        assert!(seed("name = 'All'").is_err());
        let payroll = seed(PAYROLL).unwrap();
        for (with, says) in [
            (
                Setting {
                    has_passkeys: false,
                    ..WITH
                },
                "passkeys",
            ),
            (
                Setting {
                    knows_managed: false,
                    ..WITH
                },
                "managed_device_header",
            ),
        ] {
            assert!(payroll.problem(with).unwrap().contains(says));
        }

        // Only the console can have its browser confirmed.
        let admins = "name = 'A'
require.device = 'confirmed'
";
        let only = seed(&format!("{admins}for.administration = true")).unwrap();
        assert_eq!(only.problem(WITH), None);
        assert!(only.describe(0).contains("confirmed by e-mail"));
        let without = Setting {
            can_confirm: false,
            ..WITH
        };
        assert!(only.problem(without).unwrap().contains("[email]"));
        for about in [
            "",
            "for.applications = ['payroll']",
            "for.administration = true
for.applications = ['payroll']",
        ] {
            let problem = seed(&format!("{admins}{about}")).unwrap().problem(WITH);
            assert!(problem.unwrap().contains("for.administration"), "{about}");
        }
    }

    #[test]
    fn only_a_proxy_says_which_computers_are_managed() {
        let header = ManagedHeader::parse("X-Client-Verify: SUCCESS").unwrap();
        let of = |values: &[&str]| {
            let mut headers = HeaderMap::new();
            for v in values {
                headers.append("x-client-verify", v.parse().unwrap());
            }
            headers
        };
        assert!(header.is_in(&of(&["SUCCESS"]), true));
        assert!(!header.is_in(&of(&["SUCCESS"]), false));
        for other in [
            &[][..],
            &["NONE"],
            &["FAILED:expired"],
            &["success"],
            &["SUCCESS, SUCCESS"],
            &["SUCCESS", "SUCCESS"],
            &["SUCCESS", "NONE"],
        ] {
            assert!(!header.is_in(&of(other), true), "{other:?}");
        }
        for bad in [
            "",
            "X-Client-Verify",
            "X-Client-Verify:",
            "X-Client-Verify:  ",
            "X Client: 1",
            "Authorization: Bearer",
            "X-Forwarded-Proto: https",
            "X-Client-Verify: a\nb",
        ] {
            assert_eq!(ManagedHeader::parse(bad), None, "{bad:?}");
        }
    }
}
