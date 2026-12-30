//! Let the owner of an account in who can't get in any more: `iams let-in`.
//!
//! It only works at the machine, with the master key and while IAMS isn't running. If there
//! are operators, it takes their approval as well ([`crate::operators`]). And it is never
//! quiet: it is in the audit log, and the next start tells the security contacts.
//!
//! The account keeps its name and its roles, and loses everything that somebody could sign
//! in with, whoever has put it there. What comes out is a link for one new password.
//! Whoever gives it to the owner doesn't have to choose or know the password.

use std::sync::Arc;

use iams_audit::{Event, Outcome};
use iams_core::model::{Role, User};
use iams_core::{Clock, Store, SystemClock, rbac, validate};
use iams_oidc::authority::aftermath::take_ways_in;
use iams_oidc::authority::appointed::Appointers;
use iams_oidc::authority::{GuardedStore, Proof, Signed, held_until};
use iams_oidc::defence::LET_IN;
use iams_oidc::discovery::INVITATION_PATH;
use jiff::tz::TimeZone;

use crate::config::Config;
use crate::keystore::MasterKeyFrom;
use crate::operators::{self, Act, Command, Gate};
use crate::others::Teller;
use crate::records;
use crate::runtime::{self, KeySettings};
use crate::{policies, when};

/// How long the link works. Somebody has to start IAMS, and the owner has to be there.
pub const LINK_TTL_SECS: u64 = 60 * 60;

/// How long what they add to sign in with counts at once. For everybody else that takes a day
/// ([`iams_oidc::ProviderConfig::new_method_wait`]), but the admin API wants a second factor.
pub const SETTLES_WITHIN_SECS: u64 = 2 * LINK_TTL_SECS;

/// Whom, and as what.
#[derive(Debug, Clone, Default)]
pub struct Whom {
    /// The organisation, if there is more than one.
    pub tenant: Option<String>,
    /// Whose account.
    pub username: String,
    /// Where mail about it goes. `Some(None)`: nowhere. `None`: nobody has said that, and
    /// then the account must not have an address.
    pub email: Option<Option<String>>,
    /// They get this role as well.
    pub role: Option<String>,
    /// Nobody else can administrate IAMS any more.
    pub nobody_else: bool,
    /// What the operators have sent back, if there are any.
    pub approvals: Vec<String>,
}

/// What came of it.
#[derive(Debug)]
pub struct LetIn {
    /// For the owner. Whoever has it first chooses the password.
    pub link: String,
    /// What the operator should know.
    pub says: String,
}

/// The account with this name, and the organisation that it is in.
pub async fn find_account(
    store: &dyn Store,
    tenant: Option<&str>,
    username: &str,
) -> Result<(String, User), String> {
    let text = |e: iams_core::StoreError| e.to_string();
    let mut found = Vec::new();
    for t in store.list_tenants().await.map_err(text)? {
        if tenant.is_some_and(|slug| slug != t.slug) {
            continue;
        }
        let user = store.user_by_username(t.id, username).await;
        found.extend(user.map_err(text)?.map(|u| (t.slug, u)));
    }
    match found.len() {
        0 => Err(format!("there is no account {username:?}")),
        1 => Ok(found.remove(0)),
        _ => {
            let slugs: Vec<_> = found.iter().map(|(slug, _)| slug.as_str()).collect();
            Err(format!(
                "more than one organisation has an account {username:?}; say which with --tenant: {}",
                slugs.join(", ")
            ))
        }
    }
}

/// Take everything from `whom` that somebody could sign in with, and make a link for a new
/// password. If this is interrupted, the same command goes on.
pub async fn let_in(cfg: &Config, key: MasterKeyFrom, whom: &Whom) -> Result<LetIn, String> {
    let text = |e: &dyn std::fmt::Display| e.to_string();
    let username = validate::username(&whom.username).map_err(|e| text(&e))?;
    let email = whom.email.as_ref();
    let email = email.map(|e| e.as_deref().map(validate::email).transpose());
    let email = email.transpose().map_err(|e| text(&e))?;

    let opened = runtime::open_keys(KeySettings::of_a_command(cfg, key));
    let (held, keeper) = opened.map_err(|e| text(&e))?;
    if held.signed != Signed::Completely {
        return Err("start the server first: it still has to prepare the store".into());
    }
    let raw = runtime::open_store(cfg, None).await;
    let (raw, clock) = (raw.map_err(|e| text(&e))?, Arc::new(SystemClock));
    let store = GuardedStore::new(raw, held.records.clone(), held.audit.clone(), clock);
    let (slug, user) = find_account(&store, whom.tenant.as_deref(), &username).await?;
    if keeper.is_decoy(user.id) {
        return Err(format!(
            "{slug}/{username} is a decoy, which nobody can sign in to"
        ));
    }
    let email = match (email, &user.email) {
        (Some(email), _) => email,
        (None, None) => None,
        (None, Some(there)) => {
            return Err(format!(
                "nothing was changed: e-mail about {slug}/{username} goes to {there:?}. If somebody \
                 else may have been in, that could be theirs. Say where it should go from now on: \
                 --email {there:?}, --email with another address, or --no-email"
            ));
        }
    };
    let (sec, now) = (&cfg.security, SystemClock.now());
    let log = iams_audit::read_jsonl(&runtime::audit_path(&cfg.server.data_dir));
    let (log, _) = log.map_err(|e| text(&e))?;
    let held_until = held_until(&log, sec.alarm_hold_secs, sec.alarms_since, now);
    let roles = store.list_roles(user.tenant_id).await;
    let roles = roles.map_err(|e| text(&e))?;
    records::is_ours(&keeper, &user)?;
    roles
        .iter()
        .try_for_each(|r| records::is_ours(&keeper, r))?;
    let mut after = emptied(&user, email, now);
    if let Some(name) = &whom.role {
        let role = role_named(&roles, name)?;
        if !after.has_role(role.id, now) {
            after.give_role(role.id, None);
        }
    }
    let is_admin = |u: &User| is_admin(u, &roles, now);
    if whom.nobody_else && !is_admin(&after) {
        return Err(format!(
            "nothing was changed: {slug}/{username} is no administrator, so there would be none at \
             all. Give them a role as well, with --role: {}",
            names_of(roles.iter().filter(|r| rbac::is_for_admins(r)))
        ));
    }

    let act = Act::new(Command::LetIn)
        .about("account", format!("{slug}/{username}"))
        .about("id", user.id)
        .about("email", after.email.as_deref().unwrap_or_default())
        .about("role", whom.role.as_deref().unwrap_or_default())
        .about("nobody_else", whom.nobody_else);
    operators::are_everywhere(&log, &store, &keeper, now).await?;
    let pass = Gate::new(&log, &cfg.server.issuer).pass(act, &whom.approvals, now)?;
    pass.record(&held.audit, now)?;

    let change = |before: &User, after: User| {
        let (before, after) = (Box::new(before.clone()), Box::new(after));
        let signed = held
            .authority
            .change_user(Some(before), after, Proof::Setup);
        signed.map_err(|e| format!("{:?}: {e}", user.username))
    };
    let (mut others, mut strange) = (Vec::new(), Vec::new());
    if whom.nobody_else {
        for other in store
            .list_users(user.tenant_id)
            .await
            .map_err(|e| text(&e))?
        {
            if other.id == user.id || !has_any(&other, &roles) || keeper.is_decoy(other.id) {
                continue;
            }
            // Nobody can use it. Whatever is in there would be genuine otherwise.
            if !keeper.has_made(&other) {
                strange.push(other.username);
                continue;
            }
            others.push(change(&other, without_admin_roles(&other, &roles, now))?);
        }
    }
    let mail_goes = match (&user.email, &after.email) {
        (before, after) if before == after => "where it did",
        (_, Some(_)) => "to another address",
        (_, None) => "nowhere",
    };
    let user = change(&user, after)?;
    let event = Event::new("system", LET_IN, Outcome::Success)
        .tenant(user.tenant_id)
        .target(user.id)
        .detail("username", &username)
        .detail("administrator", is_admin(&user))
        .detail("email", mail_goes)
        .detail("others", others.len());
    let event = pass.mark(event);
    held.audit.record(now, event).map_err(|e| text(&e))?;
    Teller::new(cfg, &keeper, &store).all().await?;
    let lost: Vec<_> = others.iter().map(|u| u.username.clone()).collect();
    for user in others.into_iter().chain([user.clone()]) {
        store.update_user(*user).await.map_err(|e| text(&e))?;
    }

    let here = cfg.tenants.iter().filter(|t| t.slug == slug);
    let policies = policies::for_new_browsers(
        here.flat_map(|t| &t.policies),
        Some(&user.username),
        sec.new_sign_in_method_wait_secs,
    );
    let told = Told {
        user: &user,
        policies,
        is_admin: is_admin(&user),
        waits_for: match keeper.not_approved(&user, &roles).is_empty() {
            true => None,
            false => keeper.appointers().map(Appointers::needed),
        },
        others: whom.nobody_else.then_some(&*lost),
        strange,
        held_until,
        now,
    };
    let token = keeper.local_invitation(&user, LINK_TTL_SECS);
    let token = token.map_err(|e| text(&e))?;
    let issuer = cfg.server.issuer.trim_end_matches('/');
    Ok(LetIn {
        link: format!("{issuer}{INVITATION_PATH}?t={token}"),
        says: told.says(&runtime::time_zone(cfg)),
    })
}

/// The same account without anything that somebody could sign in with or go on with.
fn emptied(user: &User, email: Option<String>, now: u64) -> User {
    let mut after = user.clone();
    take_ways_in(&mut after, now);
    after.let_in_until = now.saturating_add(SETTLES_WITHIN_SECS);
    after.email = email;
    (after.last_use, after.warned_of) = (None, 0);
    if after.is_active() {
        after.unlock(now);
    } else {
        after.enable(now);
    }
    after
}

fn role_named<'a>(roles: &'a [Role], name: &str) -> Result<&'a Role, String> {
    let found = roles.iter().find(|r| r.name == name);
    found.ok_or_else(|| {
        format!(
            "nothing was changed: there is no role {name:?}. With these, somebody can change \
             something in IAMS: {}",
            names_of(roles.iter().filter(|r| rbac::is_for_admins(r)))
        )
    })
}

fn names_of<'a>(roles: impl Iterator<Item = &'a Role>) -> String {
    let names: Vec<_> = roles.map(|r| format!("{:?}", r.name)).collect();
    match names.is_empty() {
        true => "none. `iams sign-records --accept` creates again what is in the \
                 configuration file"
            .into(),
        false => names.join(", "),
    }
}

/// Also if it has ended, or begins to count when the account is enabled.
fn has_any(user: &User, roles: &[Role]) -> bool {
    let mut of_admins = roles.iter().filter(|r| rbac::is_for_admins(r));
    of_admins.any(|r| user.roles.contains(&r.id))
}

fn without_admin_roles(user: &User, roles: &[Role], now: u64) -> User {
    let mut after = user.clone();
    for role in roles.iter().filter(|r| rbac::is_for_admins(r)) {
        after.take_role(role.id);
    }
    after.revoke_access_tokens(now);
    after
}

/// Whether one of `roles`, which are those of the organisation, makes `user` an
/// administrator.
pub(crate) fn is_admin(user: &User, roles: &[Role], now: u64) -> bool {
    let mut of_admins = roles.iter().filter(|r| rbac::is_for_admins(r));
    of_admins.any(|r| user.has_role(r.id, now))
}

/// What the operator has to know besides the link.
struct Told<'a> {
    user: &'a User,
    is_admin: bool,
    /// They only are if so many operators have approved it, and they haven't.
    waits_for: Option<usize>,
    /// Those that keep them out for now.
    policies: Option<String>,
    /// Those who were administrators, if they were to go.
    others: Option<&'a [String]>,
    /// Those that somebody else has signed.
    strange: Vec<String>,
    /// See [`held_until`].
    held_until: Option<u64>,
    now: u64,
}

impl Told<'_> {
    fn says(&self, zone: &TimeZone) -> String {
        let at = |secs: u64| when::describe(self.now.saturating_add(secs), zone);
        let mut says = vec![format!(
            "Start IAMS, and give the link to nobody but them. It is good once, until {}. Whoever \
             has it can take the account, so don't send it in a chat or by mail.",
            at(LINK_TTL_SECS)
        )];
        says.push(match self.held_until {
            None => format!(
                "A passkey or an app that they add until {} counts at once. After that, new ones \
                 only count a day later.",
                at(SETTLES_WITHIN_SECS)
            ),
            Some(until) => format!(
                "There was an alarm shortly before. Until {}, no administrator can let anybody new \
                 in, and a passkey or an app that they add only counts a day later. Once you know \
                 what it was, end that with alarms_since in [security] before you start IAMS.",
                when::describe(until, zone)
            ),
        });
        if !self.is_admin {
            says.push(format!(
                "{:?} is no administrator. If they should be one, run this again with --role.",
                self.user.username
            ));
        }
        if let Some(needed) = self.waits_for {
            says.push(format!(
                "It takes the approval of {needed} operators to be an administrator, and {:?} doesn't \
                 have it. Once they have chosen a password, stop IAMS and run `iams administrators \
                 --accept`.",
                self.user.username
            ));
        }
        says.extend(self.policies.clone());
        if !self.strange.is_empty() {
            says.push(format!(
                "Nobody can use these accounts, because IAMS hasn't signed them as they are, so they \
                 were left alone: {}. `iams sign-records` shows them, and what else somebody has \
                 put into the store.",
                crate::backup::names(self.strange.iter().map(|name| format!("{name:?}")))
            ));
        }
        match self.others {
            None => {}
            Some([]) => says.push("Nobody else was an administrator.".into()),
            Some(others) => says.push(format!(
                "{} can't administrate IAMS any more, and have to sign in again: {}",
                others.len(),
                crate::backup::names(others.iter().map(|name| format!("{name:?}")))
            )),
        }
        says.iter().map(|text| format!("- {text}\n")).collect()
    }
}
