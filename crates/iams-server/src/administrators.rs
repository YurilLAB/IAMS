//! `iams administrators`: who is an administrator, and whom the operators have approved.
//!
//! With `operators.administrators`, a role for administrators only counts with their approval
//! (see [`appointed`](iams_oidc::authority::appointed)). It usually comes when somebody gets
//! the role in the console. This command is for everybody else: whoever was an administrator
//! before it took operators, was made one by the configuration file or `iams let-in`, or was
//! approved by operators who have been replaced since. It prints what the operators have to
//! sign, and puts what they send back into the accounts. Nobody gets a role from it.
//!
//! It works before the operators have been asked to switch that on, too, so that there needn't
//! be a moment without any administrator.

use std::fmt::Display;
use std::sync::Arc;

use iams_core::model::{Role, User};
use iams_core::{Clock, Store, StoreError, SystemClock, rbac};
use iams_oidc::authority::appointed::{Appointers, Appointing, Appointment, Matter};
use iams_oidc::authority::{GuardedStore, LocalAuthority, Signed};

use crate::config::Config;
use crate::keystore::MasterKeyFrom;
use crate::operators::{self, Operators, Standing};
use crate::others::Teller;
use crate::plain::plain;
use crate::runtime::{self, KeySettings};
use crate::{backup, records, when};

/// What somebody says about it.
#[derive(Debug, Clone, Default)]
pub struct Accepted {
    /// They are to stay administrators.
    pub accept: bool,
    /// What the operators have sent back.
    pub approvals: Vec<String>,
}

/// A request that is longer doesn't fit into a line of a terminal, which ends after 4096.
const LONGEST_REQUEST: usize = 4000;

fn text(e: &dyn Display) -> String {
    e.to_string()
}

/// Somebody with a role for administrators.
struct One {
    organisation: String,
    user: User,
    role: Role,
    /// The operators who have approved it.
    by: Vec<String>,
}

/// Why nobody is asked about somebody.
fn waits_for(user: &User) -> Option<&'static str> {
    if !user.is_active() {
        return Some("the account is switched off");
    }
    user.has_no_owner_yet()
        .then_some("its owner hasn't chosen a password yet")
}

impl One {
    fn is_approved(&self, approvers: &Appointers) -> bool {
        self.by.len() >= approvers.needed()
    }

    fn describe(&self, approvers: &Appointers, zone: &jiff::tz::TimeZone) -> String {
        let end = self.user.role_ends.get(&self.role.id);
        let end = end.map_or_else(
            || "for good".into(),
            |end| format!("until {}", when::describe(*end, zone)),
        );
        let approval = match (self.is_approved(approvers), waits_for(&self.user)) {
            (true, _) => format!("approved by {}", self.by.join(", ")),
            (false, Some(why)) => format!("NOT APPROVED ({why})"),
            (false, None) if self.by.is_empty() => "NOT APPROVED".into(),
            (false, None) => format!("NOT APPROVED, only by {}", self.by.join(", ")),
        };
        format!(
            "{}/{}: role {:?}, {end}: {approval}",
            plain(&self.organisation),
            plain(&self.user.username),
            self.role.name,
        )
    }
}

/// `iams administrators`. `say` gets what somebody should read, line by line.
pub async fn administrators(
    cfg: &Config,
    key: MasterKeyFrom,
    said: &Accepted,
    say: &mut dyn FnMut(String),
) -> Result<(), String> {
    let opened = runtime::open_keys(KeySettings::of_a_command(cfg, key));
    let (held, keeper) = opened.map_err(|e| text(&e))?;
    if held.signed != Signed::Completely {
        return Err("start the server first: it still has to prepare the store".into());
    }
    let log = iams_audit::read_jsonl(&runtime::audit_path(&cfg.server.data_dir));
    let (log, _) = log.map_err(|e| text(&e))?;
    let operators = Standing::of(&log).operators.ok_or(
        "there are no operators on record: name them in the configuration file, and start IAMS once",
    )?;
    let approvers = operators.as_appointers(&cfg.server.issuer);
    let raw = runtime::open_store(cfg, None).await;
    let (raw, clock) = (raw.map_err(|e| text(&e))?, Arc::new(SystemClock));
    let store = GuardedStore::new(raw, held.records.clone(), held.audit.clone(), clock);
    let (now, zone) = (SystemClock.now(), runtime::time_zone(cfg));

    let mut all = everybody(cfg, &store, &keeper, &approvers, now).await?;
    for one in &all {
        say(one.describe(&approvers, &zone));
    }
    if !operators.approve_administrators() {
        say(format!(
            "\nnote: {}",
            "nobody has to approve administrators here yet. It takes the operators once \
             `administrators = true` is in [operators], and they have approved that with `iams \
             operator change`"
        ));
    }
    if !said.approvals.is_empty() {
        let mut teller = Teller::new(cfg, &keeper, &store);
        let changed = accept(&mut all, &keeper, &approvers, (cfg, said, now))?;
        teller.all().await?;
        for user in &changed {
            store
                .update_user(user.clone())
                .await
                .map_err(|e| text(&e))?;
        }
        say(format!(
            "\nok: the operators have approved {} account(s)",
            changed.len()
        ));
    }
    let missing = all
        .iter()
        .filter(|one| !one.is_approved(&approvers) && waits_for(&one.user).is_none());
    let missing: Vec<_> = missing.collect();
    if missing.is_empty() {
        return Ok(());
    }
    if !said.accept {
        say(format!(
            "\n{} of these don't have the approval of {} operators. If they are to stay \
             administrators, run this again with --accept.",
            missing.len(),
            approvers.needed(),
        ));
        return Ok(());
    }
    let requests = requests(&missing, &cfg.server.issuer, now);
    Err(format!(
        "{} of these don't have the approval of {} operators ({}). Send each of them {}, tell them \
         why on the phone or in person, and run this again with --approval and what they send back, \
         within a day. They approve it on their own computers with `iams operator approve`:\n\n{}\n",
        missing.len(),
        approvers.needed(),
        approvers.names().join(", "),
        if requests.len() == 1 {
            "this"
        } else {
            "all of these lines"
        },
        requests.join("\n\n"),
    ))
}

/// To be said by whatever makes operators decide about it from now on.
pub fn what_to_do(operators: &Operators) -> Option<String> {
    operators.approve_administrators().then(|| {
        format!(
        "Nobody is an administrator any more without the approval of {} operators. Whoever has such \
         a role needs it once: `iams administrators` shows who that is, and with --accept prints \
         what the operators have to approve.",
        operators.needed()
    )})
}

/// So many accounts are read at once.
const AT_ONCE: usize = 500;

/// Say in the system's log whose roles count for nothing, because the operators haven't
/// approved them. They may have forgotten that it takes them. Only while the server starts:
/// nobody lets it look through all accounts later.
pub(crate) async fn say_who_waits(
    raw: &dyn Store,
    approvers: &Appointers,
    now: u64,
) -> Result<(), StoreError> {
    let (mut all, mut without) = (0, Vec::new());
    for tenant in raw.list_tenants().await? {
        let mut roles = raw.list_roles(tenant.id).await?;
        roles.retain(rbac::is_for_admins);
        let mut after = None;
        while !roles.is_empty() {
            let found = raw.find_users(tenant.id, "", after.as_deref(), AT_ONCE);
            let found = found.await?;
            let is_one = |user: &&User| roles.iter().any(|r| user.has_role(r.id, now));
            for user in found.users.iter().filter(is_one) {
                all += 1;
                if approvers.not_approved(user, &roles, |_| 0).next().is_some() {
                    without.push(plain(&format!("{}/{}", tenant.slug, user.username)));
                }
            }
            after = found.more_after;
            if after.is_none() {
                break;
            }
        }
    }
    if !without.is_empty() {
        tracing::warn!(
            "{} of {all} administrators don't have the approval of {} operators, and can't \
             administrate IAMS without it: {}. `iams administrators` asks the operators",
            without.len(),
            approvers.needed(),
            backup::names(without),
        );
    }
    Ok(())
}

/// Everybody who has a role for administrators now.
async fn everybody(
    cfg: &Config,
    store: &dyn Store,
    keeper: &LocalAuthority,
    approvers: &Appointers,
    now: u64,
) -> Result<Vec<One>, String> {
    let mut all = Vec::new();
    for tenant in store.list_tenants().await.map_err(|e| text(&e))? {
        // Nobody signs what an organisation is called, and operators go by that.
        let organisation = match cfg.tenants.iter().any(|seed| seed.slug == tenant.slug) {
            true => {
                keeper
                    .is_organisation(&tenant.slug, tenant.id)
                    .map_err(|e| text(&e))?;
                tenant.slug
            }
            false => format!("{} (not in the configuration file)", tenant.slug),
        };
        let roles = store.list_roles(tenant.id).await.map_err(|e| text(&e))?;
        let for_admins: Vec<_> = roles.into_iter().filter(rbac::is_for_admins).collect();
        for role in &for_admins {
            records::is_ours(keeper, role)?;
        }
        for user in store.list_users(tenant.id).await.map_err(|e| text(&e))? {
            for role in for_admins.iter().filter(|r| user.has_role(r.id, now)) {
                records::is_ours(keeper, &user)?;
                all.push(One {
                    organisation: organisation.clone(),
                    by: keeper.who_approved(&user, role, approvers),
                    user: user.clone(),
                    role: role.clone(),
                });
            }
        }
    }
    Ok(all)
}

/// Put what the operators have signed into the accounts. Returns those that are different
/// now, which nobody has saved yet. Nothing happens unless all of it is good.
fn accept(
    all: &mut [One],
    keeper: &LocalAuthority,
    approvers: &Appointers,
    (cfg, said, now): (&Config, &Accepted, u64),
) -> Result<Vec<User>, String> {
    let nothing = |why: String| format!("nothing was changed: {why}");
    let mut good = Vec::new();
    for (request, signatures) in operators::by_request(&said.approvals).map_err(nothing)? {
        let asked = Appointing::read(&request)
            .filter(|asked| !asked.appointments().is_empty())
            .ok_or_else(|| nothing("they have approved something else".into()))?;
        if asked.issuer != cfg.server.issuer {
            return Err(nothing(format!(
                "they have approved this for another installation, {:?}",
                asked.issuer
            )));
        }
        asked.is_good_at(now).map_err(nothing)?;
        approvers
            .have_approved(&request, &signatures)
            .map_err(nothing)?;
        for wanted in asked.appointments() {
            let of_it = |one: &One| (one.user.id, one.role.id) == (wanted.user, wanted.role);
            let at = all.iter().position(of_it).ok_or_else(|| {
                nothing(format!(
                    "{:?} doesn't have the role {:?} any more",
                    wanted.username, wanted.role_name
                ))
            })?;
            let One { user, role, .. } = &all[at];
            let can = keeper.can_appoint(user, role, (&request, &signatures), approvers);
            can.map_err(|e| nothing(text(&e)))?;
            good.push((at, request.clone(), signatures.clone()));
        }
    }
    let mut changed = Vec::<User>::new();
    for (at, request, signatures) in good {
        let (user, role) = (all[at].user.clone(), all[at].role.clone());
        let after = keeper.appoint(&user, &role, (&request, &signatures), approvers);
        let after = after.map_err(|e| text(&e))?;
        // Somebody may have two such roles.
        for one in all.iter_mut().filter(|one| one.user.id == after.id) {
            one.user = after.clone();
            one.by = keeper.who_approved(&one.user, &one.role, approvers);
        }
        changed.retain(|user| user.id != after.id);
        changed.push(after);
    }
    Ok(changed)
}

/// What operators have to sign for these: as few requests as possible.
fn requests(missing: &[&One], issuer: &str, now: u64) -> Vec<String> {
    let write = |all: &[Appointment]| {
        Appointing::new(issuer, now, None, Matter::Administrators(all.to_vec())).text()
    };
    let (mut requests, mut together) = (Vec::new(), Vec::new());
    for one in missing {
        together.push(Appointment::of(&one.user, &one.role, &one.organisation));
        if together.len() > 1 && write(&together).len() > LONGEST_REQUEST {
            let last = together.pop();
            requests.push(write(&together));
            together = last.into_iter().collect();
        }
    }
    if !together.is_empty() {
        requests.push(write(&together));
    }
    requests
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use iams_core::model::Card;
    use iams_core::{MemoryStore, Permission, RoleId, TenantId};
    use iams_crypto::operator::OperatorSecret;

    use super::*;

    const NOW: u64 = 1_800_000_000;
    const HERE: &str = "https://id.acme.example";

    fn many(count: usize) -> Vec<One> {
        let tenant = TenantId::generate();
        let role = Role {
            id: RoleId::generate(),
            tenant_id: tenant,
            name: "helpdesk".into(),
            description: None,
            permissions: BTreeSet::from([Permission::parse("iams:users:*").unwrap()]),
            created_at: NOW,
            card: Card::default(),
        };
        let one = |i| {
            let mut user = User::new(tenant, format!("somebody{i}"), NOW);
            user.password_hash = Some("x".into());
            user.give_role(role.id, None);
            One {
                organisation: "acme".into(),
                user,
                role: role.clone(),
                by: Vec::new(),
            }
        };
        (0..count).map(one).collect()
    }

    /// Whoever pastes a longer line into a terminal sends only the beginning of it.
    #[test]
    fn every_request_fits_into_a_line_and_nobody_is_left_out() {
        for count in [1, 2, 30] {
            let all = many(count);
            let all_of: Vec<_> = all.iter().collect();
            let requests = requests(&all_of, HERE, NOW);
            assert!(requests.len() <= count.div_ceil(4), "{}", requests.len());
            assert!(requests.iter().all(|r| r.len() <= LONGEST_REQUEST));
            let asked = requests.iter().map(|r| Appointing::read(r).unwrap());
            let asked: Vec<_> = asked.flat_map(|a| a.appointments().to_vec()).collect();
            let users = asked.iter().map(|a| a.user);
            let expected = all.iter().map(|one| one.user.id);
            assert_eq!(users.collect::<Vec<_>>(), expected.collect::<Vec<_>>());
        }
        assert!(requests(&[], HERE, NOW).is_empty());
        // One that is longer than that is still one.
        let mut all = many(1);
        all[0].role.name = "x".repeat(4000);
        assert_eq!(requests(&[&all[0]], HERE, NOW).len(), 1);
    }

    #[test]
    fn it_says_what_is_missing() {
        let keys: Vec<_> = (0..3)
            .map(|_| OperatorSecret::generate().public())
            .collect();
        let two = Appointers::new(keys.into_iter().collect(), 2, HERE);
        let mut all = many(1);
        let one = &mut all[0];
        let zone = jiff::tz::TimeZone::UTC;
        let says = |one: &One| one.describe(&two, &zone);
        let expected = "acme/somebody0: role \"helpdesk\", for good: NOT APPROVED";
        assert_eq!(says(one), expected);
        one.by = vec!["a".into()];
        assert!(
            says(one).ends_with("NOT APPROVED, only by a"),
            "{}",
            says(one)
        );
        one.user.password_hash = None;
        assert!(
            says(one).ends_with("chosen a password yet)"),
            "{}",
            says(one)
        );
        one.user.status = iams_core::model::UserStatus::Disabled;
        assert!(
            says(one).ends_with("(the account is switched off)"),
            "{}",
            says(one)
        );
        one.by.push("b".into());
        one.user.role_ends.insert(one.role.id, NOW + 60);
        assert!(
            says(one).contains(", until 15 January 2027 at "),
            "{}",
            says(one)
        );
        assert!(says(one).ends_with("approved by a, b"), "{}", says(one));
    }

    /// A start that looks through all accounts reads some at a time, and all of them.
    #[tokio::test]
    async fn a_start_looks_at_everybody() {
        let store = MemoryStore::new();
        let all = many(AT_ONCE + 3);
        let tenant = iams_core::model::Tenant {
            id: all[0].user.tenant_id,
            slug: "acme".into(),
            name: "Acme".into(),
            created_at: NOW,
        };
        store.create_tenant(tenant).await.unwrap();
        store.create_role(all[0].role.clone()).await.unwrap();
        for one in &all {
            store.create_user(one.user.clone()).await.unwrap();
        }
        let two = Appointers::new([OperatorSecret::generate().public()].into(), 1, HERE);
        let said = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let to = said.clone();
        let log = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || Said(to.clone()))
            .finish();
        let quiet = tracing::subscriber::set_default(log);
        say_who_waits(&store, &two, NOW).await.unwrap();
        drop(quiet);
        let said = String::from_utf8(said.lock().clone()).unwrap();
        let expected = format!("{0} of {0} administrators don't have", AT_ONCE + 3);
        assert!(said.contains(&expected), "{said}");
    }

    struct Said(Arc<parking_lot::Mutex<Vec<u8>>>);

    impl std::io::Write for Said {
        fn write(&mut self, some: &[u8]) -> std::io::Result<usize> {
            self.0.lock().extend_from_slice(some);
            Ok(some.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
}
