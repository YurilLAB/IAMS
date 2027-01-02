//! What an intruder may have left behind.
//!
//! Whoever was in the server could do what the administrators at work could do, and
//! people in their own accounts. All of it was signed, and the key keeper has written
//! down what and when. So once somebody knows since when the intruder was in, the audit
//! log says what to look at. It can't say who it was: that is for the administrator,
//! who says what to keep.
//!
//! What counts is what [`History::signed_since`] says, as when somebody restores a
//! backup: everything that may let somebody in, and everything that no log knows. Where
//! the log says exactly what was added, that is taken away again. If not, nobody can use
//! the account, the role or the application until somebody has looked at it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

use iams_audit::{Outcome, Record};
use iams_core::model::{ClientKind, MfaState, OAuthClient, Role, User, UserStatus};
use iams_core::{Contents, RoleId, UserId};

use super::compared::{self, Difference, History, Origin, Version};
use super::newest::{ELSEWHERE, NEW_SAML, NEW_SECRET, SIGNED};
use super::records::{CREATED, Change};
use crate::defence::{ACCOUNT_ENABLED, ALARM, ALARM_ELSEWHERE, TAKEN_BACK};

/// What the authority writes there when a command or the configuration file has asked for
/// it.
const NOBODY: &str = "system";

/// Who has used an account, as far as the audit log says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Uses {
    /// Sign-ins and tokens.
    pub times: usize,
    /// Somebody has typed the password.
    pub with_password: bool,
    /// From which addresses.
    pub from: BTreeSet<String>,
}

/// How something should be, and what has been done to it since the break-in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Undone<T> {
    /// Without what may be the intruder's.
    pub after: T,
    /// For people.
    pub why: Vec<String>,
    /// IAMS hasn't signed what was there, so nothing can be signed as a change of it.
    pub is_forged: bool,
}

/// What was done to something since the break-in, and nobody answers for.
#[derive(Debug, Default)]
struct Suspect {
    /// All that may let somebody in, as the audit log puts it.
    changes: BTreeSet<String>,
    /// It has been there, or was signed, since then, and no log says for whom.
    is_unexplained: bool,
    /// See [`Aftermath::was_made_by_somebody_else`].
    is_forged: bool,
    /// Dates in it count from here.
    since: u64,
}

/// One of the things that may be suspect.
struct One {
    id: String,
    serial: u64,
    created_at: u64,
    /// It comes from the configuration file, which the server can't write to.
    is_configured: bool,
    /// The system that says who the owner is.
    source: Option<String>,
    /// With this and nothing else.
    contents: Contents,
}

/// Something that lets nobody in.
#[derive(Debug)]
struct Harmless {
    at: u64,
    serial: u64,
    change: String,
}

/// Everything that audit logs say about the time since a break-in.
#[derive(Debug, Default)]
pub struct Aftermath {
    since: u64,
    /// Whose changes were their own. IDs of accounts, or names of other systems.
    keep_by: BTreeSet<String>,
    history: History,
    /// Who has signed each version, by its serial number. Nobody if that was at another
    /// instance whose log isn't there: this one has heard of it without a name.
    by: HashMap<(String, u64), BTreeSet<String>>,
    harmless: HashMap<String, Vec<Harmless>>,
    /// Who has changed what since then, unless somebody answers for them.
    changed: BTreeMap<String, BTreeSet<String>>,
    /// Up to when all of it has been taken back already.
    taken_back: HashMap<String, u64>,
    /// IDs of what somebody else has signed.
    forged: BTreeSet<String>,
    uses: BTreeMap<UserId, Uses>,
    applications: BTreeSet<String>,
    with_sessions_of_their_own: BTreeSet<String>,
    /// And when that was: several instances may have it on record.
    alarms: BTreeMap<String, BTreeSet<u64>>,
}

impl Aftermath {
    /// Nothing is known yet. What was signed for somebody in `keep_by` was in order.
    pub fn since(since: u64, keep_by: BTreeSet<String>) -> Self {
        Self {
            since,
            keep_by,
            ..Self::default()
        }
    }

    /// Learn from an audit log that has been verified.
    pub fn read(&mut self, log: &[Record]) {
        self.history.add(log);
        for record in log {
            // Another instance may have heard of it hours later.
            let detail = |name: &str| record.details.get(name).map(String::as_str);
            let at = match detail("at").and_then(|at| at.parse().ok()) {
                Some(at) if [ELSEWHERE, ALARM_ELSEWHERE].contains(&&*record.action) => at,
                _ => record.ts,
            };
            if at < self.since {
                continue;
            }
            match record.action.as_str() {
                ALARM | ALARM_ELSEWHERE => {
                    let tried_to = detail("tried_to").unwrap_or("do something else");
                    self.alarms.entry(tried_to.into()).or_default().insert(at);
                }
                _ if record.outcome != Outcome::Success => {}
                SIGNED | ELSEWHERE | ACCOUNT_ENABLED => self.learn(record, at),
                TAKEN_BACK => {
                    let target = record.target.clone().unwrap_or_default();
                    let until = self.taken_back.entry(target).or_default();
                    *until = at.max(*until);
                }
                "auth.login" => {
                    let password = detail("amr").is_some_and(|a| a.split(' ').any(|a| a == "pwd"));
                    self.used(&record.actor, password, record);
                }
                "oauth.token" => {
                    self.applications.insert(record.actor.clone());
                    if let Some(target) = &record.target {
                        self.used(target, false, record);
                    }
                }
                "saml.statement" => {
                    self.with_sessions_of_their_own.insert(record.actor.clone());
                    if let Some(target) = &record.target {
                        self.used(target, false, record);
                    }
                }
                _ => {}
            }
        }
    }

    fn learn(&mut self, record: &Record, at: u64) {
        let Some(target) = &record.target else {
            return;
        };
        let serial = record.details.get("serial").and_then(|s| s.parse().ok());
        // By a command of an earlier version, there is only a time. See `History`.
        let serial = serial.unwrap_or(at);
        let who = self.by.entry((target.clone(), serial)).or_default();
        if record.action != ELSEWHERE {
            who.insert(record.actor.clone());
            if !self.answers_for(&record.actor) {
                let changed = self.changed.entry(record.actor.clone()).or_default();
                changed.insert(target.clone());
            }
        }
        let changes = record.details.get("changes").map(|c| c.split(", "));
        let changes = changes.into_iter().flatten().map(|change| Harmless {
            at,
            serial,
            change: change.into(),
        });
        let harmless = self.harmless.entry(target.clone()).or_default();
        harmless.extend(changes.filter(|c| !compared::may_let_in(&c.change)));
    }

    fn used(&mut self, who: &str, with_password: bool, record: &Record) {
        // Applications can be somebody as well.
        let Ok(id) = who.parse() else {
            return;
        };
        let uses = self.uses.entry(id).or_default();
        uses.times += 1;
        uses.with_password |= with_password;
        uses.from.extend(record.source_ip.clone());
    }

    /// Who was there, or somebody in their name.
    pub fn uses(&self) -> &BTreeMap<UserId, Uses> {
        &self.uses
    }

    /// Which applications got tokens. Those that have a secret have shown it.
    pub fn applications(&self) -> &BTreeSet<String> {
        &self.applications
    }

    /// Which applications got statements. They only know SAML, and nobody can tell them that
    /// somebody is signed out.
    pub fn with_sessions_of_their_own(&self) -> &BTreeSet<String> {
        &self.with_sessions_of_their_own
    }

    /// What the server has tried, and when.
    pub fn alarms(&self) -> &BTreeMap<String, BTreeSet<u64>> {
        &self.alarms
    }

    /// Who has done something, and to how many.
    pub fn by(&self) -> BTreeMap<&str, usize> {
        let by = self.changed.iter();
        by.map(|(who, what)| (who.as_str(), what.len())).collect()
    }

    /// Whether one of the logs says that IAMS has signed this version, at whatever instance.
    pub fn has_signed(&self, record: &impl super::records::Record) -> bool {
        let origin = self.history.origin(record, None);
        [Origin::Signed, Origin::WasThere].contains(&origin)
    }

    /// This is what the store has now, with a good signature, and IAMS hasn't made it. So
    /// nothing in it is worth anything, whenever that was.
    pub fn was_made_by_somebody_else(&mut self, id: impl ToString) {
        self.forged.insert(id.to_string());
    }

    fn answers_for(&self, by: &str) -> bool {
        by == NOBODY || self.keep_by.contains(by)
    }

    /// Everybody who may have signed this version, if that is known.
    fn signed_by(&self, id: &str, serial: u64) -> Option<&BTreeSet<String>> {
        self.by.get(&(id.to_string(), serial))
    }

    fn is_in_order(&self, id: &str, serial: u64) -> bool {
        let by = self.signed_by(id, serial).filter(|by| !by.is_empty());
        by.is_some_and(|by| by.iter().all(|by| self.answers_for(by)))
    }

    /// From when on something counts: all that was before has been taken back.
    fn since_for(&self, id: &str) -> u64 {
        let until = self.taken_back.get(id);
        until.map_or(self.since, |until| until.saturating_add(1))
    }

    /// Nothing if there is nothing to look at.
    fn suspect(&self, one: &One) -> Option<Suspect> {
        let since = self.since_for(&one.id);
        if self.forged.contains(&one.id) {
            return Some(Suspect {
                is_unexplained: true,
                is_forged: true,
                since,
                ..Suspect::default()
            });
        }
        let found = self.history.signed_since(since, &one.contents).pop()?;
        let parts = |v: &Version| -> Vec<String> {
            let parts = v.changes.split(", ");
            parts.map(ToString::to_string).collect()
        };
        let is_created = |v: &Version| parts(v).iter().any(|c| c == CREATED);
        let is_unexplained = if found.what == Difference::Unexplained {
            // Whoever has the keys can write any date into it, and any name.
            true
        } else if one.created_at >= since {
            !one.is_configured && !found.versions.iter().any(is_created)
        } else {
            found.versions.is_empty() || self.signed_by(&one.id, one.serial).is_none()
        };
        // Every system says what it likes about its own accounts.
        let is_theirs = |v: &Version, change: &str| {
            let by = self.signed_by(&one.id, v.serial).into_iter().flatten();
            let by: Vec<_> = by.map(Some).collect();
            change == Change::Provisioned.to_string() && by == [one.source.as_ref()]
        };
        let suspicious = found.versions.iter();
        let suspicious = suspicious.filter(|v| !self.is_in_order(&one.id, v.serial));
        let changes: BTreeSet<_> = suspicious
            .flat_map(|v| parts(v).into_iter().map(move |change| (v, change)))
            .filter(|(v, change)| compared::may_let_in(change) && !is_theirs(v, change))
            .map(|(_, change)| change)
            .collect();
        (is_unexplained || !changes.is_empty()).then_some(Suspect {
            changes,
            is_unexplained,
            is_forged: false,
            since,
        })
    }

    fn suspect_role(&self, role: &Role, is_configured: bool) -> Option<Suspect> {
        self.suspect(&One {
            id: role.id.to_string(),
            serial: role.card.serial,
            created_at: role.created_at,
            is_configured,
            source: None,
            contents: Contents {
                roles: vec![role.clone()],
                ..Contents::default()
            },
        })
    }

    /// Whether nobody should have it.
    pub fn is_suspect_role(&self, role: &Role, is_configured: bool) -> bool {
        self.suspect_role(role, is_configured).is_some()
    }

    /// What there is to undo about a role. `is_configured`: it comes from the
    /// configuration file. No role can be deleted, but one that allows nothing does no
    /// harm.
    pub fn role(&self, role: &Role, is_configured: bool) -> Option<Undone<Role>> {
        let suspect = self.suspect_role(role, is_configured)?;
        let mut after = role.clone();
        after.permissions.clear();
        let why = vec![format!("{suspect}, so it allows nothing any more")];
        let is_forged = suspect.is_forged;
        Some(Undone {
            after,
            why,
            is_forged,
        })
    }

    /// What there is to undo about an account. `roles` has their names, and which of
    /// them nobody should have.
    pub fn account(
        &self,
        user: &User,
        is_configured: bool,
        roles: &BTreeMap<RoleId, (String, bool)>,
        now: u64,
    ) -> Option<Undone<User>> {
        let suspect = self.suspect(&One {
            id: user.id.to_string(),
            serial: user.card.serial,
            created_at: user.created_at,
            is_configured,
            source: user.provisioned.as_ref().map(|p| p.source.clone()),
            contents: Contents {
                users: vec![user.clone()],
                ..Contents::default()
            },
        });
        let mut suspect = suspect.unwrap_or_default();
        let mut after = user.clone();
        let mut why = Vec::new();
        if suspect.is_forged {
            // Somebody will enable it again one day.
            strip(&mut after, now);
            after.status = UserStatus::Disabled;
            why.push(format!(
                "{suspect}, so it is switched off, and loses its roles, its password and \
                 everything else that somebody could sign in with"
            ));
            return Some(Undone {
                after,
                why,
                is_forged: true,
            });
        }

        if suspect.takes(&Change::ForEmergencies) {
            after.for_emergencies = false;
            why.push("kept for emergencies, which it isn't any more".into());
        }
        let given_since: BTreeSet<_> = suspect.changes.iter().filter_map(|c| given(c)).collect();
        suspect.changes.retain(|c| given(c).is_none());
        for role in &user.roles {
            let (name, is_suspect) = roles.get(role).map_or(("?", false), |(n, s)| (n, *s));
            if given_since.contains(role) || is_suspect {
                after.take_role(*role);
                why.push(format!("given the role {name}, which it loses again"));
            }
        }
        suspect.take_sign_in_methods(user, &mut after, &mut why);

        // How it was before these, nobody knows.
        if suspect.is_unexplained || !suspect.changes.is_empty() {
            let becomes = match user.status {
                UserStatus::Disabled => "and it is switched off already",
                _ => "so it is switched off",
            };
            why.insert(0, format!("{suspect}, {becomes}"));
            after.status = UserStatus::Disabled;
        }
        if why.is_empty() {
            return None;
        }
        cut_off(&mut after, now);
        Some(Undone {
            after,
            why,
            is_forged: false,
        })
    }

    /// What happened to an account that lets nobody in, but that somebody should know of.
    /// Nothing here undoes it.
    pub fn also(&self, user: &User) -> Vec<String> {
        let id = user.id.to_string();
        let since = self.since_for(&id);
        let changes = self.harmless.get(&id).into_iter().flatten();
        let changes: Vec<_> = changes
            .filter(|c| c.at >= since && !self.is_in_order(&id, c.serial))
            .map(|c| c.change.as_str())
            .collect();
        let was = |change: Change| changes.contains(&change.to_string().as_str());
        let mut also = Vec::new();
        if was(Change::Disabled) && !user.is_active() {
            also.push("was disabled".into());
        }
        if was(Change::Name) {
            // To look like somebody else, perhaps.
            let name = user.display_name.as_deref().unwrap_or_default();
            also.push(format!("is called {name:?} now"));
        }
        if changes.iter().any(|c| c.starts_with(Change::ROLE_TAKEN)) {
            also.push("lost a role".into());
        }
        if was(Change::NotForEmergencies) && !user.for_emergencies {
            also.push("is no longer kept for emergencies".into());
        }
        also
    }

    /// What there is to undo about an application. One that got another secret or key, or
    /// may use it from elsewhere, gets a `secret` that nobody knows. One that only knows SAML
    /// gets the least settings. One that is new is of no use any more.
    pub fn application(
        &self,
        client: &OAuthClient,
        is_configured: bool,
        secret: impl FnOnce() -> String,
    ) -> Option<Undone<OAuthClient>> {
        let mut suspect = self.suspect(&One {
            id: client.client_id.clone(),
            serial: client.card.serial,
            created_at: client.created_at,
            is_configured,
            source: None,
            contents: Contents {
                clients: vec![client.clone()],
                ..Contents::default()
            },
        })?;
        let mut after = client.clone();
        let mut why = Vec::new();
        if suspect.changes.remove("backchannel_logout_uri") {
            after.backchannel_logout_uri = None;
            why.push("given another address to hear of sign-outs at, which is removed".into());
        }
        if suspect.changes.remove("post_logout_redirect_uris") {
            after.post_logout_redirect_uris.clear();
            why.push("given other pages to go to after signing out, which are removed".into());
        }
        if suspect.changes.remove("own_sign_in") {
            after.own_sign_in = true;
            why.push("told whether people have to sign in for it, which they do now".into());
        }
        if let ClientKind::Saml(saml) = &client.kind
            && suspect.changes.remove(NEW_SAML)
        {
            after.kind = ClientKind::Saml(saml.least());
            why.push(
                "told other things about people, so it only hears their ID now, until somebody \
                 sets that again"
                    .into(),
            );
        }
        let secrets = NEW_SECRET.map(|name| suspect.changes.remove(name).then_some(name));
        let names = secrets.into_iter().flatten().map(|name| match name {
            "secret" => "another secret",
            "keys" => "other keys",
            _ => "other networks",
        });
        let secrets: Vec<_> = names.collect();
        let is_over = suspect.is_unexplained || !suspect.changes.is_empty();
        if is_over || !secrets.is_empty() {
            after.kind = ClientKind::Confidential {
                secret_hash: secret(),
            };
        }
        if is_over {
            after.redirect_uris.clear();
            after.post_logout_redirect_uris.clear();
            after.allowed_scopes.clear();
            after.backchannel_logout_uri = None;
            why.insert(0, format!("{suspect}, so nobody can use it any more"));
        } else if !secrets.is_empty() {
            let secrets = secrets.join(" and ");
            why.insert(
                0,
                format!("given {secrets}, so it needs a new secret or key"),
            );
        }
        let is_forged = suspect.is_forged;
        Some(Undone {
            after,
            why,
            is_forged,
        })
    }
}

impl Suspect {
    /// This needs nothing else any more. Whether it was one of them.
    fn takes(&mut self, change: &Change) -> bool {
        self.changes.remove(&change.to_string())
    }

    /// Take away what was added, unless it can't be told from what was there.
    fn take_sign_in_methods(&mut self, user: &User, after: &mut User, why: &mut Vec<String>) {
        let since = self.since;
        let was = |suspect: &Self, change: &Change| {
            suspect.is_unexplained || suspect.changes.contains(&change.to_string())
        };
        // Earlier versions took the server's word for the dates. Then nothing is removed
        // here, and the change remains.
        if was(self, &Change::PasskeyAdded) {
            after.mfa.passkeys.retain(|p| p.created_at < since);
            let theirs = user.mfa.passkeys.iter().filter(|p| p.created_at >= since);
            for passkey in theirs {
                self.takes(&Change::PasskeyAdded);
                why.push(format!(
                    "got the passkey {:?}, which is removed",
                    passkey.name
                ));
            }
        }
        let is_new = user
            .mfa
            .totp
            .as_ref()
            .is_some_and(|t| t.enrolled_at >= since);
        if is_new && was(self, &Change::TotpAdded) {
            self.takes(&Change::TotpAdded);
            after.mfa.totp = None;
            why.push("got an authenticator app, which is removed".into());
        }
        if self.takes(&Change::RecoveryCodesReplaced) && !after.mfa.recovery_hashes.is_empty() {
            after.mfa.recovery_hashes.clear();
            why.push("got new recovery codes, which don't work any more".into());
        }
        after.mfa.drop_orphaned_recovery_codes();
    }
}

/// For people, who should know why.
impl fmt::Display for Suspect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut what = Vec::new();
        let (created, changed): (Vec<_>, Vec<_>) =
            self.changes.iter().partition(|change| *change == CREATED);
        if !created.is_empty() {
            what.push("created".to_string());
        }
        if !changed.is_empty() {
            let changed: Vec<_> = changed.into_iter().map(String::as_str).collect();
            what.push(format!("changed ({})", changed.join(", ")));
        }
        if self.is_forged {
            what.push("signed by nobody knows whom".into());
        } else if self.is_unexplained {
            what.push("signed, but no audit log here says for whom".into());
        }
        f.write_str(&what.join(" and "))
    }
}

/// Leave nothing of what somebody else may have put into this account but its names.
pub(super) fn strip(user: &mut User, now: u64) {
    user.for_emergencies = false;
    for role in user.roles.clone() {
        user.take_role(role);
    }
    take_ways_in(user, now);
}

/// Take everything from it that somebody could sign in with, or go on with.
pub fn take_ways_in(user: &mut User, now: u64) {
    user.password_hash = None;
    user.previous_password = None;
    user.mfa = MfaState::default();
    // New keys count at once until then.
    user.let_in_until = 0;
    cut_off(user, now);
}

/// End every sign-in, and make every browser and every link in an alert a strange one.
/// The server has seen all of them.
pub fn cut_off(user: &mut User, now: u64) {
    user.revoke_access_tokens(now);
    user.alert_links_after = user.alert_links_after.max(now);
    user.forget_places_but(None);
}

fn given(change: &str) -> Option<RoleId> {
    let id = match change.strip_prefix(Change::ROLE_GIVEN) {
        Some(id) => id,
        None => change.strip_prefix(Change::ROLE_LENT)?.split_once(": ")?.1,
    };
    id.parse().ok()
}

impl<T> fmt::Display for Undone<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.why.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::super::compared::FINGERPRINT;
    use super::*;
    use iams_audit::{AuditLog, Event, MemorySink};
    use iams_core::model::{Card, Passkey, Provisioned, TotpEnrollment};
    use iams_core::{Permission, TenantId};
    use iams_crypto::hash;
    use serde_json::json;

    const SINCE: u64 = 1_800_000_000;
    const NOW: u64 = SINCE + 5000;
    const ADMIN: &str = "5d0b7c1e-0f0e-4d53-9a57-0c2b6a0f1c11";

    /// One change by `by` that was signed so many seconds after the break-in.
    fn signed(by: &str, target: &str, changes: &str, after: i64) -> (u64, Event) {
        let event = Event::new(by, SIGNED, Outcome::Success)
            .target(target)
            .detail("kind", "account")
            .detail("changes", changes)
            .detail("serial", SINCE.saturating_add_signed(after));
        (SINCE.saturating_add_signed(after), event)
    }

    /// The same for something else than an account.
    fn of(kind: &str, (at, event): (u64, Event)) -> (u64, Event) {
        (at, event.detail("kind", kind))
    }

    fn log(events: Vec<(u64, Event)>) -> Vec<Record> {
        let log = AuditLog::new([7; 32], Box::new(MemorySink::default()), None);
        let events = events.into_iter();
        events.map(|(at, e)| log.record(at, e).unwrap()).collect()
    }

    fn after(events: Vec<(u64, Event)>) -> Aftermath {
        let mut aftermath = Aftermath::since(SINCE, BTreeSet::new());
        aftermath.read(&log(events));
        aftermath
    }

    fn passkey(id: &str, created_at: u64) -> Passkey {
        Passkey {
            credential_id: id.into(),
            public_key: "key".into(),
            name: id.into(),
            sign_count: 0,
            synced: true,
            transports: Vec::new(),
            created_at,
            last_used_at: None,
            counts_from: 0,
        }
    }

    fn app(enrolled_at: u64) -> TotpEnrollment {
        TotpEnrollment {
            sealed_secret: "seed".into(),
            last_used_step: None,
            enrolled_at,
            counts_from: 0,
        }
    }

    fn user() -> User {
        let mut user = User::new(TenantId::generate(), "alice".into(), SINCE - 9000);
        user.email = Some("alice@acme.example".into());
        user.password_hash = Some("hash".into());
        user
    }

    /// The last version that is on record, if any is.
    fn newest(aftermath: &Aftermath, id: &str, card: &mut Card) {
        let versions = aftermath.by.keys().filter(|(about, _)| about == id);
        card.serial = versions.map(|(_, n)| *n).max().unwrap_or(card.serial);
    }

    fn undo_with(
        aftermath: &Aftermath,
        user: &User,
        is_configured: bool,
        roles: &BTreeMap<RoleId, (String, bool)>,
    ) -> Option<Undone<User>> {
        let mut user = user.clone();
        newest(aftermath, &user.id.to_string(), &mut user.card);
        aftermath.account(&user, is_configured, roles, NOW)
    }

    fn undo(aftermath: &Aftermath, user: &User) -> Option<Undone<User>> {
        undo_with(aftermath, user, false, &BTreeMap::new())
    }

    #[test]
    fn what_opens_a_door_is_closed_again() {
        let id = |u: &User| u.id.to_string();
        // Neither what was before nor what lets nobody in.
        let quiet = user();
        let events = vec![
            signed(ADMIN, &id(&quiet), "enabled", -1),
            signed(ADMIN, &id(&quiet), "signed out, disabled", 1),
        ];
        assert_eq!(undo(&after(events), &quiet), None);
        assert_eq!(undo(&after(vec![]), &quiet), None);

        for change in ["created", "enabled", "e-mail address, name", "password"] {
            let user = user();
            let events = vec![signed(ADMIN, &id(&user), change, 0)];
            let undone = undo(&after(events), &user).unwrap();
            assert_eq!(undone.after.status, UserStatus::Disabled, "{change}");
            assert!(!undone.after.accepts_token_issued_at(NOW - 1), "{change}");
            assert!(undone.after.alert_links_after == NOW, "{change}");
            assert!(undone.after.browsers_since > user.browsers_since);
            // It may be off already, and somebody would enable it again.
            let events = vec![signed(ADMIN, &id(&user), change, 0)];
            let again = undo(&after(events), &undone.after).unwrap();
            assert!(!again.after.is_active(), "{change}");
            assert!(again.to_string().contains("off already"), "{again}");
        }

        // One role had been there before.
        let (old, new, lent) = (RoleId::generate(), RoleId::generate(), RoleId::generate());
        let mut user = user();
        user.roles.extend([old, new]);
        user.give_role(lent, Some(NOW + 99));
        let events = vec![
            signed(
                ADMIN,
                &id(&user),
                &format!("role given: {new}, signed out"),
                5,
            ),
            signed(
                ADMIN,
                &id(&user),
                &format!("role given until {}: {lent}", NOW + 99),
                6,
            ),
        ];
        let undone = undo(&after(events), &user).unwrap();
        assert_eq!(undone.after.roles, BTreeSet::from([old]));
        assert!(undone.after.is_active() && undone.after.role_ends.is_empty());

        let mut user = self::user();
        user.for_emergencies = true;
        let events = vec![signed(ADMIN, &id(&user), "kept for emergencies", 5)];
        let undone = undo(&after(events), &user).unwrap();
        assert!(!undone.after.for_emergencies && undone.after.is_active());
    }

    /// IAMS has created it from the configuration file. Somebody with the keys has made another
    /// version of it, with a number that is on record.
    #[test]
    fn whoever_copies_the_number_of_another_version_explains_nothing() {
        for is_real in [true, false] {
            let mut user = user();
            user.created_at = SINCE + 10;
            user.card.signature = "real".into();
            let fingerprint = hash::fingerprint(&user.card.signature);
            let (at, event) = signed("system", &user.id.to_string(), "created", 10);
            let events = vec![(at, event.detail(FINGERPRINT, fingerprint))];
            if !is_real {
                user.card.signature = "forged".into();
            }
            let mut aftermath = Aftermath::since(SINCE, BTreeSet::from(["system".into()]));
            aftermath.read(&log(events));
            let undone = undo_with(&aftermath, &user, true, &BTreeMap::new());
            assert_eq!(undone.is_none(), is_real, "{undone:?}");
        }
    }

    #[test]
    fn a_system_may_speak_for_its_own_accounts_only() {
        let mut user = user();
        user.provisioned = Some(Provisioned::by("hr", None));
        let changes = "what another system says";
        let id = user.id.to_string();
        let events = vec![signed("hr", &id, changes, 5)];
        assert_eq!(undo(&after(events), &user), None);
        let events = vec![signed(ADMIN, &id, changes, 5)];
        let undone = undo(&after(events), &user).unwrap();
        assert!(!undone.after.is_active());
        // Whoever has its token could have mail sent to themselves.
        let events = vec![signed("hr", &id, &format!("e-mail address, {changes}"), 5)];
        let address = undo(&after(events), &user).unwrap();
        let why = "changed (e-mail address), so it is switched off";
        assert_eq!(address.to_string(), why);
        let why = "changed (what another system says), so it is switched off";
        assert_eq!(undone.to_string(), why);
    }

    #[test]
    fn new_ways_to_sign_in_go_and_old_ones_stay() {
        let mut user = user();
        let id = user.id.to_string();
        user.mfa.passkeys = vec![passkey("old", SINCE - 1), passkey("new", SINCE)];
        user.mfa.totp = Some(app(SINCE + 1));
        user.mfa.recovery_hashes = vec!["a".into()];
        let both = "passkey added, authenticator app added";
        let undone = undo(&after(vec![signed(&id, &id, both, 1)]), &user).unwrap();
        let left = &undone.after.mfa;
        assert_eq!(left.passkeys, vec![passkey("old", SINCE - 1)]);
        assert!(left.totp.is_none() && !left.recovery_hashes.is_empty());
        assert!(undone.after.is_active());
        // The date alone says nothing: the log has everything.
        let quiet = undo(&after(vec![signed(&id, &id, "signed out", 1)]), &user);
        assert_eq!(quiet, None);
        let events = vec![signed(&id, &id, "recovery codes replaced", 1)];
        let undone = undo(&after(events), &user).unwrap();
        assert!(undone.after.mfa.recovery_hashes.is_empty());
        assert_eq!(undone.after.mfa.passkeys, user.mfa.passkeys);
        assert!(undone.after.is_active());

        // The first second factor somebody ever had, on the wrong day: as before.
        user.mfa.passkeys.remove(0);
        let undone = undo(&after(vec![signed(&id, &id, both, 1)]), &user).unwrap();
        assert!(undone.after.mfa.is_empty() && undone.after.is_active());
        assert!(undone.after.mfa.recovery_hashes.is_empty());
        // In the place of another one: a password alone was never enough.
        for change in ["passkey removed", "authenticator app removed"] {
            let changes = format!("{both}, {change}");
            let events = vec![signed(&id, &id, &changes, 1)];
            let undone = undo(&after(events), &user).unwrap();
            assert!(!undone.after.is_active(), "{change}");
        }
    }

    /// An earlier version took the server's word for the date.
    #[test]
    fn a_new_passkey_with_an_old_date_does_not_go_unnoticed() {
        let mut user = user();
        let id = user.id.to_string();
        user.mfa.passkeys = vec![passkey("one", SINCE - 9), passkey("two", SINCE - 8)];
        user.mfa.totp = Some(app(SINCE - 7));
        assert_eq!(undo(&after(vec![]), &user), None);
        for change in ["passkey added", "authenticator app added"] {
            let undone = undo(&after(vec![signed(&id, &id, change, 1)]), &user);
            let undone = undone.unwrap();
            assert!(!undone.after.is_active(), "{change}");
            assert!(undone.to_string().contains(change), "{undone}");
        }
    }

    #[test]
    fn dates_count_where_the_log_is_missing() {
        let mut user = user();
        user.created_at = SINCE;
        user.card.serial = SINCE;
        user.mfa.passkeys = vec![passkey("new", SINCE)];
        user.mfa.totp = Some(app(SINCE));
        let undone = undo(&after(vec![]), &user).unwrap();
        assert!(!undone.after.is_active() && undone.after.mfa.is_empty());
        assert!(undone.to_string().contains("no audit log"), "{undone}");
        // It is in the configuration file.
        let none = BTreeMap::new();
        assert_eq!(undo_with(&after(vec![]), &user, true, &none), None);
        // Unless somebody else has created it.
        let id = user.id.to_string();
        let events = vec![signed(ADMIN, &id, "created", 1)];
        assert!(undo_with(&after(events), &user, true, &none).is_some());
        // Whoever has changed it since then has not created it.
        let events = || vec![signed(NOBODY, &id, "enabled", 1)];
        assert!(undo(&after(events()), &user).is_some());

        // An old one that was signed since then, by whomever.
        user.created_at = SINCE - 1;
        user.mfa = Default::default();
        assert!(!undo(&after(vec![]), &user).unwrap().after.is_active());
        assert!(undo_with(&after(vec![]), &user, true, &none).is_some());
        assert_eq!(undo(&after(events()), &user), None);
        let mut later = user.clone();
        later.card.serial = SINCE + 2;
        let found = after(events()).account(&later, false, &none, NOW);
        assert!(
            !found.unwrap().after.is_active(),
            "one after the last on record"
        );

        // Nobody can have had a new role before.
        let mut role = Role {
            id: RoleId::generate(),
            tenant_id: user.tenant_id,
            name: "admins".into(),
            description: None,
            permissions: BTreeSet::from([Permission::parse("iams:*").unwrap()]),
            created_at: SINCE,
            card: Card::default(),
        };
        role.card.serial = SINCE;
        let nothing = after(vec![]);
        assert!(
            nothing
                .role(&role, false)
                .unwrap()
                .after
                .permissions
                .is_empty()
        );
        assert_eq!(nothing.role(&role, true), None);
        let events = vec![of(
            "role",
            signed(ADMIN, &role.id.to_string(), "created", 0),
        )];
        assert!(after(events).role(&role, true).is_some());
        role.created_at -= 1;
        role.card.serial -= 1;
        assert_eq!(nothing.role(&role, false), None);
        user.card.serial = SINCE - 1;
        user.roles.insert(role.id);
        for (is_new, left) in [(false, 1), (true, 0)] {
            let roles = BTreeMap::from([(role.id, ("admins".into(), is_new))]);
            let undone = undo_with(&nothing, &user, false, &roles);
            let after = undone.map_or_else(|| user.clone(), |u| u.after);
            assert_eq!(after.roles.len(), left);
        }
    }

    #[test]
    fn what_was_in_order_stays() {
        let mut user = user();
        let id = user.id.to_string();
        user.created_at = SINCE + 1;
        user.mfa.passkeys = vec![passkey("new", SINCE + 2)];
        let events = || {
            vec![
                signed(ADMIN, &id, "created", 1),
                signed(&id, &id, "passkey added", 2),
            ]
        };
        let trusting = |names: &[&str]| {
            let names = names.iter().map(ToString::to_string).collect();
            let mut aftermath = Aftermath::since(SINCE, names);
            aftermath.read(&log(events()));
            undo(&aftermath, &user)
        };
        assert_eq!(trusting(&[ADMIN, &id]), None);
        let undone = trusting(&[ADMIN]).unwrap();
        assert!(undone.after.is_active() && undone.after.mfa.is_empty());
        assert!(!trusting(&[&id]).unwrap().after.is_active());
        // The same for what somebody has done with a command, on the machine itself.
        let events = vec![signed(NOBODY, &id, "enabled, created, passkey added", 3)];
        assert_eq!(undo(&after(events), &user), None);
        // An earlier version has only written down that it was done.
        let enabled = Event::new(NOBODY, ACCOUNT_ENABLED, Outcome::Success).target(&id);
        let mut enabled_by_command = self::user();
        enabled_by_command.id = user.id;
        enabled_by_command.card.serial = SINCE + 3;
        let aftermath = after(vec![(SINCE + 3, enabled)]);
        let undone = aftermath.account(&enabled_by_command, false, &BTreeMap::new(), NOW);
        assert_eq!(undone, None);
        // Two instances have used the same number, and one of them for somebody else.
        let events = [NOBODY, ADMIN].map(|by| signed(by, &id, "created", 3));
        assert!(undo(&after(events.into()), &user).is_some());
    }

    /// Whatever administrators have done since then is none of the intruder's.
    #[test]
    fn it_is_taken_back_once() {
        let user = user();
        let id = user.id.to_string();
        let done = Event::new("system", TAKEN_BACK, Outcome::Success).target(&id);
        // The last one in the very second in which somebody has taken it all back.
        let mut events = vec![
            signed(ADMIN, &id, "enabled", 1),
            signed(ADMIN, &id, "password", 10),
            (SINCE + 10, done.clone()),
        ];
        assert_eq!(undo(&after(events.clone()), &user), None);
        // That was signed at the same moment, by the one who has taken it back.
        events.push(signed(NOBODY, &id, "disabled, signed out", 10));
        assert_eq!(undo(&after(events.clone()), &user), None);
        events.push(signed(ADMIN, &id, "e-mail address", 11));
        let undone = undo(&after(events), &user).unwrap();
        assert!(!undone.to_string().contains("enabled"), "{undone}");
        // That was about somebody else.
        let events = vec![
            signed(ADMIN, &id, "enabled", 1),
            (SINCE + 10, done.target("another")),
        ];
        assert!(undo(&after(events), &user).is_some());
    }

    #[test]
    fn other_instances_count_as_well() {
        let user = user();
        let id = user.id.to_string();
        let heard = |at: i64| {
            let (_, event) = signed("system", &id, "enabled", 0);
            let event = Event {
                action: ELSEWHERE.into(),
                ..event
            };
            // Heard hours later, or long ago.
            let event = event.detail("serial", SINCE.saturating_add_signed(at));
            (NOW, event.detail("at", SINCE.saturating_add_signed(at)))
        };
        assert!(undo(&after(vec![heard(1)]), &user).is_some());
        assert_eq!(undo(&after(vec![heard(-1)]), &user), None);
        // The other log says that it was a command.
        let mut aftermath = after(vec![heard(1)]);
        aftermath.read(&log(vec![signed(NOBODY, &id, "enabled", 1)]));
        assert_eq!(undo(&aftermath, &user), None);
    }

    fn client() -> OAuthClient {
        OAuthClient {
            client_id: "shop".into(),
            tenant_id: TenantId::generate(),
            name: "Shop".into(),
            kind: ClientKind::Confidential {
                secret_hash: "hash".into(),
            },
            redirect_uris: vec!["https://shop.example/cb".into()],
            allowed_scopes: BTreeSet::from(["openid".to_string()]),
            backchannel_logout_uri: Some("https://shop.example/out".into()),
            networks: Vec::new(),
            post_logout_redirect_uris: vec!["https://shop.example/".into()],
            own_sign_in: false,
            created_at: SINCE - 1,
            card: Card::default(),
        }
    }

    #[test]
    fn applications_get_a_secret_that_nobody_knows() {
        let unknown = || ClientKind::Confidential {
            secret_hash: "unknown".into(),
        };
        let undo = |aftermath: &Aftermath, client: &OAuthClient, configured| {
            let mut client = client.clone();
            newest(aftermath, "shop", &mut client.card);
            let undone = aftermath.application(&client, configured, || "unknown".into());
            undone.map(|u| OAuthClient {
                card: Card::default(),
                ..u.after
            })
        };
        let signed = |by, id, changes, after| of("application", signed(by, id, changes, after));
        let old = client();
        assert_eq!(undo(&after(vec![]), &old, false), None);
        let mut other_secret = old.clone();
        other_secret.kind = unknown();
        let mut no_address = old.clone();
        no_address.backchannel_logout_uri = None;
        let mut no_pages = old.clone();
        no_pages.post_logout_redirect_uris.clear();
        let mut own_sign_in = old.clone();
        own_sign_in.own_sign_in = true;
        for (change, wanted) in [
            ("secret", &other_secret),
            ("keys", &other_secret),
            ("networks", &other_secret),
            ("backchannel_logout_uri", &no_address),
            ("post_logout_redirect_uris", &no_pages),
            ("own_sign_in", &own_sign_in),
        ] {
            let events = vec![signed(ADMIN, "shop", change, 1)];
            let undone = undo(&after(events), &old, true);
            assert_eq!(undone.as_ref(), Some(wanted), "{change}");
            let events = vec![signed(NOBODY, "shop", change, 1)];
            assert_eq!(undo(&after(events), &old, true), None, "{change}");
        }
        // One that only knows SAML has no secret. It learns nothing but who somebody is.
        let saml = |settings| {
            let settings = serde_json::from_value(settings);
            OAuthClient {
                kind: ClientKind::Saml(settings.unwrap()),
                backchannel_logout_uri: None,
                post_logout_redirect_uris: Vec::new(),
                ..old.clone()
            }
        };
        let before = saml(json!({
            "entity_id": "shop", "name": "email", "attributes": { "groups": { "text": "admins" } },
            "certificate": 2, "starts_here": true
        }));
        let least = saml(json!({ "entity_id": "shop", "certificate": 2 }));
        let events = vec![signed(ADMIN, "shop", "saml", 1)];
        assert_eq!(undo(&after(events), &before, true), Some(least));
        let events = vec![signed(NOBODY, "shop", "saml", 1)];
        assert_eq!(undo(&after(events), &before, true), None);
        // Whatever else there will be some day.
        let events = vec![signed(ADMIN, "shop", "something else", 1)];
        assert!(
            undo(&after(events), &old, true)
                .unwrap()
                .redirect_uris
                .is_empty()
        );

        let new = OAuthClient {
            created_at: SINCE,
            card: Card {
                serial: SINCE,
                ..Card::default()
            },
            ..client()
        };
        assert_eq!(undo(&after(vec![]), &new, true), None);
        let undone = undo(&after(vec![]), &new, false).unwrap();
        assert_eq!(undone.kind, unknown());
        assert!(undone.redirect_uris.is_empty() && undone.allowed_scopes.is_empty());
        assert!(undone.post_logout_redirect_uris.is_empty());
        assert_eq!(undone.backchannel_logout_uri, None);
        let events = vec![signed(ADMIN, "shop", "created", 1)];
        assert!(undo(&after(events), &old, true).is_some());
    }

    #[test]
    fn it_says_who_was_there() {
        let (alice, bob) = (user().id, user().id);
        let login = |who: UserId, amr: &str, at: u64| {
            let event = Event::new(who.to_string(), "auth.login", Outcome::Success);
            let event = event.ip(Some("192.0.2.1".into())).detail("amr", amr);
            (at, event)
        };
        let token = Event::new("shop", "oauth.token", Outcome::Success)
            .target(bob)
            .ip(Some("192.0.2.2".into()));
        let statement = Event::new("old", "saml.statement", Outcome::Success)
            .target(bob)
            .ip(Some("192.0.2.3".into()));
        let alarm = Event::new("system", ALARM, Outcome::Denied).detail("tried_to", "read keys");
        let heard = Event {
            action: ALARM_ELSEWHERE.into(),
            ..alarm.clone()
        };
        let refused = Event {
            outcome: Outcome::Failure,
            ..token.clone()
        };
        let aftermath = after(vec![
            login(bob, "pwd", SINCE - 1),
            login(alice, "pwd otp mfa", SINCE),
            (SINCE + 1, token),
            (SINCE + 1, refused),
            (SINCE + 1, statement),
            (SINCE + 2, alarm),
            (SINCE + 4, heard.detail("at", SINCE + 2)),
            signed(ADMIN, "none", "created", -1),
            signed(ADMIN, "one", "created", 5),
            signed(ADMIN, "one", "enabled", 6),
            signed(ADMIN, "two", "created", 7),
        ]);
        let uses = |with_password, from: &[&str]| Uses {
            times: from.len(),
            with_password,
            from: from.iter().map(ToString::to_string).collect(),
        };
        let expected = [
            (alice, uses(true, &["192.0.2.1"])),
            (bob, uses(false, &["192.0.2.2", "192.0.2.3"])),
        ];
        assert_eq!(*aftermath.uses(), BTreeMap::from(expected));
        assert_eq!(
            *aftermath.applications(),
            BTreeSet::from(["shop".to_string()])
        );
        // It hasn't shown a secret, and nobody can end a session there.
        assert_eq!(
            *aftermath.with_sessions_of_their_own(),
            BTreeSet::from(["old".to_string()])
        );
        assert_eq!(aftermath.alarms()["read keys"].len(), 1);
        assert_eq!(aftermath.by(), BTreeMap::from([(ADMIN, 2)]));

        let mut off = user();
        off.status = UserStatus::Disabled;
        let changes = format!("password, disabled, role taken: {}", RoleId::generate());
        let events = vec![signed(ADMIN, &off.id.to_string(), &changes, 1)];
        let also = after(events).also(&off);
        assert_eq!(also, ["was disabled", "lost a role"]);
        let mut renamed = user();
        renamed.display_name = Some("The \"boss\"".into());
        let events = vec![signed(ADMIN, &renamed.id.to_string(), "name", 1)];
        let aftermath = after(events);
        assert_eq!(undo(&aftermath, &renamed), None);
        assert_eq!(
            aftermath.also(&renamed),
            ["is called \"The \\\"boss\\\"\" now"]
        );
        let events = vec![signed(NOBODY, &off.id.to_string(), &changes, 1)];
        assert!(after(events).also(&off).is_empty());
    }

    /// Whoever restores a backup and whoever takes back what an intruder has done go by
    /// the same list. What is on it is undone here, or nobody can use it any more.
    #[test]
    fn it_goes_for_the_same_as_restoring_a_backup() {
        let role = RoleId::generate();
        let mut user = user();
        user.for_emergencies = true;
        user.roles.insert(role);
        user.mfa.passkeys = vec![passkey("old", SINCE - 1), passkey("new", SINCE + 1)];
        user.mfa.totp = Some(app(SINCE + 1));
        user.mfa.recovery_hashes = vec!["a".into()];
        let id = user.id.to_string();
        let mut undone_alone = Vec::new();
        for change in Change::one_of_each(role) {
            let change = change.to_string();
            let aftermath = after(vec![signed(ADMIN, &id, &change, 1)]);
            user.card.serial = SINCE + 1;
            let contents = Contents {
                users: vec![user.clone()],
                ..Contents::default()
            };
            let counts = !aftermath.history.signed_since(SINCE, &contents).is_empty();
            let undone = undo(&aftermath, &user);
            assert_eq!(undone.is_some(), counts, "{change}");
            if undone.is_some_and(|u| u.after.is_active()) {
                undone_alone.push(change);
            }
        }
        let lent = Change::RoleLent(role, 1).to_string();
        let given = Change::RoleGiven(role).to_string();
        assert_eq!(
            undone_alone,
            [
                "kept for emergencies",
                &given,
                &lent,
                "authenticator app added",
                "passkey added",
                "recovery codes replaced",
            ]
        );
    }
}
