//! What the authority has taken away stays away.
//!
//! The store gives out what it likes, and an older version of an account is as
//! genuine as the newest one. So the authority remembers what it has signed:
//! once it has disabled an account, that is disabled, whatever version of it
//! the server shows, and whether or not the server says that it was saved.
//!
//! This must not lock anybody out. Saving can fail, because the database is out
//! of reach or because two people change an account at the same moment. The
//! newest version counts all the same, with the new password for example, and
//! further changes are made to that one. The server asks now and then what it
//! should have saved, and gets another chance.
//!
//! All of this is forgotten when the process ends, but the audit log says who
//! was disabled or signed out, whose links in older alerts are worthless, who
//! lost a role, whose browsers were forgotten and which application got a new
//! secret. It doesn't say which password was replaced or which passkey removed:
//! after the store was restored from a backup, their owners may have no other.
//!
//! Two instances can change the same account at the same moment, going by the same
//! version. The store takes one of the two. The other instance then sees a version
//! that isn't an older one, but doesn't have its own change either, and puts the two
//! together, see [`Unsaved`].
//!
//! The authorities of other instances say what they have signed, see
//! [`super::keepers`]. That is in the audit log here as well. It can come in any
//! order, so each part of an account has a serial number of its own.

use std::collections::{BTreeMap, HashMap, HashSet};

use iams_audit::{Outcome, Record};
use iams_core::model::{Card, Passkey, User, UserStatus};
use iams_core::store::{Listed, RecordKind};
use iams_core::{RoleId, UserId};

use super::AsItIs;
use super::records::Change;

/// In the audit log: something was signed here.
pub(super) const SIGNED: &str = "record.signed";
/// In the audit log: something was signed by another instance.
pub(super) const ELSEWHERE: &str = "record.signed_elsewhere";
/// The server gets so many accounts at once to look after.
const AT_ONCE: usize = 500;
/// Without other instances, nobody ever asks for these.
const MOST_REPLACED: usize = 100_000;
/// Nobody changes an account more often without the store getting any of it.
const MOST_OWN: usize = 100;
/// What another instance has signed should be in the store by then.
const SAVED_WITHIN_SECS: u64 = 30;

/// Whether the store may not go back to before these `changes` of a record of
/// this `kind`, as the audit log has them.
pub(super) fn matters_elsewhere(kind: &str, changes: &str) -> bool {
    let is = |change: &str, what: Change| change == what.to_string();
    let mut changes = changes.split(", ");
    match kind {
        "application" => changes.any(replaces_what_counts),
        "account" => {
            let all: Vec<_> = changes.collect();
            // Somebody may have used it at the last moment.
            !all.iter().any(|c| is(c, Change::Unused))
                && all.iter().any(|c| {
                    [
                        Change::Disabled,
                        Change::Enabled,
                        Change::SignedOut,
                        Change::SessionEnded,
                        Change::LinksCut,
                        Change::BrowsersForgotten,
                    ]
                    .into_iter()
                    .any(|what| is(c, what))
                        || c.starts_with(Change::ROLE_TAKEN)
                        || c.starts_with(Change::ROLE_GIVEN)
                })
        }
        _ => false,
    }
}

/// What of an application lets somebody in who has seen it.
pub(super) const NEW_SECRET: [&str; 3] = ["secret", "keys", "networks"];
/// What one that only knows SAML hears about people, and with which key.
pub(super) const NEW_SAML: &str = "saml";

/// Whether versions of an application from before this change are good for nothing.
fn replaces_what_counts(change: &str) -> bool {
    NEW_SECRET.contains(&change) || change == NEW_SAML
}

/// The server may have read an account just before somebody saved the next version.
/// It doesn't wait longer than this until it asks.
const READ_BEFORE_SECS: u64 = 60;
/// Time between records that the store has an older version of the same account.
const OUTDATED_EVERY_SECS: u64 = 60 * 60;
/// So many of these at most in that time, whoever writes to the store.
const MOST_OUTDATED: usize = 100;

/// Versions of accounts and applications.
#[derive(Debug, Default)]
pub(super) struct Newest {
    accounts: HashMap<UserId, Account>,
    /// Versions that take something away and that nobody has saved yet, as far
    /// as the server says.
    unsaved: HashMap<UserId, Box<Unsaved>>,
    /// Which version took something away for the last time, until the store has
    /// got it and other instances can be told.
    replaced: HashMap<UserId, u64>,
    /// Applications with a new secret, and the serial number it came with.
    secrets: HashMap<String, u64>,
    /// Accounts that may have to be brought up to date, going by the audit log,
    /// and when.
    behind: Vec<(u64, UserId)>,
    /// What other instances have said that they signed, and what this one did
    /// before the start: it hears that again, too. Two can sign in the same second,
    /// so the serial number doesn't say which it was.
    heard: HashSet<(String, u64, String)>,
    /// Of which accounts the store has shown an older version, and when that was
    /// recorded.
    outdated: HashMap<UserId, u64>,
    /// Accounts of which it is on record that the whole store is older, and the last
    /// version that it had of them.
    put_back: HashMap<UserId, u64>,
}

/// The store has an older version of this account again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PutBack {
    pub(super) id: UserId,
    /// The one that it had.
    pub(super) had: u64,
    /// Since when it had that.
    pub(super) since: u64,
}

/// The newest version of an account, as far as this instance knows, which the store
/// doesn't have yet.
#[derive(Debug)]
struct Unsaved {
    newest: User,
    /// The version from the store that it was made from. It is the last one here that
    /// both have in common, if another instance changes the account as well.
    base: User,
    /// What the audit log said until then is in `newest`.
    known_until: u64,
    /// Up to this serial number, versions are older ones.
    old_until: u64,
    /// The versions that were signed here since then. They are in `newest`, or it is
    /// in them.
    own: Vec<Card>,
}

impl Unsaved {
    fn add_own(&mut self, card: &Card) {
        if self.own.len() >= MOST_OWN {
            self.old_until = self.old_until.max(self.own.remove(0).serial);
        }
        self.own.push(card.clone());
    }

    /// The account when the server shows this version, and up to which serial number
    /// it has what others have signed. Nothing if it has `newest` in it.
    fn version_of(&self, shown: &User) -> Option<(User, u64)> {
        let (card, newest) = (&shown.card, &self.newest);
        let is_own = self.own.iter().any(|own| own.is_same_version(card));
        if is_own && card.serial >= newest.card.serial {
            return None;
        }
        if is_own || card.serial <= self.old_until {
            let now = on_top_of(newest, shown, shown.clone());
            return Some((now, self.known_until));
        }
        // Another instance has signed this at the same moment, and the store took it.
        // Whoever made that change was told that it is done, so it counts, and what
        // was changed here comes on top.
        let mut now = on_top_of(newest, &self.base, shown.clone());
        if card.serial >= newest.card.serial {
            now.card = card.clone();
        }
        Some((now, card.serial))
    }
}

/// What is known about the versions of an account.
#[derive(Debug, Default)]
struct Account {
    /// The largest serial number so far.
    signed: u64,
    /// This one has been saved, so nobody needs an older one.
    saved: u64,
    /// Since when that is known.
    saved_at: u64,
    on_record: Option<Taken>,
}

impl Account {
    /// Going by the audit log.
    fn has_lost_something(&self) -> bool {
        self.on_record.as_ref().is_some_and(|t| t.serial > 0)
    }

    fn is_saved(&mut self, serial: u64, now: u64) {
        if self.saved < serial {
            (self.saved, self.saved_at) = (serial, now);
        }
    }
}

/// What was taken away from an account, going by the audit log.
#[derive(Debug, Default)]
struct Taken {
    /// Later versions say so themselves. Nothing was taken if this is 0.
    serial: u64,
    /// Whether it was disabled at last, and by which version.
    disabled: (u64, bool),
    signed_out: u64,
    /// Which version ended one session for the last time, and when. The log doesn't
    /// say which session.
    session_ended: (u64, u64),
    links_cut: u64,
    /// Larger than what any browser from before was signed for.
    browsers_since: u64,
    /// Whether each was taken at last, and by which version.
    roles: BTreeMap<RoleId, (u64, bool)>,
    /// When that was for the last time, as Unix time. What operators had approved until
    /// then is over.
    roles_taken_at: BTreeMap<RoleId, u64>,
}

impl Taken {
    /// `shown` without what was taken from it. It has all there is until that version.
    fn from(&self, shown: &User, until: u64) -> User {
        let mut left = shown.clone();
        let is_gone = |(serial, gone): (u64, bool)| gone && until < serial;
        if is_gone(self.disabled) {
            left.status = UserStatus::Disabled;
        }
        for (role, since) in &self.roles {
            if is_gone(*since) {
                left.take_role(*role);
            }
        }
        left.tokens_valid_after = left.tokens_valid_after.max(self.signed_out);
        if until < self.session_ended.0 {
            left.tokens_valid_after = left.tokens_valid_after.max(self.session_ended.1);
        }
        left.alert_links_after = left.alert_links_after.max(self.links_cut);
        left.browsers_since = left.browsers_since.max(self.browsers_since);
        left
    }
}

impl Newest {
    /// Everything that `log` has to say about it.
    pub(super) fn on_record(log: &[Record]) -> Self {
        let mut newest = Self::default();
        for record in log {
            newest.learn_from(record);
        }
        let behind = newest.accounts.iter();
        let behind = behind.filter(|(_, a)| a.has_lost_something());
        newest.behind = behind.map(|(id, _)| (0, *id)).collect();
        newest
    }

    /// Whether it is in the log already that somebody has signed this.
    pub(super) fn has_heard(&self, target: &str, serial: u64, changes: &str) -> bool {
        self.heard
            .contains(&(target.to_string(), serial, changes.to_string()))
    }

    /// Another instance has signed that.
    pub(super) fn hear(&mut self, record: &Record) {
        self.learn_from(record);
        let id = record.target.as_ref().and_then(|t| t.parse().ok());
        if let Some(id) = id
            && self
                .accounts
                .get(&id)
                .is_some_and(Account::has_lost_something)
        {
            // If its server is up to something, this one saves it.
            self.behind.push((record.ts + SAVED_WITHIN_SECS, id));
        }
    }

    /// The store has got this version of an account from another instance.
    pub(super) fn is_saved_elsewhere(&mut self, id: UserId, serial: u64, now: u64) {
        let account = self.accounts.entry(id).or_default();
        account.is_saved(serial, now);
        account.signed = account.signed.max(serial);
    }

    /// What the log says about an account, as soon as it does.
    pub(super) fn learn_from(&mut self, record: &Record) {
        // The server can record that something went wrong, but not that a
        // record was signed.
        if ![SIGNED, ELSEWHERE].contains(&&*record.action) || record.outcome != Outcome::Success {
            return;
        }
        let detail = |name: &str| record.details.get(name).map(String::as_str);
        // Earlier versions left out the number. Whatever has happened to the
        // store since then, people have got used to it.
        let serial = detail("serial").and_then(|s| s.parse::<u64>().ok());
        let (Some(target), Some(serial)) = (&record.target, serial) else {
            return;
        };
        let mut at = record.ts;
        let (kind, changes) = (
            detail("kind").unwrap_or_default(),
            detail("changes").unwrap_or_default(),
        );
        let is_elsewhere = record.action == ELSEWHERE;
        if is_elsewhere {
            at = detail("at").and_then(|at| at.parse().ok()).unwrap_or(at);
        }
        if is_elsewhere || matters_elsewhere(kind, changes) {
            let what = (target.clone(), serial, changes.to_string());
            self.heard.insert(what);
        }
        let changes = || changes.split(", ");
        let is = |change: &str, what: Change| change == what.to_string();
        if kind == "application" {
            if changes().any(replaces_what_counts) {
                self.has_new_secret(target, serial);
            }
            return;
        }
        let Ok(id) = target.parse::<UserId>() else {
            return;
        };
        if kind != "account" {
            return;
        }
        let account = self.accounts.entry(id).or_default();
        account.signed = account.signed.max(serial);
        // If somebody has used the account at the last moment, nothing came of
        // it.
        if changes().any(|c| is(c, Change::Unused)) {
            return;
        }
        let taken = account.on_record.get_or_insert_default();
        for change in changes() {
            let role = |prefix| change.strip_prefix(prefix)?.parse::<RoleId>().ok();
            let set = |since: &mut (u64, bool), gone| {
                if serial >= since.0 {
                    *since = (serial, gone);
                }
            };
            if is(change, Change::Disabled) {
                set(&mut taken.disabled, true);
            } else if is(change, Change::Enabled) {
                set(&mut taken.disabled, false);
                continue;
            } else if is(change, Change::SignedOut) {
                // Including tokens of that very second.
                taken.signed_out = taken.signed_out.max(at.saturating_add(1));
            } else if is(change, Change::SessionEnded) {
                taken.session_ended = taken.session_ended.max((serial, at.saturating_add(1)));
            } else if is(change, Change::LinksCut) {
                taken.links_cut = taken.links_cut.max(at);
            } else if is(change, Change::BrowsersForgotten) {
                taken.browsers_since = taken.browsers_since.max(serial);
            } else if let Some(role) = role(Change::ROLE_TAKEN) {
                set(taken.roles.entry(role).or_default(), true);
                let last = taken.roles_taken_at.entry(role).or_default();
                *last = at.max(*last);
            } else if let Some(role) = role(Change::ROLE_GIVEN) {
                // Not if it was only lent: in a version from before it was taken,
                // the account may have it for good.
                set(taken.roles.entry(role).or_default(), false);
                continue;
            } else {
                continue;
            }
            taken.serial = taken.serial.max(serial);
        }
    }

    /// When this role was taken from the account for the last time, as Unix time. 0 if it
    /// never was, as far as anybody knows.
    pub(super) fn role_taken_at(&self, id: UserId, role: RoleId) -> u64 {
        let account = self.accounts.get(&id);
        let taken = account.and_then(|a| a.on_record.as_ref());
        let at = taken.and_then(|t| t.roles_taken_at.get(&role));
        at.copied().unwrap_or_default()
    }

    /// The account that the server shows, as it is now. Nothing if this version
    /// has been replaced for good: the store has a newer one.
    pub(super) fn version_of(&self, shown: &User) -> Option<User> {
        let account = self.accounts.get(&shown.id);
        let unsaved = self.unsaved.get(&shown.id);
        let (now, until) = match unsaved.and_then(|u| u.version_of(shown)) {
            Some(newer) => newer,
            None if account.is_some_and(|a| shown.card.serial < a.saved) => return None,
            None => (shown.clone(), shown.card.serial),
        };
        // What others have taken away in the meantime counts, whatever isn't saved here.
        let taken = account.and_then(|a| a.on_record.as_ref());
        let taken = taken.filter(|t| until < t.serial);
        Some(taken.map_or_else(|| now.clone(), |t| t.from(&now, until)))
    }

    /// Whether there may be more to say about an account than what is in the version
    /// with this serial number.
    pub(super) fn has_changed(&self, id: UserId, serial: u64) -> bool {
        let is_newer = |a: &Account| {
            serial < a.saved || a.on_record.as_ref().is_some_and(|t| serial < t.serial)
        };
        self.accounts.get(&id).is_some_and(is_newer)
    }

    /// The account that the store shows, only to look at. Even if that version has been
    /// replaced for good, this says what is known to have been taken from it.
    pub(super) fn look_at(&self, shown: &User) -> AsItIs {
        if let Some(now) = self.version_of(shown) {
            return AsItIs {
                user: Box::new(now),
                replaced: false,
            };
        }
        let account = self.accounts.get(&shown.id);
        let taken = account.and_then(|a| a.on_record.as_ref());
        let until = shown.card.serial;
        let now = taken.map_or_else(|| shown.clone(), |t| t.from(shown, until));
        AsItIs {
            user: Box::new(now),
            replaced: true,
        }
    }

    /// The store has shown this version of an account, which was replaced for good.
    /// Whether that is worth a record: which version the store had before, and that
    /// this isn't only somebody who has read it a moment too early.
    pub(super) fn is_put_back(&mut self, shown: &User, now: u64) -> Option<u64> {
        let had = self.put_back_since(shown.id, shown.card.serial, now)?.had;
        if self.put_back.get(&shown.id) == Some(&had) {
            return None;
        }
        self.outdated
            .retain(|_, at| now < *at + OUTDATED_EVERY_SECS);
        if self.outdated.len() >= MOST_OUTDATED || self.outdated.contains_key(&shown.id) {
            return None;
        }
        self.outdated.insert(shown.id, now);
        Some(had)
    }

    fn put_back_since(&self, id: UserId, serial: u64, now: u64) -> Option<PutBack> {
        let account = self.accounts.get(&id)?;
        let is_older = serial < account.saved && now >= account.saved_at + READ_BEFORE_SECS;
        is_older.then_some(PutBack {
            id,
            had: account.saved,
            since: account.saved_at,
        })
    }

    /// The store lists these. Those that it has had a newer version of, and nobody
    /// knows it yet.
    pub(super) fn find_put_back(
        &mut self,
        there: &[(RecordKind, Listed)],
        now: u64,
    ) -> Vec<PutBack> {
        let mut found = Vec::new();
        for (_, one) in there.iter().filter(|(k, _)| *k == RecordKind::Account) {
            let Ok(id) = one.id.parse() else { continue };
            match self.put_back_since(id, one.serial, now) {
                Some(put_back) if self.put_back.get(&id) == Some(&put_back.had) => {}
                Some(put_back) => found.push(put_back),
                // It is there again, or somebody has changed the older one.
                None => _ = self.put_back.remove(&id),
            }
        }
        found
    }

    /// The list of what is in the store has shown this account. If it is on record that it
    /// was put back, the next list doesn't say so again.
    pub(super) fn is_told_of(&mut self, shown: &User, now: u64) {
        if let Some(put_back) = self.put_back_since(shown.id, shown.card.serial, now)
            && self.outdated.contains_key(&shown.id)
        {
            self.is_known(&[put_back]);
        }
    }

    /// It is on record that the store is older, so nobody has to hear of each of these.
    pub(super) fn is_known(&mut self, put_back: &[PutBack]) {
        let known = put_back.iter().map(|p| (p.id, p.had));
        self.put_back.extend(known);
    }

    /// The serial number for the next version of an account: larger than that of
    /// any version so far, or one of those could pass for the newest later.
    pub(super) fn next_serial(&mut self, id: UserId, at_least: u64) -> u64 {
        let account = self.accounts.entry(id).or_default();
        account.signed = at_least.max(account.signed.saturating_add(1));
        account.signed
    }

    /// This instance has signed this version, whatever has changed.
    pub(super) fn is_signed_here(&mut self, user: &User) {
        if let Some(unsaved) = self.unsaved.get_mut(&user.id) {
            unsaved.add_own(&user.card);
        }
    }

    /// The server gets this version, and has to save it. From now on, no older
    /// one counts. It was made when the server showed `shown`.
    pub(super) fn has_taken_away(&mut self, user: &User, shown: &User) {
        let account = self.accounts.get(&user.id);
        let on_record = account.and_then(|a| a.on_record.as_ref());
        let known_until = on_record.map_or(0, |t| t.serial).max(shown.card.serial);
        let unsaved = self.unsaved.entry(user.id).or_insert_with(|| {
            Box::new(Unsaved {
                newest: user.clone(),
                base: shown.clone(),
                known_until,
                old_until: shown.card.serial,
                own: vec![user.card.clone()],
            })
        });
        unsaved.newest = user.clone();
        unsaved.known_until = unsaved.known_until.max(known_until);
        if unsaved.base.card.serial < shown.card.serial {
            // Whatever the store had before that is in there.
            unsaved.base = shown.clone();
            unsaved.old_until = unsaved.old_until.max(shown.card.serial);
        }
        if self.replaced.len() < MOST_REPLACED || self.replaced.contains_key(&user.id) {
            self.replaced.insert(user.id, user.card.serial);
        }
    }

    /// Whoever saves it says that the store has got this version. Whether that is
    /// news for other instances.
    pub(super) fn is_saved_here(&mut self, id: UserId, serial: u64) -> bool {
        self.replaced.get(&id).is_some_and(|s| *s <= serial) && self.replaced.remove(&id).is_some()
    }

    /// The server says that it has saved this version.
    pub(super) fn note_saved(&mut self, user: &User, now: u64) {
        let serial = user.card.serial;
        self.accounts
            .entry(user.id)
            .or_default()
            .is_saved(serial, now);
        let unsaved = self.unsaved.get(&user.id);
        if unsaved.is_some_and(|u| u.newest.card.serial <= serial) {
            self.unsaved.remove(&user.id);
        }
    }

    /// Accounts that the server has not saved, or may not have saved before the
    /// start.
    pub(super) fn take_unsaved(&mut self, now: u64) -> Vec<UserId> {
        let mut accounts: Vec<_> = self.unsaved.keys().copied().take(AT_ONCE).collect();
        let due = self.behind.extract_if(.., |(at, _)| *at <= now);
        accounts.extend(due.take(AT_ONCE).map(|(_, id)| id));
        accounts
    }

    /// The secret or the keys of an application were replaced, or are only good in
    /// other networks from now on.
    pub(super) fn has_new_secret(&mut self, client_id: &str, serial: u64) {
        let since = self.secrets.entry(client_id.to_string()).or_default();
        *since = (*since).max(serial);
    }

    /// Since which version an application has its secret or its keys, and where
    /// they are good, as far as is known.
    pub(super) fn secret_since(&self, client_id: &str) -> u64 {
        self.secrets.get(client_id).copied().unwrap_or_default()
    }
}

/// `after` was made from `before`. This makes the same of `newer`, which is a
/// later version of the same account. Whatever no signature covers comes from
/// `after`.
pub(super) fn on_top_of(newer: &User, before: &User, after: User) -> User {
    let mut new = after;
    if new.email == before.email {
        new.email.clone_from(&newer.email);
    }
    let replaced_before = newer.password_hash != before.password_hash;
    if new.password_hash == before.password_hash {
        new.password_hash.clone_from(&newer.password_hash);
        if replaced_before || new.previous_password == before.previous_password {
            new.previous_password.clone_from(&newer.previous_password);
        }
    } else if replaced_before && new.previous_password.is_some() {
        // Replaced twice. The oldest one still proves whose account it is.
        new.previous_password.clone_from(&newer.previous_password);
    }
    if (new.status, new.enabled_at) == (before.status, before.enabled_at) {
        (new.status, new.enabled_at) = (newer.status, newer.enabled_at);
    }
    if new.for_emergencies == before.for_emergencies {
        new.for_emergencies = newer.for_emergencies;
    }
    if new.let_in_until == before.let_in_until {
        new.let_in_until = newer.let_in_until;
    }
    if new.display_name == before.display_name {
        new.display_name.clone_from(&newer.display_name);
    }
    if new.provisioned == before.provisioned {
        new.provisioned.clone_from(&newer.provisioned);
    }
    let role = |u: &User, r: &RoleId| {
        let has = u.roles.contains(r);
        has.then(|| u.role_ends.get(r).copied())
    };
    let mut roles = newer.clone();
    for r in before.roles.union(&new.roles) {
        match (role(before, r), role(&new, r)) {
            (had, has) if had == has => {}
            (_, Some(until)) => {
                roles.give_role(*r, until);
                let approved = new.appointments.get(r);
                roles.appointments.extend(approved.map(|a| (*r, a.clone())));
            }
            (_, None) => {
                roles.take_role(*r);
            }
        }
    }
    (new.roles, new.role_ends) = (roles.roles, roles.role_ends);
    new.appointments = roles.appointments;
    new.tokens_valid_after = new.tokens_valid_after.max(newer.tokens_valid_after);
    // In the order of `newer`: if there is nothing more, its signature is good for this.
    let more = std::mem::replace(&mut new.ended_sessions, newer.ended_sessions.clone());
    let more = more.into_iter().filter(|s| !newer.has_ended(&s.id));
    new.ended_sessions.extend(more);
    new.alert_links_after = new.alert_links_after.max(newer.alert_links_after);
    if new.browsers_since != before.browsers_since {
        // Forgotten once more.
        new.browsers_since = newer.browsers_since.saturating_add(1);
    } else if newer.browsers_since != before.browsers_since {
        new.browsers_since = newer.browsers_since;
        new.known_devices.clone_from(&newer.known_devices);
        new.confirmed_keys.clone_from(&newer.confirmed_keys);
        new.known_networks.clone_from(&newer.known_networks);
    }

    let seed = |u: &User| u.mfa.totp.as_ref().map(|t| t.sealed_secret.clone());
    if seed(&new) == seed(before) && seed(&new) != seed(newer) {
        new.mfa.totp.clone_from(&newer.mfa.totp);
    }
    if new.mfa.recovery_hashes == before.mfa.recovery_hashes {
        let codes = &newer.mfa.recovery_hashes;
        new.mfa.recovery_hashes.clone_from(codes);
        new.mfa.codes_count_from = newer.mfa.codes_count_from;
    }
    new.mfa.passkeys = passkeys(newer, before, &new.mfa.passkeys);
    new.card.clone_from(&newer.card);
    new
}

/// The passkeys of `newer`, but for those that are in `before` and not in
/// `after`, and with those that are only in `after`.
fn passkeys(newer: &User, before: &User, after: &[Passkey]) -> Vec<Passkey> {
    let find = |all: &[Passkey], one: &Passkey| {
        let mut all = all.iter();
        all.find(|p| p.credential_id == one.credential_id).cloned()
    };
    let (newer, before) = (&newer.mfa.passkeys, &before.mfa.passkeys);
    let kept = newer.iter().filter_map(|p| match find(after, p) {
        None if find(before, p).is_some() => None,
        None => Some(p.clone()),
        same => same,
    });
    let added = after.iter();
    let added = added.filter(|p| find(newer, p).is_none() && find(before, p).is_none());
    kept.chain(added.cloned()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use iams_audit::{AuditLog, Event, MemorySink};
    use iams_core::TenantId;
    use iams_core::model::{Card, PreviousPassword, TotpEnrollment};

    fn version(serial: u64, change: impl FnOnce(&mut User)) -> User {
        let mut user = User::new(TenantId(Default::default()), "alice".into(), 1);
        user.id = UserId(Default::default());
        user.password_hash = Some("old".into());
        user.mfa.passkeys = vec![passkey("one"), passkey("two")];
        user.card = Card {
            serial,
            ..Card::default()
        };
        change(&mut user);
        user
    }

    fn passkey(id: &str) -> Passkey {
        Passkey {
            credential_id: id.into(),
            public_key: String::new(),
            name: String::new(),
            sign_count: 0,
            synced: false,
            transports: Vec::new(),
            created_at: 1,
            last_used_at: None,
            counts_from: 0,
        }
    }

    /// As the authority writes it. The first ones are from an earlier version.
    fn signed(serial: Option<u64>, target: &str, kind: &str, changes: &[Change]) -> Event {
        let changes: Vec<_> = changes.iter().map(ToString::to_string).collect();
        let event = Event::new("system", "record.signed", Outcome::Success)
            .target(target)
            .detail("kind", kind)
            .detail("changes", changes.join(", "));
        match serial {
            Some(serial) => event.detail("serial", serial),
            None => event,
        }
    }

    fn learn(events: impl IntoIterator<Item = Event>) -> Newest {
        let log = AuditLog::new([1; 32], Box::new(MemorySink::default()), None);
        let records = (100..).zip(events);
        let records: Vec<_> = records.map(|(t, e)| log.record(t, e).unwrap()).collect();
        Newest::on_record(&records)
    }

    #[test]
    fn the_log_says_what_was_taken_away() {
        let [helpdesk, auditor] = [(); 2].map(|()| RoleId::generate());
        let shown = version(5, |u| u.roles = [helpdesk, auditor].into());
        let id = shown.id.to_string();
        let account = |serial, changes: &[Change]| signed(Some(serial), &id, "account", changes);
        let now = |events: Vec<Event>| learn(events).version_of(&shown).unwrap();

        let gone = now(vec![
            account(6, &[Change::Disabled, Change::RoleTaken(helpdesk)]),
            account(7, &[Change::SignedOut]),
            account(8, &[Change::LinksCut]),
            account(9, &[Change::BrowsersForgotten]),
        ]);
        assert_eq!(gone.status, UserStatus::Disabled);
        assert_eq!(gone.roles, [auditor].into());
        assert_eq!(gone.alert_links_after, 102);
        assert_eq!(gone.browsers_since, 9);
        assert_eq!(
            gone.tokens_valid_after, 102,
            "after the second of the event"
        );
        // Given back.
        let back = now(vec![
            account(6, &[Change::Disabled, Change::RoleTaken(helpdesk)]),
            account(7, &[Change::Enabled, Change::RoleGiven(helpdesk)]),
        ]);
        assert_eq!(back, shown);
        // For good before, and until tonight after that. A version from before
        // must not say that it is for good.
        let lent = now(vec![
            account(6, &[Change::RoleTaken(helpdesk)]),
            account(7, &[Change::RoleLent(helpdesk, 999)]),
        ]);
        assert_eq!(lent.roles, [auditor].into());
        // Before the version that the store has.
        assert_eq!(now(vec![account(5, &[Change::Disabled])]), shown);
        // Somebody may have used the account at the last moment.
        let unused = [Change::Unused, Change::SignedOut];
        assert_eq!(now(vec![account(6, &unused)]), shown);
        // Whoever has restored a backup may have nothing but the old ones.
        let new = [
            Change::Password,
            Change::PasskeyRemoved,
            Change::TotpRemoved,
        ];
        assert_eq!(now(vec![account(6, &new)]), shown);
        // Not what it looks like.
        let mut failed = account(6, &[Change::Disabled]);
        failed.outcome = Outcome::Failure;
        let others = [
            signed(None, &id, "account", &[Change::Disabled]),
            signed(Some(6), &id, "role", &[Change::Disabled]),
            failed,
        ];
        for other in others {
            let mut newest = learn([other]);
            assert_eq!(newest.version_of(&shown), Some(shown.clone()));
            assert!(newest.take_unsaved(100).is_empty());
        }
    }

    /// Another instance has signed these. What it says can come in any order.
    #[test]
    fn what_others_have_signed_counts_in_any_order() {
        let [helpdesk, auditor] = [(); 2].map(|()| RoleId::generate());
        let shown = |serial| version(serial, |u| u.roles = [helpdesk, auditor].into());
        let id = shown(5).id;
        let elsewhere = |serial: u64, at: u64, changes: &[Change]| {
            let mut event = signed(Some(serial), &id.to_string(), "account", changes);
            event.action = ELSEWHERE.into();
            event.detail("at", at)
        };
        let events = [
            elsewhere(6, 50, &[Change::Disabled, Change::RoleTaken(helpdesk)]),
            elsewhere(7, 60, &[Change::Enabled]),
            elsewhere(8, 70, &[Change::SignedOut, Change::LinksCut]),
            elsewhere(9, 80, &[Change::RoleGiven(helpdesk)]),
            elsewhere(10, 90, &[Change::RoleTaken(auditor)]),
        ];
        let orders = [[0, 1, 2, 3, 4], [4, 3, 2, 1, 0], [2, 4, 0, 3, 1]];
        for order in orders {
            let newest = learn(order.map(|n: usize| events[n].clone()));
            let now = |serial| newest.version_of(&shown(serial)).unwrap();
            assert_eq!(now(5).status, UserStatus::Active, "{order:?}");
            assert_eq!(now(5).roles, [helpdesk].into(), "{order:?}");
            // By the clock of whoever signed it.
            assert_eq!(
                (now(7).tokens_valid_after, now(7).alert_links_after),
                (71, 70)
            );
            assert_eq!(now(10), shown(10));
            let has_heard = |n, what: &str| newest.has_heard(&id.to_string(), n, what);
            assert!(has_heard(7, "enabled"));
            assert!(!has_heard(7, "disabled") && !has_heard(5, "enabled"));
        }
        let first = learn([events[0].clone()]);
        let now = first.version_of(&shown(5)).unwrap();
        assert_eq!(now.status, UserStatus::Disabled);
        assert_eq!(now.roles, [auditor].into());
        // The next version here is newer than that.
        let mut first = first;
        assert_eq!(first.next_serial(id, 0), 7);
    }

    /// The server of the instance that signed it may have been taken over, and not
    /// save it. But it needs a moment.
    #[test]
    fn others_see_to_it_that_it_is_saved() {
        let log = AuditLog::new([1; 32], Box::new(MemorySink::default()), None);
        let hear = |newest: &mut Newest, changes: &[Change]| {
            let id = version(5, |_| {}).id.to_string();
            let mut event = signed(Some(6), &id, "account", changes);
            event.action = ELSEWHERE.into();
            newest.hear(&log.record(100, event.detail("at", 90)).unwrap());
        };
        let mut newest = Newest::default();
        hear(&mut newest, &[Change::Enabled]);
        assert!(newest.take_unsaved(999).is_empty());
        hear(&mut newest, &[Change::Disabled]);
        assert!(newest.take_unsaved(100 + SAVED_WITHIN_SECS - 1).is_empty());
        let user = version(5, |_| {}).id;
        assert_eq!(newest.take_unsaved(100 + SAVED_WITHIN_SECS), [user]);
        assert!(newest.take_unsaved(999).is_empty());
        // If the store has got it, nobody needs an older one, whatever was in it.
        newest.is_saved_elsewhere(user, 6, 100);
        assert_eq!(newest.version_of(&version(5, |_| {})), None);
        assert!(newest.version_of(&version(6, |_| {})).is_some());
    }

    /// Whether there is more to say about an account goes by what the store had, and by
    /// what the log says.
    #[test]
    fn it_knows_which_versions_are_not_the_last() {
        let disabled = |user: UserId| {
            let changes = [Change::Disabled];
            learn([signed(Some(7), &user.to_string(), "account", &changes)])
        };
        let mut newest = Newest::default();
        let (five, six) = (version(5, |_| {}), version(6, |_| {}));
        let user = five.id;
        assert!(!newest.has_changed(user, 5) && !newest.look_at(&five).replaced);
        newest.is_saved_elsewhere(user, 6, 100);
        assert!(newest.has_changed(user, 5) && newest.look_at(&five).replaced);
        assert!(!newest.has_changed(user, 6) && !newest.look_at(&six).replaced);
        let newest = disabled(user);
        assert!(newest.has_changed(user, 6) && !newest.has_changed(user, 7));
        for shown in [&five, &six] {
            assert_eq!(newest.look_at(shown).user.status, UserStatus::Disabled);
        }
    }

    /// Whoever can write to the store can't fill the log with it.
    #[test]
    fn so_many_older_versions_are_on_record() {
        let mut newest = Newest::default();
        let mut shown = |id: UserId, now: u64| {
            let mut user = version(5, |_| {});
            user.id = id;
            newest.is_saved_elsewhere(id, 6, 100);
            newest.is_put_back(&user, now)
        };
        let ids = [(); MOST_OUTDATED + 5].map(|()| UserId::generate());
        let count = |shown: &mut dyn FnMut(UserId, u64) -> Option<u64>, now| {
            let on_record = ids.iter().filter_map(|id| shown(*id, now));
            on_record.inspect(|had| assert_eq!(*had, 6)).count()
        };
        assert_eq!(count(&mut shown, 159), 0);
        assert_eq!(count(&mut shown, 160), MOST_OUTDATED);
        assert_eq!(count(&mut shown, 160 + OUTDATED_EVERY_SECS - 1), 0);
        assert_eq!(count(&mut shown, 160 + OUTDATED_EVERY_SECS), MOST_OUTDATED);
        // Nor is the version that was saved an older one.
        let last = version(6, |_| {});
        newest.is_saved_elsewhere(last.id, 6, 100);
        assert_eq!(newest.is_put_back(&last, 99_999), None);
    }

    /// The list of what is in the store shows them all, whoever uses them.
    #[test]
    fn it_finds_those_that_were_put_back() {
        let mut newest = Newest::default();
        let (old, new) = (version(5, |_| {}), version(6, |_| {}));
        let there = |user: &User| {
            let of = |id: String| Listed {
                id,
                serial: user.card.serial,
                signature: String::new(),
            };
            [
                (RecordKind::Account, of(user.id.to_string())),
                (RecordKind::Account, of("something else".into())),
                (RecordKind::Role, of(user.id.to_string())),
            ]
        };
        let put_back = PutBack {
            id: old.id,
            had: 6,
            since: 100,
        };
        assert!(newest.find_put_back(&there(&old), 1000).is_empty());
        newest.note_saved(&new, 100);
        assert!(newest.find_put_back(&there(&new), 1000).is_empty());
        assert!(newest.find_put_back(&there(&old), 159).is_empty());
        for _ in 0..2 {
            assert_eq!(newest.find_put_back(&there(&old), 160), [put_back]);
        }
        // Only what is on record isn't news any more.
        newest.is_told_of(&old, 160);
        assert_eq!(newest.find_put_back(&there(&old), 160), [put_back]);
        assert_eq!(newest.is_put_back(&old, 160), Some(6));
        newest.is_told_of(&old, 160);
        assert!(newest.find_put_back(&there(&old), 160).is_empty());
        let later = 160 + 2 * OUTDATED_EVERY_SECS;
        assert_eq!(newest.is_put_back(&old, later), None);
        // Until it was there again.
        assert!(newest.find_put_back(&there(&new), later).is_empty());
        assert_eq!(newest.find_put_back(&there(&old), later), [put_back]);
        newest.is_known(&[put_back]);
        assert_eq!(newest.is_put_back(&old, later), None);
        // Or the store had an even newer one.
        newest.is_saved_elsewhere(old.id, 7, later);
        assert_eq!(newest.is_put_back(&old, later + READ_BEFORE_SECS), Some(7));
    }

    /// Others are told of a version when the store has got it, and once.
    #[test]
    fn it_knows_what_others_should_not_accept_any_more() {
        let mut newest = Newest::default();
        let id = version(6, |_| {}).id;
        assert!(!newest.is_saved_here(id, 6), "it took nothing away");
        newest.has_taken_away(&version(6, |_| {}), &version(5, |_| {}));
        assert!(!newest.is_saved_here(id, 5));
        assert!(newest.is_saved_here(id, 6));
        assert!(!newest.is_saved_here(id, 6));
        // Something else was changed at the same moment, on top of it.
        newest.has_taken_away(&version(7, |_| {}), &version(5, |_| {}));
        assert!(newest.is_saved_here(id, 8));
    }

    /// Whoever saves something first wins, but nothing gets lost.
    #[test]
    fn a_change_from_elsewhere_at_the_same_moment_is_kept_as_well() {
        let role = RoleId::generate();
        let by = |serial, who: &str, change: &dyn Fn(&mut User)| {
            version(serial, |u| {
                u.roles = [role].into();
                change(u);
                u.card.signature = who.into();
                // Nobody signs that, so it comes from the store.
                u.updated_at = 1;
            })
        };
        let base = by(50, "both", &|_| {});
        let mine = by(100, "here", &|u| {
            u.alert_links_after = 70;
            u.end_session("mine", 999, 100);
            u.take_role(role);
        });
        let signed_from = |newest: &mut Newest, user: &User, shown: &User| {
            newest.is_signed_here(user);
            newest.has_taken_away(user, shown);
        };
        let theirs = |u: &mut User| {
            u.status = UserStatus::Disabled;
            u.password_hash = Some("theirs".into());
            u.tokens_valid_after = 80;
            u.end_session("theirs", 999, 100);
            u.attempts.failed_logins = 3;
        };
        // Whatever number it has.
        for serial in [99, 100, 101] {
            let mut newest = Newest::default();
            signed_from(&mut newest, &mine, &base);
            assert_eq!(newest.version_of(&base), Some(mine.clone()));
            let theirs = by(serial, "elsewhere", &theirs);
            let both = newest.version_of(&theirs).unwrap();
            assert_eq!(both.status, UserStatus::Disabled, "{serial}");
            assert_eq!(both.password_hash.as_deref(), Some("theirs"));
            assert_eq!((both.alert_links_after, both.tokens_valid_after), (70, 80));
            assert!(both.has_ended("mine") && both.has_ended("theirs"));
            assert!(both.roles.is_empty());
            assert_eq!(both.attempts.failed_logins, 3, "of the store");
            assert_eq!(both.card.serial, serial.max(100));

            // The next one is made from both, and signed here. Nobody has saved it.
            let next = newest.next_serial(mine.id, both.card.serial + 1);
            let mut signed = both.clone();
            signed.card = by(next, "here", &|_| {}).card;
            signed_from(&mut newest, &signed, &theirs);
            for older in [&base, &mine, &theirs] {
                let mut now = newest.version_of(older).unwrap();
                now.attempts.clone_from(&signed.attempts);
                assert_eq!(now, signed, "{serial}");
            }
            // And they change something else.
            let more = by(next, "elsewhere", &|u| {
                theirs_and_name(u, &theirs);
            });
            let all = newest.version_of(&more).unwrap();
            assert_eq!(all.display_name.as_deref(), Some("Alice"));
            assert!(all.alert_links_after == 70 && all.roles.is_empty());
            assert!(all.has_ended("mine"));
            // The server may have lost the mark on the way.
            for mark in [None, Some("made up".to_string())] {
                let mut other = signed.clone();
                other.card.mark = mark;
                assert_eq!(newest.version_of(&other).unwrap(), other);
            }
            // Once the store has it, that is all.
            newest.note_saved(&signed, 100);
            assert_eq!(newest.version_of(&signed), Some(signed.clone()));
            assert_eq!(newest.version_of(&mine), None);
        }
    }

    fn theirs_and_name(u: &mut User, theirs: &User) {
        let card = u.card.clone();
        *u = theirs.clone();
        (u.card, u.display_name) = (card, Some("Alice".into()));
    }

    fn hears(newest: &mut Newest, serial: u64, change: Change) {
        let log = AuditLog::new([1; 32], Box::new(MemorySink::default()), None);
        let id = version(0, |_| {}).id.to_string();
        let mut event = signed(Some(serial), &id, "account", &[change]);
        event.action = ELSEWHERE.into();
        newest.hear(&log.record(100, event.detail("at", 90)).unwrap());
    }

    /// Once both changes are together, what others do goes on from there.
    #[test]
    fn what_others_do_after_that_counts_and_what_was_before_does_not() {
        let [here, there] = [(); 2].map(|()| RoleId::generate());
        let base = version(50, |u| u.roles = [here, there].into());
        let mine = version(100, |u| u.roles = [there].into());
        // They change it twice. Only the second time is the same moment.
        let before = version(60, |u| {
            u.roles = [here, there].into();
            u.display_name = Some("Alice".into());
        });
        let theirs = version(99, |u| {
            u.roles = [here].into();
            u.display_name = Some("Alice".into());
            u.status = UserStatus::Disabled;
        });
        let mut newest = Newest::default();
        newest.is_signed_here(&mine);
        newest.has_taken_away(&mine, &base);
        let mut both = newest.version_of(&theirs).unwrap();
        assert!(both.roles.is_empty());
        both.card.serial = 101;
        newest.is_signed_here(&both);
        newest.has_taken_away(&both, &theirs);
        assert_eq!(newest.version_of(&before), Some(both.clone()), "older");
        // Nobody has saved that, and they give back what they took.
        let back = version(105, |u| {
            u.roles = [here, there].into();
            (u.status, u.enabled_at) = (UserStatus::Active, 105);
        });
        let now = newest.version_of(&back).unwrap();
        assert_eq!((now.status, now.enabled_at), (UserStatus::Active, 105));
        assert_eq!(now.roles, [there].into());
        assert_eq!(now.card.serial, 105);
    }

    /// Others have enabled the account again, and that hasn't got around yet.
    #[test]
    fn the_version_of_others_has_what_they_have_signed_before() {
        let mut newest = Newest::default();
        let (base, mine) = (
            version(50, |_| {}),
            version(100, |u| u.alert_links_after = 7),
        );
        newest.is_signed_here(&mine);
        newest.has_taken_away(&mine, &base);
        hears(&mut newest, 60, Change::Disabled);
        let status = |shown: &User| newest.version_of(shown).unwrap().status;
        assert_eq!(status(&base), UserStatus::Disabled);
        assert_eq!(
            status(&version(99, |u| u.enabled_at = 80)),
            UserStatus::Active
        );
    }

    /// Something else was changed here after that, which takes nothing away. The
    /// server hasn't said that it has saved it.
    #[test]
    fn a_later_change_from_here_has_the_earlier_one_in_it() {
        let role = RoleId::generate();
        let base = version(50, |u| u.roles = [role].into());
        let mine = version(100, |_| {});
        let back = version(101, |u| u.roles = [role].into());
        let mut newest = Newest::default();
        newest.is_signed_here(&mine);
        newest.has_taken_away(&mine, &base);
        newest.is_signed_here(&back);
        assert_eq!(newest.version_of(&back), Some(back.clone()));
        assert_eq!(newest.version_of(&base), Some(mine));
    }

    /// The server can't hide what others have taken away by not saving something.
    #[test]
    fn what_others_say_counts_for_what_is_not_saved_here() {
        let hear = |newest: &mut Newest, serial| hears(newest, serial, Change::Disabled);
        let status = |newest: &Newest, shown: &User| newest.version_of(shown).unwrap().status;
        let (base, mine) = (
            version(50, |_| {}),
            version(100, |u| u.tokens_valid_after = 7),
        );
        // Signed before the one here, but nobody here knew.
        for serial in [99, 100, 101] {
            let mut newest = Newest::default();
            newest.is_signed_here(&mine);
            newest.has_taken_away(&mine, &base);
            assert_eq!(status(&newest, &base), UserStatus::Active);
            hear(&mut newest, serial);
            assert_eq!(status(&newest, &base), UserStatus::Disabled, "{serial}");
            assert_eq!(newest.version_of(&base).unwrap().tokens_valid_after, 7);
        }
        // Known, and enabled again after that.
        let mut newest = Newest::default();
        hear(&mut newest, 60);
        let again = version(100, |u| u.enabled_at = 100);
        newest.is_signed_here(&again);
        newest.has_taken_away(&again, &base);
        assert_eq!(status(&newest, &base), UserStatus::Active);
        // Also if there was something that nobody had saved.
        hear(&mut newest, 101);
        assert_eq!(status(&newest, &base), UserStatus::Disabled);
        let again = version(102, |u| u.enabled_at = 102);
        newest.is_signed_here(&again);
        newest.has_taken_away(&again, &base);
        assert_eq!(status(&newest, &base), UserStatus::Active);
    }

    /// The oldest ones are forgotten, and count as old.
    #[test]
    fn nobody_fills_the_memory_with_changes_that_are_not_saved() {
        let base = version(50, |_| {});
        let mut newest = Newest::default();
        let own = |n: u64| version(n, |u| u.password_hash = Some(n.to_string()));
        for n in 100..100 + 3 * MOST_OWN as u64 {
            newest.is_signed_here(&own(n));
            newest.has_taken_away(&own(n), &base);
        }
        let unsaved = &newest.unsaved[&base.id];
        assert_eq!(unsaved.own.len(), MOST_OWN);
        let last = own(99 + 3 * MOST_OWN as u64);
        for older in [base, own(100), own(250), own(398)] {
            assert_eq!(newest.version_of(&older), Some(last.clone()));
        }
    }

    #[test]
    fn the_server_is_reminded_of_all_of_them() {
        let events = (0..AT_ONCE as u64 + 100).map(|n| {
            let id = UserId::generate().to_string();
            signed(Some(n + 1), &id, "account", &[Change::Disabled])
        });
        let mut newest = learn(events);
        let counts = [(); 3].map(|()| newest.take_unsaved(100).len());
        assert_eq!(counts, [AT_ONCE, 100, 0]);
        // Until it has saved what was signed since the start.
        let user = version(9, |u| u.status = UserStatus::Disabled);
        newest.has_taken_away(&user, &version(7, |_| {}));
        for _ in 0..2 {
            assert_eq!(newest.take_unsaved(100), [user.id]);
        }
        newest.note_saved(&version(8, |_| {}), 100);
        assert_eq!(newest.take_unsaved(100), [user.id]);
        newest.note_saved(&user, 100);
        assert!(newest.take_unsaved(100).is_empty());
        assert_eq!(newest.version_of(&version(8, |_| {})), None);
    }

    #[test]
    fn serial_numbers_only_grow() {
        let id = version(0, |_| {}).id;
        let mut newest = learn([signed(Some(500), &id.to_string(), "account", &[])]);
        assert_eq!(newest.next_serial(id, 7), 501);
        assert_eq!(newest.next_serial(id, 7), 502);
        assert_eq!(newest.next_serial(id, 900), 900);
        assert_eq!(newest.next_serial(UserId::generate(), 7), 7);
    }

    /// Two changes that begin with the same version both count.
    #[test]
    fn a_change_is_made_to_the_newest_version() {
        let [old, taken, given] = [(); 3].map(|()| RoleId::generate());
        let before = version(5, |u| u.roles = [old, taken].into());
        let newer = version(6, |u| {
            u.roles = [old].into();
            u.status = UserStatus::Disabled;
            u.password_hash = Some("new".into());
            u.previous_password = Some(PreviousPassword {
                hash: "old".into(),
                until: 99,
            });
            u.email = Some("new@acme.example".into());
            u.tokens_valid_after = 50;
            u.mfa.passkeys.remove(0);
            u.mfa.recovery_hashes = vec!["new".into()];
        });
        let make = |change: &dyn Fn(&mut User)| {
            let mut after = before.clone();
            change(&mut after);
            on_top_of(&newer, &before, after)
        };
        assert_eq!(make(&|_| {}), newer);
        // Nobody signs these, so the server knows best.
        let counted = make(&|u| (u.version, u.attempts.failed_logins) = (3, 2));
        assert_eq!((counted.version, counted.attempts.failed_logins), (3, 2));

        let app = TotpEnrollment {
            sealed_secret: "app".into(),
            last_used_step: None,
            enrolled_at: 1,
            counts_from: 0,
        };
        let more = make(&|u| {
            u.roles.remove(&old);
            u.roles.insert(given);
            u.mfa.totp = Some(app.clone());
            u.mfa.passkeys.push(passkey("three"));
            u.tokens_valid_after = 40;
        });
        assert_eq!(more.roles, [given].into(), "nor is the taken one back");
        assert_eq!(more.status, UserStatus::Disabled);
        assert_eq!(more.mfa.totp, Some(app));
        let ids = more.mfa.passkeys.iter().map(|p| &*p.credential_id);
        assert_eq!(ids.collect::<Vec<_>>(), ["two", "three"]);
        assert_eq!(more.tokens_valid_after, 50);

        // Each role comes with its end.
        let lent = make(&|u| {
            u.give_role(given, Some(70));
            u.take_role(old);
        });
        assert_eq!(lent.roles, [given].into());
        assert_eq!(lent.role_ends, [(given, 70)].into());
        let mut newest = newer.clone();
        newest.give_role(given, Some(70));
        let kept = on_top_of(&newest, &before, before.clone());
        assert_eq!(kept.roles, [old, given].into());
        assert_eq!(kept.role_ends, [(given, 70)].into());
        // Given again after it had ended.
        let mut ended = before.clone();
        ended.give_role(old, Some(40));
        let mut again = ended.clone();
        again.give_role(old, Some(80));
        newest.give_role(old, Some(40));
        let again = on_top_of(&newest, &ended, again);
        assert_eq!(again.role_ends, [(given, 70), (old, 80)].into());
        // And with what operators have signed for it, but only for as long as it is there.
        let approved = |user: &User, role, text: &str| {
            let mut user = user.clone();
            user.give_role(role, None);
            user.appointments.insert(role, text.into());
            user
        };
        let (mine, theirs) = (approved(&before, given, "a"), approved(&before, given, "b"));
        let made = on_top_of(&newer, &before, mine.clone());
        assert_eq!(made.appointments, [(given, "a".to_string())].into());
        let kept = on_top_of(&theirs, &before, before.clone());
        assert_eq!(kept.appointments, [(given, "b".to_string())].into());
        let mut without = mine.clone();
        without.take_role(given);
        let gone = on_top_of(&theirs, &mine, without);
        assert!(gone.appointments.is_empty() && !gone.roles.contains(&given));

        // Browsers that both, one or none of them had forgotten.
        let with = |user: &User, since: u64, browser: &str| {
            let mut user = user.clone();
            user.browsers_since = since;
            user.known_devices.clear();
            user.remember_device(browser, 1);
            user.confirmed_keys.clone_from(&user.known_devices);
            user.known_networks.clear();
            user.remember_network(browser, 1);
            user
        };
        let (before, newer) = (with(&before, 3, "old"), with(&newer, 8, "new"));
        let none = on_top_of(&newer, &before, with(&before, 3, "old"));
        assert_eq!(none.browsers_since, 8);
        assert_eq!(none.known_devices, newer.known_devices);
        assert_eq!(none.confirmed_keys, newer.confirmed_keys);
        assert_eq!(none.known_networks, newer.known_networks);
        let after = with(&before, 4, "newest");
        let both = on_top_of(&newer, &before, after.clone());
        assert_eq!(both.browsers_since, 9);
        assert_eq!(both.known_devices, after.known_devices);
        assert_eq!(both.confirmed_keys, after.confirmed_keys);
        assert_eq!(both.known_networks, after.known_networks);
        let mut newer = newer;
        newer.browsers_since = 3;
        assert_eq!(on_top_of(&newer, &before, after).browsers_since, 4);
        assert_eq!(more.password_hash, newer.password_hash);
        assert_eq!(more.previous_password, newer.previous_password);
        assert_eq!(more.card, newer.card);

        let without = make(&|u| u.mfa.passkeys.clear());
        assert!(without.mfa.passkeys.is_empty());
        let on = make(&|u| u.email = Some("third@acme.example".into()));
        assert_eq!(on.email.as_deref(), Some("third@acme.example"));
        // Replaced twice: the oldest password is the one that was known.
        let twice = make(&|u| {
            u.password_hash = Some("newest".into());
            u.previous_password = Some(PreviousPassword {
                hash: "old".into(),
                until: 120,
            });
        });
        assert_eq!(twice.password_hash.as_deref(), Some("newest"));
        assert_eq!(twice.previous_password, newer.previous_password);
    }
}
