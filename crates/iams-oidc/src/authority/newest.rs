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

use std::collections::{BTreeSet, HashMap};

use iams_audit::{Outcome, Record};
use iams_core::model::{Passkey, User, UserStatus};
use iams_core::{RoleId, UserId};

use super::records::Change;

/// The server gets so many accounts at once to look after.
const AT_ONCE: usize = 500;

/// Versions of accounts and applications.
#[derive(Debug, Default)]
pub(super) struct Newest {
    accounts: HashMap<UserId, Account>,
    /// Versions that take something away and that nobody has saved yet, as far
    /// as the server says.
    unsaved: HashMap<UserId, User>,
    /// Applications with a new secret, and the serial number it came with.
    secrets: HashMap<String, u64>,
    /// Accounts in the audit log that may have to be brought up to date.
    behind: Vec<UserId>,
}

/// What is known about the versions of an account.
#[derive(Debug, Default)]
struct Account {
    /// The largest serial number so far.
    signed: u64,
    /// This one has been saved, so nobody needs an older one.
    saved: u64,
    on_record: Option<Taken>,
}

/// What was taken away from an account, going by the audit log.
#[derive(Debug, Default)]
struct Taken {
    /// Later versions say so themselves.
    serial: u64,
    disabled: bool,
    signed_out: u64,
    links_cut: u64,
    /// Larger than what any browser from before was signed for.
    browsers_since: u64,
    roles: BTreeSet<RoleId>,
}

impl Taken {
    fn from(&self, shown: &User) -> User {
        let mut left = shown.clone();
        if self.disabled {
            left.status = UserStatus::Disabled;
        }
        for role in &self.roles {
            left.take_role(*role);
        }
        left.tokens_valid_after = left.tokens_valid_after.max(self.signed_out);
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
        let behind = behind.filter(|(_, a)| a.on_record.is_some());
        newest.behind = behind.map(|(id, _)| *id).collect();
        newest
    }

    fn learn_from(&mut self, record: &Record) {
        // The server can record that something went wrong, but not that a
        // record was signed.
        if record.action != "record.signed" || record.outcome != Outcome::Success {
            return;
        }
        let detail = |name: &str| record.details.get(name).map(String::as_str);
        // Earlier versions left out the number. Whatever has happened to the
        // store since then, people have got used to it.
        let serial = detail("serial").and_then(|s| s.parse::<u64>().ok());
        let (Some(target), Some(serial)) = (&record.target, serial) else {
            return;
        };
        let changes = || detail("changes").unwrap_or_default().split(", ");
        let is = |change: &str, what: Change| change == what.to_string();
        if detail("kind") == Some("application") {
            if changes().any(|c| ["secret", "keys", "networks"].contains(&c)) {
                self.secrets.insert(target.clone(), serial);
            }
            return;
        }
        let Ok(id) = target.parse::<UserId>() else {
            return;
        };
        if detail("kind") != Some("account") {
            return;
        }
        let account = self.accounts.entry(id).or_default();
        account.signed = account.signed.max(serial);
        // If somebody has used the account at the last moment, nothing came of
        // it.
        if changes().any(|c| is(c, Change::Unused)) {
            return;
        }
        for change in changes() {
            let mut taken = account.on_record.take().unwrap_or_default();
            let role = |prefix| change.strip_prefix(prefix)?.parse::<RoleId>().ok();
            if is(change, Change::Disabled) {
                (taken.disabled, taken.serial) = (true, serial);
            } else if is(change, Change::Enabled) {
                taken.disabled = false;
            } else if is(change, Change::SignedOut) {
                // Including tokens of that very second.
                (taken.signed_out, taken.serial) = (record.ts.saturating_add(1), serial);
            } else if is(change, Change::LinksCut) {
                (taken.links_cut, taken.serial) = (record.ts, serial);
            } else if is(change, Change::BrowsersForgotten) {
                (taken.browsers_since, taken.serial) = (serial, serial);
            } else if let Some(role) = role(Change::ROLE_TAKEN) {
                taken.roles.insert(role);
                taken.serial = serial;
            } else if let Some(role) = role(Change::ROLE_GIVEN) {
                // Not if it was only lent: in a version from before it was taken,
                // the account may have it for good.
                taken.roles.remove(&role);
            }
            account.on_record = Some(taken).filter(|t| t.serial > 0);
        }
    }

    /// The account that the server shows, as it is now. Nothing if this version
    /// has been replaced for good: the store has a newer one.
    pub(super) fn version_of(&self, shown: &User) -> Option<User> {
        let serial = shown.card.serial;
        if let Some(newer) = self.unsaved.get(&shown.id)
            && serial < newer.card.serial
        {
            return Some(on_top_of(newer, shown, shown.clone()));
        }
        let Some(account) = self.accounts.get(&shown.id) else {
            return Some(shown.clone());
        };
        if serial < account.saved {
            return None;
        }
        let taken = account.on_record.as_ref().filter(|t| serial < t.serial);
        Some(taken.map_or_else(|| shown.clone(), |t| t.from(shown)))
    }

    /// The serial number for the next version of an account: larger than that of
    /// any version so far, or one of those could pass for the newest later.
    pub(super) fn next_serial(&mut self, id: UserId, at_least: u64) -> u64 {
        let account = self.accounts.entry(id).or_default();
        account.signed = at_least.max(account.signed.saturating_add(1));
        account.signed
    }

    /// The server gets this version, and has to save it. From now on, no older
    /// one counts.
    pub(super) fn has_taken_away(&mut self, user: &User) {
        self.unsaved.insert(user.id, user.clone());
    }

    /// The server says that it has saved this version.
    pub(super) fn note_saved(&mut self, user: &User) {
        let serial = user.card.serial;
        let account = self.accounts.entry(user.id).or_default();
        account.saved = account.saved.max(serial);
        let unsaved = self.unsaved.get(&user.id);
        if unsaved.is_some_and(|newest| newest.card.serial <= serial) {
            self.unsaved.remove(&user.id);
        }
    }

    /// Accounts that the server has not saved, or may not have saved before the
    /// start.
    pub(super) fn take_unsaved(&mut self) -> Vec<UserId> {
        let mut accounts: Vec<_> = self.unsaved.keys().copied().take(AT_ONCE).collect();
        let rest = self.behind.len().saturating_sub(AT_ONCE);
        accounts.extend(self.behind.split_off(rest));
        accounts
    }

    /// The secret or the keys of an application were replaced, or are only good in
    /// other networks from now on.
    pub(super) fn has_new_secret(&mut self, client_id: &str, serial: u64) {
        self.secrets.insert(client_id.to_string(), serial);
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
    let role = |u: &User, r: &RoleId| {
        let has = u.roles.contains(r);
        has.then(|| u.role_ends.get(r).copied())
    };
    let mut roles = newer.clone();
    for r in before.roles.union(&new.roles) {
        match (role(before, r), role(&new, r)) {
            (had, has) if had == has => {}
            (_, Some(until)) => roles.give_role(*r, until),
            (_, None) => {
                roles.take_role(*r);
            }
        }
    }
    (new.roles, new.role_ends) = (roles.roles, roles.role_ends);
    new.tokens_valid_after = new.tokens_valid_after.max(newer.tokens_valid_after);
    new.alert_links_after = new.alert_links_after.max(newer.alert_links_after);
    if new.browsers_since != before.browsers_since {
        // Forgotten once more.
        new.browsers_since = newer.browsers_since.saturating_add(1);
    } else if newer.browsers_since != before.browsers_since {
        new.browsers_since = newer.browsers_since;
        new.known_devices.clone_from(&newer.known_devices);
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
            assert!(newest.take_unsaved().is_empty());
        }
    }

    #[test]
    fn the_server_is_reminded_of_all_of_them() {
        let events = (0..AT_ONCE as u64 + 100).map(|n| {
            let id = UserId::generate().to_string();
            signed(Some(n + 1), &id, "account", &[Change::Disabled])
        });
        let mut newest = learn(events);
        let counts = [(); 3].map(|()| newest.take_unsaved().len());
        assert_eq!(counts, [AT_ONCE, 100, 0]);
        // Until it has saved what was signed since the start.
        let user = version(9, |u| u.status = UserStatus::Disabled);
        newest.has_taken_away(&user);
        for _ in 0..2 {
            assert_eq!(newest.take_unsaved(), [user.id]);
        }
        newest.note_saved(&version(8, |_| {}));
        assert_eq!(newest.take_unsaved(), [user.id]);
        newest.note_saved(&user);
        assert!(newest.take_unsaved().is_empty());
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

        // Browsers that both, one or none of them had forgotten.
        let with = |user: &User, since: u64, browser: &str| {
            let mut user = user.clone();
            user.browsers_since = since;
            user.known_devices.clear();
            user.remember_device(browser, 1);
            user.known_networks.clear();
            user.remember_network(browser, 1);
            user
        };
        let (before, newer) = (with(&before, 3, "old"), with(&newer, 8, "new"));
        let none = on_top_of(&newer, &before, with(&before, 3, "old"));
        assert_eq!(none.browsers_since, 8);
        assert_eq!(none.known_devices, newer.known_devices);
        assert_eq!(none.known_networks, newer.known_networks);
        let after = with(&before, 4, "newest");
        let both = on_top_of(&newer, &before, after.clone());
        assert_eq!(both.browsers_since, 9);
        assert_eq!(both.known_devices, after.known_devices);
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
