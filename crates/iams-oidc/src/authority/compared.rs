//! What was signed, going by the audit log, compared with what a store or a backup has.
//!
//! Every record has a serial number, and the log says which ones there were and what
//! was different each time. So it shows what is missing, what is older than it should
//! be, and what was changed since a certain time: since somebody broke in, for example.
//! It doesn't say what the records looked like.

use std::collections::BTreeMap;

use iams_audit::{Event, Outcome, Record};
use iams_core::Contents;
pub use iams_core::store::RecordKind as Kind;

use super::newest::{ELSEWHERE, SIGNED};
use super::records::{self, Change};

/// In the audit log: what people call a record that was signed.
pub(super) const NAME: &str = "name";
/// `iams sign-records`, or an update.
pub const RECORDS_SIGNED: &str = "system.records_signed";
/// `iams enable-account`.
pub const ACCOUNT_ENABLED: &str = "system.account_enabled";
/// Somebody knows that the store lacks what the log says it had: after going on from a
/// backup, or because they have taken it out themselves. See [`accepted`].
pub const STORE_ACCEPTED: &str = "system.store_accepted";
/// So many go into one line of the log.
pub(super) const IN_ONE_EVENT: usize = 100;

/// A line of the log that says that something was signed.
pub(super) struct Signing<'a> {
    pub(super) kind: Kind,
    pub(super) id: &'a str,
    pub(super) serial: u64,
    /// By the clock of whoever has signed it.
    pub(super) at: u64,
    pub(super) changes: &'a str,
    pub(super) name: Option<&'a str>,
}

impl<'a> Signing<'a> {
    pub(super) fn of(record: &'a Record) -> Option<Self> {
        if !Self::is_one(record) {
            return None;
        }
        let detail = |name: &str| record.details.get(name).map(String::as_str);
        let at = detail("at").and_then(|at| at.parse().ok());
        Some(Self {
            kind: Kind::parse(detail("kind")?)?,
            id: record.target.as_deref()?,
            serial: detail("serial")?.parse().ok()?,
            at: at
                .filter(|_| record.action == ELSEWHERE)
                .unwrap_or(record.ts),
            changes: detail("changes").unwrap_or_default(),
            name: detail(NAME),
        })
    }

    /// Also if it isn't clear what was signed.
    fn is_one(record: &Record) -> bool {
        [SIGNED, ELSEWHERE].contains(&&*record.action) && record.outcome == Outcome::Success
    }
}

/// Of which records this shows that the store has had them: somebody has used or changed
/// them. Nothing if it is about signing.
pub(super) fn seen_in(record: &Record) -> impl Iterator<Item = &String> {
    let is_other = !Signing::is_one(record) && record.action != crate::defence::APPLICATION_ACCESS;
    let all = record.target.iter().chain([&record.actor]);
    all.filter(move |_| is_other)
}

/// Lines for the log that say that somebody knows of this. What is `found` later is news
/// again.
pub fn accepted(found: &[Finding]) -> Vec<Event> {
    let mut events = Vec::new();
    for kind in Kind::ALL {
        let of = |is_there: bool| {
            let found = found.iter().filter(move |f| f.kind == kind);
            let found = found.filter(move |f| (f.what == Difference::Older) == is_there);
            found.collect::<Vec<_>>()
        };
        for some in of(false).chunks(IN_ONE_EVENT) {
            let ids: Vec<_> = some.iter().map(|f| f.id.as_str()).collect();
            let event = Event::new("system", STORE_ACCEPTED, Outcome::Success);
            let event = event.detail("kind", kind).detail("what", "gone");
            events.push(event.detail("ids", ids.join(" ")));
        }
        for some in of(true).chunks(IN_ONE_EVENT) {
            // An ID can't have a space in it.
            let ids = some.iter().map(|f| format!("{}={}", f.id, f.serial));
            let event = Event::new("system", STORE_ACCEPTED, Outcome::Success);
            let event = event.detail("kind", kind).detail("what", "older");
            events.push(event.detail("ids", ids.collect::<Vec<_>>().join(" ")));
        }
    }
    events
}

/// What such a line is about: IDs, and the version that counts from then on, if there is
/// one.
pub(super) fn ids_in(record: &Record) -> Vec<(Kind, String, Option<u64>)> {
    let detail = |name: &str| record.details.get(name).map(String::as_str);
    let Some(kind) = detail("kind").and_then(Kind::parse) else {
        return Vec::new();
    };
    let is_older = detail("what") == Some("older");
    let ids = detail("ids").unwrap_or_default().split_ascii_whitespace();
    let ids = ids.filter_map(|id| match is_older {
        true => {
            let (id, serial) = id.rsplit_once('=')?;
            Some((kind, id.to_string(), Some(serial.parse().ok()?)))
        }
        false => Some((kind, id.to_string(), None)),
    });
    ids.collect()
}

/// Something was signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    /// The how-manyth it is. Never smaller than the time.
    pub serial: u64,
    /// Unix time, by the clock of the authority.
    pub at: u64,
    /// Who made the change: the ID of an account, or `system`.
    pub by: String,
    /// What was different, separated by commas.
    pub changes: String,
}

impl Version {
    /// Whether this may be the work of somebody who wants to get in. Closing a door
    /// is not.
    fn may_let_in(&self) -> bool {
        let closes = [
            Change::PreviousPassword,
            Change::PreviousPasswordExpired,
            Change::Disabled,
            Change::Unused,
            Change::NotForEmergencies,
            Change::SignedOut,
            Change::SessionEnded,
            Change::LinksCut,
            Change::BrowsersForgotten,
        ]
        .map(|c| c.to_string());
        let is_harmless = |change: &str| {
            closes.iter().any(|c| c == change)
                || change.starts_with(Change::ROLE_TAKEN)
                || [records::CODE_USED, records::TAKEN_BEFORE].contains(&change)
        };
        !self.changes.split(", ").all(is_harmless)
    }
}

/// How a record that is there, or should be, differs from what the log says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Difference {
    /// There was one, and it is gone. Nobody can delete one in IAMS.
    Gone,
    /// It was signed, and nothing shows that it was ever saved.
    NeverSeen,
    /// There are later versions than the one that is there.
    Older,
    /// Somebody may have used it to get in: it was signed since a certain time.
    Recent,
}

/// One of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// What sort of record.
    pub kind: Kind,
    /// Its ID.
    pub id: String,
    /// What people call it, if that is known.
    pub name: Option<String>,
    /// What is the matter.
    pub what: Difference,
    /// The version that is there, or 0.
    pub serial: u64,
    /// The versions that this is about, the earliest first.
    pub versions: Vec<Version>,
}

/// What is known about one record.
#[derive(Debug, Default)]
struct Past {
    name: Option<String>,
    /// By serial number. Two instances can have used the same.
    versions: BTreeMap<u64, Vec<Version>>,
    was_there: bool,
    /// Somebody knows that it is gone.
    is_given_up: bool,
}

/// Everything that audit logs say about it.
#[derive(Debug, Default)]
pub struct History {
    records: BTreeMap<(Kind, String), Past>,
    /// When `iams sign-records` or an update has signed what was there. The log doesn't
    /// say which records that were.
    signed_all: Vec<u64>,
}

/// One record as it is there.
struct Present {
    kind: Kind,
    id: String,
    name: String,
    serial: u64,
    created_at: u64,
}

fn all(contents: &Contents) -> Vec<Present> {
    let users = contents.users.iter().map(|u| Present {
        kind: Kind::Account,
        id: u.id.to_string(),
        name: u.username.clone(),
        serial: u.card.serial,
        created_at: u.created_at,
    });
    let roles = contents.roles.iter().map(|r| Present {
        kind: Kind::Role,
        id: r.id.to_string(),
        name: r.name.clone(),
        serial: r.card.serial,
        created_at: r.created_at,
    });
    let clients = contents.clients.iter().map(|c| Present {
        kind: Kind::Application,
        id: c.client_id.clone(),
        name: c.name.clone(),
        serial: c.card.serial,
        created_at: c.created_at,
    });
    users.chain(roles).chain(clients).collect()
}

impl History {
    /// Learn from one more log. It must have been verified.
    pub fn add(&mut self, log: &[Record]) {
        for record in log {
            self.learn_from(record);
        }
    }

    fn learn_from(&mut self, record: &Record) {
        if record.action == RECORDS_SIGNED {
            self.signed_all.push(record.ts);
            return;
        }
        if record.action == STORE_ACCEPTED && record.outcome == Outcome::Success {
            for (kind, id, serial) in ids_in(record) {
                let past = self.records.entry((kind, id)).or_default();
                match serial {
                    // Nobody misses the later ones any more.
                    Some(serial) => drop(past.versions.split_off(&serial.saturating_add(1))),
                    None => past.is_given_up = true,
                }
            }
            return;
        }
        if let (ACCOUNT_ENABLED, Some(id)) = (&*record.action, &record.target) {
            // By a command. The number is this one or a larger one.
            let past = self.records.entry((Kind::Account, id.clone())).or_default();
            past.was_there = true;
            past.versions.entry(record.ts).or_default().push(Version {
                serial: record.ts,
                at: record.ts,
                by: record.actor.clone(),
                changes: Change::Enabled.to_string(),
            });
            return;
        }
        for id in seen_in(record) {
            for kind in Kind::ALL {
                if let Some(past) = self.records.get_mut(&(kind, id.clone())) {
                    past.was_there = true;
                }
            }
        }
        let Some(Signing {
            kind,
            id,
            serial,
            at,
            changes,
            name,
        }) = Signing::of(record)
        else {
            return;
        };
        let past = self.records.entry((kind, id.to_string())).or_default();
        if let Some(name) = name {
            past.name = Some(name.into());
        }
        if changes != records::CREATED {
            // Whoever changes it has got it from the store.
            past.was_there = true;
            past.is_given_up = false;
        }
        let version = Version {
            serial,
            at,
            by: record.actor.clone(),
            changes: changes.into(),
        };
        let same = past.versions.entry(serial).or_default();
        if !same.iter().any(|v| v.changes == version.changes) {
            same.push(version);
        }
    }

    /// What is missing in `contents`, or older than it should be.
    pub fn compare(&self, contents: &Contents) -> Vec<Finding> {
        let present: BTreeMap<_, _> = all(contents)
            .into_iter()
            .map(|p| ((p.kind, p.id.clone()), p))
            .collect();
        let mut found = Vec::new();
        for (key, past) in &self.records {
            let there = present.get(key);
            let since = there.map_or(0, |p| p.serial.saturating_add(1));
            let versions: Vec<_> = past.versions.range(since..).collect();
            let versions: Vec<_> = versions.into_iter().flat_map(|(_, v)| v.clone()).collect();
            if versions.is_empty() || (there.is_none() && past.is_given_up) {
                continue;
            }
            found.push(Finding {
                serial: there.map_or(0, |p| p.serial),
                kind: key.0,
                id: key.1.clone(),
                name: there.map(|p| p.name.clone()).or_else(|| past.name.clone()),
                what: match there {
                    Some(_) => Difference::Older,
                    None if past.was_there => Difference::Gone,
                    None => Difference::NeverSeen,
                },
                versions,
            });
        }
        found
    }

    /// What in `contents` was signed at `since` or later, in a way that could let
    /// somebody in. Also what the log knows nothing about: `iams sign-records` signs
    /// without saying what, and so does an update.
    pub fn signed_since(&self, since: u64, contents: &Contents) -> Vec<Finding> {
        let mut found = Vec::new();
        for one in all(contents).into_iter().filter(|p| p.serial >= since) {
            let past = self.records.get(&(one.kind, one.id.clone()));
            let versions = past.iter().flat_map(|p| p.versions.range(..=one.serial));
            // A serial number can be ahead of the time, but not behind it.
            let mut versions: Vec<_> = versions.flat_map(|(_, v)| v.clone()).collect();
            let last = versions.last().filter(|v| v.serial == one.serial);
            let last = last.map(|v| v.at);
            // Those that were created by the settings are not in the log one by one.
            let is_explained = one.created_at < since
                && last.is_some_and(|last| {
                    let mut unknown = self.signed_all.iter();
                    !unknown.any(|at| (since..=last).contains(at))
                });
            versions.retain(|v| v.at >= since && v.may_let_in());
            if is_explained && versions.is_empty() {
                continue;
            }
            found.push(Finding {
                serial: one.serial,
                kind: one.kind,
                id: one.id,
                name: Some(one.name),
                what: Difference::Recent,
                versions,
            });
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iams_audit::{AuditLog, MemorySink};
    use iams_core::model::{Card, OAuthClient, Role, User};
    use iams_core::{RoleId, TenantId, UserId};

    fn contents(accounts: &[(UserId, u64)], roles: &[(RoleId, u64)]) -> Contents {
        let card = |serial| Card {
            serial,
            ..Card::default()
        };
        let user = |(id, serial): &(UserId, u64)| User {
            id: *id,
            card: card(*serial),
            ..User::new(TenantId::generate(), "alice".into(), 1)
        };
        let role = |(id, serial): &(RoleId, u64)| Role {
            id: *id,
            tenant_id: TenantId::generate(),
            name: "boss".into(),
            description: None,
            permissions: Default::default(),
            created_at: 1,
            card: card(*serial),
        };
        Contents {
            users: accounts.iter().map(user).collect(),
            roles: roles.iter().map(role).collect(),
            ..Contents::default()
        }
    }

    struct Log(AuditLog, Vec<Record>);

    impl Log {
        fn new() -> Self {
            let sink = Box::new(MemorySink::default());
            Self(AuditLog::new([1; 32], sink, None), Vec::new())
        }

        fn add(&mut self, at: u64, event: Event) {
            self.1.push(self.0.record(at, event).unwrap());
        }

        /// The authority signs something at this time, which is also its number.
        fn signed(&mut self, at: u64, kind: Kind, id: impl ToString, changes: &str) {
            let event = Event::new("admin", SIGNED, Outcome::Success)
                .target(id.to_string())
                .detail("kind", kind)
                .detail("changes", changes)
                .detail("serial", at);
            let event = match changes {
                records::CREATED => event.detail(NAME, "bob"),
                _ => event,
            };
            self.add(at, event);
        }

        fn history(&self) -> History {
            let mut history = History::default();
            history.add(&self.1);
            history
        }
    }

    fn whats(found: &[Finding]) -> Vec<(Kind, &str, &Difference, usize)> {
        let all = found.iter();
        all.map(|f| (f.kind, &*f.id, &f.what, f.versions.len()))
            .collect()
    }

    #[test]
    fn what_is_gone_or_older_is_found() {
        let (alice, bob, role) = (UserId::generate(), UserId::generate(), RoleId::generate());
        let mut log = Log::new();
        log.signed(10, Kind::Account, alice, records::CREATED);
        log.signed(11, Kind::Account, bob, records::CREATED);
        log.signed(12, Kind::Role, role, records::CREATED);
        log.signed(13, Kind::Application, "app", records::CREATED);
        let new = Event::new(
            "admin",
            crate::defence::APPLICATION_ACCESS,
            Outcome::Success,
        );
        log.add(13, new.target("app"));
        let everything = {
            let mut all = contents(&[(alice, 10), (bob, 11)], &[(role, 12)]);
            all.clients.push(app(13));
            all
        };
        assert_eq!(log.history().compare(&everything), []);
        // Nobody has seen them in the store yet, so it may never have got them.
        let nothing = Contents::default();
        let found = log.history().compare(&nothing);
        assert!(found.iter().all(|f| f.what == Difference::NeverSeen) && found.len() == 4);

        // It has created one, and the others were used.
        let created = Event::new("admin", "admin.user_created", Outcome::Success);
        log.add(14, created.target(alice.to_string()));
        log.add(
            15,
            Event::new(bob.to_string(), "auth.login", Outcome::Success),
        );
        let given = Event::new("admin", "admin.role_assigned", Outcome::Success);
        log.add(16, given.target(role.to_string()));
        log.add(17, Event::new("app", "oauth.token", Outcome::Success));
        let found = log.history().compare(&nothing);
        let ids = [alice.to_string(), bob.to_string()];
        let mut accounts = [&*ids[0], &*ids[1]];
        accounts.sort_unstable();
        let role = role.to_string();
        assert_eq!(
            whats(&found),
            [
                (Kind::Account, accounts[0], &Difference::Gone, 1),
                (Kind::Account, accounts[1], &Difference::Gone, 1),
                (Kind::Role, &*role, &Difference::Gone, 1),
                (Kind::Application, "app", &Difference::Gone, 1),
            ]
        );
        assert!(found.iter().all(|f| f.name.as_deref() == Some("bob")));
        assert_eq!(log.history().compare(&everything), []);

        // Two changes are missing in what there is.
        log.signed(20, Kind::Account, alice, "password");
        log.signed(21, Kind::Account, alice, "disabled, signed out");
        let found = log.history().compare(&everything);
        assert_eq!(
            whats(&found),
            [(Kind::Account, &*ids[0], &Difference::Older, 2)]
        );
        assert_eq!(found[0].name.as_deref(), Some("alice"));
        assert_eq!(found[0].versions[1].changes, "disabled, signed out");
        assert_eq!(
            (found[0].versions[0].at, &*found[0].versions[0].by),
            (20, "admin")
        );
        let one = contents(&[(alice, 20), (bob, 11)], &[]);
        let found = log.history().compare(&one);
        assert!(whats(&found).contains(&(Kind::Account, &*ids[0], &Difference::Older, 1)));
    }

    fn app(serial: u64) -> OAuthClient {
        OAuthClient {
            client_id: "app".into(),
            tenant_id: TenantId::generate(),
            name: "App".into(),
            kind: iams_core::model::ClientKind::Public,
            redirect_uris: Vec::new(),
            allowed_scopes: Default::default(),
            backchannel_logout_uri: None,
            networks: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            own_sign_in: false,
            created_at: 1,
            card: Card {
                serial,
                ..Card::default()
            },
        }
    }

    #[test]
    fn what_failed_or_somebody_else_says_does_not_count() {
        let alice = UserId::generate();
        let mut log = Log::new();
        let event = |action: &str, outcome| {
            Event::new("admin", action, outcome)
                .target(alice.to_string())
                .detail("kind", "account")
                .detail("changes", "password")
                .detail("serial", 20)
        };
        log.add(20, event(SIGNED, Outcome::Failure));
        log.add(20, event("admin.signed", Outcome::Success));
        assert_eq!(log.history().compare(&Contents::default()), []);
        // An older version of IAMS left out the number.
        let old = Event::new("admin", SIGNED, Outcome::Success).target(alice.to_string());
        log.add(
            21,
            old.detail("kind", "account").detail("changes", "password"),
        );
        assert_eq!(log.history().compare(&Contents::default()), []);
        // What this one has signed was signed when the log says so.
        let role = RoleId::generate();
        let signed = Event::new("admin", SIGNED, Outcome::Success);
        let signed = signed.target(role.to_string()).detail("kind", "role");
        log.add(22, signed.detail("serial", 22).detail("at", 1));
        let mut there = contents(&[], &[(role, 21)]);
        assert_eq!(log.history().compare(&there)[0].versions[0].at, 22);
        there.roles[0].card.serial = 22;
        assert_eq!(log.history().compare(&there), []);
        log.1.pop();
        // Another instance has signed it earlier.
        log.add(30, event(ELSEWHERE, Outcome::Success).detail("at", 19));
        let found = log.history().compare(&Contents::default());
        assert_eq!((found.len(), found[0].versions[0].at), (1, 19));
        // It comes by several ways.
        log.add(31, event(ELSEWHERE, Outcome::Success).detail("at", 19));
        assert_eq!(
            log.history().compare(&Contents::default())[0]
                .versions
                .len(),
            1
        );
    }

    #[test]
    fn what_was_signed_since_is_found_if_it_can_let_somebody_in() {
        let alice = UserId::generate();
        let since = |log: &Log, serial| {
            let there = contents(&[(alice, serial)], &[]);
            let found = log.history().signed_since(100, &there);
            assert!(found.iter().all(|f| f.what == Difference::Recent));
            found.first().map(|f| f.versions.len())
        };
        let mut log = Log::new();
        log.signed(50, Kind::Account, alice, records::CREATED);
        assert_eq!(since(&log, 50), None);
        // Doors that were closed stay closed.
        let taken = format!("disabled, signed out, {}{alice}", Change::ROLE_TAKEN);
        log.signed(100, Kind::Account, alice, &taken);
        log.signed(101, Kind::Account, alice, records::CODE_USED);
        assert_eq!(since(&log, 101), None);
        let given = format!("{}{alice}", Change::ROLE_GIVEN);
        for (at, change) in [
            (110, "password, previous password"),
            (111, "passkey added"),
            (112, "authenticator app removed"),
            (113, "e-mail address"),
            (114, "enabled"),
            (115, &*given),
            (116, "something that a later version does"),
        ] {
            log.signed(at, Kind::Account, alice, change);
            let found = since(&log, at);
            assert_eq!(found, Some(at as usize - 109), "{change}");
        }
        // One more that closes a door doesn't hide them.
        log.signed(120, Kind::Account, alice, "disabled");
        assert_eq!(since(&log, 120), Some(7));
        // Somebody has signed it without saying so.
        assert_eq!(since(&log, 121), Some(7));
        assert_eq!(since(&Log::new(), 100), Some(0));
        assert_eq!(since(&Log::new(), 99), None);
        // Later versions than that one are not in there.
        assert_eq!(since(&log, 110), Some(1));
        assert_eq!(since(&log, 101), None);

        // Nothing about an application is harmless.
        log.signed(130, Kind::Application, "app", "networks");
        let mut there = Contents::default();
        there.clients.push(app(130));
        assert_eq!(log.history().signed_since(100, &there).len(), 1);
        there.clients[0] = app(99);
        assert_eq!(log.history().signed_since(100, &there), []);
    }

    /// The log doesn't have the records one by one that a command or the settings have
    /// made, so nothing that comes later explains them.
    #[test]
    fn what_a_command_has_signed_is_found() {
        let alice = UserId::generate();
        let is_found = |log: &Log, serial, created_at| {
            let mut there = contents(&[(alice, serial)], &[]);
            there.users[0].created_at = created_at;
            !log.history().signed_since(100, &there).is_empty()
        };
        let command = |action| Event::new("system", action, Outcome::Success);
        let mut log = Log::new();
        log.signed(50, Kind::Account, alice, records::CREATED);
        log.add(99, command(RECORDS_SIGNED));
        log.signed(200, Kind::Account, alice, "signed out");
        assert!(!is_found(&log, 200, 50));
        assert!(is_found(&log, 200, 150), "by the settings");
        assert!(is_found(&log, 150, 50), "the log knows of no such version");
        log.add(250, command(RECORDS_SIGNED));
        assert!(!is_found(&log, 200, 50), "that was before");
        log.signed(300, Kind::Account, alice, "signed out");
        assert!(is_found(&log, 300, 50));

        let mut log = Log::new();
        log.signed(50, Kind::Account, alice, "disabled");
        log.add(150, command(ACCOUNT_ENABLED).target(alice.to_string()));
        for serial in [150, 151] {
            assert!(is_found(&log, serial, 50));
        }
        let found = log.history().compare(&contents(&[(alice, 50)], &[]));
        assert_eq!(found[0].versions[0].changes, "enabled");
        let found = log.history().compare(&contents(&[(alice, 151)], &[]));
        assert_eq!(found, []);
    }
}
