//! Notices attacks that neither a single account nor a single address shows.
//!
//! Tools driven by AI try one or two passwords for each account, every one of
//! them from another address, and adapt when they are stopped. A lockout per
//! account and a limit per address see nothing. What gives them away is the
//! whole: many accounts with wrong passwords at the same time, from browsers
//! that nobody has signed in with before.
//!
//! What follows is decided in advance, narrow, and ends by itself. People keep
//! signing in with the browsers they know. All of this is in memory, and each
//! instance sees what it is asked.

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, Ipv6Addr};

use iams_audit::{Event, Outcome};
use iams_core::TenantId;
use iams_core::model::{Browser, User};
use iams_crypto::issued;
use parking_lot::Mutex;
use serde::Deserialize;

use crate::alert::Visitor;
use crate::authority::Typed;
use crate::login::{MSG_NEEDS_SCRIPT, MSG_PAUSED};
use crate::{Provider, ProviderError};

/// Failures are counted for this long, and up to twice as long.
const WINDOW_SECS: u64 = 10 * 60;
/// An attack is over when there has been no sign of it for this long.
const QUIET_SECS: u64 = 30 * 60;
/// More than this makes no difference any more.
const MOST_NAMES: usize = 20_000;
/// Sources remembered at most.
const MOST_SOURCES: usize = 100_000;
/// One source with wrong passwords for this many accounts, within an hour, is
/// not a person.
const NAMES_PER_SOURCE: usize = 10;
/// One source that asks for this many pages which don't exist, within
/// [`WINDOW_SECS`], is looking for a way in.
const PATHS_PER_SOURCE: usize = 20;
/// Nobody has more than this without knowing.
const MOST_PROXIES: usize = 64;
const HOUR: u64 = 60 * 60;
const DAY: u64 = 24 * HOUR;

/// When a password alone is not enough in a browser that is new to an account
/// without a second factor.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NewBrowserCode {
    /// A code comes by e-mail. Accounts without an address can go on, except
    /// during an attack.
    #[default]
    Always,
    /// Only while an attack is going on.
    DuringAttacks,
    /// It is enough.
    Never,
}

/// Something has happened that administrators want to know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Noticed {
    /// Somebody is trying passwords.
    AttackStarted {
        /// Accounts with wrong passwords, whether they exist or not.
        accounts: usize,
        /// Addresses they came from.
        addresses: usize,
    },
    /// It has been quiet for a while.
    AttackEnded {
        /// When it began.
        since: u64,
        /// Wrong passwords in that time.
        failures: u64,
    },
    /// New browsers can't sign in from there for now.
    SourcePaused {
        /// An address, or the network of one.
        source: String,
        /// Why.
        reason: &'static str,
        /// Unix time.
        until: u64,
    },
}

impl Noticed {
    /// For the audit log.
    pub fn event(&self) -> Event {
        match self {
            Self::AttackStarted {
                accounts,
                addresses,
            } => Event::new("system", "attack.started", Outcome::Failure)
                .detail("accounts", accounts)
                .detail("addresses", addresses),
            Self::AttackEnded { since, failures } => {
                Event::new("system", "attack.ended", Outcome::Success)
                    .detail("since", since)
                    .detail("wrong_passwords", failures)
            }
            Self::SourcePaused {
                source,
                reason,
                until,
            } => Event::new("system", "attack.source_paused", Outcome::Denied)
                .ip(Some(source.clone()))
                .detail("reason", reason)
                .detail("until", until),
        }
    }
}

/// Whoever is behind an address: one IPv4 address, or an IPv6 network, because
/// everybody has a whole one. Nothing for this machine itself, which can only be
/// a proxy that is not in `trusted_proxies`.
pub fn source_of(ip: &str) -> Option<String> {
    match ip.parse::<IpAddr>().ok()?.to_canonical() {
        ip if ip.is_loopback() => None,
        IpAddr::V4(ip) => Some(ip.to_string()),
        IpAddr::V6(ip) => {
            let network = u128::from(ip) & (u128::MAX << 64);
            Some(format!("{}/64", Ipv6Addr::from(network)))
        }
    }
}

/// What has been seen since `start`.
#[derive(Debug, Default)]
struct Window {
    start: u64,
    /// Accounts with wrong passwords and without a right one.
    failed: HashSet<u64>,
    /// Accounts that somebody has signed in to.
    fine: HashSet<u64>,
    addresses: HashSet<u64>,
}

#[derive(Debug, Default)]
struct Source {
    since: u64,
    failed: Vec<u64>,
    fine: Vec<u64>,
    paths_since: u64,
    paths: Vec<u64>,
    paused_until: u64,
    /// How often that has happened.
    pauses: u32,
}

#[derive(Debug)]
struct Attack {
    since: u64,
    last_sign: u64,
    failures: u64,
}

#[derive(Debug, Default)]
struct State {
    now: Window,
    before: Window,
    attack: Option<Attack>,
    sources: HashMap<String, Source>,
    /// Everybody seems to come from there, so nobody does.
    proxies: HashSet<String>,
}

/// Keeps an eye on everything at once.
#[derive(Debug, Default)]
pub struct Watch {
    /// Nobody outside can choose names that end up in the same place.
    hasher: RandomState,
    state: Mutex<State>,
}

fn add(list: &mut Vec<u64>, item: u64, most: usize) {
    if list.len() < most && !list.contains(&item) {
        list.push(item);
    }
}

impl State {
    fn source_of(&self, ip: Option<&str>) -> Option<String> {
        ip.and_then(source_of)
            .filter(|source| !self.proxies.contains(source))
    }

    fn advance(&mut self, now: u64) {
        let age = now.saturating_sub(self.now.start);
        if age < WINDOW_SECS {
            return;
        }
        let fresh = Window {
            start: now,
            ..Window::default()
        };
        let last = std::mem::replace(&mut self.now, fresh);
        // After a long silence, neither counts.
        self.before = if age < 2 * WINDOW_SECS {
            last
        } else {
            Window::default()
        };
    }

    fn source(&mut self, name: &str, now: u64) -> &mut Source {
        if self.sources.len() >= MOST_SOURCES && !self.sources.contains_key(name) {
            let is_old = |s: &Source| {
                now >= s.paused_until + DAY && now >= s.since.max(s.paths_since) + HOUR
            };
            self.sources.retain(|_, s| !is_old(s));
            if self.sources.len() >= MOST_SOURCES {
                // Pauses are worth more than counts.
                self.sources.retain(|_, s| now < s.paused_until);
            }
            if self.sources.len() >= MOST_SOURCES {
                self.sources.clear();
            }
        }
        let source = self.sources.entry(name.to_string()).or_default();
        if now >= source.since + HOUR {
            source.since = now;
            source.failed.clear();
            source.fine.clear();
        }
        if now >= source.paused_until + DAY {
            source.pauses = 0;
        }
        source
    }

    fn pause(
        &mut self,
        name: String,
        reason: &'static str,
        secs: u64,
        now: u64,
    ) -> Option<Noticed> {
        let source = self.source(&name, now);
        let until = now + secs;
        if source.paused_until >= until {
            return None;
        }
        // Once is enough to say so.
        let is_news = now >= source.paused_until;
        source.paused_until = until;
        source.pauses += u32::from(is_news);
        source.failed.clear();
        source.paths.clear();
        is_news.then_some(Noticed::SourcePaused {
            source: name,
            reason,
            until,
        })
    }
}

/// One hour, and twice as long each time it happens again.
fn pause_secs(pauses: u32) -> u64 {
    (HOUR << pauses.min(5)).min(DAY)
}

impl Watch {
    fn id(&self, of: impl std::hash::Hash) -> u64 {
        self.hasher.hash_one(of)
    }

    /// A wrong password for `name`, from a browser that is new to that account.
    /// `threshold` is how many accounts make an attack.
    pub fn failed(
        &self,
        tenant: TenantId,
        name: &str,
        ip: Option<&str>,
        threshold: u32,
        now: u64,
    ) -> Vec<Noticed> {
        if threshold == 0 {
            return Vec::new();
        }
        let id = self.id((tenant, name));
        let mut state = self.state.lock();
        let source = state.source_of(ip);
        state.advance(now);
        let mut noticed = Vec::new();
        if state.now.failed.len() < MOST_NAMES {
            state.now.failed.insert(id);
            state.now.fine.remove(&id);
        }
        if let Some(source) = &source
            && state.now.addresses.len() < MOST_NAMES
        {
            let address = self.id(source);
            state.now.addresses.insert(address);
        }

        let State {
            now: a, before: b, ..
        } = &*state;
        let accounts = a.failed.union(&b.failed).count();
        let fine = a.fine.union(&b.fine).count();
        // On a Monday morning, people mistype their passwords too. But most of
        // them get in.
        let is_attack = accounts >= threshold as usize && accounts > fine / 2;
        let addresses = a.addresses.union(&b.addresses).count();
        match &mut state.attack {
            Some(attack) => {
                attack.failures += 1;
                if is_attack {
                    attack.last_sign = now;
                }
            }
            none if is_attack => {
                *none = Some(Attack {
                    since: now,
                    last_sign: now,
                    failures: accounts as u64,
                });
                noticed.push(Noticed::AttackStarted {
                    accounts,
                    addresses,
                });
            }
            _ => {}
        }

        if let Some(name) = source {
            let source = state.source(&name, now);
            add(&mut source.failed, id, NAMES_PER_SOURCE);
            // An office behind one address has more people who get in.
            if source.failed.len() >= NAMES_PER_SOURCE && source.fine.len() < NAMES_PER_SOURCE {
                let secs = pause_secs(source.pauses);
                noticed.extend(state.pause(name, "wrong passwords for many accounts", secs, now));
            }
        }
        noticed
    }

    /// Somebody has signed in. `is_new` says whether their browser was.
    pub fn fine(&self, tenant: TenantId, name: &str, ip: Option<&str>, is_new: bool, now: u64) {
        let id = self.id((tenant, name));
        let mut state = self.state.lock();
        state.advance(now);
        if is_new {
            // They had mistyped it.
            state.now.failed.remove(&id);
            state.before.failed.remove(&id);
        }
        if state.now.fine.len() < MOST_NAMES {
            state.now.fine.insert(id);
        }
        if let Some(source) = state.source_of(ip) {
            let source = state.source(&source, now);
            source.failed.retain(|failed| *failed != id);
            add(&mut source.fine, id, NAMES_PER_SOURCE);
        }
    }

    /// Somebody has asked for a page that doesn't exist.
    pub fn wandered(&self, path: &str, ip: Option<&str>, now: u64) -> Option<Noticed> {
        let id = self.id(path);
        let mut state = self.state.lock();
        let name = state.source_of(ip)?;
        let source = state.source(&name, now);
        if now >= source.paths_since + WINDOW_SECS {
            source.paths_since = now;
            source.paths.clear();
        }
        add(&mut source.paths, id, PATHS_PER_SOURCE);
        if source.paths.len() < PATHS_PER_SOURCE {
            return None;
        }
        let secs = pause_secs(source.pauses);
        state.pause(name, "looking for pages that don't exist", secs, now)
    }

    /// Somebody has used a decoy. That is never a mistake.
    pub fn caught(&self, ip: Option<&str>, now: u64) -> Option<Noticed> {
        let mut state = self.state.lock();
        let name = state.source_of(ip)?;
        state.pause(name, "used a decoy", DAY, now)
    }

    /// Until when new browsers can't sign in from there.
    pub fn paused_until(&self, ip: Option<&str>, now: u64) -> Option<u64> {
        let state = self.state.lock();
        let name = state.source_of(ip)?;
        let until = state.sources.get(&name)?.paused_until;
        (now < until).then_some(until)
    }

    /// This address passes on what others send, so it says nothing about them.
    /// True the first time.
    pub fn is_a_proxy(&self, ip: &str) -> bool {
        let mut state = self.state.lock();
        let room = state.proxies.len() < MOST_PROXIES;
        room && source_of(ip).is_some_and(|source| state.proxies.insert(source))
    }

    /// Whether somebody is trying passwords at this moment.
    pub fn under_attack(&self, now: u64) -> bool {
        let state = self.state.lock();
        let attack = state.attack.as_ref();
        attack.is_some_and(|a| now < a.last_sign + QUIET_SECS)
    }

    /// Whether an attack has just ended. To be asked now and then.
    pub fn ended(&self, now: u64) -> Option<Noticed> {
        let mut state = self.state.lock();
        let over = state
            .attack
            .take_if(|attack| now >= attack.last_sign + QUIET_SECS)?;
        Some(Noticed::AttackEnded {
            since: over.since,
            failures: over.failures,
        })
    }
}

/// What it takes to sign in with a password that is right.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Beyond {
    Nothing,
    /// The code from an e-mail.
    Code,
    /// Another browser, or some patience.
    NoWay,
}

/// Records that administrators should hear of, see
/// [`AuditLog::watching`](iams_audit::AuditLog::watching).
pub const NOTABLE: &[&str] = &[
    "admin.approval_refused",
    "attack.started",
    "attack.ended",
    "auth.held_back",
    "authz.escalation_blocked",
    "decoy.used",
    "emergency.used",
    "oauth.code_replay",
    "oauth.refresh_reuse",
    "system.keeper_alarm",
    "system.record_missing",
    "system.record_refused",
    "system.records_signed",
];

impl Provider {
    fn note(&self, noticed: impl IntoIterator<Item = Noticed>) -> Result<(), ProviderError> {
        for noticed in noticed {
            if let Noticed::SourcePaused { source, reason, .. } = &noticed {
                tracing::info!(source, reason, "no sign-ins with new browsers from there");
            }
            self.record(noticed.event())?;
        }
        Ok(())
    }

    /// Why nobody can sign in from there with a new browser at the moment: for
    /// the log, and for them.
    pub(crate) fn closed_to_new_browsers(
        &self,
        typed: &Typed,
        visitor: &Visitor,
    ) -> Option<(&'static str, &'static str)> {
        let now = self.now();
        if self
            .watch
            .paused_until(visitor.ip.as_deref(), now)
            .is_some()
        {
            return Some(("source_paused", MSG_PAUSED));
        }
        // Tools that send forms without a browser don't encrypt what they send.
        let readable = matches!(typed, Typed::Readable(_));
        (readable && self.watch.under_attack(now))
            .then_some(("readable_during_attack", MSG_NEEDS_SCRIPT))
    }

    /// The password of an account without a second factor was right.
    pub(crate) fn beyond_the_password(&self, user: &User, browser: Browser) -> Beyond {
        let attack = self.watch.under_attack(self.now());
        match (browser, self.config.new_browser_code) {
            (Browser::Known, _) | (_, NewBrowserCode::Never) => Beyond::Nothing,
            (_, NewBrowserCode::DuringAttacks) if !attack => Beyond::Nothing,
            _ if self.alerts.is_some() && user.email.is_some() => Beyond::Code,
            _ if attack => Beyond::NoWay,
            _ => Beyond::Nothing,
        }
    }

    pub(crate) fn wrong_password(
        &self,
        tenant: TenantId,
        name: &str,
        ip: Option<&str>,
    ) -> Result<(), ProviderError> {
        let threshold = self.config.attack_accounts;
        let name = name.trim().to_lowercase();
        let noticed = self.watch.failed(tenant, &name, ip, threshold, self.now());
        self.note(noticed)
    }

    pub(crate) fn signed_in(&self, user: &User, is_new: bool, visitor: &Visitor) {
        let (ip, now) = (visitor.ip.as_deref(), self.now());
        let (tenant, name) = (user.tenant_id, &user.username);
        self.watch.fine(tenant, name, ip, is_new, now);
    }

    /// Somebody has used a decoy, and that is on record.
    pub(crate) fn caught(&self, ip: Option<&str>) -> Result<(), ProviderError> {
        self.note(self.watch.caught(ip, self.now()))
    }

    /// Whether a secret that is no good was left lying around for thieves.
    pub(crate) fn is_decoy(&self, secret: &str, ip: Option<&str>) -> Result<bool, ProviderError> {
        if issued::carried(secret).is_none() {
            return Ok(false);
        }
        let from = ip.map(String::from);
        let decoy = self.authority.check_decoy(secret.to_string(), from)?;
        if decoy {
            self.caught(ip)?;
        }
        Ok(decoy)
    }

    /// Somebody has asked for a page that doesn't exist.
    pub fn wandered(&self, path: &str, ip: Option<&str>) -> Result<(), ProviderError> {
        if self.config.attack_accounts == 0 {
            return Ok(());
        }
        self.note(self.watch.wandered(path, ip, self.now()))
    }

    /// To be called now and then: end what has gone on for long enough.
    pub fn calm_down(&self) -> Result<(), ProviderError> {
        self.note(self.watch.ended(self.now()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const THRESHOLD: u32 = 30;

    struct Site {
        watch: Watch,
        tenant: TenantId,
    }

    impl Site {
        fn new() -> Self {
            Self {
                watch: Watch::default(),
                tenant: TenantId::generate(),
            }
        }
        fn fail(&self, name: &str, ip: &str, now: u64) -> Vec<Noticed> {
            let (tenant, ip) = (self.tenant, Some(ip));
            self.watch.failed(tenant, name, ip, THRESHOLD, now)
        }
        fn fine(&self, name: &str, ip: &str, now: u64) {
            self.watch.fine(self.tenant, name, Some(ip), true, now);
        }
        fn is_paused(&self, ip: &str, now: u64) -> bool {
            self.watch.paused_until(Some(ip), now).is_some()
        }
    }

    fn address(n: u32) -> String {
        format!("203.0.{}.{}", n / 256, n % 256)
    }

    #[test]
    fn one_try_per_account_and_address_is_still_an_attack() {
        let s = Site::new();
        for n in 0..THRESHOLD - 1 {
            assert_eq!(
                s.fail(&format!("user{n}"), &address(n), 1000 + u64::from(n)),
                []
            );
            assert!(!s.watch.under_attack(1100));
        }
        let noticed = s.fail("one more", &address(999), 1100);
        let started = Noticed::AttackStarted {
            accounts: 30,
            addresses: 30,
        };
        assert_eq!(noticed, [started]);
        assert!(s.watch.under_attack(1100));
        // Said once.
        assert_eq!(s.fail("and another", &address(998), 1101), []);
        // It ends by itself, half an hour after the last sign of it.
        assert_eq!(s.watch.ended(1101 + QUIET_SECS - 1), None);
        assert!(s.watch.under_attack(1101 + QUIET_SECS - 1));
        assert!(!s.watch.under_attack(1101 + QUIET_SECS));
        let ended = Noticed::AttackEnded {
            since: 1100,
            failures: 31,
        };
        assert_eq!(s.watch.ended(1101 + QUIET_SECS), Some(ended));
        assert_eq!(s.watch.ended(1101 + QUIET_SECS), None);
    }

    #[test]
    fn people_who_mistype_their_password_are_no_attack() {
        // Two thousand people come to work, and every fifth mistypes.
        let s = Site::new();
        for n in 0..2000 {
            let (name, ip, now) = (format!("user{n}"), address(n), 1000 + u64::from(n) / 4);
            if n % 5 == 0 {
                assert_eq!(s.fail(&name, &ip, now), []);
            }
            s.fine(&name, &ip, now);
        }
        assert!(!s.watch.under_attack(1500));
        // Some of them give up, too.
        for n in 0..500 {
            assert_eq!(s.fail(&format!("lost{n}"), &address(3000 + n), 1500), []);
        }
        // The same, slowly: never many at a time.
        let s = Site::new();
        for n in 0..500 {
            let now = 1000 + u64::from(n) * 60;
            assert_eq!(s.fail(&format!("user{n}"), &address(n), now), [], "{n}");
        }
        // One account, however often, is a matter for the lockout.
        for n in 0..500 {
            assert_eq!(s.fail("alice", &address(n), 90_000), []);
        }
    }

    #[test]
    fn an_attack_is_seen_among_many_who_sign_in() {
        let s = Site::new();
        for n in 0..1000 {
            s.fine(&format!("user{n}"), &address(n), 1000);
        }
        // The intruder's own account counts once, however often they sign in.
        for _ in 0..5000 {
            s.fine("mallory", &address(1), 1000);
        }
        let tries = 0..600;
        let mut noticed =
            tries.flat_map(|n| s.fail(&format!("guess{n}"), &address(5000 + n), 1001));
        assert!(noticed.any(|n| matches!(n, Noticed::AttackStarted { .. })));
    }

    #[test]
    fn a_source_with_many_accounts_is_paused_longer_each_time() {
        let s = Site::new();
        let mut now = 1000;
        for hours in [1, 2, 4, 8, 16, 24, 24] {
            let mut noticed = Vec::new();
            for n in 0..NAMES_PER_SOURCE {
                assert!(!s.is_paused("203.0.113.9", now));
                noticed = s.fail(&format!("user{n}"), "203.0.113.9", now);
            }
            let paused = Noticed::SourcePaused {
                source: "203.0.113.9".into(),
                reason: "wrong passwords for many accounts",
                until: now + hours * HOUR,
            };
            assert_eq!(noticed, [paused]);
            now += hours * HOUR - 1;
            assert!(s.is_paused("203.0.113.9", now));
            assert!(!s.is_paused("203.0.113.8", now), "nobody else");
            now += 1;
            assert!(!s.is_paused("203.0.113.9", now));
        }
        // Forgotten after a quiet day.
        now += DAY;
        for n in 0..NAMES_PER_SOURCE {
            s.fail(&format!("user{n}"), "203.0.113.9", now);
        }
        assert_eq!(
            s.watch.paused_until(Some("203.0.113.9"), now),
            Some(now + HOUR)
        );
    }

    #[test]
    fn an_office_is_not_paused_for_its_typos() {
        let s = Site::new();
        for n in 0..200 {
            let name = format!("user{n}");
            if n % 10 == 0 {
                s.fail(&name, "198.51.100.1", 1000);
            } else {
                s.fine(&name, "198.51.100.1", 1000);
            }
        }
        assert!(!s.is_paused("198.51.100.1", 1000));
    }

    #[test]
    fn networks_and_proxies() {
        assert_eq!(
            source_of("::ffff:203.0.113.9").as_deref(),
            Some("203.0.113.9")
        );
        let v6 = |ip| source_of(ip).unwrap();
        assert_eq!(v6("2001:db8:1:2::1"), v6("2001:db8:1:2:ffff::9"));
        assert_ne!(v6("2001:db8:1:2::1"), v6("2001:db8:1:3::1"));
        // If everybody seems to be this machine, there is a proxy.
        for ip in ["127.0.0.1", "::1", "::ffff:127.0.0.1", "unknown", ""] {
            assert_eq!(source_of(ip), None, "{ip}");
        }
        let s = Site::new();
        assert_eq!(s.watch.caught(Some("127.0.0.1"), 1), None);
        assert_eq!(s.watch.caught(None, 1), None);
    }

    #[test]
    fn a_proxy_is_not_paused_for_what_it_passes_on() {
        let s = Site::new();
        let guess = |ip| {
            for n in 0..NAMES_PER_SOURCE {
                s.fail(&format!("user{n}"), ip, 1000);
            }
        };
        guess("10.0.0.2");
        assert!(s.is_paused("10.0.0.2", 1000));
        assert!(s.watch.is_a_proxy("10.0.0.2"));
        assert!(!s.watch.is_a_proxy("10.0.0.2"), "said once");
        assert!(!s.is_paused("10.0.0.2", 1000));
        guess("10.0.0.2");
        assert!(!s.is_paused("10.0.0.2", 1000));
        assert_eq!(s.watch.caught(Some("10.0.0.2"), 1000), None);
        for n in 0..1000 {
            s.watch.is_a_proxy(&format!("10.1.{}.{}", n / 256, n % 256));
        }
        assert!(s.watch.state.lock().proxies.len() <= MOST_PROXIES);
    }

    #[test]
    fn looking_around_and_using_a_decoy() {
        let s = Site::new();
        let look = |path: &str, now| s.watch.wandered(path, Some("203.0.113.9"), now);
        for _ in 0..100 {
            assert_eq!(look("/favicon.ico", 1000), None);
        }
        for n in 0..PATHS_PER_SOURCE - 2 {
            assert_eq!(look(&format!("/{n}.php"), 1000), None);
        }
        let paused = look("/wp-login.php", 1001);
        assert!(
            matches!(paused, Some(Noticed::SourcePaused { .. })),
            "{paused:?}"
        );
        assert!(s.is_paused("203.0.113.9", 1001 + HOUR - 1));
        // A decoy is worse. There is nothing new to say, but it takes longer.
        assert_eq!(s.watch.caught(Some("203.0.113.9"), 1002), None);
        assert!(s.is_paused("203.0.113.9", 1002 + DAY - 1));
        // Not when it takes them longer than that.
        for n in 0..100 {
            let now = 1000 + n * WINDOW_SECS / 10;
            let path = format!("/{n}");
            assert_eq!(s.watch.wandered(&path, Some("203.0.113.7"), now), None);
        }
    }

    #[test]
    fn switched_off_it_sees_nothing() {
        let s = Site::new();
        for n in 0..100 {
            let name = format!("user{n}");
            let seen = s
                .watch
                .failed(s.tenant, &name, Some("203.0.113.9"), 0, 1000);
            assert_eq!(seen, []);
        }
        assert!(!s.watch.under_attack(1000) && !s.is_paused("203.0.113.9", 1000));
    }

    #[test]
    fn memory_is_bounded() {
        let s = Site::new();
        for n in 0..MOST_SOURCES as u32 + 10 {
            let ip = Ipv6Addr::from((0x2001_0db8_u128 << 96) | (u128::from(n) << 64));
            s.fail(&format!("user{n}"), &ip.to_string(), 1000);
        }
        let state = s.watch.state.lock();
        assert!(state.sources.len() <= MOST_SOURCES);
        assert!(state.now.failed.len() <= MOST_NAMES);
        assert!(state.now.addresses.len() <= MOST_NAMES);
    }
}
