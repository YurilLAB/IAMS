//! Notices attacks that neither a single account nor a single address shows.
//!
//! Tools driven by AI try one or two passwords for each account, every one of
//! them from another address, and adapt when they are stopped. A lockout per
//! account and a limit per address see nothing. What gives them away is the
//! whole: many accounts with wrong passwords, from browsers that nobody has
//! signed in with before, whether that takes minutes or hours. Others give
//! themselves away at once: they try the same password on one account after the
//! other, or have the password of an account that is a decoy.
//!
//! What follows is decided in advance, narrow, and ends by itself. People keep
//! signing in with the browsers they know. All of this is in memory, and each
//! instance sees what it is asked.

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, Ipv6Addr};

use iams_audit::{Event, Outcome, Record};
use iams_core::model::{Browser, User};
use iams_core::{StoreError, TenantId, UserId};
use iams_crypto::{issued, random};
use parking_lot::Mutex;
use serde::Deserialize;

use crate::alert::{AlertKind, Visitor};
use crate::authority::{Sender, Typed};
use crate::login::{FLOW_RETRIES, MSG_NEEDS_SCRIPT, MSG_PAUSED};
use crate::{Provider, ProviderError};

/// Failures are counted for this long, and up to twice as long.
const WINDOW_SECS: u64 = 10 * 60;
/// The same for attackers who take their time.
const SLOW_WINDOW_SECS: u64 = 6 * HOUR;
/// An attack is over when there has been no sign of it for this long. If it
/// comes back within a day, this doubles each time.
const QUIET_SECS: u64 = 30 * 60;
/// At most so often.
const MOST_DOUBLINGS: u32 = 4;
/// More than this makes no difference any more.
const MOST_NAMES: usize = 20_000;
/// Sources remembered at most.
const MOST_SOURCES: usize = 100_000;
/// One source with wrong passwords for this many accounts, within an hour, is
/// not a person.
const NAMES_PER_SOURCE: usize = 10;
/// Accounts remembered for one source at most, however large the office is.
const MOST_PER_SOURCE: usize = 5_000;
/// One source that asks for this many pages which don't exist, within
/// [`WINDOW_SECS`], is looking for a way in.
const PATHS_PER_SOURCE: usize = 20;
/// Nobody has more than this without knowing.
const MOST_PROXIES: usize = 64;
/// After a password for a decoy account, it takes between these two until new
/// browsers can't sign in from there.
const SHORTEST_DELAY: u64 = 2 * 60;
const LONGEST_DELAY: u64 = 12 * 60;
/// Sign-ins that stopped after the password, remembered at most: all, and of one
/// account.
const MOST_STOPPED: usize = 10_000;
const MOST_STOPPED_PER_ACCOUNT: usize = 10;
/// Whatever a browser calls itself, this much of it is enough.
const LONGEST_USER_AGENT: usize = 300;
const HOUR: u64 = 60 * 60;
const DAY: u64 = 24 * HOUR;
/// Two people may well be on the same trip.
const METHODS_FROM_ONE_ADDRESS: usize = 3;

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

/// What an attack was noticed by.
pub mod sign {
    /// Within minutes.
    pub const MANY_ACCOUNTS: &str = "wrong passwords for many accounts";
    /// Within hours.
    pub const SLOWLY: &str = "wrong passwords for many accounts, over hours";
    /// People share passwords, but not their typing errors.
    pub const SAME_PASSWORD: &str = "the same wrong password for many accounts";
    /// Nobody has a reason to have it.
    pub const DECOY: &str = "the right password of a decoy account";
}

/// Something has happened that administrators want to know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Noticed {
    /// Somebody is trying passwords.
    AttackStarted {
        /// What gave them away, one of [`sign`].
        sign: &'static str,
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
        /// From when on. Unix time, like the next one.
        from: u64,
        /// Until when.
        until: u64,
    },
    /// One address has added ways to sign in to several accounts that didn't
    /// know it.
    MethodsAdded {
        /// As in [`Self::SourcePaused`].
        source: String,
        /// The latest account.
        user: UserId,
        /// How many there are within a day.
        accounts: usize,
    },
}

impl Noticed {
    /// For the audit log.
    pub fn event(&self) -> Event {
        match self {
            Self::AttackStarted {
                sign,
                accounts,
                addresses,
            } => Event::new("system", "attack.started", Outcome::Failure)
                .detail("sign", sign)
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
                from,
                until,
            } => Event::new("system", "attack.source_paused", Outcome::Denied)
                .ip(Some(source.clone()))
                .detail("reason", reason)
                .detail("from", from)
                .detail("until", until),
            Self::MethodsAdded {
                source,
                user,
                accounts,
            } => Event::new("system", "attack.methods_added", Outcome::Failure)
                .ip(Some(source.clone()))
                .target(user)
                .detail("accounts", accounts),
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

/// Somebody has typed the name of an account, or what they think it is.
#[derive(Debug, Clone, Copy)]
pub struct Entered<'a> {
    /// Tenant.
    pub tenant: TenantId,
    /// The name.
    pub name: &'a str,
    /// Whether there is one of that name.
    pub is_account: bool,
    /// Who and where.
    pub visitor: &'a Visitor,
}

/// Names with wrong passwords. A name that doesn't exist comes with the browser
/// it was typed in, because it may be a typing error, and is forgotten once
/// somebody signs in there.
type Failed = HashMap<u64, Option<u64>>;

/// The browser whose typing errors these may be.
fn forgive(failed: &mut Failed, browser: Option<u64>) {
    if browser.is_some() {
        failed.retain(|_, typed_in| *typed_in != browser);
    }
}

/// What has been seen since `start`.
#[derive(Debug, Default)]
struct Window {
    start: u64,
    /// Accounts with wrong passwords and without a right one.
    failed: Failed,
    /// Accounts that somebody has signed in to with a new browser. Those who use
    /// the same one every day can't tell what is usual for new ones.
    fine: HashSet<u64>,
    addresses: HashSet<u64>,
}

/// Two of these in a row, so that nobody has to look at the clock before they
/// begin. What is in the one is not in the other.
#[derive(Debug)]
struct Span {
    secs: u64,
    now: Window,
    before: Window,
}

fn insert<T: std::hash::Hash + Eq>(set: &mut HashSet<T>, item: T, most: usize) {
    if set.len() < most {
        set.insert(item);
    }
}

impl Span {
    fn new(secs: u64) -> Self {
        Self {
            secs,
            now: Window::default(),
            before: Window::default(),
        }
    }

    fn advance(&mut self, now: u64) {
        let age = now.saturating_sub(self.now.start);
        if age < self.secs {
            return;
        }
        let fresh = Window {
            start: now,
            ..Window::default()
        };
        let last = std::mem::replace(&mut self.now, fresh);
        // After a long silence, neither counts.
        self.before = if age < 2 * self.secs {
            last
        } else {
            Window::default()
        };
    }

    fn fail(&mut self, name: u64, typed_in: Option<u64>, address: Option<u64>) {
        self.before.failed.remove(&name);
        self.now.fine.remove(&name);
        if self.now.failed.len() < MOST_NAMES {
            self.now.failed.insert(name, typed_in);
        }
        if let Some(address) = address {
            self.before.addresses.remove(&address);
            insert(&mut self.now.addresses, address, MOST_NAMES);
        }
    }

    fn fine(&mut self, name: u64, is_new: bool, browser: Option<u64>) {
        for window in [&mut self.now, &mut self.before] {
            forgive(&mut window.failed, browser);
            if is_new {
                // They had mistyped it.
                window.failed.remove(&name);
                window.fine.remove(&name);
            }
        }
        if is_new {
            insert(&mut self.now.fine, name, MOST_NAMES);
        }
    }

    fn accounts(&self) -> usize {
        self.now.failed.len() + self.before.failed.len()
    }

    fn addresses(&self) -> usize {
        self.now.addresses.len() + self.before.addresses.len()
    }

    fn is_attack(&self, threshold: usize) -> bool {
        let fine = self.now.fine.len() + self.before.fine.len();
        is_unusual(self.accounts(), fine, threshold)
    }
}

/// On a Monday morning, people mistype their passwords too. But most of them get
/// in.
fn is_unusual(failed: usize, fine: usize, threshold: usize) -> bool {
    failed >= threshold && failed > fine / 2
}

/// A time in which new browsers can't sign in.
#[derive(Debug, Clone, Copy, Default)]
struct Pause {
    from: u64,
    until: u64,
}

impl Pause {
    fn is_on(self, now: u64) -> bool {
        self.from <= now && now < self.until
    }
}

#[derive(Debug, Default)]
struct Source {
    since: u64,
    failed: Failed,
    fine: HashSet<u64>,
    paths_since: u64,
    paths: Vec<u64>,
    pause: Pause,
    /// How often that has happened.
    pauses: u32,
}

#[derive(Debug)]
struct Attack {
    since: u64,
    last_sign: u64,
    /// How often it had come back before, within a day each time.
    returns: u32,
    failures: u64,
    /// Names that have failed since the last sign, and those who got in.
    fresh: Failed,
    fine: HashSet<u64>,
}

impl Attack {
    fn is_over(&self, now: u64) -> bool {
        now >= self.last_sign + (QUIET_SECS << self.returns.min(MOST_DOUBLINGS))
    }

    /// One person who tries again and again doesn't make an attack go on.
    fn fail(&mut self, name: u64, typed_in: Option<u64>, threshold: usize, now: u64) {
        if self.fresh.len() < MOST_NAMES {
            self.fresh.insert(name, typed_in);
        }
        if is_unusual(self.fresh.len(), self.fine.len(), threshold) {
            self.goes_on(now);
        }
    }

    fn goes_on(&mut self, now: u64) {
        self.last_sign = now;
        self.fresh.clear();
        self.fine.clear();
    }
}

/// Somebody had the right password in a new browser, and has not signed in.
#[derive(Debug, Clone)]
struct Stopped {
    user: UserId,
    visitor: Visitor,
    at: u64,
    /// When their page expires.
    until: u64,
    /// The owner has had mail about it: with a code.
    was_told: bool,
}

#[derive(Debug)]
struct State {
    /// Within minutes, and within hours.
    fast: Span,
    slow: Span,
    attack: Option<Attack>,
    /// When the last one was over, and how often it had come back.
    last: Option<(u64, u32)>,
    sources: HashMap<String, Source>,
    /// Everybody seems to come from there, so nobody does.
    proxies: HashSet<String>,
    stopped: Vec<Stopped>,
    /// Accounts that got a way to sign in from a browser that they didn't know,
    /// by where that was, and since when.
    methods: HashMap<String, (u64, HashSet<UserId>)>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            fast: Span::new(WINDOW_SECS),
            slow: Span::new(SLOW_WINDOW_SECS),
            attack: None,
            last: None,
            sources: HashMap::new(),
            proxies: HashSet::new(),
            stopped: Vec::new(),
            methods: HashMap::new(),
        }
    }
}

/// Keeps an eye on everything at once.
#[derive(Debug, Default)]
pub struct Watch {
    /// Nobody outside can choose names that end up in the same place.
    hasher: RandomState,
    state: Mutex<State>,
}

impl State {
    fn source_of(&self, ip: Option<&str>) -> Option<String> {
        ip.and_then(source_of)
            .filter(|source| !self.proxies.contains(source))
    }

    /// How often attacks have come back lately, if one were to begin now.
    fn returns(&self, now: u64) -> u32 {
        match self.last {
            Some((ended, returns)) if now < ended + DAY => returns.saturating_add(1),
            _ => 0,
        }
    }

    fn start(&mut self, sign: &'static str, now: u64) -> Noticed {
        self.attack = Some(Attack {
            since: now,
            last_sign: now,
            returns: self.returns(now),
            failures: self.fast.accounts() as u64,
            fresh: Failed::new(),
            fine: HashSet::new(),
        });
        let seen = if sign == sign::SLOWLY {
            &self.slow
        } else {
            &self.fast
        };
        Noticed::AttackStarted {
            sign,
            accounts: seen.accounts(),
            addresses: seen.addresses(),
        }
    }

    fn source(&mut self, name: &str, now: u64) -> &mut Source {
        if self.sources.len() >= MOST_SOURCES && !self.sources.contains_key(name) {
            let is_old =
                |s: &Source| now >= s.pause.until + DAY && now >= s.since.max(s.paths_since) + HOUR;
            self.sources.retain(|_, s| !is_old(s));
            if self.sources.len() >= MOST_SOURCES {
                // Pauses are worth more than counts.
                self.sources.retain(|_, s| now < s.pause.until);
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
        if now >= source.pause.until + DAY {
            source.pauses = 0;
        }
        source
    }

    fn pause(
        &mut self,
        name: String,
        reason: &'static str,
        pause: Pause,
        now: u64,
    ) -> Option<Noticed> {
        let source = self.source(&name, now);
        let last = source.pause;
        if last.until >= pause.until && last.from <= pause.from {
            return None;
        }
        // Once is enough to say so.
        let is_news = now >= last.until;
        source.pause = if is_news {
            pause
        } else {
            Pause {
                from: last.from.min(pause.from),
                until: last.until.max(pause.until),
            }
        };
        source.pauses += u32::from(is_news);
        source.failed.clear();
        source.paths.clear();
        is_news.then_some(Noticed::SourcePaused {
            source: name,
            reason,
            from: pause.from,
            until: pause.until,
        })
    }
}

/// One hour, and twice as long each time it happens again.
fn from_now(pauses: u32, now: u64) -> Pause {
    Pause {
        from: now,
        until: now + (HOUR << pauses.min(5)).min(DAY),
    }
}

/// An attack that goes on, or that has come back, shows by a third of what it
/// takes to notice one.
fn a_third(threshold: usize) -> usize {
    (threshold / 3).max(2).min(threshold)
}

impl Watch {
    fn id(&self, of: impl std::hash::Hash) -> u64 {
        self.hasher.hash_one(of)
    }

    fn name(&self, entered: Entered<'_>) -> u64 {
        self.id((entered.tenant, entered.name))
    }

    fn browser(&self, visitor: &Visitor) -> Option<u64> {
        visitor.device.as_ref().map(|cookie| self.id(cookie))
    }

    /// Somebody has added a way to sign in to an account, from a browser and a
    /// network that are new to it. If many come from one address within a day, it
    /// may be that of a fake sign-in page that adds a key of its own to every
    /// account it gets into.
    pub fn method_added(&self, user: UserId, ip: Option<&str>, now: u64) -> Option<Noticed> {
        let mut state = self.state.lock();
        let source = state.source_of(ip)?;
        if state.methods.len() >= MOST_NAMES {
            state.methods.retain(|_, (since, _)| now < *since + DAY);
        }
        if state.methods.len() >= MOST_NAMES && !state.methods.contains_key(&source) {
            return None;
        }
        let (since, accounts) = state.methods.entry(source.clone()).or_default();
        if now >= *since + DAY {
            (*since, *accounts) = (now, HashSet::new());
        }
        let is_new = accounts.insert(user);
        let accounts = accounts.len();
        (is_new && accounts >= METHODS_FROM_ONE_ADDRESS).then_some(Noticed::MethodsAdded {
            source,
            user,
            accounts,
        })
    }

    /// A wrong password, from a browser that is new to that account.
    /// `threshold` is how many accounts make an attack.
    pub fn failed(&self, entered: Entered<'_>, threshold: u32, now: u64) -> Vec<Noticed> {
        let threshold = threshold as usize;
        if threshold == 0 {
            return Vec::new();
        }
        let id = self.name(entered);
        let typed_in = self.browser(entered.visitor);
        let typed_in = typed_in.filter(|_| !entered.is_account);
        let mut guard = self.state.lock();
        let state = &mut *guard;
        let source = state.source_of(entered.visitor.ip.as_deref());
        let address = source.as_ref().map(|s| self.id(s));
        for span in [&mut state.fast, &mut state.slow] {
            span.advance(now);
            span.fail(id, typed_in, address);
        }
        let mut noticed = Vec::new();
        if let Some(attack) = &mut state.attack {
            attack.failures += 1;
            attack.fail(id, typed_in, a_third(threshold), now);
        } else {
            let most = match state.returns(now) {
                0 => threshold,
                _ => a_third(threshold),
            };
            let sign = if state.fast.is_attack(most) {
                Some(sign::MANY_ACCOUNTS)
            } else {
                state.slow.is_attack(most).then_some(sign::SLOWLY)
            };
            noticed.extend(sign.map(|sign| state.start(sign, now)));
        }

        if let Some(name) = source {
            let source = state.source(&name, now);
            if source.failed.len() < MOST_PER_SOURCE {
                source.failed.insert(id, typed_in);
            }
            // An office behind one address has more people who get in.
            if is_unusual(source.failed.len(), source.fine.len(), NAMES_PER_SOURCE) {
                let pause = from_now(source.pauses, now);
                let reason = "wrong passwords for many accounts";
                noticed.extend(state.pause(name, reason, pause, now));
            }
        }
        noticed
    }

    /// Nobody has looked at the password. That is no sign of an attack by
    /// itself: one that is going on goes on with it.
    pub fn refused(&self, entered: Entered<'_>, threshold: u32, now: u64) {
        let id = self.name(entered);
        let typed_in = self.browser(entered.visitor);
        let typed_in = typed_in.filter(|_| !entered.is_account);
        if let Some(attack) = &mut self.state.lock().attack {
            attack.fail(id, typed_in, a_third(threshold as usize), now);
        }
    }

    /// Something that nobody does by mistake.
    pub fn is_attack(&self, sign: &'static str, now: u64) -> Option<Noticed> {
        let mut state = self.state.lock();
        if let Some(attack) = &mut state.attack {
            attack.goes_on(now);
            return None;
        }
        state.fast.advance(now);
        Some(state.start(sign, now))
    }

    /// Somebody has signed in. `is_new` says whether their browser was.
    pub fn fine(&self, entered: Entered<'_>, is_new: bool, now: u64) {
        let id = self.name(entered);
        let browser = self.browser(entered.visitor);
        let mut guard = self.state.lock();
        let state = &mut *guard;
        for span in [&mut state.fast, &mut state.slow] {
            span.advance(now);
            span.fine(id, is_new, browser);
        }
        if let Some(attack) = &mut state.attack {
            forgive(&mut attack.fresh, browser);
            if is_new {
                attack.fresh.remove(&id);
                insert(&mut attack.fine, id, MOST_NAMES);
            }
        }
        if let Some(source) = state.source_of(entered.visitor.ip.as_deref()) {
            let source = state.source(&source, now);
            forgive(&mut source.failed, browser);
            if is_new {
                source.failed.remove(&id);
                insert(&mut source.fine, id, MOST_PER_SOURCE);
            }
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
        if source.paths.len() < PATHS_PER_SOURCE && !source.paths.contains(&id) {
            source.paths.push(id);
        }
        if source.paths.len() < PATHS_PER_SOURCE {
            return None;
        }
        let pause = from_now(source.pauses, now);
        state.pause(name, "looking for pages that don't exist", pause, now)
    }

    /// Somebody has used a decoy. That is never a mistake. New browsers can't
    /// sign in from there for a day, in so many seconds from now.
    pub fn caught(&self, ip: Option<&str>, delay: u64, now: u64) -> Option<Noticed> {
        let mut state = self.state.lock();
        let name = state.source_of(ip)?;
        let from = now + delay;
        let until = from + DAY;
        state.pause(name, "used a decoy", Pause { from, until }, now)
    }

    /// Until when new browsers can't sign in from there.
    pub fn paused_until(&self, ip: Option<&str>, now: u64) -> Option<u64> {
        let state = self.state.lock();
        let name = state.source_of(ip)?;
        let pause = state.sources.get(&name)?.pause;
        pause.is_on(now).then_some(pause.until)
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
        state.attack.as_ref().is_some_and(|a| !a.is_over(now))
    }

    /// Whether an attack has just ended. To be asked now and then.
    pub fn ended(&self, now: u64) -> Option<Noticed> {
        let mut state = self.state.lock();
        let over = state.attack.take_if(|attack| attack.is_over(now))?;
        state.last = Some((now, over.returns));
        // That has been told. Whatever comes next counts from here.
        state.fast = Span::new(WINDOW_SECS);
        state.slow = Span::new(SLOW_WINDOW_SECS);
        Some(Noticed::AttackEnded {
            since: over.since,
            failures: over.failures,
        })
    }

    /// Somebody has entered the right password in a new browser, and has until
    /// then to sign in. `was_told` says whether the owner has mail about it.
    pub fn got_this_far(
        &self,
        user: UserId,
        visitor: &Visitor,
        was_told: bool,
        until: u64,
        now: u64,
    ) {
        let stopped = &mut self.state.lock().stopped;
        if let Some(same) = stopped.iter_mut().find(|s| s.is_by(user, visitor)) {
            same.at = now;
            same.until = same.until.max(until);
            same.was_told |= was_told;
            return;
        }
        let of_account = stopped.iter().filter(|s| s.user == user).count();
        if stopped.len() < MOST_STOPPED && of_account < MOST_STOPPED_PER_ACCOUNT {
            let mut visitor = visitor.clone();
            if let Some(name) = &mut visitor.user_agent {
                *name = name.chars().take(LONGEST_USER_AGENT).collect();
            }
            stopped.push(Stopped {
                user,
                visitor,
                at: now,
                until,
                was_told,
            });
        }
    }

    /// They have signed in, or the owner knows.
    pub fn got_further(&self, user: UserId, visitor: &Visitor) {
        let stopped = &mut self.state.lock().stopped;
        stopped.retain(|s| !s.is_by(user, visitor));
    }

    fn stopped(&self, now: u64) -> Vec<Stopped> {
        let stopped = &mut self.state.lock().stopped;
        stopped.extract_if(.., |s| now >= s.until).collect()
    }
}

impl Stopped {
    fn is_by(&self, user: UserId, visitor: &Visitor) -> bool {
        // An address says little, but browsers without cookies can't sign in.
        let same = match (&self.visitor.device, &visitor.device) {
            (Some(a), Some(b)) => a == b,
            _ => self.visitor.ip == visitor.ip,
        };
        self.user == user && same
    }
}

/// What it takes to sign in with a password that is right.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Beyond {
    Nothing,
    /// An authenticator app, a passkey or a recovery code.
    SecondFactor,
    /// The code from an e-mail.
    Code,
    /// Another browser, or some patience.
    NoWay,
}

/// Somebody has become an administrator. Written by the key keeper itself.
pub const ADMINISTRATOR_ADDED: &str = "access.administrator_added";
/// An application is new, or has another secret or other keys. So is this.
pub const APPLICATION_ACCESS: &str = "access.application";
/// The right secret or key of an application, but from a network that it isn't in.
pub const APPLICATION_ELSEWHERE: &str = "access.application_elsewhere";

/// Records that administrators should hear of, see
/// [`AuditLog::watching`](iams_audit::AuditLog::watching).
pub const NOTABLE: &[&str] = &[
    ADMINISTRATOR_ADDED,
    APPLICATION_ACCESS,
    APPLICATION_ELSEWHERE,
    "admin.approval_refused",
    "attack.started",
    "attack.ended",
    "attack.methods_added",
    "auth.held_back",
    "authz.escalation_blocked",
    "decoy.used",
    "emergency.used",
    "logout.failed",
    "oauth.code_replay",
    "oauth.refresh_reuse",
    "system.keeper_alarm",
    "system.record_missing",
    "system.record_refused",
    "system.records_signed",
];

/// The start of the place that such a secret was left at.
const HANDED_OUT: &str = "handed out to ";

/// Whether this is about one of the secrets that IAMS hands out to anybody who
/// looks for some.
pub fn is_bait(record: &Record) -> bool {
    let left_at = record.details.get("left_at");
    record.action == "decoy.used" && left_at.is_some_and(|at| at.starts_with(HANDED_OUT))
}

/// Which of the [`NOTABLE`] records go together: administrators hear of the
/// first of a kind at once, and of more later. Every decoy that somebody has
/// left somewhere is a warning of its own. Those that anybody can get are not.
pub fn kind_of(record: &Record) -> String {
    let detail = |name| record.details.get(name).map(String::as_str);
    let mut kind = record.action.clone();
    let mut and = |more: Option<&str>| {
        if let Some(more) = more {
            kind = format!("{kind} {more}");
        }
    };
    match record.action.as_str() {
        "decoy.used" if is_bait(record) => and(Some(HANDED_OUT.trim())),
        "decoy.used" if detail("changed_by").is_some() => and(Some("changed")),
        "decoy.used" => {
            and(detail("left_at").or(record.target.as_deref()));
            // Anybody can guess the name of an account, or have the page of
            // another site send a secret. Whoever does that first must not get an
            // hour in which nobody hears of the rest.
            and(detail("password"));
            and(detail("sent_by"));
        }
        "emergency.used" => and(record.target.as_deref()),
        "logout.failed" => and(detail("client_id")),
        "attack.methods_added" => and(record.source_ip.as_deref()),
        ADMINISTRATOR_ADDED => and(record.target.as_deref()),
        // One that is new has no access to anything yet.
        APPLICATION_ACCESS if detail("what") == Some("created") => and(Some("new")),
        APPLICATION_ACCESS | APPLICATION_ELSEWHERE => and(record.target.as_deref()),
        _ => {}
    }
    kind
}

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

    /// Whether somebody is trying passwords at this moment.
    pub(crate) fn under_attack(&self) -> bool {
        self.watch.under_attack(self.now())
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
    pub(crate) fn beyond_the_password(
        &self,
        user: &User,
        browser: Browser,
        under_attack: bool,
    ) -> Beyond {
        // Somebody else has the password, and still has it when the attack is
        // over.
        let is_known_to_others = user.held_back.is_some();
        let careful = is_known_to_others || under_attack;
        match (browser, self.config.new_browser_code) {
            (Browser::Known, _) | (_, NewBrowserCode::Never) => Beyond::Nothing,
            (_, NewBrowserCode::DuringAttacks) if !careful => Beyond::Nothing,
            _ if self.alerts.is_some() && user.email.is_some() => Beyond::Code,
            _ if careful => Beyond::NoWay,
            _ => Beyond::Nothing,
        }
    }

    pub(crate) fn wrong_password(&self, entered: Entered<'_>) -> Result<(), ProviderError> {
        let name = entered.name.trim().to_lowercase();
        let entered = Entered {
            name: &name,
            ..entered
        };
        let threshold = self.config.attack_accounts;
        self.note(self.watch.failed(entered, threshold, self.now()))
    }

    /// Nobody has looked at the password.
    pub(crate) fn not_checked(&self, entered: Entered<'_>) {
        let name = entered.name.trim().to_lowercase();
        let entered = Entered {
            name: &name,
            ..entered
        };
        let threshold = self.config.attack_accounts;
        self.watch.refused(entered, threshold, self.now());
    }

    /// This was no mistake, see [`sign`].
    pub(crate) fn is_attack(&self, sign: &'static str) -> Result<(), ProviderError> {
        if self.config.attack_accounts == 0 {
            return Ok(());
        }
        self.note(self.watch.is_attack(sign, self.now()))
    }

    pub(crate) fn signed_in(&self, user: &User, is_new: bool, visitor: &Visitor) {
        let entered = Entered {
            tenant: user.tenant_id,
            name: &user.username,
            is_account: true,
            visitor,
        };
        self.watch.fine(entered, is_new, self.now());
        self.watch.got_further(user.id, visitor);
    }

    /// Somebody has used a decoy, and that is on record.
    pub(crate) fn caught(&self, ip: Option<&str>) -> Result<(), ProviderError> {
        self.note(self.watch.caught(ip, 0, self.now()))
    }

    /// Somebody has tried a password on a decoy account, and was told that it is
    /// wrong, as for any other. If the next answer were different, they could
    /// tell. So it is a while until their network is paused, and nobody knows
    /// how long.
    pub(crate) fn caught_with_account(&self, ip: Option<&str>) -> Result<(), ProviderError> {
        let random = u64::from_be_bytes(*random::bytes());
        let delay = SHORTEST_DELAY + random % (LONGEST_DELAY - SHORTEST_DELAY);
        self.note(self.watch.caught(ip, delay, self.now()))
    }

    /// Whether a secret that is no good was left lying around for thieves.
    pub(crate) fn is_decoy(&self, secret: &str, sender: &Sender) -> Result<bool, ProviderError> {
        if issued::carried(secret).is_none() {
            return Ok(false);
        }
        let (from, by_other_site) = (sender.ip.clone(), sender.by_other_site);
        let decoy = self
            .authority
            .check_decoy(secret.to_string(), from, by_other_site)?;
        // Those who opened that page have not been where the decoy was.
        if decoy && !by_other_site {
            self.caught(sender.ip.as_deref())?;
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

    /// To be called now and then: end what has gone on for long enough, and tell
    /// people whose password somebody else has.
    pub async fn calm_down(&self) -> Result<(), ProviderError> {
        self.note(self.watch.ended(self.now()))?;
        for stopped in self.watch.stopped(self.now()) {
            self.has_stopped(stopped).await?;
        }
        Ok(())
    }

    async fn was_not_told(&self, user: UserId, told_before: u64) -> Result<(), ProviderError> {
        let Some(mut user) = self.store.user(user).await? else {
            return Ok(());
        };
        user.told_of_password = told_before;
        match self.store.update_user(user).await {
            // The account is in use, and tomorrow is another day.
            Ok(()) | Err(StoreError::Conflict(_)) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Somebody had the right password, and didn't go on until their page
    /// expired.
    async fn has_stopped(&self, stopped: Stopped) -> Result<(), ProviderError> {
        for _ in 0..FLOW_RETRIES {
            let Some(mut user) = self.store.user(stopped.user).await? else {
                return Ok(());
            };
            // They may have finished at another instance, or it was the owner,
            // who has done something about it.
            let is_settled = self.browser(&user, &stopped.visitor) == Browser::Known
                || !self.still_counts(&user, stopped.at);
            if is_settled || !user.is_active() {
                return Ok(());
            }
            let now = self.now();
            let wants_to_know = self.alerts.is_some() && user.email.is_some();
            let is_news = now >= user.told_of_password.saturating_add(DAY);
            if wants_to_know && is_news && !stopped.was_told {
                let told_before = std::mem::replace(&mut user.told_of_password, now);
                match self.store.update_user(user.clone()).await {
                    Ok(()) => {}
                    Err(StoreError::Conflict(_)) => continue,
                    Err(e) => return Err(e.into()),
                }
                let kind = AlertKind::StoppedAfterPassword;
                if !self.try_alert(&user, kind, &stopped.visitor).await {
                    // Then the next time is news.
                    self.was_not_told(user.id, told_before).await?;
                }
            }
            return self.wrong_password(Entered {
                tenant: user.tenant_id,
                name: &user.username,
                is_account: true,
                visitor: &stopped.visitor,
            });
        }
        Ok(())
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
        fn entered<'a>(&self, name: &'a str, visitor: &'a Visitor) -> Entered<'a> {
            Entered {
                tenant: self.tenant,
                name,
                is_account: true,
                visitor,
            }
        }
        fn fail(&self, name: &str, ip: &str, now: u64) -> Vec<Noticed> {
            let visitor = at(ip);
            let entered = self.entered(name, &visitor);
            self.watch.failed(entered, THRESHOLD, now)
        }
        /// Somebody who thinks that they have an account of this name.
        fn mistype(&self, name: &str, visitor: &Visitor, now: u64) -> Vec<Noticed> {
            let entered = Entered {
                is_account: false,
                ..self.entered(name, visitor)
            };
            self.watch.failed(entered, THRESHOLD, now)
        }
        fn refuse(&self, name: &str, ip: &str, now: u64) {
            let visitor = at(ip);
            let entered = self.entered(name, &visitor);
            self.watch.refused(entered, THRESHOLD, now);
        }
        /// Somebody signs in with a new browser.
        fn fine(&self, name: &str, ip: &str, now: u64) {
            let visitor = at(ip);
            self.watch.fine(self.entered(name, &visitor), true, now);
        }
        /// Somebody signs in as every day.
        fn as_ever(&self, name: &str, ip: &str, now: u64) {
            let visitor = at(ip);
            self.watch.fine(self.entered(name, &visitor), false, now);
        }
        /// Wrong passwords for so many accounts, all from different addresses.
        fn attack(&self, names: std::ops::Range<u32>, now: u64) -> Vec<Noticed> {
            let try_one = |n| self.fail(&format!("guess{n}"), &address(n), now);
            names.flat_map(try_one).collect()
        }
        fn is_paused(&self, ip: &str, now: u64) -> bool {
            self.watch.paused_until(Some(ip), now).is_some()
        }
    }

    fn at(ip: &str) -> Visitor {
        Some(ip.to_string()).into()
    }

    fn with_cookie(n: u32) -> Visitor {
        Visitor {
            device: Some(format!("cookie {n}")),
            ..at(&address(n))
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
            sign: sign::MANY_ACCOUNTS,
            accounts: 30,
            addresses: 30,
        };
        assert_eq!(noticed, [started]);
        assert!(s.watch.under_attack(1100));
        // Said once.
        assert_eq!(s.fail("and another", &address(998), 1101), []);
        // It ends by itself, half an hour after the last sign of it. One person
        // who can't remember their password is none.
        for n in 0..100 {
            s.fail("and another", &address(998), 1101 + n);
        }
        assert_eq!(s.watch.ended(1100 + QUIET_SECS - 1), None);
        assert!(s.watch.under_attack(1100 + QUIET_SECS - 1));
        assert!(!s.watch.under_attack(1100 + QUIET_SECS));
        let ended = Noticed::AttackEnded {
            since: 1100,
            failures: 131,
        };
        assert_eq!(s.watch.ended(1100 + QUIET_SECS), Some(ended));
        assert_eq!(s.watch.ended(1100 + QUIET_SECS), None);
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
        // The same, slowly: now and then somebody gives up.
        let s = Site::new();
        for n in 0..500 {
            let now = 1000 + u64::from(n) * 1800;
            assert_eq!(s.fail(&format!("user{n}"), &address(n), now), [], "{n}");
        }
        // One account, however often, is a matter for the lockout.
        let s = Site::new();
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
                from: now,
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
        assert_eq!(s.watch.caught(Some("127.0.0.1"), 0, 1), None);
        assert_eq!(s.watch.caught(None, 0, 1), None);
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
        assert_eq!(s.watch.caught(Some("10.0.0.2"), 0, 1000), None);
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
        assert_eq!(s.watch.caught(Some("203.0.113.9"), 0, 1002), None);
        assert!(s.is_paused("203.0.113.9", 1002 + DAY - 1));
        // Not when it takes them longer than that.
        for n in 0..100 {
            let now = 1000 + n * WINDOW_SECS / 10;
            let path = format!("/{n}");
            assert_eq!(s.watch.wandered(&path, Some("203.0.113.7"), now), None);
        }
    }

    #[test]
    fn a_decoy_account_pauses_its_visitors_after_a_while() {
        let s = Site::new();
        let noticed = s.watch.caught(Some("203.0.113.9"), 200, 1000);
        let paused = Noticed::SourcePaused {
            source: "203.0.113.9".into(),
            reason: "used a decoy",
            from: 1200,
            until: 1200 + DAY,
        };
        assert_eq!(noticed, Some(paused));
        assert!(!s.is_paused("203.0.113.9", 1199));
        // Another try doesn't put it off.
        assert_eq!(s.watch.caught(Some("203.0.113.9"), 700, 1100), None);
        assert!(!s.is_paused("203.0.113.9", 1199));
        assert!(s.is_paused("203.0.113.9", 1200));
        assert!(s.is_paused("203.0.113.9", 1200 + DAY - 1));
        // A secret does it at once.
        s.watch.caught(Some("203.0.113.8"), 200, 1000);
        s.watch.caught(Some("203.0.113.8"), 0, 1001);
        assert!(s.is_paused("203.0.113.8", 1001));
    }

    #[test]
    fn a_slow_attack_is_noticed_within_hours() {
        let s = Site::new();
        let mut noticed = Vec::new();
        // One account every ten minutes, and as many people who sign in.
        for n in 0..THRESHOLD {
            assert_eq!(noticed, []);
            let now = 1000 + u64::from(n) * 600;
            s.fine(&format!("user{n}"), &address(1000 + n), now);
            for m in 0..50 {
                s.as_ever(&format!("known{m}"), &address(2000 + m), now);
            }
            noticed = s.fail(&format!("guess{n}"), &address(n), now);
        }
        let started = Noticed::AttackStarted {
            sign: sign::SLOWLY,
            accounts: 30,
            addresses: 30,
        };
        assert_eq!(noticed, [started]);
        // It goes on, more slowly than anything would show in half an hour. It is
        // over, and back as soon as there are ten more.
        let begin = 1000 + u64::from(THRESHOLD) * 600 + QUIET_SECS;
        assert!(s.watch.ended(begin).is_some());
        for n in 0..9 {
            assert_eq!(
                s.fail(&format!("more{n}"), &address(100 + n), begin + 1),
                []
            );
        }
        let noticed = s.fail("more9", &address(109), begin + 2);
        assert!(matches!(noticed[..], [Noticed::AttackStarted { .. }]));
        // Each time, it takes longer until it is over.
        let again = begin + 2;
        assert!(s.watch.under_attack(again + 2 * QUIET_SECS - 1));
        assert!(!s.watch.under_attack(again + 2 * QUIET_SECS));
    }

    #[test]
    fn an_attack_that_comes_back_takes_longer_to_be_over() {
        let s = Site::new();
        s.attack(0..THRESHOLD, 1000);
        let mut now = 1000;
        for halves in [1, 2, 4, 8, 16, 16] {
            now += halves * QUIET_SECS;
            assert_eq!(s.watch.ended(now - 1), None, "{halves}");
            assert!(s.watch.ended(now).is_some(), "{halves}");
            // What was counted before is no reason to begin again.
            assert_eq!(s.attack(0..9, now), []);
            assert_eq!(s.attack(9..10, now).len(), 1);
        }
        now += 16 * QUIET_SECS;
        assert!(s.watch.ended(now).is_some());
        // A day later, all is forgotten.
        now += DAY;
        assert_eq!(s.attack(0..THRESHOLD - 1, now), []);
        assert_eq!(s.attack(THRESHOLD - 1..THRESHOLD, now).len(), 1);
        assert!(!s.watch.under_attack(now + QUIET_SECS));
    }

    #[test]
    fn an_attack_goes_on_while_its_tries_are_refused() {
        let s = Site::new();
        s.attack(0..THRESHOLD, 1000);
        let mut now = 1000;
        for round in 0..20 {
            now += QUIET_SECS - 1;
            assert!(s.watch.under_attack(now), "{round}");
            for n in 0..10 {
                s.refuse(&format!("guess{n}"), &address(n), now);
            }
        }
        assert!(s.watch.under_attack(now + QUIET_SECS - 1));
        // A few are not enough.
        now += QUIET_SECS - 1;
        for n in 0..9 {
            s.refuse(&format!("guess{n}"), &address(n), now);
        }
        assert!(!s.watch.under_attack(now + 1));
        // And without an attack, they mean nothing.
        let s = Site::new();
        for n in 0..1000 {
            s.refuse(&format!("guess{n}"), &address(n), 1000);
        }
        assert!(!s.watch.under_attack(1000));
        assert_eq!(s.attack(0..THRESHOLD - 1, 1000), []);
    }

    #[test]
    fn what_nobody_does_by_mistake_is_enough() {
        for sign in [sign::DECOY, sign::SAME_PASSWORD] {
            let s = Site::new();
            let started = Noticed::AttackStarted {
                sign,
                accounts: 0,
                addresses: 0,
            };
            assert_eq!(s.watch.is_attack(sign, 1000), Some(started));
            assert!(s.watch.under_attack(1000));
            assert_eq!(s.watch.is_attack(sign, 2000), None, "it goes on");
            assert!(s.watch.under_attack(2000 + QUIET_SECS - 1));
            assert!(!s.watch.under_attack(2000 + QUIET_SECS));
        }
    }

    #[test]
    fn people_in_browsers_that_are_known_say_nothing_about_new_ones() {
        let s = Site::new();
        for n in 0..1000 {
            s.as_ever(&format!("user{n}"), &address(n), 1000);
        }
        assert_eq!(s.attack(0..THRESHOLD, 1001).len(), 1);
        // The same behind one address.
        let s = Site::new();
        let office = "198.51.100.1";
        for n in 0..1000 {
            s.as_ever(&format!("user{n}"), office, 1000);
        }
        for n in 0..NAMES_PER_SOURCE {
            assert!(!s.is_paused(office, 1000));
            s.fail(&format!("guess{n}"), office, 1000);
        }
        assert!(s.is_paused(office, 1000));
    }

    #[test]
    fn mistyped_names_are_forgiven_once_somebody_signs_in_there() {
        let s = Site::new();
        for n in 0..10 * THRESHOLD {
            let visitor = with_cookie(n);
            assert_eq!(s.mistype(&format!("usr{n}"), &visitor, 1000), []);
            let name = format!("user{n}");
            // Whether they have used it before or not.
            s.watch.fine(s.entered(&name, &visitor), n % 2 == 0, 1001);
        }
        assert_eq!(s.watch.state.lock().fast.accounts(), 0);
        // Nobody is forgiven the name of somebody else, however they sign in.
        let s = Site::new();
        let visitor = with_cookie(1);
        let mut noticed = Vec::new();
        for n in 0..THRESHOLD {
            let name = format!("victim{n}");
            let entered = s.entered(&name, &visitor);
            noticed.extend(s.watch.failed(entered, THRESHOLD, 2000));
            s.watch.fine(s.entered("mallory", &visitor), false, 2000);
        }
        assert!(
            noticed
                .iter()
                .any(|n| matches!(n, Noticed::AttackStarted { .. }))
        );
        // Nor a name without a cookie.
        let s = Site::new();
        for n in 0..THRESHOLD {
            s.mistype(&format!("usr{n}"), &at(&address(n)), 1000);
            s.as_ever(&format!("user{n}"), &address(n), 1000);
        }
        assert!(s.watch.under_attack(1000));
    }

    #[test]
    fn whoever_stops_after_the_password_is_remembered_until_the_page_expires() {
        let s = Site::new();
        let (alice, bob) = (UserId::generate(), UserId::generate());
        let (one, other) = (with_cookie(1), with_cookie(2));
        s.watch.got_this_far(alice, &one, false, 600, 0);
        s.watch.got_this_far(alice, &one, true, 700, 100);
        s.watch.got_this_far(bob, &one, false, 600, 0);
        s.watch.got_this_far(alice, &other, false, 600, 0);
        // The owner signs in somewhere else: that is no answer to who this was.
        s.watch.got_further(alice, &with_cookie(3));
        s.watch.got_further(bob, &one);
        assert!(s.watch.stopped(599).is_empty());
        let stopped = s.watch.stopped(600);
        assert_eq!(stopped.len(), 1);
        assert_eq!(stopped[0].visitor.device, other.device);
        let stopped = s.watch.stopped(700);
        assert_eq!(
            (stopped.len(), stopped[0].was_told, stopped[0].at),
            (1, true, 100)
        );
        assert!(s.watch.stopped(9999).is_empty(), "each of them once");
    }

    #[test]
    fn stopped_sign_ins_have_a_limit() {
        let s = Site::new();
        let alice = UserId::generate();
        let mut long = with_cookie(0);
        long.user_agent = Some("x".repeat(100_000));
        s.watch.got_this_far(alice, &long, false, 600, 0);
        for n in 0..1000 {
            s.watch.got_this_far(alice, &with_cookie(n), false, 600, 0);
        }
        assert_eq!(s.watch.state.lock().stopped.len(), MOST_STOPPED_PER_ACCOUNT);
        let kept = s.watch.state.lock().stopped[0].visitor.user_agent.clone();
        assert_eq!(kept.unwrap().len(), LONGEST_USER_AGENT);
        for n in 0..MOST_STOPPED as u32 + 100 {
            s.watch
                .got_this_far(UserId::generate(), &with_cookie(n), false, 600, 0);
        }
        assert_eq!(s.watch.state.lock().stopped.len(), MOST_STOPPED);
    }

    #[test]
    fn switched_off_it_sees_nothing() {
        let s = Site::new();
        for n in 0..100 {
            let (name, visitor) = (format!("user{n}"), at("203.0.113.9"));
            let entered = s.entered(&name, &visitor);
            assert_eq!(s.watch.failed(entered, 0, 1000), []);
            s.watch.refused(entered, 0, 1000);
        }
        assert!(!s.watch.under_attack(1000) && !s.is_paused("203.0.113.9", 1000));
    }

    #[test]
    fn memory_is_bounded() {
        let s = Site::new();
        for n in 0..MOST_SOURCES as u32 + 10 {
            let ip = Ipv6Addr::from((0x2001_0db8_u128 << 96) | (u128::from(n) << 64));
            s.fail(&format!("user{n}"), &ip.to_string(), 1000);
            s.fine(&format!("another{n}"), &ip.to_string(), 1000);
            s.refuse(&format!("refused{n}"), &ip.to_string(), 1000);
            // All behind one address.
            s.fail(&format!("user{n}"), "198.51.100.1", 1000);
            s.fine(&format!("another{n}"), "198.51.100.1", 1000);
        }
        let state = s.watch.state.lock();
        assert!(state.sources.len() <= MOST_SOURCES);
        for span in [&state.fast, &state.slow] {
            assert!(span.now.failed.len() <= MOST_NAMES);
            assert!(span.now.fine.len() <= MOST_NAMES);
            assert!(span.now.addresses.len() <= MOST_NAMES);
        }
        let office = &state.sources["198.51.100.1"];
        assert!(office.failed.len().max(office.fine.len()) <= MOST_PER_SOURCE);
        let attack = state.attack.as_ref().unwrap();
        assert!(attack.fresh.len().max(attack.fine.len()) <= MOST_NAMES);
    }
}
