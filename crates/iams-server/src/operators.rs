//! Commands that give power away take the approval of people on other computers.
//!
//! `iams let-in`, `take-back --accept`, `sign-records --accept` and `enable-account` work
//! for whoever is at the machine and gets IAMS to open its keys. With `[operators]` in
//! the settings, that isn't enough: the command shows what it was asked to do, somebody
//! signs exactly that with a key that isn't on this machine, and only then it goes on.
//! The signature is good for this one command, on this installation, for a day and once.
//!
//! Who the operators are is on record in the audit log, and not up to the configuration
//! file, which an intruder could change. The first ones are taken from there, any later
//! ones need the approval of those before them. Whoever has the recovery key and a
//! backup has everything anyway, and can name others while restoring it.
//!
//! If operators name the keys of the keepers, changes to that list (including removing
//! it) take their approval too. Each operator sees the whole new list before signing.
//!
//! That is why the recovery keys are on record with them. Whoever could add one of their
//! own to the configuration file would be able to open every backup from then on, also
//! those from after a new beginning, and each has the master key in it.
//!
//! With `administrators = true`, being an administrator takes their approval as well, whoever
//! asks for it: see [`appointed`](iams_oidc::authority::appointed) and [`crate::administrators`].
//!
//! None of this stops somebody who is root here, has the master key and writes a program
//! of their own. But they can't make a signature, so what they do has none: the next
//! start tells the security contacts, and `iams audit verify` says it for ever.

pub mod quorum;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::path::Path;

use iams_audit::{AuditLog, Event, Outcome, Outline, Record};
use iams_core::model::Opening;
use iams_core::{Clock, Store, SystemClock};
use iams_crypto::keeper::KeeperKey;
use iams_crypto::locked::PublicHalf;
use iams_crypto::operator::{self, OperatorKey, OperatorSecret, Signed};
use iams_crypto::{b64, hash, random};
use iams_oidc::authority::LocalAuthority;
use iams_oidc::authority::appointed::{
    Appointers, Appointing, Appointment, GOOD_FOR_SECS, LEEWAY_SECS, Matter, REQUEST,
};
use iams_oidc::authority::compared::RECORDS_SIGNED;
use iams_oidc::defence::{
    ACCOUNT_ENABLED, APPROVED, BACKUP_RESTORED, LET_IN, NOT_APPROVED, OPERATORS_DIFFER,
    OPERATORS_SET, SETTINGS_CHANGED, TAKEN_BACK,
};
use jiff::tz::TimeZone;
use serde::{Deserialize, Deserializer, Serialize};
use zeroize::Zeroizing;

use crate::backup::hex;
use crate::config::Config;
use crate::keystore::{self, MasterKeyFrom};
use crate::passphrase;
use crate::plain::plain;
use crate::runtime::{self, KeySettings};
use crate::{administrators, when};

/// How an approval begins as text.
const APPROVAL: &str = "iams_approval_";
/// More would be hard to keep track of.
const MOST_OPERATORS: usize = 10;
/// A request to change these has to show all of them.
const MOST_KEEPERS: usize = 32;
/// Of a list, so many bytes go into a request, with every quote as two of them. It has to
/// fit into a line of a terminal, which ends after 4096.
const LONGEST_LIST: usize = 2_200;
/// In a request of `iams sign-records`: what happens to passwords and keys in accounts that somebody
/// else has signed. Nothing if there are none.
pub const WAYS_IN: &str = "sign_in_methods";
/// In a record or request about operators: whether it takes them to be an administrator.
const ADMINISTRATORS: &str = "administrators";
/// They are gone.
pub const WAYS_IN_TAKEN: &str = "taken away";
/// Other instances that haven't been there for so long are gone.
const OTHERS_COUNT_SECS: u64 = 31 * 24 * 60 * 60;

/// Who approves commands, and whose recovery keys open the backups.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Sent", into = "Sent")]
pub struct Operators {
    keys: BTreeSet<OperatorKey>,
    needed: usize,
    /// Digests of the recovery keys that backups may be made for.
    recovery: BTreeSet<String>,
    /// Empty only if the installation doesn't use keeper identities.
    keepers: BTreeSet<KeeperKey>,
    /// Whether it takes them to be an administrator.
    administrators: bool,
}

/// `[operators]`
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    keys: Vec<String>,
    #[serde(default = "one")]
    needed: usize,
    keepers: Option<Vec<String>>,
    #[serde(default)]
    administrators: bool,
}

/// For the process that has the keys.
#[derive(Serialize, Deserialize)]
struct Sent {
    keys: Vec<String>,
    needed: usize,
    recovery: BTreeSet<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_keys"
    )]
    keepers: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    administrators: bool,
}

// Only a missing list means no restriction. A null value isn't a list.
fn present_keys<'de, D: Deserializer<'de>>(from: D) -> Result<Option<Vec<String>>, D::Error> {
    Vec::deserialize(from).map(Some)
}

fn one() -> usize {
    1
}

/// Read `[operators]`. Without the recovery keys, which are in another section.
pub fn from_settings<'de, D: Deserializer<'de>>(from: D) -> Result<Option<Operators>, D::Error> {
    let settings = Settings::deserialize(from)?;
    let all = Operators::read_keys(&settings.keys, settings.needed, settings.keepers);
    let all = all.map(|all| all.for_administrators(settings.administrators));
    all.map(Some).map_err(serde::de::Error::custom)
}

impl TryFrom<Sent> for Operators {
    type Error = String;

    fn try_from(from: Sent) -> Result<Self, String> {
        let mut all = Self::read_keys(&from.keys, from.needed, from.keepers)?;
        all.recovery = from.recovery;
        Ok(all.for_administrators(from.administrators))
    }
}

impl From<Operators> for Sent {
    fn from(all: Operators) -> Self {
        Self {
            keys: all.keys.iter().map(ToString::to_string).collect(),
            needed: all.needed,
            keepers: (!all.keepers.is_empty()).then(|| all.keeper_names()),
            recovery: all.recovery,
            administrators: all.administrators,
        }
    }
}

impl Operators {
    fn read_keys(
        keys: &[String],
        needed: usize,
        keepers: Option<Vec<String>>,
    ) -> Result<Self, String> {
        let keys = keys.iter().map(|key| key.parse());
        let mut all = Self::new(keys.collect::<Result<_, String>>()?, needed)?;
        if let Some(keepers) = keepers {
            all.keepers = keeper_keys(keepers.iter().map(String::as_str))?;
        }
        Ok(all)
    }

    /// `needed` of these have to approve something.
    pub fn new(keys: Vec<OperatorKey>, needed: usize) -> Result<Self, String> {
        let count = keys.len();
        let keys: BTreeSet<_> = keys.into_iter().collect();
        if keys.is_empty() || count > MOST_OPERATORS {
            return Err(format!("operators.keys takes 1 to {MOST_OPERATORS} keys"));
        }
        if keys.len() < count {
            return Err("operators.keys has the same key twice".into());
        }
        if needed == 0 || needed > count {
            return Err(format!(
                "operators.needed is a number from 1 to {count}, as there are so many keys"
            ));
        }
        Ok(Self {
            keys,
            needed,
            recovery: BTreeSet::new(),
            keepers: BTreeSet::new(),
            administrators: false,
        })
    }

    /// The same, and whether it takes them to be an administrator.
    #[must_use]
    pub fn for_administrators(mut self, administrators: bool) -> Self {
        self.administrators = administrators;
        self
    }

    /// Whether it takes them to be an administrator.
    pub fn approve_administrators(&self) -> bool {
        self.administrators
    }

    /// How many it takes.
    pub fn needed(&self) -> usize {
        self.needed
    }

    /// Whose approval it takes to be an administrator, if it takes anybody's.
    /// `issuer` is the address of this installation.
    pub fn appointers(&self, issuer: &str) -> Option<Appointers> {
        self.administrators.then(|| self.as_appointers(issuer))
    }

    /// The same, whether or not it does already.
    pub fn as_appointers(&self, issuer: &str) -> Appointers {
        Appointers::new(self.keys.clone(), self.needed, issuer)
    }

    /// Which keepers the operators have named. Empty for installations without a list.
    pub fn keepers(&self) -> &BTreeSet<KeeperKey> {
        &self.keepers
    }

    fn keeper_names(&self) -> Vec<String> {
        self.keepers.iter().map(ToString::to_string).collect()
    }

    /// A pending approval for one list must expire when another takes its place.
    fn previous_keepers(&self, act: &Act) -> Option<String> {
        if act.command != Command::Operators
            || (self.keepers.is_empty() && !act.about.contains_key("keepers"))
        {
            return None;
        }
        let before = self.keeper_names().join(" ");
        Some(hex(&hash::sha256(before.as_bytes())))
    }

    /// The same for whether it takes them to be an administrator.
    fn previous_administrators(&self, act: &Act) -> Option<bool> {
        let is_about_it = self.administrators || act.about.contains_key(ADMINISTRATORS);
        (act.command == Command::Operators && is_about_it).then_some(self.administrators)
    }

    /// The same, with these recovery keys.
    #[must_use]
    pub fn with_recovery<'a>(mut self, keys: impl IntoIterator<Item = &'a PublicHalf>) -> Self {
        self.recovery = keys.into_iter().map(PublicHalf::digest).collect();
        self
    }

    /// Whether backups may be made for this one.
    pub fn may_open_backups(&self, key: &PublicHalf) -> bool {
        self.recovery.contains(&key.digest())
    }

    /// For a record or request.
    fn details(&self) -> Vec<(&'static str, String)> {
        let keys: Vec<_> = self.keys.iter().map(ToString::to_string).collect();
        let recovery: Vec<_> = self.recovery.iter().map(String::as_str).collect();
        let mut details = vec![
            ("keys", keys.join(" ")),
            ("needed", self.needed.to_string()),
            ("recovery_keys", recovery.join(" ")),
        ];
        if !self.keepers.is_empty() {
            details.push(("keepers", self.keeper_names().join(" ")));
        }
        if self.administrators {
            details.push((ADMINISTRATORS, true.to_string()));
        }
        details
    }

    /// From a record or request.
    fn read(about: &BTreeMap<String, String>) -> Option<Self> {
        let keys = about.get("keys")?.split(' ').map(str::parse);
        let keys = keys.collect::<Result<_, String>>().ok()?;
        let mut all = Self::new(keys, about.get("needed")?.parse().ok()?).ok()?;
        let recovery = about.get("recovery_keys")?.split_whitespace();
        all.recovery = recovery.map(String::from).collect();
        if let Some(keys) = about.get("keepers") {
            all.keepers = keeper_keys(keys.split(' ')).ok()?;
        }
        let administrators = about.get(ADMINISTRATORS).map(String::as_str);
        Some(all.for_administrators(administrators == Some("true")))
    }

    /// That these are to count from now on.
    fn act(&self) -> Act {
        let act = Act::new(Command::Operators);
        let details = self.details().into_iter();
        details.fold(act, |act, (name, value)| act.about(name, value))
    }

    /// The same as [`describe`](Self::describe), and who can open the backups.
    pub fn in_full(&self) -> String {
        let recovery = self.details()[2].1.clone();
        let mut text = format!("{}; {}", self.describe(), for_backups(&recovery));
        if !self.keepers.is_empty() {
            let _ = write!(text, "; key keepers: {}", self.keeper_names().join(", "));
        }
        if self.administrators {
            text.push_str("; administrators take their approval");
        }
        text
    }

    /// For people: which keys, and how many of them.
    pub fn describe(&self) -> String {
        let names: Vec<_> = self.keys.iter().map(OperatorKey::name).collect();
        format!("{} of {}", self.needed, names.join(", "))
    }

    /// Record that these count from now on. `by` says why they do.
    pub fn event(&self, by: &str) -> Event {
        let event = Event::new("system", OPERATORS_SET, Outcome::Success).detail("by", by);
        let details = self.details().into_iter();
        details.fold(event, |event, (name, value)| event.detail(name, value))
    }

    /// Whether enough of them have signed `request`.
    fn have_approved<'a>(
        &self,
        request: &str,
        signatures: impl Iterator<Item = &'a str>,
    ) -> Result<(), String> {
        let mut by = BTreeSet::new();
        for signature in signatures {
            match operator::signed_by(&self.keys, request.as_bytes(), signature) {
                Signed::By(key) => drop(by.insert(key)),
                Signed::Wrongly(name) => return Err(format!("the signature of {name} is wrong")),
                Signed::ByStranger(name) => {
                    return Err(format!(
                        "{} is no operator here: it takes {}",
                        name.escape_debug(),
                        self.describe()
                    ));
                }
            }
        }
        if by.len() < self.needed {
            return Err(format!(
                "{} operator(s) have approved this, and it takes {}",
                by.len(),
                self.describe()
            ));
        }
        Ok(())
    }
}

/// The same checks for settings, the wire, the log and approval requests.
fn keeper_keys<'a>(keys: impl Iterator<Item = &'a str>) -> Result<BTreeSet<KeeperKey>, String> {
    let mut all = BTreeSet::new();
    let count = || format!("operators.keepers takes 1 to {MOST_KEEPERS} keys");
    for key in keys {
        if all.len() == MOST_KEEPERS {
            return Err(count());
        }
        if !all.insert(key.parse::<KeeperKey>()?) {
            return Err("operators.keepers has the same key twice".into());
        }
    }
    if all.is_empty() {
        return Err(count());
    }
    Ok(all)
}

/// The names of these keys, from a record.
pub fn names(keys: &str) -> String {
    let names = keys.split(' ').map(|key| {
        let key = key.parse().map(|key: OperatorKey| key.name());
        key.unwrap_or_else(|_| "?".into())
    });
    names.collect::<Vec<_>>().join(", ")
}

/// Whose recovery keys open the backups, from a record.
pub fn for_backups(recovery: &str) -> String {
    let names = recovery.split_whitespace().filter_map(|key| key.get(..12));
    match names.collect::<Vec<_>>().join(", ") {
        none if none.is_empty() => "there are no recovery keys for backups".into(),
        names => format!("backups can be opened with the recovery keys {names}"),
    }
}

/// In the records of a start: what the configuration file was, as `sha256sum` prints it.
pub const FILE: &str = "file";
/// First ones, from the settings of a start.
const FIRST: &str = "the configuration file";
/// Approved by those before them.
const BY_OPERATORS: &str = "the operators before";
/// By somebody with the recovery key.
const BY_RESTORE: &str = "the recovery key";

/// What needs an approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Command {
    /// `iams let-in`
    LetIn,
    /// `iams take-back --accept`
    TakeBack,
    /// `iams sign-records --accept`
    SignRecords,
    /// `iams enable-account`
    EnableAccount,
    /// `iams operator change`
    Operators,
}

impl Command {
    /// The one that leaves such a record.
    fn of(action: &str) -> Option<Self> {
        Some(match action {
            LET_IN => Self::LetIn,
            TAKEN_BACK => Self::TakeBack,
            RECORDS_SIGNED => Self::SignRecords,
            ACCOUNT_ENABLED => Self::EnableAccount,
            _ => return None,
        })
    }

    /// As somebody types it.
    fn name(self) -> &'static str {
        match self {
            Self::LetIn => "iams let-in",
            Self::TakeBack => "iams take-back",
            Self::SignRecords => "iams sign-records",
            Self::EnableAccount => "iams enable-account",
            Self::Operators => "iams operator change",
        }
    }
}

/// What a command is about to do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Act {
    command: Command,
    about: BTreeMap<String, String>,
}

impl Act {
    /// Nothing is known yet.
    pub fn new(command: Command) -> Self {
        Self {
            command,
            about: BTreeMap::new(),
        }
    }

    /// Whoever approves it sees this, and it can't be done with anything else.
    #[must_use]
    pub fn about(mut self, name: &str, value: impl ToString) -> Self {
        self.about.insert(name.into(), value.to_string());
        self
    }

    /// The same for a list. If it is too long to show, whoever approves it sees the
    /// beginning, but the approval is for all of it. `more` is what else it depends on.
    #[must_use]
    pub fn list(self, lines: &[String], more: &[u8]) -> Self {
        let (mut shown, mut size) = (String::new(), 0);
        let mut left = lines.len();
        for line in lines {
            size += serde_json::to_string(line).map_or(usize::MAX, |json| json.len());
            if size > LONGEST_LIST {
                break;
            }
            shown.push_str(line);
            shown.push('\n');
            left -= 1;
        }
        let mut all = Vec::new();
        for part in lines.iter().map(|l| l.as_bytes()).chain([more]) {
            all.extend((part.len() as u64).to_be_bytes());
            all.extend(part);
        }
        self.about("list", shown)
            .about("list_goes_on", left)
            .about("list_sha256", hex(&hash::sha256(&all)))
    }
}

/// What people on other computers are asked to approve.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    issuer: String,
    /// The first record of the audit log. No other installation has it.
    log: String,
    at: u64,
    nonce: String,
    act: Act,
    /// A field here makes older approval programs refuse requests they don't know
    /// how to show. Omitting a list that was there is a change as well.
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_keepers: Option<String>,
    /// The same if it takes operators to be an administrator, before or afterwards: whether
    /// it did before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_administrators: Option<bool>,
}

impl Request {
    fn text(&self) -> String {
        let json = serde_json::to_vec(self).expect("nothing in it can fail");
        format!("{REQUEST}{}", b64::encode(json))
    }

    fn read(text: &str) -> Result<Self, String> {
        let json = text.trim().strip_prefix(REQUEST).and_then(b64::decode);
        let request: Self = json
            .and_then(|json| serde_json::from_slice(&json).ok())
            .ok_or_else(|| {
                format!("this is no request, which begins with {REQUEST}, or not all of it")
            })?;
        if request.act.command == Command::Operators {
            let new = Operators::read(&request.act.about)
                .ok_or("the request names no valid operators or key keepers")?;
            if !new.keepers.is_empty() && request.previous_keepers.is_none() {
                return Err("the key keepers don't fit the request".into());
            }
            if new.administrators && request.previous_administrators.is_none() {
                return Err("what it says about administrators doesn't fit the request".into());
            }
        } else if request.previous_keepers.is_some() || request.previous_administrators.is_some() {
            return Err("this command can't change key keepers or administrators".into());
        }
        Ok(request)
    }

    fn is_good_at(&self, now: u64) -> Result<(), String> {
        if self.at > now.saturating_add(LEEWAY_SECS) {
            return Err("the request is from a time to come; are both clocks right?".into());
        }
        if now >= self.at.saturating_add(GOOD_FOR_SECS) {
            return Err("the request is more than a day old; run the command again".into());
        }
        Ok(())
    }
}

/// Requests are told apart by this.
fn id_of(request: &str) -> String {
    hex(&hash::sha256(request.as_bytes())[..16])
}

/// What an operator sends back.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    request: String,
    /// Name of the key, a colon, and the signature.
    signature: String,
}

impl Approval {
    fn read(text: &str) -> Result<Self, String> {
        let json = text.trim().strip_prefix(APPROVAL).and_then(b64::decode);
        let read = json.and_then(|json| serde_json::from_slice(&json).ok());
        read.ok_or_else(|| {
            format!("this is no approval, which begins with {APPROVAL}, or not all of it")
        })
    }
}

/// What operators have signed, going by what they have sent back: each request, and the
/// signatures that there are for it.
pub fn by_request(approvals: &[String]) -> Result<BTreeMap<String, Vec<String>>, String> {
    let mut all = BTreeMap::<_, Vec<String>>::new();
    for approval in approvals {
        let Approval { request, signature } = Approval::read(approval)?;
        let signatures = all.entry(request).or_default();
        if !signatures.contains(&signature) {
            signatures.push(signature);
        }
    }
    Ok(all)
}

/// Something in the audit log that nobody has approved, although it takes that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unapproved {
    /// Which record.
    pub at: usize,
    /// What it takes the approval for.
    pub command: Command,
    /// What is wrong.
    pub why: String,
}

/// What an audit log says about the operators.
#[derive(Debug, Clone, Default)]
pub struct Standing {
    /// Those that count.
    pub operators: Option<Operators>,
    /// Which record says so.
    pub since: Option<usize>,
    /// What was done without them.
    pub unapproved: Vec<Unapproved>,
}

impl Standing {
    /// Going by this log, from the beginning to the end.
    pub fn of(log: &[Record]) -> Self {
        let name = Outline::of(log).end().map(|end| end.log());
        let mut all = Self::default();
        // Of the commands since the last start.
        let mut approved = HashMap::<String, Act>::new();
        let mut used = HashSet::<String>::new();
        // The start that has taken them from the settings.
        let mut is_first_start = false;
        for (at, record) in log.iter().enumerate() {
            let detail = |name: &str| record.details.get(name).map(String::as_str);
            let is_of_operators = record.action == OPERATORS_SET;
            if record.action == "system.start" {
                approved.clear();
                is_first_start = false;
            } else if record.action == APPROVED {
                let (request, by) = (detail("request_text"), detail("signatures"));
                let Some((operators, text)) = all.operators.as_ref().zip(request) else {
                    continue;
                };
                let signatures = by.unwrap_or_default().split(' ');
                let request = Request::read(text).ok().filter(|r| {
                    Some(&r.log) == name.as_ref()
                        && operators.previous_keepers(&r.act) == r.previous_keepers
                        && operators.previous_administrators(&r.act) == r.previous_administrators
                        && r.is_good_at(record.ts).is_ok()
                        && operators.have_approved(text, signatures).is_ok()
                });
                if let Some(request) = request
                    && used.insert(id_of(text))
                {
                    approved.insert(id_of(text), request.act);
                }
            } else if is_of_operators || Command::of(&record.action).is_some() {
                let command = Command::of(&record.action).unwrap_or(Command::Operators);
                let new = Operators::read(&record.details).filter(|_| is_of_operators);
                let is_free = all.operators.is_none()
                    || is_first_start && command == Command::SignRecords
                    || is_of_operators && is_by_restore(log, at);
                let act = detail("request").and_then(|id| approved.get(id));
                let fits = match act {
                    _ if is_of_operators && new.is_none() => {
                        Err("invalid operators or key keepers")
                    }
                    _ if is_free => Ok(()),
                    None => Err("nobody has approved it"),
                    Some(act) if act.command != command => Err("they have approved something else"),
                    Some(act) if is_of_operators => (Operators::read(&act.about) == new)
                        .then_some(())
                        .ok_or("they have approved others"),
                    Some(act) => {
                        let same = |id: &String| record.target.as_ref() == Some(id);
                        let fits = act.about.get("id").is_none_or(same);
                        fits.then_some(()).ok_or("they have approved another one")
                    }
                };
                // Those with a list may leave several records.
                let is_once = !matches!(command, Command::TakeBack | Command::SignRecords);
                if let Some(id) = detail("request").filter(|_| is_once && fits.is_ok()) {
                    approved.remove(id);
                }
                match fits {
                    Ok(()) if new.is_some() => {
                        is_first_start = all.operators.is_none() && detail("by") == Some(FIRST);
                        (all.operators, all.since) = (new, Some(at));
                    }
                    Ok(()) => {}
                    Err(why) => all.unapproved.push(Unapproved {
                        at,
                        command,
                        why: why.into(),
                    }),
                }
            }
        }
        all
    }
}

impl Standing {
    /// What people should know who look at this log.
    pub fn report(&self, log: &[Record], zone: &TimeZone) -> Option<String> {
        if self.unapproved.is_empty() {
            return None;
        }
        let mut says = String::from(
            "these commands were used without the operators. The commands themselves refuse that, so \
             somebody has the master key and a program of their own:",
        );
        for Unapproved { at, command, why } in &self.unapproved {
            let record = &log[*at];
            let _ = write!(
                says,
                "\n  record {}, {}: {}{} ({why})",
                record.seq,
                when::describe(record.ts, zone),
                command.name(),
                record
                    .details
                    .get("username")
                    .map_or_else(String::new, |name| format!(" {name:?}")),
            );
        }
        Some(says)
    }
}

/// With the recovery key, others can be named, but only then: right after restoring a
/// backup, which is something that people hear of.
fn is_by_restore(log: &[Record], at: usize) -> bool {
    let is_restored = |r: &Record| r.action == BACKUP_RESTORED;
    log[at].details.get("by").is_some_and(|by| by == BY_RESTORE)
        && at
            .checked_sub(1)
            .is_some_and(|before| is_restored(&log[before]))
}

/// Fails if commands take nobody's approval here, but do at another instance that uses the
/// same store. Whoever has the keys could set up one without operators.
///
/// If there are other ones here, theirs count. Otherwise, somebody could keep everybody from
/// using the commands by saying that there is an instance with more of them.
pub async fn are_everywhere(
    log: &[Record],
    store: &dyn Store,
    keeper: &LocalAuthority,
    now: u64,
) -> Result<(), String> {
    // Without a log, the gate says so.
    if log.is_empty() || Standing::of(log).operators.is_some() {
        return Ok(());
    }
    let kept = store.audit_ends().await.map_err(|e| e.to_string())?;
    let since = now.saturating_sub(OTHERS_COUNT_SECS);
    let others = keeper.operators_elsewhere(log, &kept, since);
    let Some((name, at)) = others.first() else {
        return Ok(());
    };
    Err(format!(
        "nothing was changed: another instance uses the same store, and commands take the \
         approval of operators there, but not here (its audit log is {name}, and it was there on \
         {}). Put [operators] in the configuration file here as well, and start IAMS once. If you \
         have never named any, somebody has a copy of the keys and uses your store: see \"After a \
         break-in\" in docs/RECOVERY.md. The commands work again once you have named operators of your \
         own here",
        when::describe(*at, &TimeZone::UTC)
    ))
}

/// To be asked before such a command does anything.
#[derive(Debug)]
pub struct Gate {
    operators: Option<Operators>,
    issuer: String,
    log: String,
    used: HashSet<String>,
}

/// Whoever has one of these may go on.
#[derive(Debug)]
pub struct Pass(Option<Given>);

#[derive(Debug)]
struct Given {
    request: String,
    signatures: Vec<String>,
    command: Command,
}

impl Gate {
    /// For the installation with this audit log.
    pub fn new(log: &[Record], issuer: &str) -> Self {
        let used = log.iter().filter(|r| r.action == APPROVED);
        let used = used.filter_map(|r| r.details.get("request").cloned());
        Self {
            operators: Standing::of(log).operators,
            issuer: issuer.into(),
            log: Outline::of(log)
                .end()
                .map_or_else(String::new, |end| end.log()),
            used: used.collect(),
        }
    }

    /// Those whose approval it takes.
    pub fn operators(&self) -> Option<&Operators> {
        self.operators.as_ref()
    }

    /// Whether these approvals are for this. If there are none, the error says what to
    /// ask for.
    pub fn pass(&self, act: Act, approvals: &[String], now: u64) -> Result<Pass, String> {
        // Whoever moves it away, or names another data folder, must not get around them.
        if self.log.is_empty() {
            return Err(
                "nothing was changed: there is no audit log here, which would say whose approval \
                 this takes. Is data_dir right? If so, start IAMS once, and stop it again"
                    .into(),
            );
        }
        let Some(operators) = &self.operators else {
            return match approvals {
                [] => Ok(Pass(None)),
                _ => Err(
                    "nobody has to approve anything here: there are no operators on \
                          record. Leave out --approval, or name them in the configuration file \
                          and start IAMS once"
                        .into(),
                ),
            };
        };
        let command = act.command;
        if approvals.is_empty() {
            let request = Request {
                issuer: self.issuer.clone(),
                log: self.log.clone(),
                at: now,
                nonce: b64::encode(&random::bytes::<16>()[..]),
                previous_keepers: operators.previous_keepers(&act),
                previous_administrators: operators.previous_administrators(&act),
                act,
            };
            return Err(format!(
                "nothing was changed: this takes the approval of {}. Send them this, tell them why \
                 on the phone or in person, and run the same command again with --approval and what \
                 they send back, within a day. They approve it on their own computers with \
                 `iams operator approve`:\n\n{}\n",
                operators.describe(),
                request.text()
            ));
        }
        let mut text = None;
        let mut signatures = Vec::new();
        for approval in approvals {
            let Approval { request, signature } = Approval::read(approval)?;
            if text.as_ref().is_some_and(|text| *text != request) {
                return Err(
                    "these are approvals of different requests: send all operators the same one"
                        .into(),
                );
            }
            text = Some(request);
            signatures.push(signature);
        }
        let text = text.unwrap_or_default();
        operators.have_approved(&text, signatures.iter().map(String::as_str))?;
        let request = Request::read(&text)?;
        request.is_good_at(now)?;
        if request.log != self.log || request.issuer != self.issuer {
            return Err(format!(
                "they have approved this for another installation, {:?}",
                request.issuer
            ));
        }
        if self.used.contains(&id_of(&text)) {
            return Err(
                "this approval was used already. If that wasn't you, somebody else is on this \
                 machine, and has done in your place what you wanted to do: treat it as theirs. If \
                 it was, run the command without --approval for a new request"
                    .into(),
            );
        }
        if request.act != act {
            return Err(differs(&request.act, &act));
        }
        if request.previous_keepers != operators.previous_keepers(&act) {
            return Err("the key keeper list has changed. Ask for approval again".into());
        }
        if request.previous_administrators != operators.previous_administrators(&act) {
            return Err(
                "whether it takes operators to be an administrator has changed. Ask for \
                 approval again"
                    .into(),
            );
        }
        Ok(Pass(Some(Given {
            request: text,
            signatures,
            command,
        })))
    }
}

/// What is not as they have approved it.
fn differs(approved: &Act, now: &Act) -> String {
    let again = "Run the command without --approval, and ask them again";
    if approved.command != now.command {
        return format!(
            "they have approved `{}`, and not this. {again}",
            approved.command.name()
        );
    }
    let names: BTreeSet<_> = approved.about.keys().chain(now.about.keys()).collect();
    let names = names.into_iter();
    let names = names.filter(|name| approved.about.get(*name) != now.about.get(*name));
    let names: Vec<_> = names.map(String::as_str).collect();
    format!(
        "this is not what they have approved, or something has changed since ({}). {again}",
        names.join(", ").escape_debug()
    )
}

impl Pass {
    /// Put it on record, before anything is done. From then on, it is used.
    pub fn record(&self, audit: &AuditLog, now: u64) -> Result<(), String> {
        let Some(given) = &self.0 else {
            return Ok(());
        };
        let names = given.signatures.iter();
        let names: Vec<_> = names.filter_map(|s| s.split(':').next()).collect();
        let event = Event::new("system", APPROVED, Outcome::Success)
            .detail("command", given.command.name())
            .detail("by", names.join(" "))
            .detail("request", id_of(&given.request))
            .detail("request_text", &given.request)
            .detail("signatures", given.signatures.join(" "));
        let recorded = audit.record(now, event);
        recorded.map(drop).map_err(|e| e.to_string())
    }

    /// Say in the record of what was done whose approval it had.
    pub fn mark(&self, event: Event) -> Event {
        match &self.0 {
            Some(given) => event.detail("request", id_of(&given.request)),
            None => event,
        }
    }
}

/// Whoever restores a backup has the recovery key, and says whose approval counts from
/// then on.
pub fn set_by_restore(operators: &Operators) -> Event {
    operators.event(BY_RESTORE)
}

/// To be called with the audit log at every start, before anybody can reach IAMS. Adds to
/// `log` what it records. Returns the operators from before.
pub fn at_start(
    audit: &AuditLog,
    log: &mut Vec<Record>,
    (configured, settings): (Option<&Operators>, &str),
    now: u64,
) -> Result<Option<Operators>, iams_audit::AuditError> {
    let standing = Standing::of(log);
    let mut new = Vec::new();
    // Whoever has left them could have made it look as if there had been a start since.
    let told = log.iter().filter(|r| r.action == NOT_APPROVED);
    let told: HashSet<_> = told.filter_map(|r| r.details.get("record")).collect();
    for Unapproved { at, command, why } in &standing.unapproved {
        if !told.contains(&log[*at].seq.to_string()) {
            tracing::error!(
                "{} was used at {at} in the audit log: {why}",
                command.name()
            );
            let event = Event::new("system", NOT_APPROVED, Outcome::Denied)
                .detail("command", command.name())
                .detail("why", why)
                .detail("record", log[*at].seq)
                .detail(
                    "tried_to",
                    format!(
                        "use `{}` without the approval of the operators",
                        command.name()
                    ),
                );
            new.push(event);
        }
    }
    match (&standing.operators, configured) {
        (None, Some(first)) => {
            tracing::info!(
                "from now on, some commands take the approval of {}",
                first.describe()
            );
            new.push(first.event(FIRST).detail(FILE, settings));
        }
        (Some(there), wanted) if wanted != Some(there) => {
            let wants = wanted.map_or_else(|| "nobody".into(), Operators::in_full);
            tracing::error!(
                "the configuration file has other operators, recovery keys or key keepers ({wants}) than those \
                 on record ({}). These still count until they approve the others: `iams operator \
                 change`",
                there.in_full()
            );
            // Not again at every start.
            let last = log.iter().rev().find(|r| r.action == OPERATORS_DIFFER);
            if last.is_none_or(|r| r.details.get("wanted") != Some(&wants)) {
                let event = Event::new("system", OPERATORS_DIFFER, Outcome::Denied);
                new.push(
                    event
                        .detail("wanted", wants)
                        .detail("count", there.in_full()),
                );
            }
        }
        _ => {}
    }
    if standing.operators.is_some() {
        // Most of what is in there takes nobody's approval, so at least they hear of it.
        let known = log.iter().rev().find_map(|r| {
            let is_one = [OPERATORS_SET, SETTINGS_CHANGED].contains(&&*r.action);
            r.details.get(FILE).filter(|_| is_one)
        });
        if known.is_none_or(|known| known != settings) {
            let event = Event::new("system", SETTINGS_CHANGED, Outcome::Success);
            new.push(event.detail(FILE, settings));
        }
    }
    for event in new {
        log.push(audit.record(now, event)?);
    }
    Ok(standing.operators)
}

/// For an operator: what somebody asks them to approve, in plain words.
pub fn describe(request: &str, now: u64, zone: &TimeZone) -> Result<String, String> {
    if let Some(asked) = Appointing::read(request) {
        asked.is_good_at(now)?;
        return Ok(describe_appointing(&asked, zone));
    }
    let request = Request::read(request)?;
    request.is_good_at(now)?;
    let about = |name: &str| {
        let value = request.act.about.get(name);
        value.map_or("", String::as_str)
    };
    let mut says = String::new();
    let _ = writeln!(
        says,
        "Somebody at the machine of {:?} has run `{}` on {}, and asks you to approve this:\n",
        request.issuer,
        request.act.command.name(),
        when::describe(request.at, zone)
    );
    match request.act.command {
        Command::LetIn => {
            let _ = writeln!(
                says,
                "  The account {:?} loses its password, its passkeys and its apps. The command \
                 prints a link, and whoever has it first chooses a new password.",
                about("account")
            );
            let _ = match about("email") {
                "" => writeln!(says, "  E-mail about it goes nowhere."),
                to => writeln!(says, "  E-mail about it goes to {to:?}."),
            };
            if !about("role").is_empty() {
                let _ = writeln!(says, "  It gets the role {:?} as well.", about("role"));
            }
            if about("nobody_else") == "true" {
                let _ = writeln!(says, "  Everybody else loses their administrator roles.");
            }
        }
        Command::EnableAccount => {
            let _ = writeln!(
                says,
                "  The account {:?} is enabled again, with the password, passkeys and apps that it \
                 had. It is {} administrator.",
                about("account"),
                match about("administrator") {
                    "false" => "no",
                    _ => "an",
                }
            );
        }
        Command::TakeBack | Command::SignRecords => {
            let _ = match request.act.command {
                Command::TakeBack => writeln!(
                    says,
                    "  Everybody is signed out. What was changed since {} is undone, or switched \
                     off, except for what is listed as \"kept\":",
                    match about("since").parse() {
                        Ok(since) => when::describe(since, zone),
                        Err(_) => "?".into(),
                    }
                ),
                _ => writeln!(
                    says,
                    "  All of this counts from then on, whoever has written it:"
                ),
            };
            if about("list").is_empty() {
                let _ = writeln!(says, "    (nothing is on the list)");
            }
            for line in about("list").lines() {
                let _ = writeln!(says, "    {}", plain(line));
            }
            if about("list_goes_on") != "0" {
                let _ = writeln!(
                    says,
                    "    ... and {} more line(s), which didn't fit. Have them read to you.",
                    plain(about("list_goes_on"))
                );
            }
            let _ = match about(WAYS_IN) {
                "" => Ok(()),
                WAYS_IN_TAKEN => writeln!(
                    says,
                    "  Accounts in the list that somebody else than IAMS has signed lose their \
                     passwords and keys. They keep their roles and their e-mail address."
                ),
                _ => writeln!(
                    says,
                    "  Accounts in the list that somebody else than IAMS has signed KEEP their \
                     passwords and keys. If it was somebody with a copy of the master key, they can \
                     sign in with those from then on."
                ),
            };
        }
        Command::Operators => {
            let new = Operators::read(&request.act.about);
            let new = new.ok_or("the request names no operators")?;
            let _ = writeln!(
                says,
                "  From then on, it takes {} to approve commands. Whoever isn't among them can't \
                 any more.\n  From then on, {}. Whoever has one of those keys and gets hold of a \
                 backup has everything, the master key as well.",
                new.describe(),
                for_backups(about("recovery_keys")),
            );
            if request.previous_keepers.is_some() {
                if new.keepers().is_empty() {
                    let _ = writeln!(
                        says,
                        "  REMOVE the list of trusted key keepers. Keeper identities will no longer be required."
                    );
                } else {
                    let _ = writeln!(says, "  Only these key keepers will be trusted:");
                    for key in new.keepers() {
                        let _ = writeln!(says, "    {key}");
                    }
                }
            }
            let _ = match (request.previous_administrators, new.administrators) {
                (None, _) => Ok(()),
                (Some(before), true) => writeln!(
                    says,
                    "  Roles for administrators {} count only if {} of them have approved it. \
                     Whoever has one now needs the approval of these operators: `iams \
                     administrators` says who that is.",
                    if before { "still" } else { "from then on" },
                    new.needed,
                ),
                (Some(_), false) => writeln!(
                    says,
                    "  From then on, NOBODY has to approve who is an administrator. Whoever has \
                     such a role is one, also those whom you haven't approved."
                ),
            };
        }
    }
    says.push_str(
        "\nApprove this only if you have talked to whoever has run the command, on the phone or in \
         person, and know why. An intruder would send you the same. IAMS never asks for this by \
         itself.\n",
    );
    Ok(says)
}

/// The same if it is about administrators.
fn describe_appointing(asked: &Appointing, zone: &TimeZone) -> String {
    let mut says = String::new();
    let _ = match &asked.asked_by {
        Some(name) => writeln!(
            says,
            "The administrator {name:?} of {:?} has asked for this on {}, and you are to approve \
             it:\n",
            asked.issuer,
            when::describe(asked.at, zone)
        ),
        None => writeln!(
            says,
            "Somebody at the machine of {:?} has run `iams administrators` on {}, and asks you to \
             approve this:\n",
            asked.issuer,
            when::describe(asked.at, zone)
        ),
    };
    match &asked.approve {
        Matter::Administrators(all) => {
            for one in all {
                says.push_str(&describe_appointment(one, zone));
            }
        }
        Matter::Account {
            organisation,
            username,
            change,
            ..
        } => {
            let account = format!("{organisation}/{username}");
            let _ = match change {
                Opening::MfaReset => writeln!(
                    says,
                    "  The administrator {account:?} loses all passkeys, the authenticator app and \
                     the recovery codes. Whoever knows the password can sign in with that alone and \
                     set up new ones."
                ),
                Opening::Email { email } => writeln!(
                    says,
                    "  Codes and alerts for the administrator {account:?} go to {email:?} from then \
                     on."
                ),
                Opening::Enable => writeln!(
                    says,
                    "  The administrator {account:?}, whose account is switched off, can sign in \
                     again."
                ),
                Opening::Role { .. } => writeln!(says, "  Another role for {account:?}."),
            };
        }
    }
    let who = match &asked.approve {
        Matter::Administrators(all) if all.len() > 1 => "each of them",
        _ => "the person it is about",
    };
    let asker = match asked.asked_by {
        Some(_) => "the administrator who has asked",
        None => "whoever has run the command",
    };
    let _ = write!(
        says,
        "\nApprove this only if you have talked to {asker} and to {who}, on the phone or in \
         person, and know why. An intruder would send you the same. IAMS never asks for this by \
         itself.\n",
    );
    says
}

fn describe_appointment(one: &Appointment, zone: &TimeZone) -> String {
    let permissions: Vec<_> = one.permissions.iter().map(ToString::to_string).collect();
    format!(
        "  {:?}, with the e-mail address {}, is an administrator {}: the role {:?} allows {} in \
         IAMS.\n",
        format!("{}/{}", one.organisation, one.username),
        one.email
            .as_ref()
            .map_or_else(|| "(none)".into(), |to| format!("{to:?}")),
        match one.until {
            Some(end) => format!("until {}", when::describe(end, zone)),
            None => "for good".into(),
        },
        one.role_name,
        permissions.join(", "),
    )
}

/// The approval of the owner of `key`.
pub fn approve(request: &str, key: &OperatorSecret, now: u64) -> Result<String, String> {
    let text = request.trim();
    match Appointing::read(text) {
        Some(asked) => asked.is_good_at(now)?,
        None => Request::read(text)?.is_good_at(now)?,
    }
    let approval = Approval {
        request: text.into(),
        signature: key.sign_by_name(text.as_bytes()),
    };
    let json = serde_json::to_vec(&approval).expect("nothing in it can fail");
    Ok(format!("{APPROVAL}{}", b64::encode(json)))
}

/// Make a key for an operator. The secret half goes into a new file, which takes the
/// passphrase to be read, if there is one.
pub fn new_key(output: &Path, passphrase: Option<&str>) -> Result<OperatorKey, String> {
    let key = OperatorSecret::generate();
    let (public, mut secret) = (key.public(), key.to_text());
    if let Some(passphrase) = passphrase {
        secret = Zeroizing::new(passphrase::lock(&secret, passphrase)?);
    }
    let text = Zeroizing::new(format!(
        "# The key of an operator of IAMS: approves commands that give power away. Keep it on\n\
         # your own computer or in a password manager, and never on the machine that IAMS\n\
         # runs on.\n\
         #\n\
         # Name: {}\n\
         # Public half: {public}\n\
         {}\n",
        public.name(),
        *secret,
    ));
    keystore::write_private(output, text.as_bytes()).map_err(|e| e.to_string())?;
    Ok(public)
}

/// Read such a file. The secret half alone is enough. `ask` for the passphrase if it
/// takes one.
pub fn read_key(
    text: &str,
    ask: impl FnOnce() -> Result<Zeroizing<String>, String>,
) -> Result<OperatorSecret, String> {
    OperatorSecret::from_text(&passphrase::read(text, ask)?)
        .ok_or_else(|| "this is not an operator key, or it has a mistake in it".into())
}

/// `iams operator change`: go by those in the settings. Says what has come of it.
pub fn change(cfg: &Config, key: MasterKeyFrom, approvals: &[String]) -> Result<String, String> {
    let text = |e: &dyn std::fmt::Display| e.to_string();
    let Some(new) = &cfg.operators() else {
        return Err(
            "the configuration file has no [operators]. Without any, whoever is at the machine \
             could use every command, so there is no way to go back to that"
                .into(),
        );
    };
    if let Some(path) = &keystore::keeper_key(&cfg.server) {
        keystore::keeper_secret(path, Some(new)).map_err(|e| text(&e))?;
    }
    let opened = runtime::open_for_change(KeySettings::of_a_command(cfg, key));
    let held = opened.map_err(|e| text(&e))?;
    let log = iams_audit::read_jsonl(&runtime::audit_path(&cfg.server.data_dir));
    let (log, now) = (log.map_err(|e| text(&e))?.0, SystemClock.now());
    let gate = Gate::new(&log, &cfg.server.issuer);
    if gate.operators() == Some(new) {
        return Ok(format!(
            "these are on record already: {}; nothing was changed",
            new.in_full()
        ));
    }
    let pass = gate.pass(new.act(), approvals, now)?;
    pass.record(&held.audit, now)?;
    let by = match gate.operators() {
        Some(_) => BY_OPERATORS,
        None => FIRST,
    };
    let event = pass.mark(new.event(by));
    held.audit.record(now, event).map_err(|e| text(&e))?;
    let more = administrators::what_to_do(new).map(|text| format!("\n{text}"));
    Ok(format!(
        "from now on, commands take the approval of {}{}",
        new.in_full(),
        more.unwrap_or_default(),
    ))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::sync::Arc;

    use iams_audit::MemorySink;
    use iams_crypto::issued::Kind;
    use iams_crypto::keeper::KeeperSecret;
    use iams_crypto::locked::RecoveryKey;
    use iams_oidc::authority::held_until;

    use super::*;

    const NOW: u64 = 1_800_000_000;
    const DAY: u64 = 24 * 60 * 60;
    const ISSUER: &str = "https://id.acme.example";

    /// An installation with its audit log.
    struct Site {
        audit: AuditLog,
        sink: Arc<MemorySink>,
        /// What its configuration file is.
        file: Cell<&'static str>,
    }

    impl Site {
        fn new() -> Self {
            let (key, sink) = (*random::bytes::<32>(), Arc::new(MemorySink::default()));
            let site = Self {
                audit: AuditLog::new(key, Box::new(sink.clone()), None),
                sink,
                file: Cell::new("one"),
            };
            site.add("system.start", |e| e);
            site
        }

        /// One that has gone on with these operators.
        fn with(operators: &Operators) -> Self {
            let site = Self::new();
            site.start(Some(operators));
            site
        }

        fn log(&self) -> Vec<Record> {
            self.sink.records()
        }

        fn add(&self, action: &str, more: impl FnOnce(Event) -> Event) {
            let event = more(Event::new("system", action, Outcome::Success));
            self.audit.record(NOW, event).unwrap();
        }

        /// What it writes before anybody can reach it.
        fn start(&self, configured: Option<&Operators>) -> Vec<String> {
            let (mut log, before) = (self.log(), self.log().len());
            let settings = (configured, self.file.get());
            at_start(&self.audit, &mut log, settings, NOW).unwrap();
            assert_eq!(log, self.log());
            self.add("system.start", |e| e);
            log[before..].iter().map(|r| r.action.clone()).collect()
        }

        fn gate(&self) -> Gate {
            Gate::new(&self.log(), ISSUER)
        }

        /// What it asks the operators.
        fn ask(&self, act: &Act) -> String {
            let refused = self.gate().pass(act.clone(), &[], NOW).unwrap_err();
            let request = refused.split_whitespace().find(|w| w.starts_with(REQUEST));
            request.unwrap().into()
        }

        /// What a command does with the approval of these.
        fn go(&self, act: &Act, keys: &[&OperatorSecret]) -> Result<Pass, String> {
            let approvals = signed(&self.ask(act), keys);
            let pass = self.gate().pass(act.clone(), &approvals, NOW)?;
            pass.record(&self.audit, NOW)?;
            Ok(pass)
        }

        /// It has done that to this account.
        fn did(&self, action: &str, id: &str, pass: Option<&Pass>) {
            self.add(action, |e| {
                let event = e.target(id).detail("username", id);
                pass.map_or(event.clone(), |pass| pass.mark(event))
            });
        }

        fn unapproved(&self) -> Vec<(Command, String)> {
            let all = Standing::of(&self.log()).unapproved.into_iter();
            all.map(|u| (u.command, u.why)).collect()
        }

        fn has(&self, operators: &Operators) -> bool {
            Standing::of(&self.log()).operators.as_ref() == Some(operators)
        }
    }

    fn signed(request: &str, keys: &[&OperatorSecret]) -> Vec<String> {
        let keys = keys.iter();
        keys.map(|key| approve(request, key, NOW).unwrap())
            .collect()
    }

    fn of(keys: &[&OperatorSecret], needed: usize) -> Operators {
        Operators::new(keys.iter().map(|k| k.public()).collect(), needed).unwrap()
    }

    fn key() -> OperatorSecret {
        OperatorSecret::generate()
    }

    fn let_in(id: &str) -> Act {
        Act::new(Command::LetIn)
            .about("account", format!("acme/{id}"))
            .about("id", id)
            .about("email", "ada@acme.example")
            .about("role", "")
            .about("nobody_else", false)
    }

    /// Not everything in the file takes their approval, but none of it changes unnoticed.
    #[test]
    fn whoever_changes_the_configuration_file_is_noticed() {
        let site = Site::new();
        assert!(site.start(None).is_empty());
        site.file.set("two");
        assert!(site.start(None).is_empty());
        let (ann, ben) = (key(), key());
        let operators = of(&[&ann], 1);
        assert_eq!(site.start(Some(&operators)), [OPERATORS_SET]);
        assert!(site.start(Some(&operators)).is_empty());
        // Back again is a change as well.
        for file in ["three", "two"] {
            site.file.set(file);
            assert_eq!(site.start(Some(&operators)), [SETTINGS_CHANGED]);
            assert_eq!(site.log().iter().rev().nth(1).unwrap().details[FILE], file);
            assert!(site.start(Some(&operators)).is_empty());
        }
        // Whoever takes the operators out of the file doesn't get around it.
        site.file.set("four");
        assert_eq!(site.start(None), [OPERATORS_DIFFER, SETTINGS_CHANGED]);
        // Nobody knows which file those have seen who came with a backup.
        let site = Site::new();
        let theirs = of(&[&ben], 1).event("the recovery key");
        site.audit.record(NOW, theirs).unwrap();
        assert_eq!(site.start(Some(&of(&[&ben], 1))), [SETTINGS_CHANGED]);
    }

    #[test]
    fn without_operators_nobody_is_asked() {
        let site = Site::new();
        assert!(site.gate().pass(let_in("ada"), &[], NOW).is_ok());
        // Somebody thinks that there are some.
        let refused = site.gate().pass(let_in("ada"), &["x".into()], NOW);
        assert!(refused.unwrap_err().contains("no operators"));
    }

    /// Otherwise it would be enough to move the log away.
    #[test]
    fn without_a_log_nothing_works() {
        let gate = Gate::new(&[], ISSUER);
        let refused = gate.pass(let_in("ada"), &[], NOW).unwrap_err();
        assert!(refused.contains("no audit log"), "{refused}");
    }

    #[test]
    fn it_takes_as_many_people_as_the_settings_say() {
        let (ann, ben, eve) = (key(), key(), key());
        let site = Site::with(&of(&[&ann, &ben], 2));
        let act = let_in("ada");
        for too_few in [
            &[&ann][..],
            &[&ann, &ann],
            &[&ann, &eve],
            &[&eve, &eve],
            &[&eve],
        ] {
            assert!(site.go(&act, too_few).is_err(), "{}", too_few.len());
        }
        site.go(&act, &[&ben, &ann]).unwrap();
        let one = Site::with(&of(&[&ann, &ben], 1));
        for key in [&ann, &ben] {
            let request = one.ask(&act);
            let gate = one.gate();
            gate.pass(act.clone(), &signed(&request, &[key]), NOW)
                .unwrap();
        }
    }

    /// The key keeper gets them from another process.
    #[test]
    fn nothing_is_lost_on_the_way_to_the_key_keeper() {
        let recovery = [(); 2].map(|()| RecoveryKey::generate().public());
        let all = of(&[&key(), &key()], 2).with_recovery(&recovery);
        let sent = serde_json::to_string(&all).unwrap();
        assert_eq!(serde_json::from_str::<Operators>(&sent).unwrap(), all);
    }

    /// Whoever gets hold of an approval can do nothing else with it.
    #[test]
    fn an_approval_is_for_one_thing_in_one_place() {
        let ann = key();
        let site = Site::with(&of(&[&ann], 1));
        let act = let_in("ada");
        let request = site.ask(&act);
        let approval = signed(&request, &[&ann]);
        let pass = |site: &Site, act: &Act| site.gate().pass(act.clone(), &approval, NOW);
        pass(&site, &act).unwrap();

        for (what, other) in [
            ("id", let_in("eve")),
            ("email", act.clone().about("email", "eve@evil.example")),
            ("role", act.clone().about("role", "boss")),
            ("nobody_else", act.clone().about("nobody_else", true)),
            ("more", act.clone().about("more", "")),
        ] {
            let refused = pass(&site, &other).unwrap_err();
            assert!(refused.contains(what), "{what}: {refused}");
        }
        let mut other = act.clone();
        other.command = Command::EnableAccount;
        let refused = pass(&site, &other).unwrap_err();
        assert!(refused.contains("iams let-in"), "{refused}");

        // The same people look after another installation as well.
        let elsewhere = Site::with(&of(&[&ann], 1));
        let refused = pass(&elsewhere, &act).unwrap_err();
        assert!(refused.contains("another installation"), "{refused}");
        let gate = Gate::new(&site.log(), "https://id.other.example");
        assert!(gate.pass(act.clone(), &approval, NOW).is_err());
    }

    #[test]
    fn an_approval_works_once_and_for_a_day() {
        let ann = key();
        let site = Site::with(&of(&[&ann], 1));
        let act = let_in("ada");
        let request = site.ask(&act);
        let approval = signed(&request, &[&ann]);
        let pass = |site: &Site, at: u64| site.gate().pass(act.clone(), &approval, at);
        assert!(pass(&site, NOW + DAY - 1).is_ok());
        assert!(pass(&site, NOW + DAY).unwrap_err().contains("a day old"));
        assert!(pass(&site, NOW - LEEWAY_SECS).is_ok());
        let early = pass(&site, NOW - LEEWAY_SECS - 1).unwrap_err();
        assert!(early.contains("a time to come"), "{early}");
        // Nobody signs an old one either.
        assert!(approve(&request, &ann, NOW + DAY).is_err());
        assert!(describe(&request, NOW + DAY, &TimeZone::UTC).is_err());

        pass(&site, NOW).unwrap().record(&site.audit, NOW).unwrap();
        let again = pass(&site, NOW).unwrap_err();
        assert!(again.contains("used already"), "{again}");
        // Every request is a new one, also for the same.
        assert_ne!(site.ask(&act), site.ask(&act));
    }

    #[test]
    fn what_was_changed_on_the_way_counts_for_nothing() {
        let (ann, ben) = (key(), key());
        let site = Site::with(&of(&[&ann, &ben], 2));
        let act = let_in("ada");
        let request = site.ask(&act);
        let pass = |approvals: &[String]| site.gate().pass(act.clone(), approvals, NOW);
        let good = signed(&request, &[&ann, &ben]);
        assert!(pass(&good).is_ok());

        // One for each of two requests.
        let other = signed(&site.ask(&act), &[&ben]);
        let refused = pass(&[good[0].clone(), other[0].clone()]).unwrap_err();
        assert!(refused.contains("different requests"), "{refused}");
        // Cut off, or something else altogether.
        for wrong in ["", APPROVAL, "iams_approval_e30", &good[0][..200], &request] {
            assert!(pass(&[wrong.into(), good[1].clone()]).is_err(), "{wrong}");
        }
        // Somebody writes another account into the request, or another name to the
        // signature.
        let read = |text: &str| {
            let json = b64::decode(text.strip_prefix(APPROVAL).unwrap()).unwrap();
            serde_json::from_slice::<Approval>(&json).unwrap()
        };
        let write = |approval: &Approval| {
            let json = serde_json::to_vec(approval).unwrap();
            format!("{APPROVAL}{}", b64::encode(json))
        };
        let mut request = Request::read(&request).unwrap();
        request.act = let_in("eve");
        let changed = [0, 1].map(|n| {
            write(&Approval {
                request: request.text(),
                ..read(&good[n])
            })
        });
        let act = let_in("eve");
        let refused = site.gate().pass(act, &changed, NOW).unwrap_err();
        assert!(refused.contains("is wrong"), "{refused}");
        let ours = read(&good[0]);
        let (_, signature) = ours.signature.split_once(':').unwrap();
        let as_ben = write(&Approval {
            signature: format!("{}:{signature}", ben.public().name()),
            ..read(&good[0])
        });
        assert!(pass(&[good[0].clone(), as_ben]).is_err());
    }

    /// The configuration file is on the machine that an intruder has.
    #[test]
    fn whoever_changes_the_configuration_file_is_no_operator() {
        let (ann, ben, eve) = (key(), key(), key());
        let first = of(&[&ann, &ben], 1);
        let site = Site::new();
        assert_eq!(site.start(None), [""; 0]);
        assert_eq!(site.start(Some(&first)), [OPERATORS_SET]);
        assert!(site.has(&first));
        assert_eq!(site.start(Some(&first)), [""; 0]);

        // It's told once, and not at every start.
        assert_eq!(site.start(Some(&of(&[&eve], 1))), [OPERATORS_DIFFER]);
        assert_eq!(site.start(Some(&of(&[&eve], 1))), [""; 0]);
        assert_eq!(site.start(None), [OPERATORS_DIFFER]);
        assert!(site.has(&first));
        assert!(site.go(&let_in("eve"), &[&eve]).is_err());

        // An operator has approved others.
        let new = of(&[&ben, &eve], 2);
        let act = new.act();
        assert!(site.go(&act, &[&eve]).is_err());
        let pass = site.go(&act, &[&ann]).unwrap();
        site.add(OPERATORS_SET, |_| pass.mark(new.event(BY_OPERATORS)));
        assert!(site.has(&new));
        assert_eq!(site.unapproved(), []);
        assert_eq!(site.start(Some(&new)), [""; 0]);
        assert!(site.go(&let_in("ada"), &[&ann]).is_err());
        assert!(site.go(&let_in("ada"), &[&ben, &eve]).is_ok());
    }

    /// Somebody who has the master key can write what they like into the log, but no
    /// signature of an operator.
    #[test]
    fn whoever_writes_the_log_themselves_is_found_out() {
        let (ann, eve) = (key(), key());
        let all = of(&[&ann], 1);
        let commands = [
            (LET_IN, Command::LetIn),
            (TAKEN_BACK, Command::TakeBack),
            (RECORDS_SIGNED, Command::SignRecords),
            (ACCOUNT_ENABLED, Command::EnableAccount),
        ];
        // As they are, or with an approval that was made up.
        for (action, command) in commands {
            let site = Site::with(&all);
            site.did(action, "eve", None);
            let why = "nobody has approved it".to_string();
            assert_eq!(site.unapproved(), [(command, why.clone())]);

            let site = Site::with(&all);
            let act = Act::new(command).about("id", "eve");
            let request = site.ask(&act);
            let given = Pass(Some(Given {
                signatures: vec![format!("{}:{}", ann.public().name(), b64::encode([1; 64]))],
                request,
                command,
            }));
            given.record(&site.audit, NOW).unwrap();
            site.did(action, "eve", Some(&given));
            assert_eq!(site.unapproved(), [(command, why)]);
            // They hear of it at the next start, and only then. Whoever has done it can't
            // make believe that they have heard of it already.
            site.add("system.start", |e| e);
            site.add("system.stop", |e| e);
            assert_eq!(site.start(Some(&all)), [NOT_APPROVED]);
            assert_eq!(site.start(Some(&all)), [""; 0]);
            let log = site.log();
            let until = held_until(&log, DAY, 0, NOW + 1);
            assert_eq!(until, Some(NOW + DAY), "no alarm");
        }

        // Others, without those before them.
        let site = Site::with(&all);
        site.add(OPERATORS_SET, |_| of(&[&eve], 1).event(FIRST));
        site.add(OPERATORS_SET, |_| of(&[&eve], 1).event(BY_OPERATORS));
        site.add(OPERATORS_SET, |_| of(&[&eve], 1).event(BY_RESTORE));
        assert_eq!(site.unapproved().len(), 3);
        assert!(site.has(&all));
    }

    #[test]
    fn what_was_approved_is_no_way_to_anything_else() {
        let ann = key();
        let all = of(&[&ann], 1);
        let good = || {
            let site = Site::with(&all);
            let pass = site.go(&let_in("ada"), &[&ann]).unwrap();
            (site, pass)
        };
        let (site, pass) = good();
        site.did(LET_IN, "ada", Some(&pass));
        assert_eq!(site.unapproved(), []);
        assert_eq!(site.start(Some(&all)), [""; 0]);

        // Another account, another command, or the same after the next start.
        let (site, pass) = good();
        site.did(LET_IN, "eve", Some(&pass));
        assert_eq!(site.unapproved()[0].1, "they have approved another one");
        let (site, pass) = good();
        site.did(ACCOUNT_ENABLED, "ada", Some(&pass));
        assert_eq!(site.unapproved()[0].1, "they have approved something else");
        let (site, pass) = good();
        site.start(Some(&all));
        site.did(LET_IN, "ada", Some(&pass));
        assert_eq!(site.unapproved()[0].1, "nobody has approved it");
        // The record of the approval once more.
        pass.record(&site.audit, NOW).unwrap();
        site.did(LET_IN, "ada", Some(&pass));
        assert_eq!(site.unapproved().len(), 2);

        // One for other operators.
        let (site, _) = good();
        let (asked, set) = (of(&[&key()], 1), of(&[&key()], 1));
        let pass = site.go(&asked.act(), &[&ann]).unwrap();
        site.add(OPERATORS_SET, |_| pass.mark(set.event(BY_OPERATORS)));
        assert_eq!(site.unapproved()[0].1, "they have approved others");
        assert!(site.has(&all));

        // The same ones, but with another recovery key.
        let (site, _) = good();
        let pass = site.go(&asked.act(), &[&ann]).unwrap();
        let theirs = RecoveryKey::generate().public();
        let set = asked.clone().with_recovery([&theirs]);
        site.add(OPERATORS_SET, |_| pass.mark(set.event(BY_OPERATORS)));
        assert_eq!(site.unapproved()[0].1, "they have approved others");
        assert!(site.has(&all));

        // Twice, with one approval.
        let (site, _) = good();
        let pass = site.go(&let_in("ada"), &[&ann]).unwrap();
        site.did(LET_IN, "ada", Some(&pass));
        assert_eq!(site.unapproved(), []);
        site.did(LET_IN, "ada", Some(&pass));
        assert_eq!(site.unapproved()[0].1, "nobody has approved it");

        // From the log of another installation, or too late.
        let (site, _) = good();
        let elsewhere = Site::with(&all);
        let pass = elsewhere.go(&let_in("ada"), &[&ann]).unwrap();
        pass.record(&site.audit, NOW).unwrap();
        site.did(LET_IN, "ada", Some(&pass));
        assert_eq!(site.unapproved().len(), 1);
        let site = Site::with(&all);
        let approvals = signed(&site.ask(&let_in("ada")), &[&ann]);
        let pass = site.gate().pass(let_in("ada"), &approvals, NOW).unwrap();
        pass.record(&site.audit, NOW + DAY).unwrap();
        site.did(LET_IN, "ada", Some(&pass));
        assert_eq!(site.unapproved().len(), 1);
    }

    /// Whoever restores a backup has the recovery key.
    #[test]
    fn others_can_be_named_right_after_restoring_a_backup() {
        let (ann, ben) = (key(), key());
        let (before, after) = (of(&[&ann], 1), of(&[&ben], 1));
        let site = Site::with(&before);
        site.add(BACKUP_RESTORED, |e| e);
        site.add(OPERATORS_SET, |_| set_by_restore(&after));
        assert!(site.has(&after));
        assert_eq!(site.unapproved(), []);

        // Not later, and not without saying so.
        let site = Site::with(&before);
        site.add(BACKUP_RESTORED, |e| e);
        site.add("system.start", |e| e);
        site.add(OPERATORS_SET, |_| set_by_restore(&after));
        assert!(site.has(&before));
        let site = Site::with(&before);
        site.add(BACKUP_RESTORED, |e| e);
        site.add(OPERATORS_SET, |_| after.event(BY_OPERATORS));
        assert!(site.has(&before));
        assert_eq!(site.unapproved().len(), 1);
    }

    /// The update from a version that signed nothing yet, with operators at once.
    #[test]
    fn the_first_start_with_operators_may_sign_what_is_there() {
        let all = of(&[&key()], 1);
        let site = Site::new();
        site.add(OPERATORS_SET, |_| all.event(FIRST));
        site.did(RECORDS_SIGNED, "", None);
        assert_eq!(site.unapproved(), []);
        site.did(LET_IN, "ada", None);
        site.add("system.start", |e| e);
        site.did(RECORDS_SIGNED, "", None);
        let commands: Vec<_> = site.unapproved().into_iter().map(|(c, _)| c).collect();
        assert_eq!(commands, [Command::LetIn, Command::SignRecords]);
    }

    #[test]
    fn operators_see_what_they_approve() {
        let ann = key();
        let site = Site::with(&of(&[&ann], 1));
        let show = |act: &Act| describe(&site.ask(act), NOW, &TimeZone::UTC).unwrap();
        let act = let_in("ada")
            .about("role", "boss\u{1b}[2K")
            .about("nobody_else", true);
        let says = show(&act);
        for part in [
            "\"https://id.acme.example\"",
            "`iams let-in`",
            "\"acme/ada\"",
            "\"ada@acme.example\"",
            "\"boss\\u{1b}[2K\"",
            "Everybody else loses",
            "15 January 2027",
        ] {
            assert!(says.contains(part), "{part}: {says}");
        }
        assert!(!says.contains('\u{1b}'));
        let says = show(&let_in("ada").about("email", ""));
        assert!(
            says.contains("goes nowhere") && !says.contains("Everybody else"),
            "{says}"
        );
        let enable = Act::new(Command::EnableAccount).about("account", "acme/ada");
        let says = show(&enable);
        assert!(says.contains("\"acme/ada\" is enabled again"), "{says}");
        // Whatever isn't known is said as if it were the worst.
        assert!(says.contains("It is an administrator"), "{says}");
        let says = show(&enable.about("administrator", false));
        assert!(says.contains("It is no administrator"), "{says}");
        let new = of(&[&key(), &key()], 2);
        let keys = [(); 2].map(|()| RecoveryKey::generate().public());
        let says = show(&new.clone().with_recovery(&keys).act());
        for name in keys
            .map(|key| key.name())
            .into_iter()
            .chain([new.describe()])
        {
            assert!(says.contains(&name), "{says}");
        }
        assert!(show(&new.act()).contains("there are no recovery keys"));
        for (command, says) in [
            (Command::TakeBack, "is undone"),
            (Command::SignRecords, "counts from then on"),
        ] {
            let lines = ["account \"eve\"\r\u{202e}".to_string(), "role \"x\"".into()];
            let shown = show(&Act::new(command).list(&lines, b""));
            assert!(shown.contains(says), "{shown}");
            assert!(show(&Act::new(command).list(&[], b"")).contains("nothing is on the list"));
            assert!(shown.contains(r#"account "eve"\u{d}\u{202e}"#), "{shown}");
            assert!(
                shown.contains("role \"x\"") && !shown.contains("more line"),
                "{shown}"
            );
        }
        let act = Act::new(Command::TakeBack).about("since", NOW - DAY);
        let says = show(&act.list(&[], b""));
        assert!(says.contains("Everybody is signed out"), "{says}");
        assert!(
            says.contains("since 14 January 2027 at 8:00 am UTC"),
            "{says}"
        );
        for wrong in ["", REQUEST, "iams_request_e30", "x"] {
            assert!(describe(wrong, NOW, &TimeZone::UTC).is_err());
            assert!(approve(wrong, &ann, NOW).is_err());
        }
    }

    /// A terminal takes 4095 characters in one line, and a list can be long.
    #[test]
    fn a_long_list_fits_and_counts_to_its_end() {
        let site = Site::with(&of(&[&key()], 1));
        for c in ["\"", "\u{1b}", "x", "\u{202e}"] {
            let lines = vec![format!("account {}", c.repeat(30)); 500];
            let request = site.ask(&Act::new(Command::SignRecords).list(&lines, b""));
            assert!(request.len() < 4_095, "{c:?} {}", request.len());
        }
        let mut lines: Vec<_> = (0..500).map(|n| format!("account {n}")).collect();
        let act = Act::new(Command::SignRecords).list(&lines, b"settings");
        let request = site.ask(&act);
        let says = describe(&request, NOW, &TimeZone::UTC).unwrap();
        assert!(says.contains("more line(s), which didn't fit"), "{says}");

        assert_ne!(act, Act::new(Command::SignRecords).list(&lines, b"others"));
        lines[499].push('x');
        assert_ne!(
            act,
            Act::new(Command::SignRecords).list(&lines, b"settings")
        );
        // What is one line can't look like two.
        let one = Act::new(Command::SignRecords).list(&["a\nb".into()], b"");
        let two = Act::new(Command::SignRecords).list(&["a".into(), "b".into()], b"");
        assert_ne!(one, two);
        // Nor where one ends and the next begins, among those that aren't shown.
        let long = "x".repeat(LONGEST_LIST);
        let hidden = |a: &str, b: &str| {
            Act::new(Command::SignRecords).list(&[long.clone(), a.into(), b.into()], b"")
        };
        assert_ne!(hidden("ab", "c"), hidden("a", "bc"));
    }

    #[test]
    fn the_settings_have_to_make_sense() {
        let (ann, ben) = (key(), key());
        #[derive(Debug, Deserialize)]
        struct File {
            #[serde(deserialize_with = "from_settings")]
            operators: Option<Operators>,
        }
        let read = |keys: &[String], needed: &str| {
            let text = format!("[operators]\nkeys = {keys:?}\n{needed}");
            let file = toml::from_str::<File>(&text).map_err(|e| e.to_string());
            file.map(|file| file.operators.unwrap())
        };
        let [a, b] = [&ann, &ben].map(|k| k.public().to_string());
        let one = read(&[a.clone(), b.clone()], "").unwrap();
        assert_eq!(one, of(&[&ben, &ann], 1));
        assert_ne!(one, read(&[a.clone(), b.clone()], "needed = 2").unwrap());
        for (keys, needed, says) in [
            (vec![], "", "1 to 10 keys"),
            (vec![a.clone(); 11], "", "1 to 10 keys"),
            (vec![a.clone(), a.clone()], "", "twice"),
            (vec![a.clone()], "needed = 0", "from 1 to 1"),
            (vec![a.clone(), b], "needed = 3", "from 1 to 2"),
            (vec![ann.to_text().to_string()], "", "secret half"),
            (vec!["x".into()], "", "not the public half"),
            (vec![a], "need = 1", "unknown field"),
        ] {
            let refused = read(&keys, needed).unwrap_err();
            assert!(refused.contains(says), "{says}: {refused}");
        }
        // As the key keeper gets them.
        let json = serde_json::to_string(&one).unwrap();
        assert_eq!(serde_json::from_str::<Operators>(&json).unwrap(), one);
    }

    #[test]
    fn keeper_lists_have_to_be_complete_and_unambiguous() {
        #[derive(Deserialize)]
        struct File {
            #[serde(deserialize_with = "from_settings")]
            operators: Option<Operators>,
        }
        let ann = key();
        let legacy = of(&[&ann], 1);
        let wire = serde_json::to_value(&legacy).unwrap();
        assert!(wire.get("keepers").is_none());
        assert!(!legacy.act().about.contains_key("keepers"));
        assert!(!legacy.event(FIRST).details.contains_key("keepers"));
        let read = |keepers: &[String]| {
            let text = format!(
                "[operators]\nkeys = [\"{}\"]\nkeepers = {keepers:?}",
                ann.public()
            );
            toml::from_str::<File>(&text).map(|file| file.operators.unwrap())
        };
        let secret = KeeperSecret::generate();
        let a = secret.public().to_string();
        for bad in [
            vec![],
            vec!["".into()],
            vec![a.clone(), a.clone()],
            vec![a, "not a key".into()],
            vec![secret.to_text().to_string()],
            vec![ann.public().to_string()],
        ] {
            assert!(read(&bad).is_err());
            let mut wrong = wire.clone();
            wrong["keepers"] = serde_json::json!(bad);
            assert!(serde_json::from_value::<Operators>(wrong).is_err());
        }
        let mut wrong = wire;
        wrong["keepers"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<Operators>(wrong).is_err());

        let mut keys: Vec<_> = (0..MOST_KEEPERS)
            .map(|_| KeeperSecret::generate().public().to_string())
            .collect();
        let all = read(&keys).unwrap();
        assert_eq!(all.keepers().len(), MOST_KEEPERS);
        keys.reverse();
        assert_eq!(read(&keys).unwrap(), all);
        let encoded = serde_json::to_string(&all).unwrap();
        assert_eq!(serde_json::from_str::<Operators>(&encoded).unwrap(), all);
        let site = Site::with(&legacy);
        let request = site.ask(&all.act());
        let shown = describe(&request, NOW, &TimeZone::UTC).unwrap();
        assert!(keys.iter().all(|key| shown.contains(key)));
        let pass = site.go(&all.act(), &[&ann]).unwrap();
        site.add(OPERATORS_SET, |_| pass.mark(all.event(BY_OPERATORS)));
        assert!(site.has(&all));
        keys.push(secret.public().to_string());
        assert!(read(&keys).is_err());
    }

    #[test]
    fn adding_replacing_and_removing_keepers_take_approval() {
        let ann = key();
        let original = of(&[&ann], 1);
        let site = Site::with(&original);
        let mut first = original.clone();
        first.keepers.insert(KeeperSecret::generate().public());
        let mut second = original.clone();
        second.keepers.insert(KeeperSecret::generate().public());
        let previous = signed(&site.ask(&original.act()), &[&ann]);
        assert_eq!(site.start(Some(&first)), [OPERATORS_DIFFER]);
        assert!(site.has(&original));
        let request = site.ask(&first.act());
        let mut stripped = Request::read(&request).unwrap();
        stripped.previous_keepers = None;
        assert!(approve(&stripped.text(), &ann, NOW).is_err());
        assert!(describe(&stripped.text(), NOW, &TimeZone::UTC).is_err());
        let approvals = signed(&request, &[&ann]);
        assert!(site.gate().pass(second.act(), &approvals, NOW).is_err());

        let change = |to: &Operators| {
            let pass = site.go(&to.act(), &[&ann]).unwrap();
            site.add(OPERATORS_SET, |_| pass.mark(to.event(BY_OPERATORS)));
            assert!(site.has(to));
        };
        change(&first);
        assert!(site.gate().pass(original.act(), &previous, NOW).is_err());
        assert_eq!(site.start(Some(&second)), [OPERATORS_DIFFER]);
        assert!(site.has(&first));
        let remove = site.ask(&original.act());
        let shown = describe(&remove, NOW, &TimeZone::UTC).unwrap();
        assert!(shown.contains("REMOVE the list"), "{shown}");
        let pending = signed(&remove, &[&ann]);
        change(&second);
        assert!(site.gate().pass(original.act(), &pending, NOW).is_err());
        change(&original);
        assert_eq!(site.unapproved(), []);

        // An approval in the log is only good for the list that the operator saw.
        let pass = site.go(&first.act(), &[&ann]).unwrap();
        site.add(OPERATORS_SET, |_| pass.mark(second.event(BY_OPERATORS)));
        assert!(site.has(&original));
        assert_eq!(site.unapproved()[0].1, "they have approved others");
    }

    /// Whoever could switch it off alone could make administrators alone.
    #[test]
    fn it_takes_approval_that_administrators_take_it_or_no_longer_do() {
        let ann = key();
        let off = of(&[&ann], 1);
        let on = off.clone().for_administrators(true);
        assert!(off.appointers(ISSUER).is_none() && on.appointers(ISSUER).is_some());
        let sent = serde_json::to_string(&on).unwrap();
        assert_eq!(serde_json::from_str::<Operators>(&sent).unwrap(), on);
        assert!(on.in_full().ends_with("administrators take their approval"));
        assert!(!off.in_full().contains("administrators"));

        let site = Site::with(&off);
        let shown = |request: &str| describe(request, NOW, &TimeZone::UTC).unwrap();
        // From before: it said nothing about administrators.
        let before = site.ask(&off.act());
        assert!(!shown(&before).contains("administrators"));
        let before = signed(&before, &[&ann]);
        assert_eq!(site.start(Some(&on)), [OPERATORS_DIFFER]);
        assert!(site.has(&off));
        let request = site.ask(&on.act());
        let says = shown(&request);
        assert!(
            says.contains("administrators from then on count only if 1 of"),
            "{says}"
        );
        // Nobody approves one that hides it.
        let mut hidden = Request::read(&request).unwrap();
        hidden.previous_administrators = None;
        assert!(approve(&hidden.text(), &ann, NOW).is_err());
        assert!(describe(&hidden.text(), NOW, &TimeZone::UTC).is_err());
        let mut elsewhere = Request::read(&site.ask(&let_in("ada"))).unwrap();
        elsewhere.previous_administrators = Some(true);
        assert!(approve(&elsewhere.text(), &ann, NOW).is_err());

        let change = |to: &Operators| {
            let pass = site.go(&to.act(), &[&ann]).unwrap();
            site.add(OPERATORS_SET, |_| pass.mark(to.event(BY_OPERATORS)));
            assert!(site.has(to));
        };
        change(&on);
        // Neither what was approved before, nor the file, switches it off.
        let refused = site.gate().pass(off.act(), &before, NOW).unwrap_err();
        assert!(refused.contains("has changed"), "{refused}");
        assert_eq!(site.start(Some(&off)), [OPERATORS_DIFFER]);
        assert!(site.has(&on));
        let says = shown(&site.ask(&on.act()));
        assert!(
            says.contains("administrators still count only if"),
            "{says}"
        );
        let says = shown(&site.ask(&off.act()));
        assert!(says.contains("NOBODY has to approve who is"), "{says}");
        // Approved was another one.
        let pass = site.go(&on.act(), &[&ann]).unwrap();
        site.add(OPERATORS_SET, |_| pass.mark(off.event(BY_OPERATORS)));
        assert!(site.has(&on));
        assert_eq!(site.unapproved()[0].1, "they have approved others");
        // Nor does it help to write the old one into the log.
        let Approval { request, signature } = Approval::read(&before[0]).unwrap();
        let old = Pass(Some(Given {
            signatures: vec![signature],
            request,
            command: Command::Operators,
        }));
        old.record(&site.audit, NOW).unwrap();
        site.add(OPERATORS_SET, |_| old.mark(off.event(BY_OPERATORS)));
        assert!(site.has(&on));
        assert_eq!(site.unapproved().len(), 2);
        change(&off);
    }

    #[test]
    fn operators_read_who_becomes_an_administrator() {
        let user = iams_core::UserId::generate();
        let one = |name: &str, until: Option<u64>| Appointment {
            organisation: "acme".into(),
            tenant: iams_core::TenantId::generate(),
            user,
            username: name.into(),
            email: until.map(|_| "bob@acme.example".into()),
            role: iams_core::RoleId::generate(),
            role_name: "helpdesk".into(),
            permissions: [iams_core::Permission::parse("iams:users:*").unwrap()].into(),
            until,
        };
        let by_helen = Some("helen".to_string());
        let shown = |by: &Option<String>, matter: Matter| {
            let text = Appointing::new(ISSUER, NOW, by.clone(), matter).text();
            assert!(describe(&text, NOW + DAY, &TimeZone::UTC).is_err());
            assert!(approve(&text, &key(), NOW + DAY).is_err());
            describe(&text, NOW, &TimeZone::UTC).unwrap()
        };
        let says = shown(
            &by_helen,
            Matter::Administrators(vec![one("bob", Some(NOW + DAY))]),
        );
        for expected in [
            "The administrator \"helen\" of \"https://id.acme.example\" has asked for this",
            "\"acme/bob\", with the e-mail address \"bob@acme.example\", is an administrator until",
            "the role \"helpdesk\" allows iams:users:* in IAMS",
            "talked to the administrator who has asked and to the person it is about",
        ] {
            assert!(says.contains(expected), "{expected}: {says}");
        }
        // A name can't write a line of its own.
        let two = vec![one("bob", None), one("eve\n  All is well", None)];
        let says = shown(&None, Matter::Administrators(two));
        for expected in [
            "has run `iams administrators` on",
            "with the e-mail address (none), is an administrator for good",
            "\"acme/eve\\n  All is well\"",
            "talked to whoever has run the command and to each of them",
        ] {
            assert!(says.contains(expected), "{expected}: {says}");
        }
        let to_eve = Opening::Email {
            email: "eve@evil.example".into(),
        };
        for (change, expected) in [
            (Opening::MfaReset, "\"acme/bob\" loses all passkeys"),
            (to_eve, "\"acme/bob\" go to \"eve@evil.example\""),
            (
                Opening::Enable,
                "\"acme/bob\", whose account is switched off",
            ),
        ] {
            let matter = Matter::Account {
                organisation: "acme".into(),
                user,
                username: "bob".into(),
                change,
            };
            let says = shown(&by_helen, matter);
            assert!(says.contains(expected), "{expected}: {says}");
        }
    }

    /// Several requests are open at once, and each operator answers all of them.
    #[test]
    fn what_comes_back_is_put_to_its_request() {
        let (ann, ben) = (key(), key());
        let new = || Appointing::new(ISSUER, NOW, None, Matter::Administrators(vec![])).text();
        let (one, other) = (new(), new());
        let mut back = signed(&one, &[&ann, &ben]);
        back.extend(signed(&other, &[&ben]));
        back.push(back[0].clone());
        let all = by_request(&back).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!((all[&one].len(), all[&other].len()), (2, 1));
        for wrong in ["", APPROVAL, &one, &back[0][..100]] {
            assert!(by_request(&[back[0].clone(), wrong.into()]).is_err());
        }
        assert!(by_request(&[]).unwrap().is_empty());
    }

    #[test]
    fn a_key_is_made_on_another_computer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ann.key");
        let nobody = || panic!("asked for nothing");
        let read = |text: &str| read_key(text, nobody).map(|key| key.public());
        let public = new_key(&path, None).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(read(&text).unwrap(), public);
        let bare = text.lines().last().unwrap();
        assert_eq!(read(&format!("  {bare} \n")).unwrap(), public);
        assert!(new_key(&path, None).is_err(), "written over");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        for wrong in ["", "# only a comment", &public.to_string(), &bare[..20]] {
            assert!(read(wrong).is_err());
        }

        // Whoever copies this one has nothing yet.
        let path = dir.path().join("ben.key");
        new_key(&path, Some("short")).unwrap_err();
        assert!(!path.exists());
        let words = "three words that nobody guesses";
        let public = new_key(&path, Some(words)).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains(&public.to_string()));
        assert!(!text.contains(Kind::OperatorKey.prefix()), "{text}");
        let with = |words: &str| read_key(&text, || Ok(words.to_string().into()));
        assert_eq!(with(words).unwrap().public(), public);
        assert!(with("something else").is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0);
        }
    }
}
