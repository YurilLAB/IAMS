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
    ACCOUNT_ENABLED, APPROVED, BACKUP_RESTORED, LET_IN, MASTER_KEY_REVOKED, NOT_APPROVED,
    OPERATORS_DIFFER, OPERATORS_SET, SETTINGS_CHANGED, TAKEN_BACK,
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
/// In a record or request about instances: the how-manyth it is.
const NUMBER: &str = "number";
/// In a record about them: which request that was.
const ORDER: &str = "order";
/// In a request about instances: which there were before.
const BEFORE: &str = "before";
/// In both: for which master key. No other installation has it.
const INSTALLATION: &str = "installation";
/// The one that there is with a new master key.
const NEW_INSTALLATION: &str = "new_installation";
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
    /// Which order the list of these comes from, see [`crate::orders`].
    order: OrderId,
    /// Whether it takes them to be an administrator.
    administrators: bool,
    /// Only in the settings: whether it takes them for a new instance. The list is on
    /// record then, and not in the file.
    instances: bool,
}

/// An order of the operators, by its number. If there are two with the same, every instance
/// goes by the same one of them, and so by the larger.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OrderId {
    /// 0 if nobody has given any.
    pub number: u64,
    /// Tells them apart.
    pub id: String,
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
    #[serde(default)]
    instances: bool,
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
    #[serde(default)]
    order: OrderId,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    administrators: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    instances: bool,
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
    if settings.instances && settings.keepers.is_some() {
        return Err(serde::de::Error::custom(
            "operators.instances = true keeps the list of instances on record (see `iams instance \
             list`), so take operators.keepers out",
        ));
    }
    let all = Operators::read_keys(&settings.keys, settings.needed, settings.keepers);
    let all = all.map(|all| Operators {
        instances: settings.instances,
        ..all.for_administrators(settings.administrators)
    });
    all.map(Some).map_err(serde::de::Error::custom)
}

impl TryFrom<Sent> for Operators {
    type Error = String;

    fn try_from(from: Sent) -> Result<Self, String> {
        let mut all = Self::read_keys(&from.keys, from.needed, from.keepers)?;
        all.recovery = from.recovery;
        all.order = from.order;
        all.instances = from.instances;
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
            order: all.order,
            administrators: all.administrators,
            instances: all.instances,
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
            order: OrderId::default(),
            administrators: false,
            instances: false,
        })
    }

    /// Whether it takes them for a new instance, going by the settings.
    pub fn approve_instances(&self) -> bool {
        self.instances
    }

    /// The same with this list of instances, which comes from that order.
    #[must_use]
    pub fn with_instances(self, keepers: BTreeSet<KeeperKey>, order: OrderId) -> Self {
        Self {
            keepers,
            order,
            instances: false,
            ..self
        }
    }

    /// After a backup was restored, there are these instances only. Orders from before must
    /// not count any more, and there may have been some since that backup was made. None of
    /// them has as high a number as the time, in seconds.
    #[must_use]
    pub fn only_here(self, keepers: BTreeSet<KeeperKey>, now: u64) -> Self {
        let order = OrderId {
            number: now.max(self.order.number + 1),
            id: String::new(),
        };
        self.with_instances(keepers, order)
    }

    /// What the settings say, as it is compared with what is on record (`there`): which
    /// instances there are is for the record to say, if it takes the operators for that.
    #[must_use]
    pub fn beside(self, there: Option<&Self>) -> Self {
        let order = there.map(|t| t.order.clone()).unwrap_or_default();
        let keepers = match self.instances {
            true => there.map(|t| t.keepers.clone()).unwrap_or_default(),
            false => self.keepers.clone(),
        };
        self.with_instances(keepers, order)
    }

    /// Which order the list of instances comes from.
    pub fn order(&self) -> &OrderId {
        &self.order
    }

    /// Whether all but the instances is the same.
    fn are_the_same_people(&self, other: &Self) -> bool {
        let without = |all: &Self| {
            all.clone()
                .with_instances(BTreeSet::new(), OrderId::default())
        };
        without(self) == without(other)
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
        if self.order.number > 0 {
            details.push((NUMBER, self.order.number.to_string()));
            details.push((ORDER, self.order.id.clone()));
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
        if let Some(number) = about.get(NUMBER) {
            all.order = OrderId {
                number: number.parse().ok()?,
                id: about.get(ORDER).cloned().unwrap_or_default(),
            };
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

    /// That from now on, there are these instances, and no others.
    pub fn act_on_instances(
        &self,
        keepers: BTreeSet<KeeperKey>,
        installation: &str,
    ) -> Result<Act, String> {
        if keepers.len() > MOST_KEEPERS {
            return Err(format!("there can be {MOST_KEEPERS} instances at most"));
        }
        let before = self.keeper_names().join(" ");
        let next = OrderId {
            number: self.order.number + 1,
            id: String::new(),
        };
        let new = self.clone().with_instances(keepers, next);
        let details = new.details().into_iter();
        let details = details.filter(|(name, _)| *name != ORDER);
        let act = details.fold(Act::new(Command::Instances), |act, (name, value)| {
            act.about(name, value)
        });
        Ok(act.about(BEFORE, before).about(INSTALLATION, installation))
    }

    /// What this request makes of them, if it is one about instances that comes after all
    /// that they have gone by.
    fn after(&self, request: &Request, id: String) -> Option<Self> {
        self.after_act(&request.act, id)
    }

    fn after_act(&self, act: &Act, id: String) -> Option<Self> {
        let about = &act.about;
        let mut new = Self::read(about).filter(|_| act.command == Command::Instances)?;
        new.order.id = id;
        // If this is the very next one, whoever has approved it must have seen what there was.
        // An instance that has no list yet can't tell.
        let has_shown = about.get(BEFORE) == Some(&self.keeper_names().join(" "));
        let is_next = new.order.number == self.order.number + 1 && !self.keepers.is_empty();
        let fits = new.order > self.order
            && self.are_the_same_people(&new)
            && !new.keepers.is_empty()
            && (has_shown || !is_next);
        fits.then_some(new)
    }

    /// The last of these orders, if it comes after all that they have gone by, and if they
    /// have given it for this installation. What they want from then on, and the order.
    pub fn follow(
        &self,
        orders: &[String],
        issuer: &str,
        installation: &str,
    ) -> Option<(Self, Pass)> {
        let orders = orders.iter().filter_map(|order| {
            let (request, given) = Given::read(order)?;
            let is_here = request.issuer == issuer
                && request.act.about.get(INSTALLATION).map(String::as_str) == Some(installation);
            let id = id_of(&given.request);
            let new = self.after(&request, id).filter(|_| is_here)?;
            let all = given.signatures.iter().map(String::as_str);
            self.have_approved(&given.request, all).ok()?;
            Some((new, Pass(Some(given))))
        });
        orders.max_by(|(a, _), (b, _)| a.order.cmp(&b.order))
    }

    /// The order to stop trusting the master key of this installation, if they have given
    /// one. It counts whenever that was, and whatever they have said before or after that:
    /// nobody can make up for a key that somebody else has.
    pub fn has_revoked(&self, orders: &[String], issuer: &str, installation: &str) -> Option<Pass> {
        orders.iter().find_map(|order| {
            let (request, given) = Given::read(order)?;
            let is_here = request.issuer == issuer && request.act.revokes(installation);
            let all = given.signatures.iter().map(String::as_str);
            (is_here && self.have_approved(&given.request, all).is_ok())
                .then_some(Pass(Some(given)))
        })
    }

    /// Record that there are these instances from now on, as the operators have said.
    pub fn instances_event(&self, pass: &Pass, installation: &str) -> Event {
        pass.mark(self.event(BY_OPERATORS).detail(INSTALLATION, installation))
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
    /// `iams instance add` and `iams instance remove`. Goes for every instance.
    Instances,
    /// `iams replace-master-key`. This one as well.
    MasterKey,
}

impl Command {
    /// The one that leaves such a record.
    fn of(action: &str) -> Option<Self> {
        Some(match action {
            LET_IN => Self::LetIn,
            TAKEN_BACK => Self::TakeBack,
            RECORDS_SIGNED => Self::SignRecords,
            ACCOUNT_ENABLED => Self::EnableAccount,
            MASTER_KEY_REVOKED => Self::MasterKey,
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
            Self::Instances => "iams instance",
            Self::MasterKey => "iams replace-master-key",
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

    /// That the master key of this installation doesn't count any more, and this is the one
    /// that there is from then on. `here` is the instance that goes on with it.
    pub fn of_new_key(installation: &str, new: &str, here: Option<&KeeperKey>) -> Self {
        let act = Self::new(Command::MasterKey)
            .about(INSTALLATION, installation)
            .about(NEW_INSTALLATION, new);
        match here {
            Some(key) => act.about("instance", key),
            None => act,
        }
    }

    fn revokes(&self, installation: &str) -> bool {
        self.command == Command::MasterKey
            && self.about.get(INSTALLATION).map(String::as_str) == Some(installation)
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

/// An order of the operators, as the store has it for every instance.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Order {
    request: String,
    signatures: Vec<String>,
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
        } else if request.act.command == Command::Instances
            && Operators::read(&request.act.about).is_none_or(|new| new.keepers.is_empty())
        {
            return Err("the request names no valid instances".into());
        } else if request.act.command == Command::MasterKey
            && [INSTALLATION, NEW_INSTALLATION]
                .iter()
                .any(|name| !request.act.about.contains_key(*name))
        {
            return Err("the request doesn't say which master key it is about".into());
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
    /// For which installation the orders about instances are.
    installation: Option<String>,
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
                    let fits = match r.act.command {
                        // It may have been given at another instance, and long ago.
                        Command::Instances => {
                            is_here(&r.act, all.installation.as_ref())
                                && operators.after(r, id_of(text)).is_some()
                        }
                        Command::MasterKey => is_here(&r.act, all.installation.as_ref()),
                        _ => {
                            Some(&r.log) == name.as_ref()
                                && operators.previous_keepers(&r.act) == r.previous_keepers
                                && operators.previous_administrators(&r.act)
                                    == r.previous_administrators
                                && r.is_good_at(record.ts).is_ok()
                        }
                    };
                    fits && operators.have_approved(text, signatures).is_ok()
                });
                if let Some(request) = request
                    // Its number sees to that.
                    && (used.insert(id_of(text)) || request.act.command == Command::Instances)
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
                let its = act.and_then(|act| act.about.get(INSTALLATION)).cloned();
                let fits = match act {
                    _ if is_of_operators && new.is_none() => {
                        Err("invalid operators or key keepers")
                    }
                    _ if is_free => Ok(()),
                    None => Err("nobody has approved it"),
                    Some(act) if is_of_operators && act.command == Command::Instances => {
                        let now = all.operators.as_ref();
                        let id = detail("request").unwrap_or_default().to_string();
                        let wanted = now.and_then(|now| now.after_act(act, id));
                        (wanted == new)
                            .then_some(())
                            .ok_or("they have approved others")
                    }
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
                        // With a new master key, it is another one.
                        let is_restored = detail("by") == Some(BY_RESTORE);
                        all.installation = its.or(all.installation.filter(|_| !is_restored));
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

/// Whether this is about the installation of the log that it is in, if that says which it is.
fn is_here(act: &Act, here: Option<&String>) -> bool {
    let its = act.about.get(INSTALLATION);
    its.is_some() && its == here.or(its)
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

impl Gate {
    /// The same for a command that goes on where it was interrupted, with the approval that
    /// it has put aside. By now, that is used and may be more than a day old.
    pub fn again(&self, act: &Act, order: &str) -> Result<Pass, String> {
        let broken = || "this isn't the approval that the operators have given".to_string();
        let operators = self.operators.as_ref().ok_or_else(broken)?;
        let (request, given) = Given::read(order).ok_or_else(broken)?;
        let all = given.signatures.iter().map(String::as_str);
        operators.have_approved(&given.request, all)?;
        if request.log != self.log || request.issuer != self.issuer {
            return Err(broken());
        }
        match request.act == *act {
            true => Ok(Pass(Some(given))),
            false => Err(differs(&request.act, act)),
        }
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

impl Given {
    /// From an order in the store. Nobody has checked the signatures yet.
    fn read(order: &str) -> Option<(Request, Self)> {
        let Order {
            request: text,
            signatures,
        } = serde_json::from_str(order).ok()?;
        let request = Request::read(&text).ok()?;
        let given = Self {
            request: text,
            signatures,
            command: request.act.command,
        };
        Some((request, given))
    }
}

impl Pass {
    /// There are no operators, so nobody has to approve anything.
    pub(crate) fn nobody() -> Self {
        Self(None)
    }

    /// For the store, so that every instance hears of it. Nothing if nobody had to approve
    /// it.
    pub fn order(&self) -> Option<String> {
        let given = self.0.as_ref()?;
        let order = Order {
            request: given.request.clone(),
            signatures: given.signatures.clone(),
        };
        Some(serde_json::to_string(&order).expect("nothing in it can fail"))
    }

    /// Put it on record, before anything is done. From then on, it is used.
    pub fn record(&self, audit: &AuditLog, now: u64) -> Result<(), String> {
        let Some(event) = self.event() else {
            return Ok(());
        };
        let recorded = audit.record(now, event);
        recorded.map(drop).map_err(|e| e.to_string())
    }

    /// The same, for somebody else to record. Nothing if nobody had to approve it.
    pub fn event(&self) -> Option<Event> {
        let given = self.0.as_ref()?;
        let names = given.signatures.iter();
        let names: Vec<_> = names.filter_map(|s| s.split(':').next()).collect();
        let event = Event::new("system", APPROVED, Outcome::Success)
            .detail("command", given.command.name())
            .detail("by", names.join(" "))
            .detail("request", id_of(&given.request))
            .detail("request_text", &given.request)
            .detail("signatures", given.signatures.join(" "));
        Some(event)
    }

    /// Say in the record of what was done whose approval it had.
    pub fn mark(&self, event: Event) -> Event {
        match &self.0 {
            Some(given) => event.detail("request", id_of(&given.request)),
            None => event,
        }
    }
}

/// The operators go on with a new master key, and with it a new log.
pub fn set_by_new_key(operators: &Operators, pass: &Pass) -> Event {
    pass.mark(operators.event(BY_OPERATORS))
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
        Command::Instances => {
            let new = Operators::read(&request.act.about);
            let new = new.ok_or("the request names no valid instances")?;
            let before = about(BEFORE).split_whitespace();
            let before: BTreeSet<_> = before.filter_map(|key| key.parse().ok()).collect();
            let mut list = |what: &str, keys: Vec<&KeeperKey>| {
                if !keys.is_empty() {
                    let _ = writeln!(says, "  {what}");
                    keys.iter().for_each(|key| {
                        let _ = writeln!(says, "    {key}");
                    });
                }
            };
            list(
                "A NEW INSTANCE of IAMS, which counts as much as all others from then on: it signs \
                 accounts, and decides who is let in. Compare the key with what `iams instance \
                 key` says at that machine:",
                new.keepers.difference(&before).collect(),
            );
            list(
                "NO INSTANCE ANY MORE: the others don't believe anything that it says or signs from \
                 then on, and it ends.",
                before.difference(&new.keepers).collect(),
            );
            list(
                "As before, going by what that machine says:",
                new.keepers.intersection(&before).collect(),
            );
        }
        Command::MasterKey => {
            let _ = writeln!(
                says,
                "  EVERY INSTANCE STOPS TRUSTING THE MASTER KEY that there is, and ends within \
                 seconds: whoever has a copy of it can do nothing with it any more. Everybody is \
                 signed out.\n  IAMS goes on with a new one, at this machine only. All others wait \
                 until you approve them again, one by one, and get the new key then.\n  Fingerprint \
                 of the new one: {}",
                plain(about(NEW_INSTALLATION))
            );
            if let Ok(since) = about("since").parse() {
                let _ = writeln!(
                    says,
                    "  Somebody else may have been in since {}. Accounts that were made or changed \
                     since are switched off until somebody has looked at them, and such roles and \
                     applications are left out. Passwords that were typed since don't count any \
                     more.",
                    when::describe(since, zone)
                );
            } else {
                let _ = writeln!(
                    says,
                    "  Nobody was in the machines, going by whoever has run the command. So \
                     accounts, roles and applications stay as they are."
                );
            }
            if about("passwords") == "forgotten" {
                let _ = writeln!(
                    says,
                    "  No password counts any more, and no app. Passkeys do. Everybody else needs \
                     an invitation."
                );
            }
            if about("unexplained") == "kept" {
                let _ = writeln!(
                    says,
                    "  What is signed with the old key KEEPS COUNTING, also if nothing shows that \
                     IAMS has signed it. Somebody with a copy of the key could have made that."
                );
            }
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
    let Some(new) = cfg.operators() else {
        return Err(
            "the configuration file has no [operators]. Without any, whoever is at the machine \
             could use every command, so there is no way to go back to that"
                .into(),
        );
    };
    if let Some(path) = &keystore::keeper_key(&cfg.server)
        && !new.approve_instances()
    {
        keystore::keeper_secret(path, Some(&new)).map_err(|e| text(&e))?;
    }
    let opened = runtime::open_for_change(KeySettings::of_a_command(cfg, key));
    let held = opened.map_err(|e| text(&e))?;
    let log = iams_audit::read_jsonl(&runtime::audit_path(&cfg.server.data_dir));
    let (log, now) = (log.map_err(|e| text(&e))?.0, SystemClock.now());
    let gate = Gate::new(&log, &cfg.server.issuer);
    // Which instances there are is not for this command.
    let new = &new.beside(gate.operators());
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

    const HERE: &str = "this installation";

    fn keepers<const N: usize>(all: [&KeeperKey; N]) -> BTreeSet<KeeperKey> {
        all.into_iter().cloned().collect()
    }

    fn keeper() -> KeeperKey {
        iams_crypto::keeper::KeeperSecret::generate().public()
    }

    /// What a command gives the store after `keys` have approved that `now` has these
    /// instances.
    fn order(
        site: &Site,
        now: &Operators,
        list: BTreeSet<KeeperKey>,
        keys: &[&OperatorSecret],
    ) -> String {
        let act = now.act_on_instances(list, HERE).unwrap();
        let approvals = signed(&site.ask(&act), keys);
        let pass = site.gate().pass(act, &approvals, NOW).unwrap();
        pass.order().unwrap()
    }

    /// An instance that hears these: who counts from then on, and what is on record.
    fn hears(site: &Site, orders: &[String]) -> Option<Operators> {
        let now = Standing::of(&site.log()).operators.unwrap();
        let (new, pass) = now.follow(orders, ISSUER, HERE)?;
        site.audit.record(NOW, pass.event().unwrap()).unwrap();
        let event = new.instances_event(&pass, HERE);
        site.audit.record(NOW, event).unwrap();
        Some(new)
    }

    #[test]
    fn every_instance_goes_by_what_the_operators_say_about_all() {
        let (ann, ben) = (key(), key());
        let (one, two, three) = (keeper(), keeper(), keeper());
        let people = of(&[&ann, &ben], 2);
        let of_one = people
            .clone()
            .with_instances(keepers([&one]), OrderId::default());
        let (first, second) = (Site::with(&of_one), Site::with(&people));

        // The second has no list yet. Both hear it at the same time.
        let added = order(&first, &of_one, keepers([&one, &two]), &[&ann, &ben]);
        for site in [&first, &second] {
            let now = hears(site, std::slice::from_ref(&added)).unwrap();
            assert_eq!(now.keepers(), &keepers([&one, &two]));
            assert_eq!(now.order().number, 1);
            assert!(site.has(&now));
            assert_eq!(site.unapproved(), []);
            // It counts once, and a start changes nothing.
            assert_eq!(hears(site, std::slice::from_ref(&added)), None);
            let settings = Operators {
                instances: true,
                ..people.clone()
            };
            let started = site.start(Some(&settings.beside(Some(&now))));
            assert_eq!(started, [""; 0]);
            assert!(site.has(&now));
        }

        // One that was off for two of them goes by the last, whatever comes first.
        let now = Standing::of(&first.log()).operators.unwrap();
        let with_three = order(&first, &now, keepers([&one, &two, &three]), &[&ann, &ben]);
        let now = hears(&first, std::slice::from_ref(&with_three)).unwrap();
        let without_two = order(&first, &now, keepers([&one, &three]), &[&ann, &ben]);
        let now = hears(&first, std::slice::from_ref(&without_two)).unwrap();
        let all = [with_three.clone(), without_two, added.clone()];
        assert_eq!(hears(&second, &all), Some(now.clone()));
        assert_eq!(second.unapproved(), []);
        // Whoever puts the old ones there again changes nothing.
        assert_eq!(hears(&second, &[with_three, added]), None);
        assert!(second.has(&now));
    }

    #[test]
    fn an_order_counts_only_if_enough_operators_have_given_it_for_this_very_list() {
        let (ann, ben, eve) = (key(), key(), key());
        let (one, two, thief) = (keeper(), keeper(), keeper());
        let people = of(&[&ann, &ben], 2);
        let now = people
            .clone()
            .with_instances(keepers([&one]), OrderId::default());
        let site = Site::with(&now);
        let good = order(&site, &now, keepers([&one, &two]), &[&ann, &ben]);
        let read = |order: &str| serde_json::from_str::<Order>(order).unwrap();
        let write = |order: &Order| serde_json::to_string(order).unwrap();
        let follows = |order: String| now.follow(&[order], ISSUER, HERE).is_some();
        assert!(follows(good.clone()));

        // At another installation, or with another address.
        let orders = [good.clone()];
        assert!(now.follow(&orders, ISSUER, "another").is_none());
        assert!(now.follow(&orders, "https://evil.example", HERE).is_none());

        // With too few, twice the same, or somebody else.
        let Order {
            request,
            signatures,
        } = read(&good);
        let with = |signatures: Vec<String>| {
            write(&Order {
                request: request.clone(),
                signatures,
            })
        };
        assert!(follows(with(signatures.clone())));
        assert!(!follows(with(vec![])));
        assert!(!follows(with(signatures[..1].to_vec())));
        assert!(!follows(with(vec![signatures[0].clone(); 2])));
        let by_eve = eve.sign_by_name(request.as_bytes());
        assert!(!follows(with(vec![signatures[0].clone(), by_eve])));

        // Somebody has put themselves on the list that the operators have approved.
        let mut changed = Request::read(&request).unwrap();
        let list = keepers([&one, &two, &thief]);
        let list: Vec<_> = list.iter().map(ToString::to_string).collect();
        changed.act = changed.act.about("keepers", list.join(" "));
        assert!(!follows(write(&Order {
            request: changed.text(),
            signatures: signatures.clone(),
        })));
        for broken in ["", "{}", "[]", "x"] {
            assert!(!follows(broken.into()));
        }

        // The request said that the thief is an instance already, and the operators believed it.
        let lie = people
            .clone()
            .with_instances(keepers([&one, &thief]), OrderId::default());
        let lie = order(&site, &lie, keepers([&one, &thief, &two]), &[&ann, &ben]);
        assert!(!follows(lie));
        // It is about other operators, too.
        let others = of(&[&ann, &ben], 1).with_instances(keepers([&one]), OrderId::default());
        let others = order(&site, &others, keepers([&one, &two]), &[&ann, &ben]);
        assert!(!follows(others));
        // Nobody would be left.
        let nobody = now.act_on_instances(BTreeSet::new(), HERE).unwrap();
        assert!(now.after_act(&nobody, String::new()).is_none());
        // What is approved for something else is no order.
        let act = let_in("bob");
        let pass = site.gate();
        let pass = pass.pass(act.clone(), &signed(&site.ask(&act), &[&ann, &ben]), NOW);
        assert!(pass.unwrap().order().is_none_or(|order| !follows(order)));
    }

    #[test]
    fn an_order_to_stop_trusting_a_master_key_counts_for_that_one_everywhere() {
        let (ann, ben, eve) = (key(), key(), key());
        let (one, two) = (keeper(), keeper());
        let people = of(&[&ann, &ben], 2);
        let now = people
            .clone()
            .with_instances(keepers([&one, &two]), OrderId::default());
        let (here, other) = (Site::with(&now), Site::with(&now));
        let act = Act::of_new_key(HERE, "the new one", Some(&one));
        let pass = here.go(&act, &[&ann, &ben]).unwrap();
        let orders = [pass.order().unwrap()];
        for who in [&now, &people] {
            let heard = who.has_revoked(&orders, ISSUER, HERE).unwrap();
            assert_eq!(heard.order().as_ref(), Some(&orders[0]));
            // The new one goes on, and so does everybody else.
            assert!(who.has_revoked(&orders, ISSUER, "the new one").is_none());
            let elsewhere = who.has_revoked(&orders, "https://evil.example", HERE);
            assert!(elsewhere.is_none());
            assert!(who.follow(&orders, ISSUER, HERE).is_none());
        }
        // Nobody can take it back, and none of these is one.
        let list = order(&here, &now, keepers([&one]), &[&ann, &ben]);
        let both = [orders[0].clone(), list.clone()];
        assert!(now.has_revoked(&both, ISSUER, HERE).is_some());
        assert!(now.has_revoked(&[list], ISSUER, HERE).is_none());

        let Order {
            request,
            signatures,
        } = serde_json::from_str(&orders[0]).unwrap();
        let counts = |request: &str, signatures: &[String]| {
            let order = Order {
                request: request.into(),
                signatures: signatures.to_vec(),
            };
            let orders = [serde_json::to_string(&order).unwrap()];
            now.has_revoked(&orders, ISSUER, HERE).is_some()
        };
        assert!(counts(&request, &signatures));
        assert!(!counts(&request, &signatures[..1]));
        assert!(!counts(
            &request,
            &[signatures[0].clone(), signatures[0].clone()]
        ));
        let by_eve = eve.sign_by_name(request.as_bytes());
        assert!(!counts(&request, &[signatures[0].clone(), by_eve]));
        // They have said that about another installation.
        let mut changed = Request::read(&request).unwrap();
        changed.act = Act::of_new_key("another", "the new one", None);
        let theirs = signed(&changed.text(), &[&ann, &ben]);
        assert!(!counts(&changed.text(), &signatures));
        assert!(!counts(&changed.text(), &theirs));

        // Each instance has it on record, and whoever looks at a log finds who it was.
        other.did(MASTER_KEY_REVOKED, "", Some(&pass));
        assert_eq!(other.unapproved().len(), 1, "the approval isn't there yet");
        let other = Site::with(&now);
        for site in [&here, &other] {
            if let Some(event) = pass
                .event()
                .filter(|_| std::ptr::eq(site, &raw const other))
            {
                site.audit.record(NOW, event).unwrap();
            }
            site.did(MASTER_KEY_REVOKED, "", Some(&pass));
            assert_eq!(site.unapproved(), []);
        }
        here.did(MASTER_KEY_REVOKED, "", None);
        let [(command, _)] = &here.unapproved()[..] else {
            panic!("{:?}", here.unapproved());
        };
        assert_eq!(*command, Command::MasterKey);
    }

    /// The machine may stop while the key is being replaced, and be there again two days later.
    #[test]
    fn a_command_goes_on_with_the_approval_that_it_had() {
        let (ann, ben, eve) = (key(), key(), key());
        let site = Site::with(&of(&[&ann, &ben], 2));
        let act = Act::of_new_key(HERE, "the new one", None).about("unexplained", "no");
        let order = site.go(&act, &[&ann, &ben]).unwrap().order().unwrap();
        let again = |site: &Site, act: &Act, order: &str| {
            let pass = site.gate().again(act, order);
            pass.map(|pass| pass.order())
        };
        assert_eq!(again(&site, &act, &order), Ok(Some(order.clone())));
        // Not with anything else.
        for (name, value) in [
            (NEW_INSTALLATION, "mine"),
            (INSTALLATION, "another"),
            ("unexplained", "kept"),
        ] {
            let other = act.clone().about(name, value);
            assert!(again(&site, &other, &order).is_err(), "{name}");
        }
        // Not elsewhere, and not because somebody says so.
        let other = Site::with(&of(&[&ann, &ben], 2));
        assert!(again(&other, &act, &order).is_err());
        assert!(again(&Site::new(), &act, &order).is_err());
        let Order {
            request,
            signatures,
        } = serde_json::from_str(&order).unwrap();
        for signatures in [
            vec![],
            vec![signatures[0].clone()],
            vec![signatures[0].clone(), eve.sign_by_name(request.as_bytes())],
        ] {
            let order = Order {
                request: request.clone(),
                signatures,
            };
            let order = serde_json::to_string(&order).unwrap();
            assert!(again(&site, &act, &order).is_err());
        }
        assert!(again(&site, &act, "").is_err());
    }

    #[test]
    fn operators_read_what_a_new_master_key_means() {
        let site = Site::with(&of(&[&key()], 1));
        let says = |act: Act| describe(&site.ask(&act), NOW, &TimeZone::UTC);
        let act = Act::of_new_key(HERE, "the new one", None);
        let said = says(act.clone()).unwrap();
        for what in ["EVERY INSTANCE STOPS", "the new one", "Nobody was in"] {
            assert!(said.contains(what), "{what}: {said}");
        }
        for what in ["No password", "KEEPS COUNTING", "switched off"] {
            assert!(!said.contains(what), "{what}: {said}");
        }
        let said = says(
            act.about("since", NOW - DAY)
                .about("passwords", "forgotten")
                .about("unexplained", "kept"),
        )
        .unwrap();
        for what in ["in since", "switched off", "No password", "KEEPS COUNTING"] {
            assert!(said.contains(what), "{what}: {said}");
        }
        assert!(!said.contains("Nobody was in"), "{said}");
        // Nobody can approve it without reading which one it is about.
        for name in [INSTALLATION, NEW_INSTALLATION] {
            let half = Act::new(Command::MasterKey).about(name, "x");
            assert!(says(half).is_err());
        }
    }

    /// Whoever has the keys can write this into a log of their own, and hand over that one.
    #[test]
    fn a_list_of_instances_that_nobody_has_approved_is_found_out() {
        let (ann, eve) = (key(), key());
        let (one, thief) = (keeper(), keeper());
        let now = of(&[&ann], 1).with_instances(keepers([&one]), OrderId::default());
        let next = |list, number| {
            now.clone().with_instances(
                list,
                OrderId {
                    number,
                    id: "x".into(),
                },
            )
        };
        let site = Site::with(&now);
        let forged = next(keepers([&one, &thief]), 1);
        site.add(OPERATORS_SET, |_| forged.event(BY_OPERATORS));
        assert_eq!(site.unapproved().len(), 1);
        assert!(site.has(&now));

        // The same with an approval for another list, by the operators or by somebody else.
        for by in [&ann, &eve] {
            let site = Site::with(&now);
            let act = now
                .act_on_instances(keepers([&one, &keeper()]), HERE)
                .unwrap();
            let request = site.ask(&act);
            let given = Pass(Some(Given {
                signatures: vec![by.sign_by_name(request.as_bytes())],
                request,
                command: Command::Instances,
            }));
            site.audit.record(NOW, given.event().unwrap()).unwrap();
            let event = forged.instances_event(&given, HERE);
            site.audit.record(NOW, event).unwrap();
            assert_eq!(site.unapproved().len(), 1);
            assert!(site.has(&now));
        }

        // An order that was for another installation with the same operators.
        let (site, other) = (Site::with(&now), Site::with(&now));
        let added = order(&site, &now, keepers([&one, &thief]), &[&ann]);
        let (new, pass) = now.follow(&[added], ISSUER, HERE).unwrap();
        let second = new.act_on_instances(keepers([&one]), "another").unwrap();
        site.audit.record(NOW, pass.event().unwrap()).unwrap();
        let event = new.instances_event(&pass, HERE);
        site.audit.record(NOW, event).unwrap();
        assert!(site.has(&new));
        let approvals = signed(&other.ask(&second), &[&ann]);
        let pass = other.gate().pass(second, &approvals, NOW);
        let elsewhere = pass.unwrap().order().unwrap();
        let (moved, pass) = new.follow(&[elsewhere], ISSUER, "another").unwrap();
        site.audit.record(NOW, pass.event().unwrap()).unwrap();
        let event = moved.instances_event(&pass, HERE);
        site.audit.record(NOW, event).unwrap();
        assert!(site.has(&new));
        assert_eq!(site.unapproved().len(), 1);
    }

    /// Who the operators are, and which instances there are, are two things.
    #[test]
    fn other_operators_find_the_same_instances() {
        let (ann, ben) = (key(), key());
        let (one, two, three) = (keeper(), keeper(), keeper());
        let now = of(&[&ann], 1).with_instances(keepers([&one]), OrderId::default());
        let site = Site::with(&now);
        let added = order(&site, &now, keepers([&one, &two]), &[&ann]);
        let now = hears(&site, std::slice::from_ref(&added)).unwrap();

        let settings = Operators {
            instances: true,
            ..of(&[&ben], 1)
        };
        let new = settings.clone().beside(Some(&now));
        assert_eq!(new.keepers(), now.keepers());
        let act = new.act();
        // Another order comes in between. They haven't seen that one.
        let early = signed(&site.ask(&act), &[&ann]);
        let more = order(&site, &now, keepers([&one, &two, &three]), &[&ann]);
        let now = hears(&site, &[more]).unwrap();
        assert!(site.gate().pass(act, &early, NOW).is_err());
        let new = settings.beside(Some(&now));
        let pass = site.go(&new.act(), &[&ann]).unwrap();
        site.add(OPERATORS_SET, |_| pass.mark(new.event(BY_OPERATORS)));
        assert!(site.has(&new));
        assert_eq!(site.unapproved(), []);

        // Only the new ones give orders now.
        let list = || keepers([&one, &three]);
        let late = Site::with(&now);
        let by_ann = order(&late, &now, list(), &[&ann]);
        assert_eq!(hears(&site, &[by_ann]), None);
        let by_ben = order(&site, &new, list(), &[&ben]);
        assert_eq!(hears(&site, &[by_ben]).unwrap().keepers(), &list());
        assert_eq!(site.unapproved(), []);
    }

    #[test]
    fn after_a_restore_no_order_from_before_counts() {
        let ann = key();
        let (one, two, new) = (keeper(), keeper(), keeper());
        let now = of(&[&ann], 1).with_instances(keepers([&one]), OrderId::default());
        let site = Site::with(&now);
        let mut before = vec![order(&site, &now, keepers([&one, &two]), &[&ann])];
        let later = hears(&site, &before).unwrap();
        before.push(order(&site, &later, keepers([&one]), &[&ann]));

        // The backup is from before all that.
        let restored = Site::with(&now);
        let only = now.only_here(keepers([&new]), NOW);
        restored.add(BACKUP_RESTORED, |e| e);
        restored.add(OPERATORS_SET, |_| set_by_restore(&only));
        assert!(restored.has(&only));
        assert_eq!(hears(&restored, &before), None);
        before.push(order(&restored, &only, keepers([&new, &two]), &[&ann]));
        let now = hears(&restored, &before).unwrap();
        assert_eq!(now.keepers(), &keepers([&new, &two]));
        assert_eq!(restored.unapproved(), []);
    }

    #[test]
    fn operators_read_which_instances_come_and_go() {
        let ann = key();
        let (one, two, three) = (keeper(), keeper(), keeper());
        let now = of(&[&ann], 1).with_instances(keepers([&one, &two]), OrderId::default());
        let site = Site::with(&now);
        let act = now.act_on_instances(keepers([&one, &three]), HERE).unwrap();
        let says = describe(&site.ask(&act), NOW, &TimeZone::UTC).unwrap();
        let at = |what: &str| says.find(what).unwrap_or_else(|| panic!("{what}: {says}"));
        let (new, gone, left) = (at("A NEW INSTANCE"), at("NO INSTANCE"), at("As before"));
        let [one, two, three] = [one, two, three].map(|key| at(&key.to_string()));
        assert!(new < three && three < gone && gone < two && two < left && left < one);
        // A command that changes the operators can't do that as well.
        let act = Act::new(Command::Operators);
        let all = now.clone().beside(None);
        let act = all
            .details()
            .into_iter()
            .fold(act, |a, (n, v)| a.about(n, v));
        assert!(!act.about.contains_key(NUMBER));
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
