//! Orders of the operators, which go for every instance.
//!
//! Somebody who has the master key can seal and sign whatever an instance can. So what
//! decides who the instances are must not depend on that key. It is for the operators to
//! say, with keys that are on other computers. They say it once: the order goes into the
//! store, every key keeper finds it there within seconds, checks the signatures by what
//! its own audit log says about the operators, and goes by it. Nobody has to stop all
//! instances for that, or to change something on each machine.
//!
//! Whoever can write to the store can take an order away, or put an old one there again.
//! Each has a number, and a smaller one than the last counts for nothing. Every keeper
//! says with its sign of life which one it goes by. So the others notice if one of them is
//! missing, and whoever has given it hears who follows it.
//!
//! What an order looks like, and who the operators are, is for the program that this is
//! part of.

use std::collections::BTreeSet;
use std::fmt;

use iams_audit::{Event, Outline, Record};
use iams_crypto::SealKey;
use iams_crypto::keeper::KeeperKey;
use serde::{Deserialize, Serialize};

use super::membership::Listed;
use super::{Refusal, ends, keepers};

const CONTEXT: &[u8] = b"iams: an order of the operators";

/// Read from the store at once. There is one whenever an instance comes or goes.
pub const MOST_ORDERS: u32 = 200;
/// Longer than any of them, as the store gets it.
pub const LONGEST_ORDER: usize = 128 * 1024;
/// A keeper that goes by a later order has just heard of it. This one will, too.
pub(super) const HEARD_WITHIN_SECS: u64 = 60;

/// Whoever knows the operators, and what an order means here.
pub trait Orders: Send + Sync + fmt::Debug {
    /// Go by the last of these that they have given. Whatever changes is put on record
    /// first.
    fn obey(
        &self,
        orders: &[String],
        now: u64,
        record: &mut dyn FnMut(Event) -> Result<(), Refusal>,
    ) -> Result<Obeyed, Refusal>;

    /// The number of the order that this instance goes by. 0 if there was none yet.
    fn number(&self) -> u64;
}

/// What has come of that.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Obeyed {
    /// From now on, these key keepers count, and no others.
    pub keepers: Option<BTreeSet<KeeperKey>>,
    /// This instance has to end, and why.
    pub ends: Option<String>,
}

/// An instance that says it is there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct There {
    /// Its key keeper.
    pub keeper: KeeperKey,
    /// Its audit log, by which the others know it.
    pub instance: String,
    /// When it last said so.
    pub at: u64,
    /// The order that it goes by.
    pub order: u64,
}

/// For the store: nobody else has to know which operators and instances there are.
pub fn sealed(key: &SealKey, order: &str) -> String {
    key.seal(CONTEXT, order.as_bytes())
}

/// Those that were sealed with this key.
pub fn opened(key: &SealKey, orders: &[String]) -> Vec<String> {
    let short = orders.iter().filter(|o| o.len() <= LONGEST_ORDER);
    let opened = short.filter_map(|o| key.open(CONTEXT, o).ok());
    let texts = opened.filter_map(|o| String::from_utf8(o.to_vec()).ok());
    texts.collect()
}

/// Which of these instances are there, going by what the store has of them.
pub fn who_is_there(
    key: &SealKey,
    allowed: &BTreeSet<KeeperKey>,
    signs: &[String],
    now: u64,
) -> Vec<There> {
    keepers::who_is_there(key, &Listed::of(allowed), signs, now)
}

/// Whether the store knows of another instance than the one with this audit log: one has kept
/// there where its own log ended (`kept`).
pub fn are_others(key: &SealKey, log: &[Record], kept: &[String]) -> bool {
    !ends::others(key, &Outline::of(log), kept).is_empty()
}

/// How many instances are there, whether or not anybody has approved them. For when there is
/// no list yet.
pub fn how_many_are_there(key: &SealKey, signs: &[String], now: u64) -> usize {
    keepers::how_many_are_there(key, signs, now)
}

/// What a porter should do next.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeardOrders {
    /// There was a new one. The others would like to know that it was heard.
    pub is_new: bool,
    /// This instance has to end, and why.
    pub ends: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_whoever_has_the_key_can_read_an_order() {
        let (key, other) = (SealKey::new(&[1; 32]), SealKey::new(&[2; 32]));
        let order = sealed(&key, "only these");
        assert!(!order.contains("only"));
        let long = sealed(&key, &"x".repeat(LONGEST_ORDER));
        let all = [
            order,
            sealed(&other, "others"),
            key.seal(b"", b"x"),
            "x".into(),
            long,
        ];
        assert_eq!(opened(&key, &all), ["only these"]);
        assert_eq!(opened(&other, &all), ["others"]);
    }
}
