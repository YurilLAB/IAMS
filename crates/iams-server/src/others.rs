//! Carry messages between the key keepers of several instances.
//!
//! Every few seconds, what this one has for the others goes to the store, and what
//! the store has from them comes to this one (see `iams_oidc::authority`). The
//! process that has the store to itself does this. The server has no part in it: if
//! somebody has taken it over, they would like to be the only one who hears that an
//! account was disabled.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use iams_core::model::User;
use iams_core::store::InstanceMessage;
use iams_core::{Clock, Store, StoreError, SystemClock, UserId};
use iams_oidc::authority::orders::{HeardOrders, LONGEST_ORDER, MOST_ORDERS};
use iams_oidc::authority::{Authority, ForKeepers, HeardKeepers, LONGEST_MESSAGE, LocalAuthority};

use crate::config::Config;

/// Messages read at once.
const MOST_MESSAGES: u32 = 500;
/// Messages written at once. The others follow a few seconds later.
const MOST_TOLD: usize = 20;
/// A message can turn up this much later than those with larger numbers.
const LATE_SECS: u64 = 30;
/// How often a keeper says that it is there.
const SHOWN_EVERY_SECS: u64 = 60;
/// Accounts that were saved and that the keeper hasn't heard of yet, at most.
const MOST_SAVED: usize = 100_000;
/// How often a command says what it has signed. The others wait for a minute.
const TOLD_EVERY: Duration = Duration::from_secs(10);
/// Nobody waits any longer for a store that doesn't answer.
const WITHIN: Duration = Duration::from_secs(10);

/// Whoever can ask the key keeper of this instance.
pub trait AmongKeepers {
    /// What there is for the others. The store has `got` the message with this
    /// number, and `saved` these versions of accounts.
    fn tell(&self, got: Option<u64>, saved: Vec<(UserId, u64)>) -> Result<ForKeepers, String>;
    /// This is what others had to say.
    fn hear(
        &self,
        messages: Vec<String>,
        signs: Option<Vec<String>>,
    ) -> Result<HeardKeepers, String>;
    /// These are all orders of the operators that the store has, the newest first.
    fn obey(&self, orders: Vec<String>) -> Result<HeardOrders, String>;
}

impl AmongKeepers for &dyn Authority {
    fn tell(&self, got: Option<u64>, saved: Vec<(UserId, u64)>) -> Result<ForKeepers, String> {
        self.tell_keepers(got, saved).map_err(|e| e.to_string())
    }

    fn hear(
        &self,
        messages: Vec<String>,
        signs: Option<Vec<String>>,
    ) -> Result<HeardKeepers, String> {
        self.hear_keepers(messages, signs)
            .map_err(|e| e.to_string())
    }

    fn obey(&self, orders: Vec<String>) -> Result<HeardOrders, String> {
        self.hear_orders(orders).map_err(|e| e.to_string())
    }
}

/// Where this instance is with it.
#[derive(Debug, Default)]
pub struct Others {
    /// The store has got the message with this number.
    got: Option<u64>,
    shown_at: Option<u64>,
    read: Read,
    /// The orders that the keeper has heard, as the store has them.
    orders: Option<Vec<String>>,
    ends: Option<String>,
    fails: bool,
    warned: bool,
}

/// Says for a command which records it has signed. IAMS doesn't run here in the meantime, and
/// other instances would take that for the work of somebody with a copy of the keys.
#[expect(missing_debug_implementations, reason = "it holds the keys")]
pub struct Teller<'a>(Option<Telling<'a>>);

struct Telling<'a> {
    keeper: &'a LocalAuthority,
    store: &'a dyn Store,
    got: Option<u64>,
    told_at: Option<Instant>,
}

impl<'a> Teller<'a> {
    /// There is nobody to tell, or somebody else does it.
    pub fn nobody() -> Self {
        Self(None)
    }

    /// For the instances that use this store as well, if there may be some.
    pub fn new(cfg: &Config, keeper: &'a LocalAuthority, store: &'a dyn Store) -> Self {
        let telling = Telling {
            keeper,
            store,
            got: None,
            told_at: None,
        };
        Self((!cfg.storage.is_alone()).then_some(telling))
    }

    /// To be called with every record before the store gets it. They don't have to hear of
    /// each at once.
    pub async fn in_time(&mut self) -> Result<(), String> {
        let is_due = |t: &Telling| t.told_at.is_none_or(|at| at.elapsed() >= TOLD_EVERY);
        match self.0.as_ref().is_some_and(is_due) {
            true => self.all().await,
            false => Ok(()),
        }
    }

    /// Everything that was signed until now.
    pub async fn all(&mut self) -> Result<(), String> {
        let Some(telling) = &mut self.0 else {
            return Ok(());
        };
        let failed = |e: &dyn std::fmt::Display| {
            format!("cannot tell the other instances what was signed here, so nothing goes on: {e}")
        };
        telling.keeper.has_begun().map_err(|e| failed(&e))?;
        let keeper: &dyn Authority = telling.keeper;
        let told = tell_all(&keeper, telling.store, telling.got).await;
        telling.got = told.map_err(|e| failed(&e))?;
        telling.told_at = Some(Instant::now());
        Ok(())
    }
}

/// The store has `got` the message with that number, and gets all that come after it. Says
/// which one was the last.
async fn tell_all(
    keeper: &impl AmongKeepers,
    store: &dyn Store,
    mut got: Option<u64>,
) -> Result<Option<u64>, String> {
    while let Some((number, body)) = keeper.tell(got, vec![])?.message {
        let tell = store.tell_keepers(&body, SystemClock.now());
        match tokio::time::timeout(WITHIN, tell).await {
            Ok(done) => done.map_err(|e| e.to_string())?,
            Err(_) => return Err("the store doesn't answer".into()),
        }
        got = Some(number);
    }
    Ok(got)
}

/// Which messages have been read.
#[derive(Debug, Default)]
struct Read {
    /// Everything up to this one, and nothing before it can turn up any more.
    all_until: i64,
    /// Later ones, and when.
    others: BTreeMap<i64, u64>,
}

impl Read {
    /// Those that haven't been read before.
    fn new_among(&mut self, messages: Vec<InstanceMessage>, now: u64) -> Vec<String> {
        let mut new = Vec::new();
        for message in messages {
            self.others.entry(message.id).or_insert_with(|| {
                new.push(message.body);
                now
            });
        }
        new
    }

    /// Everything has been read that is there now.
    fn settle(&mut self, now: u64) {
        let is_settled = |at: u64| at + LATE_SECS <= now;
        if let Some((id, _)) = self.others.iter().rfind(|(_, at)| is_settled(**at)) {
            self.all_until = *id;
            self.others = self.others.split_off(&(self.all_until + 1));
        }
    }
}

/// Versions of accounts that the store has got.
#[derive(Debug, Default)]
pub struct Saved(HashMap<UserId, u64>);

impl Saved {
    /// This one, a moment ago.
    pub fn add(&mut self, user: &User) {
        if self.0.len() < MOST_SAVED || self.0.contains_key(&user.id) {
            let serial = self.0.entry(user.id).or_default();
            *serial = (*serial).max(user.card.serial);
        }
    }

    /// All since the last time.
    pub fn take(&mut self) -> Vec<(UserId, u64)> {
        self.0.drain().collect()
    }
}

/// Orders that the store has, as many of the newest as the key keeper takes at once.
pub(crate) async fn orders_in(store: &dyn Store) -> Result<Vec<String>, StoreError> {
    let mut orders = store.orders(MOST_ORDERS).await?;
    // Nobody has given any of that length.
    orders.retain(|order| order.len() <= LONGEST_ORDER);
    let mut size = 0;
    let fits = orders.iter().take_while(|order| {
        size += order.len();
        size <= LONGEST_MESSAGE
    });
    let fits = fits.count();
    orders.truncate(fits);
    Ok(orders)
}

impl Others {
    /// Why this instance has to end, if the operators have said so. Where the key keeper is
    /// a process of its own, it ends by itself.
    pub fn ends(&self) -> Option<&str> {
        self.ends.as_deref()
    }

    /// To be called every few seconds. If the store doesn't take part now, nothing
    /// is lost.
    pub async fn go(
        &mut self,
        keeper: &impl AmongKeepers,
        store: &dyn Store,
        saved: Vec<(UserId, u64)>,
        now: u64,
    ) {
        let done = tokio::time::timeout(WITHIN, self.exchange(keeper, store, saved, now)).await;
        let done = done.unwrap_or_else(|_| Err("the store doesn't answer".into()));
        match done {
            Ok(()) => {
                if self.fails {
                    tracing::info!("the key keepers of other instances can be heard again");
                }
                self.fails = false;
            }
            // Once, and not every few seconds.
            Err(e) if !self.fails => {
                self.fails = true;
                tracing::error!(
                    error = e,
                    "cannot hear or tell the key keepers of other instances"
                );
            }
            Err(_) => {}
        }
    }

    async fn exchange(
        &mut self,
        keeper: &impl AmongKeepers,
        store: &dyn Store,
        mut saved: Vec<(UserId, u64)>,
        now: u64,
    ) -> Result<(), String> {
        let text = |e: StoreError| e.to_string();
        let mut to_show = self.shown_at.is_none_or(|at| now >= at + SHOWN_EVERY_SECS);
        // First of all: whoever isn't an instance any more has nothing to say.
        let orders = orders_in(store).await.map_err(text)?;
        if self.orders.as_ref() != Some(&orders) {
            let HeardOrders { is_new, ends } = keeper.obey(orders.clone())?;
            self.orders = Some(orders);
            // Whoever has given it waits for that.
            to_show |= is_new;
            if ends.is_some() {
                self.ends = ends;
                return Ok(());
            }
        }
        for _ in 0..MOST_TOLD {
            let told = keeper.tell(self.got, std::mem::take(&mut saved))?;
            let ForKeepers {
                name,
                sign,
                message,
            } = told;
            let Some((number, body)) = message else {
                if to_show {
                    store.show_keeper(&name, &sign, now).await.map_err(text)?;
                    self.shown_at = Some(now);
                }
                break;
            };
            // If this fails, it comes again. If it only seemed to fail, others hear
            // it twice, and know that by the number.
            store.tell_keepers(&body, now).await.map_err(text)?;
            self.got = Some(number);
            to_show = true;
        }
        let mut from = self.read.all_until;
        loop {
            let messages = store.told_keepers(from, MOST_MESSAGES).await;
            let messages = messages.map_err(text)?;
            let are_all = messages.len() < MOST_MESSAGES as usize;
            from = messages.last().map_or(from, |m| m.id);
            let new = self.read.new_among(messages, now);
            self.pass_on(keeper, new)?;
            if are_all {
                break;
            }
        }
        self.read.settle(now);
        // Only now, or messages that they speak of would seem to be missing.
        let signs = store.keepers().await.map_err(text)?;
        self.heard(keeper.hear(vec![], Some(signs))?);
        Ok(())
    }

    fn pass_on(&mut self, keeper: &impl AmongKeepers, messages: Vec<String>) -> Result<(), String> {
        let mut messages = messages.into_iter().peekable();
        while messages.peek().is_some() {
            let (mut some, mut size) = (Vec::new(), 0);
            // The key keeper takes no more than twice that at once.
            while let Some(next) =
                messages.next_if(|m| some.is_empty() || size + m.len() <= LONGEST_MESSAGE)
            {
                size += next.len();
                some.push(next);
            }
            if size <= LONGEST_MESSAGE {
                self.heard(keeper.hear(some, None)?);
            } else {
                // Nobody has anything of that length to say.
                self.heard(HeardKeepers {
                    strange: 1,
                    ..HeardKeepers::default()
                });
            }
        }
        Ok(())
    }

    fn heard(&mut self, HeardKeepers { strange, is_new }: HeardKeepers) {
        if is_new {
            // Whoever has said it waits for that.
            self.shown_at = None;
        }
        if strange > 0 && !self.warned {
            self.warned = true;
            tracing::warn!(
                messages = strange,
                "keeper messages failed verification. Check the master key and approved keeper identities"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use iams_core::MemoryStore;
    use parking_lot::Mutex;

    use super::*;

    /// Has five messages for the others, and remembers what it has heard.
    #[derive(Default)]
    struct Keeper {
        heard: Mutex<Vec<String>>,
        orders: Mutex<Vec<Vec<String>>>,
        signs: Mutex<usize>,
        got: Mutex<u64>,
    }

    impl AmongKeepers for Keeper {
        fn tell(&self, got: Option<u64>, _: Vec<(UserId, u64)>) -> Result<ForKeepers, String> {
            *self.got.lock() = got.unwrap_or_default();
            let next = Some(got.unwrap_or_default() + 1).filter(|n| *n <= 5);
            Ok(ForKeepers {
                name: "me".into(),
                sign: format!("{got:?}"),
                message: next.map(|n| (n, format!("message {n}"))),
            })
        }

        fn hear(
            &self,
            messages: Vec<String>,
            signs: Option<Vec<String>>,
        ) -> Result<HeardKeepers, String> {
            let size: usize = messages.iter().map(String::len).sum();
            assert!(size <= LONGEST_MESSAGE && (signs.is_some() || !messages.is_empty()));
            self.heard.lock().extend(messages);
            *self.signs.lock() += signs.map_or(0, |s| s.len());
            Ok(HeardKeepers::default())
        }

        fn obey(&self, orders: Vec<String>) -> Result<HeardOrders, String> {
            self.orders.lock().push(orders);
            Ok(HeardOrders::default())
        }
    }

    /// A command has no time later on.
    #[tokio::test]
    async fn a_command_tells_everything_at_once() {
        let (keeper, store) = (Keeper::default(), MemoryStore::new());
        for (got, there) in [(Some(3), 2), (Some(5), 2), (None, 7)] {
            assert_eq!(tell_all(&keeper, &store, got).await, Ok(Some(5)));
            let all = store.told_keepers(0, 100).await.unwrap();
            assert_eq!(all.len(), there);
        }
    }

    #[tokio::test]
    async fn everything_is_told_and_heard_once() {
        let (keeper, store) = (Keeper::default(), MemoryStore::new());
        // More than are read at once.
        for n in 0..=MOST_MESSAGES {
            store.tell_keepers(&format!("other {n}"), 1).await.unwrap();
        }
        store
            .tell_keepers(&"x".repeat(LONGEST_MESSAGE + 1), 1)
            .await
            .unwrap();
        for _ in 0..3 {
            let long = "y".repeat(LONGEST_MESSAGE / 2 + 1);
            store.tell_keepers(&long, 1).await.unwrap();
        }
        let mut others = Others::default();
        for now in [100, 105, 200] {
            others.go(&keeper, &store, vec![], now).await;
            assert!(!others.fails);
            // Its own five are for the keeper to recognise.
            assert_eq!(
                keeper.heard.lock().len(),
                MOST_MESSAGES as usize + 1 + 3 + 5
            );
        }
        assert!(others.warned, "one was too long");
        assert_eq!(*keeper.got.lock(), 5);
        assert_eq!(*keeper.signs.lock(), 3);
        assert_eq!(store.keepers().await.unwrap(), ["Some(5)"]);
        // There is no need to look at all of them again.
        assert!(others.read.all_until > i64::from(MOST_MESSAGES) && others.read.others.is_empty());
    }

    #[test]
    fn a_message_can_be_late() {
        let message = |id: i64| InstanceMessage {
            id,
            at: 0,
            body: id.to_string(),
        };
        let mut read = Read::default();
        assert_eq!(
            read.new_among(vec![message(1), message(3)], 100),
            ["1", "3"]
        );
        read.settle(100 + LATE_SECS - 1);
        assert_eq!(read.all_until, 0);
        let all = (1..=4).map(message).collect();
        assert_eq!(read.new_among(all, 100 + LATE_SECS - 1), ["2", "4"]);
        read.settle(100 + LATE_SECS);
        assert_eq!(read.all_until, 3);
        assert_eq!(read.new_among(vec![message(4)], 100 + LATE_SECS), [""; 0]);
    }

    #[test]
    fn the_newest_version_that_was_saved_counts() {
        let user = |serial| {
            let mut user = User::new(iams_core::TenantId::generate(), "alice".into(), 1);
            user.id = UserId(Default::default());
            user.card.serial = serial;
            user
        };
        let mut saved = Saved::default();
        for serial in [4, 7, 5] {
            saved.add(&user(serial));
        }
        assert_eq!(saved.take(), [(user(0).id, 7)]);
        assert!(saved.take().is_empty());
    }
}
