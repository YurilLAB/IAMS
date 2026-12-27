//! Tells administrators about the accounts that were created in their name.
//!
//! An account of one's own is what an intruder comes back with once a stolen
//! sign-in has ended. The first one is told at once and the ones after it
//! together, a while later. So whoever moves a whole company gets a few messages
//! and not hundreds, and nobody can use them to push out what else is told: there
//! is a limit on messages of a kind.

use std::collections::HashMap;

use iams_core::UserId;
use iams_core::model::User;
use iams_oidc::Provider;
use iams_oidc::alert::{AlertKind, Visitor};
use parking_lot::Mutex;

/// Those that are created in this time are told together.
const TOGETHER_SECS: u64 = 10 * 60;
/// Names in one message.
const MOST_NAMES: usize = 20;

/// Accounts that have been created and not told yet, by administrator.
#[derive(Debug, Default)]
pub struct NewAccounts(Mutex<HashMap<UserId, Batch>>);

/// What one administrator has created since they were last told.
#[derive(Debug)]
struct Batch {
    /// As they were then. An intruder may change the address, too.
    admin: User,
    visitor: Visitor,
    names: Vec<String>,
    more: usize,
    /// When to tell the rest.
    until: u64,
}

impl Batch {
    fn new(admin: User, visitor: Visitor, now: u64) -> Self {
        Self {
            admin,
            visitor,
            names: Vec::new(),
            more: 0,
            until: now + TOGETHER_SECS,
        }
    }

    fn in_words(&self) -> String {
        let count = self.names.len() + self.more;
        let names = self.names.join(", ");
        match (count, self.more) {
            (1, _) => format!("created another account, {names}"),
            (_, 0) => format!("created {count} more accounts within ten minutes: {names}"),
            (_, more) => {
                format!(
                    "created {count} more accounts within ten minutes: {names} and {more} others"
                )
            }
        }
    }
}

impl NewAccounts {
    /// This administrator has created an account: tell them, now or soon.
    pub async fn add(&self, provider: &Provider, admin: &User, visitor: &Visitor, new: &User) {
        // Not a word about decoys: an intruder may read this as well.
        let mut name = new.username.clone();
        if new.for_emergencies {
            name += " (kept for emergencies)";
        }
        {
            let mut all = self.0.lock();
            if let Some(batch) = all.get_mut(&admin.id) {
                if batch.names.len() < MOST_NAMES {
                    batch.names.push(name);
                } else {
                    batch.more += 1;
                }
                return;
            }
            let batch = Batch::new(admin.clone(), visitor.clone(), provider.now());
            all.insert(admin.id, batch);
        }
        let what = format!("created the account {name}");
        let kind = AlertKind::AdminAction { what };
        provider.alert(admin, kind, visitor).await;
    }

    /// Tell what has waited long enough, or everything. To be called every few
    /// seconds.
    pub async fn tell(&self, provider: &Provider, everything: bool) {
        let now = provider.now();
        let due: Vec<Batch> = {
            let mut all = self.0.lock();
            let due = all.extract_if(|_, batch| everything || now >= batch.until);
            let due: Vec<Batch> = due.map(|(_, batch)| batch).collect();
            let due = due.into_iter().filter(|batch| !batch.names.is_empty());
            due.inspect(|batch| {
                // They may not have finished.
                let next = Batch::new(batch.admin.clone(), batch.visitor.clone(), now);
                all.insert(batch.admin.id, next);
            })
            .collect()
        };
        for batch in due {
            let what = batch.in_words();
            let kind = AlertKind::AdminAction { what };
            provider.alert(&batch.admin, kind, &batch.visitor).await;
        }
    }
}
