//! Tell the key keeper what is in the store.
//!
//! It knows from the audit log what should be there, see
//! [`iams_oidc::authority::StoreList`]. The process that has the store to itself does
//! this. The server has no part in it: somebody who has taken it over could say that
//! nothing is missing.

use std::time::Duration;

use iams_core::Store;
use iams_core::store::RecordKind;
use iams_oidc::authority::{Authority, StoreList};

/// How often.
pub const EVERY: Duration = Duration::from_secs(60 * 60);
/// Records at once. A question to the keeper can't be endless.
const AT_ONCE: usize = 1000;

/// Whoever can ask the key keeper of this instance.
pub trait TakesStock {
    /// The store has these.
    fn has(&self, part: StoreList) -> Result<(), String>;
}

impl TakesStock for &dyn Authority {
    fn has(&self, part: StoreList) -> Result<(), String> {
        self.list_store(part).map_err(|e| e.to_string())
    }
}

/// Go through the whole store. If it doesn't answer, there is no complete list, and
/// nothing counts as missing.
pub async fn take(store: &dyn Store, keeper: &impl TakesStock) -> Result<(), String> {
    let mut part = StoreList {
        begins: true,
        ..StoreList::default()
    };
    for kind in RecordKind::ALL {
        let mut after: Option<String> = None;
        loop {
            let some = store.list_records(kind, after.as_deref(), AT_ONCE).await;
            let some = some.map_err(|e| e.to_string())?;
            let is_all = some.len() < AT_ONCE;
            after = some.last().map(|l| l.id.clone());
            part.records = some.into_iter().map(|l| (kind, l)).collect();
            keeper.has(std::mem::take(&mut part))?;
            if is_all {
                break;
            }
        }
    }
    keeper.has(StoreList {
        ends: true,
        ..StoreList::default()
    })
}
