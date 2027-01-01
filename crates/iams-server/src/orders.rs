//! What the operators have said about the instances, and how this one follows them.
//!
//! See [`iams_oidc::authority::orders`]. The list of instances that count is on record in the
//! audit log of each of them, with the order that it comes from and the signatures, so that
//! `iams audit verify` can say for ever whether somebody has got around the operators.

use std::collections::BTreeSet;
use std::path::Path;

use iams_audit::Event;
use iams_crypto::keeper::KeeperKey;
use iams_fault::Mutex;
use iams_oidc::authority::Refusal;
use iams_oidc::authority::orders::{LONGEST_ORDER, Obeyed, Orders};

use crate::keystore::{self, KeystoreError};
use crate::operators::Operators;

/// Which installation this is.
#[derive(Debug, Clone)]
pub struct Site {
    /// Its address.
    pub issuer: String,
    /// See [`keystore::Secrets::installation`].
    pub installation: String,
}

/// An instance that goes by what its operators say.
#[derive(Debug)]
pub struct Following {
    site: Site,
    /// The operators on record, and with them the list of instances.
    now: Mutex<Operators>,
    /// Who this one is. Nothing if it has no identity.
    me: Option<KeeperKey>,
    /// Whether the list counts here. Without one at the start, it does from the next start
    /// on: the others don't know yet who this one is.
    has_list: bool,
}

impl Following {
    /// Go on from these, which are on record.
    pub fn new(site: Site, now: Operators, me: Option<KeeperKey>) -> Self {
        Self {
            site,
            has_list: !now.keepers().is_empty(),
            now: Mutex::new(now),
            me,
        }
    }

    fn is_on(&self, list: &BTreeSet<KeeperKey>) -> bool {
        self.me.as_ref().is_some_and(|me| list.contains(me))
    }
}

impl Orders for Following {
    fn obey(
        &self,
        orders: &[String],
        _now: u64,
        record: &mut dyn FnMut(Event) -> Result<(), Refusal>,
    ) -> Result<Obeyed, Refusal> {
        let mut now = self.now.lock();
        let Site {
            issuer,
            installation,
        } = &self.site;
        let Some((new, pass)) = now.follow(orders, issuer, installation) else {
            return Ok(Obeyed::default());
        };
        if let Some(event) = pass.event() {
            record(event)?;
        }
        record(new.instances_event(&pass, installation))?;
        let (number, list) = (new.order().number, new.keepers().clone());
        let (gone, come) = (
            now.keepers().difference(&list),
            list.difference(now.keepers()),
        );
        for (says, key) in gone
            .map(|key| ("is no instance any more", key))
            .chain(come.map(|key| ("is an instance", key)))
        {
            tracing::warn!(order = number, "the operators say: {key} {says}");
        }
        *now = new;
        if !self.is_on(&list) {
            return Ok(Obeyed {
                keepers: Some(list),
                ends: Some(format!(
                    "this instance isn't on the list of instances that the operators have \
                     approved (order number {number})"
                )),
            });
        }
        if !self.has_list {
            tracing::warn!(
                "from the next start on, only the instances count that the operators have \
                 approved: start each of them again soon, as those with the list and those \
                 without it don't understand each other"
            );
            return Ok(Obeyed::default());
        }
        Ok(Obeyed {
            keepers: Some(list),
            ends: None,
        })
    }

    fn number(&self) -> u64 {
        self.now.lock().order().number
    }
}

/// What [`crate::enroll`] has found out before the start, for the key keeper, which has no
/// store then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Left {
    /// The store knows of no other instance. So this one is the first on the list, if it is
    /// the first time that there are operators.
    First,
    /// The operators have approved this one.
    Order(String),
}

/// No order looks like this.
const FIRST: &str = "the first instance";

impl Left {
    /// For the key keeper that is about to start. Takes away what was there before.
    pub(crate) fn leave(left: Option<&Self>, data: &Path) -> Result<(), KeystoreError> {
        let path = keystore::order_path(data);
        keystore::remove_private(&path)?;
        match left {
            Some(Self::First) => keystore::write_private(&path, FIRST.as_bytes()),
            Some(Self::Order(order)) => keystore::write_private(&path, order.as_bytes()),
            None => Ok(()),
        }
    }

    /// What there is.
    pub(crate) fn read(data: &Path) -> Result<Option<Self>, KeystoreError> {
        let path = keystore::order_path(data);
        if !path.try_exists().unwrap_or(true) {
            return Ok(None);
        }
        let (_, text) = keystore::read_key_file(&path, LONGEST_ORDER)?;
        let text = std::str::from_utf8(&text).unwrap_or_default();
        Ok(Some(match text {
            FIRST => Self::First,
            order => Self::Order(order.into()),
        }))
    }
}
