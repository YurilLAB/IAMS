//! The same log once more, where nobody can change it who takes over this machine.
//!
//! Whoever has the machine has the key of the audit log, and can write another one. So each
//! instance sends its records to a collector: a small program on another machine, looked
//! after by somebody else. An instance can only add something there.
//!
//! ```text
//! instance                               collector                     anybody
//! record ─► parcel, signed, ───────────► appended, ─► Merkle tree ───► state, signed
//!           encrypted for the reader     never changed     │
//! outside ◄──────────────────────────────── receipt: ◄─────┘
//!                                           it is in there, and everything
//!                                           from before still is
//! ```
//!
//! * [`merkle`] is the tree of RFC 9162, by which a few hashes show that a record is there
//!   and that nothing was changed since an earlier state.
//! * The collector ([`Collector`]) learns when an instance has recorded something, how much,
//!   and a hash of each record that says nothing about it. Only the reader's key opens
//!   the records, and that belongs on neither of the two machines.
//! * The instance ([`Sender`]) believes a receipt only if it is right. What the collector
//!   doesn't have yet waits in the audit log itself ([`Queue`]).
//! * What waits can still be changed here. Its second MAC can't be made again: the key
//!   for that is another one for each record, and gone after it ([`Evolving`]).
//! * [`Books`] is for whoever reads or checks all of that later, with nothing but a copy of
//!   the files and the published key.

mod collector;
mod evolving;
pub mod merkle;
mod note;
mod parcel;
mod queue;
mod reader;
mod sender;
mod shelf;

pub use collector::{Alarm, Collector, Damaged, Settings as CollectorSettings, Trouble, is_later};
pub use evolving::Evolving;
pub use note::{Checkpoint, CollectorKey, NotGenuine, is_name};
pub use parcel::{Answer, Contents, Entry, LONGEST, NoParcel, Parcel, Receipt, Records, What};
pub use queue::{Files, Queue, also};
pub use reader::{Books, Problem, Proof, Wrong};
pub use sender::{SIGN_OF_LIFE_SECS, Said, Sender, Settings as SenderSettings};
