//! Pages on which nobody has entered anything yet.
//!
//! Anybody can open the first page of a sign-in, as often as they like. If each took up room in
//! the store, whoever opens enough of them would fill it, or push out people who are about to
//! type their password. So the page takes everything that belongs to it along, encrypted, and
//! brings it back with what somebody has entered. Only then is there something to remember.
//! Every instance can read it.
//!
//! It counts once. Whoever sends the same page again goes on with the sign-in that they have
//! begun with it, and has no more tries than that.

use iams_core::model::PendingAuthorization;
use iams_crypto::SealKey;
use iams_crypto::hash;

/// What the text is good for.
const CONTEXT: &[u8] = b"iams/first-page/v1";

/// Seals pages and opens them.
#[derive(Debug)]
pub struct Pages(SealKey);

impl Pages {
    /// `shared` is the same for all instances, and for nobody else.
    pub fn new(shared: &[u8; 32]) -> Self {
        Self(SealKey::new(&hash::derive_key(shared, "iams/pages/v1")))
    }

    /// For the page. Nobody can read or change it there.
    pub fn send(&self, flow: &PendingAuthorization) -> Result<String, serde_json::Error> {
        Ok(self.0.seal(CONTEXT, &serde_json::to_vec(flow)?))
    }

    /// What has come back, if it is from here.
    pub fn read(&self, page: &str) -> Option<PendingAuthorization> {
        // The other pages only have the ID of a sign-in, which is much shorter.
        let flow = self.0.open(CONTEXT, page).ok()?;
        serde_json::from_slice(&flow).ok()
    }
}
