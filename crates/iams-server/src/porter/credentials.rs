//! Experimental Porter boundary for one code or refresh row. The Porter
//! obtains the evidence from a different channel than the application.
//! The database writer verifies the bundle again in its own transaction.
use super::{Errands, arguments, errands, result};
use crate::operators::quorum::{
    issuer::Issuance,
    order::tokens::{Entry, Storage},
};
use iams_core::{
    Clock, StoreError, SystemClock,
    model::{AuthCode, RefreshToken},
};

use std::sync::atomic::{AtomicU64, Ordering};

pub struct CredentialPorter {
    accepted: AtomicU64,
    refused: AtomicU64,
    view: Issuance,
    writer: Storage,
    alarm: Box<dyn Fn(&'static str) + Send + Sync>,
}
impl std::fmt::Debug for CredentialPorter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialPorter").finish_non_exhaustive()
    }
}
impl CredentialPorter {
    pub fn new(
        view: Issuance,
        writer: Storage,
        alarm: impl Fn(&'static str) + Send + Sync + 'static,
    ) -> Self {
        Self {
            accepted: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            view,
            writer,
            alarm: Box::new(alarm),
        }
    }
    pub(crate) fn counts(&self) -> (u64, u64) {
        (
            self.accepted.load(Ordering::Relaxed),
            self.refused.load(Ordering::Relaxed),
        )
    }
    async fn apply(&self, entry: Entry<'_>) -> Result<(), StoreError> {
        let denied = || StoreError::Invalid("no current credential authorization".into());
        let Ok(Some(proof)) = self.writer.decision(entry).await else {
            return Err(denied());
        };
        if !proof.permits(&self.view, entry, SystemClock.now()) {
            (self.alarm)("different credential");
            return Err(denied());
        }
        if self.writer.store(entry, &proof).await != Ok(true)
            || !proof.permits(&self.view, entry, SystemClock.now())
        {
            return Err(denied());
        }
        Ok(())
    }
}
#[async_trait::async_trait]
impl Errands for CredentialPorter {
    async fn run(&self, name: &str, json: &[u8]) -> Option<errands::Bytes> {
        if !crate::scanner::schema(name, json) {
            (self.alarm)("invalid credential errand");
            return None;
        }
        let outcome = match name {
            "put_code" => {
                let (code,) = arguments::<(AuthCode,)>(json)?;
                self.apply(Entry::Code(&code)).await
            }
            "put_refresh" => {
                let (token,) = arguments::<(RefreshToken,)>(json)?;
                self.apply(Entry::Refresh(&token)).await
            }
            _ => {
                (self.alarm)("unexpected credential errand");
                return None;
            }
        };
        let counter = if outcome.is_ok() {
            &self.accepted
        } else {
            &self.refused
        };
        counter.fetch_add(1, Ordering::Relaxed);
        result(&outcome)
    }
}
