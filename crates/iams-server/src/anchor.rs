//! Tell others where the audit log ends, so that nobody can cut it off unnoticed.
//!
//! Whoever takes over the machine can change everything on it, but nothing that
//! has left it before. So the end of the log goes
//!
//! * to the store, which may be on another machine, every few seconds,
//! * to the system's log, which larger organisations collect elsewhere, every hour,
//! * to the security contacts, with every notice, and once a week if there was none.
//!
//! The process that sends the mail does this. The server has no part in it.

use std::fmt::{Display, Write as _};
use std::time::Duration;

use iams_audit::End;
use iams_core::Store;
use iams_oidc::authority::KeptEnd;

use crate::mail::Mailer;

const LOG_EVERY_SECS: u64 = 60 * 60;
/// Nobody waits any longer for a store that doesn't answer.
const KEPT_WITHIN: Duration = Duration::from_secs(5);

/// What an intruder can't change any more once somebody else has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known {
    /// Where the audit log ended.
    pub end: End,
    /// The digest of the last backup.
    pub backup: Option<String>,
}

/// How somebody can check it.
pub fn how_to_check(known: &Known) -> String {
    let Known { end, backup } = known;
    let mut says = format!(
        "The audit log had {} records when this was written. If you ever want to know whether \
         somebody has cut it off since, run this on the server:\n\
         iams audit verify --end {end}\n",
        end.records()
    );
    if let Some(digest) = backup {
        let _ = write!(
            says,
            "\nIf you ever have to restore the last backup, this shows that it is the real one:\n\
             iams backup restore --digest {digest}\n"
        );
    }
    says
}

/// What the others know.
#[derive(Debug, Default)]
pub struct Anchor {
    now: Option<Known>,
    kept: Option<End>,
    logged: Option<(End, u64)>,
    /// When there was mail with it.
    mailed_at: Option<u64>,
    /// The store didn't take it.
    fails: bool,
}

impl Anchor {
    /// Where the log ended a moment ago, and the last backup.
    pub fn known(&self) -> Option<Known> {
        self.now.clone()
    }

    /// The security contacts have just been told.
    pub fn was_mailed(&mut self, now: u64) {
        self.mailed_at = Some(now);
    }

    /// To be called every few seconds with where the log ends `now`. There is mail
    /// every `mail_every` seconds at least, unless that is 0.
    pub async fn pass_on(
        &mut self,
        end: Result<Option<KeptEnd>, impl Display>,
        store: &dyn Store,
        mailer: Option<&Mailer>,
        mail_every: u64,
        now: u64,
    ) {
        let KeptEnd {
            end,
            sealed,
            mailed_at,
            backup,
        } = match end {
            Ok(Some(end)) => end,
            Ok(None) => return,
            Err(e) => {
                tracing::error!(error = %e, "cannot ask where the audit log ends");
                return;
            }
        };
        let known = Known { end, backup };
        self.now = Some(known.clone());
        if self.kept != Some(end) {
            let log = end.log();
            let keep = store.keep_audit_end(&log, &sealed, now);
            match tokio::time::timeout(KEPT_WITHIN, keep).await {
                Ok(Ok(())) => (self.kept, self.fails) = (Some(end), false),
                // Once, and not every few seconds.
                failed if !self.fails => {
                    self.fails = true;
                    let why = failed.map_or_else(|e| e.to_string(), |r| format!("{r:?}"));
                    tracing::error!(error = why, "the store doesn't keep where the log ends");
                }
                _ => {}
            }
        }
        let is_due = |(before, at): (End, u64)| before != end && now >= at + LOG_EVERY_SECS;
        if self.logged.is_none_or(is_due) {
            self.logged = Some((end, now));
            tracing::info!(%end, "the audit log ends here for now");
        }
        // The first time, nobody has been waiting for it for that long.
        let mailed_at = *self.mailed_at.get_or_insert(mailed_at.unwrap_or(now));
        if mail_every > 0
            && now >= mailed_at + mail_every
            && let Some(mailer) = mailer.filter(|m| m.has_contacts())
        {
            self.was_mailed(now);
            let subject = format!("IAMS: the audit log has {} records", end.records());
            let text = format!(
                "This is IAMS at {}.\n\nNothing has happened that you should know of. This comes \
                 now and then if there is nothing else to tell you, so that you know that IAMS can \
                 reach you, and where its audit log ended. Whoever takes over the server could \
                 remove what they did from the log, but not from your mail.\n\n{}",
                mailer.issuer(),
                how_to_check(&known),
            );
            mailer.tell_contacts(&subject, &text);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whoever restores a backup needs something to compare it with that has left the
    /// machine before anybody was in.
    #[test]
    fn the_digest_of_the_last_backup_goes_with_it() {
        let end: End = "4e7f7ba943fa1c45:20:69817cd8ad3e57c04eee21f5384caae4"
            .parse()
            .unwrap();
        let says = |backup: Option<&str>| {
            let backup = backup.map(String::from);
            how_to_check(&Known { end, backup })
        };
        let end = format!("iams audit verify --end {end}\n");
        assert!(says(None).contains(&end) && !says(None).contains("--digest"));
        let both = says(Some("58f148b3"));
        assert!(both.contains(&end), "{both}");
        assert!(both.contains("iams backup restore --digest 58f148b3\n"));
    }
}
