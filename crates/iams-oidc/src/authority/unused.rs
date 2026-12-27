//! When an account counts as unused.
//!
//! Accounts that nobody misses are the ones attackers like best: nobody
//! notices when their old password turns up on a list, or when somebody signs
//! in. So they are switched off after a while. The authority decides which ones,
//! because a server that somebody has taken over, or whoever can change the
//! store, would keep them alive: each time an account is used, it signs the
//! date.
//!
//! It must not switch off everybody because of a mistake, though. The count
//! starts again for all accounts together
//!
//! * when the authority counts for the first time, or by another rule than
//!   before: nobody has written down until then who uses their account;
//! * when nobody could use theirs, because IAMS wasn't running;
//! * when the clock jumps, which looks the same.

use std::fs::File;
use std::io::{self, Read, Write};

use iams_core::UserId;
use iams_core::model::{LastUse, User};
use iams_crypto::{SigningKey, VerifyingKey, b64};
use serde::{Deserialize, Serialize};

/// Signed along with the date, so that it can't pass for anything else.
const PURPOSE: &str = "iams/last-use/v1";
/// Used twice on one day, an account doesn't have to be written twice.
const DAY: u64 = 24 * 60 * 60;
/// IAMS is asked something every few seconds while it runs. Nothing for longer
/// than this means that it didn't.
const LONGEST_REST: u64 = 7 * DAY;

fn message(user: UserId, at: u64) -> Vec<u8> {
    serde_json::to_vec(&(PURPOSE, user, at)).expect("numbers serialize")
}

fn sign(key: &SigningKey, user: UserId, at: u64) -> LastUse {
    let signature = b64::encode(key.sign(&message(user, at)));
    LastUse { at, signature }
}

/// When `user` was last used, if that is genuine.
pub(super) fn last_use(key: &VerifyingKey, user: &User) -> Option<u64> {
    let last = user.last_use.as_ref()?;
    let signature = b64::decode(&last.signature)?;
    key.verify(&message(user.id, last.at), &signature)
        .then_some(last.at)
}

/// A new date for `user`, who is signing in, unless the one they have will do.
/// Never an older one: the clock may be wrong.
pub(super) fn use_now(key: &SigningKey, user: &User, now: u64) -> Option<LastUse> {
    let last = last_use(key.verifying_key(), user);
    last.is_none_or(|at| now >= at.saturating_add(DAY))
        .then(|| sign(key, user.id, now))
}

/// Since when has it been counted, and by which rule? One line in the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Start {
    /// Seconds without use after which an account is switched off; 0 for never.
    unused_after: u64,
    /// Unix time.
    counted_since: u64,
}

/// Knows since when it has been counted.
#[derive(Debug)]
pub struct Counting {
    file: Option<File>,
    start: Start,
    /// When somebody last asked anything.
    awake: u64,
}

impl Counting {
    /// Starts now, and is forgotten when the process ends.
    pub(super) fn from_now_on(unused_after: u64, now: u64) -> Self {
        Self {
            file: None,
            start: Start {
                unused_after,
                counted_since: now,
            },
            awake: now,
        }
    }

    /// Goes on where `file` says it began, or begins now. `file` must be open for
    /// reading and appending, and starts out empty. IAMS was last running at
    /// `awake`, if that is known.
    pub fn read(
        mut file: File,
        unused_after: u64,
        awake: Option<u64>,
        now: u64,
    ) -> io::Result<Self> {
        let mut text = String::new();
        file.read_to_string(&mut text)?;
        let last = text.lines().last();
        let start = last.and_then(|line| serde_json::from_str::<Start>(line).ok());
        let mut counting = Self {
            file: Some(file),
            ..Self::from_now_on(unused_after, now)
        };
        match start.filter(|s| s.unused_after == unused_after && s.counted_since <= now) {
            Some(start) => {
                counting.start = start;
                counting.awake = awake.unwrap_or(now);
                counting.wake(now);
            }
            None => counting.begin(now)?,
        }
        Ok(counting)
    }

    fn begin(&mut self, now: u64) -> io::Result<()> {
        self.start.counted_since = now;
        self.awake = now;
        let Some(file) = &mut self.file else {
            return Ok(());
        };
        let line = serde_json::to_string(&self.start)?;
        // In front as well: the last one may have been cut short.
        write!(file, "\n{line}\n")?;
        file.sync_data()
    }

    /// Somebody asks something.
    pub(super) fn wake(&mut self, now: u64) {
        if now.abs_diff(self.awake) <= LONGEST_REST {
            self.awake = now;
            return;
        }
        if self.start.unused_after > 0 {
            tracing::warn!(
                "IAMS was not running for more than a week, or the clock was changed: how long \
                 accounts have been unused is counted from now on"
            );
        }
        if let Err(e) = self.begin(now) {
            tracing::error!(error = %e, "cannot write down when counting unused days began");
        }
    }

    /// Unix time.
    pub(super) fn since(&self) -> u64 {
        self.start.counted_since
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iams_core::TenantId;
    use iams_crypto::Algorithm;

    const NOW: u64 = 1_800_000_000;
    const RULE: u64 = 45 * DAY;

    fn user() -> User {
        User::new(TenantId::generate(), "alice".into(), NOW - 1000)
    }

    #[test]
    fn a_date_is_for_one_account_and_one_time() {
        let key = SigningKey::generate(Algorithm::EdDSA);
        let (mut alice, mut bob) = (user(), user());
        assert_eq!(last_use(key.verifying_key(), &alice), None);
        alice.last_use = use_now(&key, &alice, NOW);
        assert_eq!(last_use(key.verifying_key(), &alice), Some(NOW));

        bob.last_use = alice.last_use.clone();
        assert_eq!(last_use(key.verifying_key(), &bob), None);
        let mut later = alice.clone();
        later.last_use.as_mut().unwrap().at += 1;
        assert_eq!(last_use(key.verifying_key(), &later), None);
        let other = SigningKey::generate(Algorithm::EdDSA);
        assert_eq!(last_use(other.verifying_key(), &alice), None);
        // One that somebody made up doesn't keep the owner from getting theirs.
        assert!(use_now(&key, &later, NOW).is_some());
    }

    #[test]
    fn it_is_written_down_once_a_day_and_never_goes_back() {
        let key = SigningKey::generate(Algorithm::EdDSA);
        let mut alice = user();
        alice.last_use = use_now(&key, &alice, NOW);
        assert_eq!(use_now(&key, &alice, NOW + DAY - 1), None);
        assert_eq!(use_now(&key, &alice, 0), None, "a clock that starts anew");
        let next = use_now(&key, &alice, NOW + DAY).unwrap();
        assert_eq!(next.at, NOW + DAY);
    }

    fn open(path: &std::path::Path) -> File {
        let mut options = File::options();
        let options = options.read(true).append(true).create(true);
        options.open(path).unwrap()
    }

    #[test]
    fn it_goes_on_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("since");
        let read = |rule, awake, now| Counting::read(open(&path), rule, awake, now).unwrap();
        assert_eq!(read(RULE, None, NOW).since(), NOW);
        let later = NOW + 40 * DAY;
        assert_eq!(read(RULE, Some(later - 60), later).since(), NOW);
        // Without the audit log nobody knows. It is there from the first start.
        assert_eq!(read(RULE, None, later).since(), NOW);
        // The clock was fast the first time.
        let right = NOW - 3 * DAY;
        assert_eq!(read(RULE, None, right).since(), right);
        assert_eq!(read(RULE, None, NOW).since(), right);

        // Everybody gets the whole time after a change of the rule.
        let (stricter, then) = (20 * DAY, later + 1);
        assert_eq!(read(stricter, Some(later), then).since(), then);
        assert_eq!(read(stricter, Some(then), then + 5).since(), then);
        assert_eq!(read(0, Some(then), then + 6).since(), then + 6);
        assert_eq!(read(RULE, Some(then), then + 7).since(), then + 7);
    }

    #[test]
    fn a_line_that_was_cut_short_does_no_harm() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("since");
        std::fs::write(&path, "{\"unused_after\":38").unwrap();
        for _ in 0..2 {
            let counting = Counting::read(open(&path), RULE, None, NOW).unwrap();
            assert_eq!(counting.since(), NOW);
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 2);
    }

    #[test]
    fn time_in_which_nobody_could_sign_in_does_not_count() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("since");
        let read = |awake, now| Counting::read(open(&path), RULE, awake, now).unwrap();
        read(None, NOW);
        // Switched off for the summer.
        let back = NOW + 70 * DAY;
        assert_eq!(read(Some(NOW + 9 * DAY), back).since(), back);
        assert_eq!(read(Some(back), back + DAY).since(), back, "remembered");

        // Suspended, or the clock is set.
        let mut running = read(Some(back), back + DAY);
        running.wake(back + 8 * DAY);
        assert_eq!(running.since(), back);
        running.wake(back + 400 * DAY);
        assert_eq!(running.since(), back + 400 * DAY);
        running.wake(back + 9 * DAY);
        assert_eq!(running.since(), back + 9 * DAY, "it was wrong after all");
        drop(running);

        // A battery is empty: 1970, until the time comes over the network.
        assert_eq!(read(Some(back + 9 * DAY), 100).since(), 100);
        let right = back + 10 * DAY;
        assert_eq!(read(Some(200), right).since(), right);
    }
}
