//! What a voter has decided, and how to go on with less of it.
//!
//! Each entry is a decision, the vote and the signed head of everything so far. Whoever starts a
//! voter keeps that head elsewhere, and the voter refuses a journal that ends with another one.
//!
//! A voter has to remember a vote until that expires, 30 seconds later at the most, so that it
//! never gives a different one meanwhile. After that, nobody accepts it any more. So there are
//! two things that can be done with a journal while its voter is stopped:
//!
//! - [`shorten`] begins a new one with what is still needed, before the old one is full.
//! - [`repair`] makes one usable again after a crash. It can be ahead of the head that was kept
//!   elsewhere then, and end in the middle of an entry. Votes that aren't in there any more may
//!   have been given shortly before. So it waits until those have expired.
//!
//! Both replace the file at once, and leave the old one if anything goes wrong.
use super::{Action, Digest, Domain, MAX_LOG, TTL, fingerprint};
use iams_crypto::{
    b64,
    keeper::{
        KeeperKey, KeeperSecret,
        vote::{Checkpoint, Vote},
    },
};
use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use std::path::Path;
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read, Seek},
};

/// For so long after a vote has expired, its ID can't be used for something else. The orderer
/// remembers it for ever.
const REMEMBERS_IDS: u64 = 60 * 60;
/// In a crash, the last vote can have been given at the same moment.
const ALL_EXPIRED: u64 = TTL + 2;

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

/// What is known of decisions that are no longer in the journal.
#[derive(Debug, Default)]
pub(super) struct Past {
    /// Where the last decision of all belongs to, whether that is still in the journal or not.
    pub domain: Option<Domain>,
    used: BTreeMap<[u8; 16], u64>,
}

impl Past {
    pub fn has_used(&self, id: [u8; 16]) -> bool {
        self.used.contains_key(&id)
    }
}

/// The beginning of a journal that was shortened.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kept {
    /// The head of the one before, if that had one.
    before: Option<Checkpoint>,
    domain: Option<Domain>,
    /// IDs of decisions, and when they expired.
    used: Vec<(String, u64)>,
    /// Decisions that had not.
    open: Vec<(Action, Vote)>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Beginning {
    kept: Kept,
    head: Checkpoint,
}

impl Beginning {
    fn authentic(&self, key: &KeeperKey) -> bool {
        let open = |(action, vote): &(Action, Vote)| {
            action.ballot() == vote.ballot
                && action.issued() <= self.head.at
                && vote.authentic(key)
                && self.kept.domain.is_some()
        };
        self.kept.open.iter().all(open)
            && fingerprint(&self.kept)
                .is_some_and(|d| self.head.shortens(key, self.kept.before.as_ref(), &d))
    }

    fn past(&self) -> Option<Past> {
        let used = self.kept.used.iter().map(|(id, expired)| {
            let id = b64::decode(id).and_then(|id| id.try_into().ok())?;
            Some((id, *expired))
        });
        Some(Past {
            domain: self.kept.domain.clone(),
            used: used.collect::<Option<_>>()?,
        })
    }
}

/// What a journal says.
#[derive(Debug, Default)]
pub(super) struct Contents {
    pub past: Past,
    pub records: Vec<(Action, Vote)>,
    pub head: Option<Checkpoint>,
    /// Everything in it is an entry that follows from the one before.
    pub is_complete: bool,
    /// Every head up to now, and the one before it was shortened.
    heads: Vec<Digest>,
    /// It has a beginning like that, and nothing after it.
    just_shortened: Option<Option<Checkpoint>>,
    /// What comes after the last good entry is less than one more.
    only_last_is_bad: bool,
}

fn name(head: Option<&Checkpoint>) -> Option<Digest> {
    fingerprint(&head)
}

impl Contents {
    /// Whether this is what was there when somebody made a note of the head. If it was shortened
    /// and nobody has heard of that because of a crash, it still is.
    pub fn is_at(&self, expected: Option<&Checkpoint>) -> bool {
        self.head.as_ref() == expected
            || (self.just_shortened.as_ref()).is_some_and(|before| before.as_ref() == expected)
    }

    /// Whether it was once, and has only grown since then.
    fn was_at(&self, expected: Option<&Checkpoint>) -> bool {
        name(expected).is_some_and(|name| self.heads.contains(&name))
    }

    fn begin(&mut self, line: &[u8], key: &KeeperKey) -> Option<()> {
        let begins: Beginning = serde_json::from_slice(line).ok()?;
        if !begins.authentic(key) {
            return None;
        }
        self.past = begins.past()?;
        let Beginning { kept, head } = begins;
        self.records = kept.open;
        self.heads = vec![name(kept.before.as_ref())?, name(Some(&head))?];
        self.just_shortened = Some(kept.before);
        self.head = Some(head);
        Some(())
    }

    fn add(&mut self, line: &[u8], key: &KeeperKey) -> Option<()> {
        let (action, vote, head): (Action, Vote, Checkpoint) = serde_json::from_slice(line).ok()?;
        if action.ballot() != vote.ballot
            || action.issued() > head.at
            || !head.follows(key, self.head.as_ref(), &vote)
        {
            return None;
        }
        self.heads.push(name(Some(&head))?);
        self.head = Some(head);
        self.just_shortened = None;
        self.past.domain = Some(action.domain().clone());
        self.records.push((action, vote));
        Some(())
    }
}

pub(super) fn content(file: &mut File) -> io::Result<Vec<u8>> {
    file.rewind()?;
    let mut data = Vec::new();
    file.take(MAX_LOG + 1).read_to_end(&mut data)?;
    match data.len() as u64 <= MAX_LOG {
        true => Ok(data),
        false => Err(invalid()),
    }
}

/// Everything up to the first entry that is none.
pub(super) fn read(data: &[u8], key: &KeeperKey) -> Contents {
    let mut all = Contents {
        heads: name(None).into_iter().collect(),
        ..Contents::default()
    };
    let mut lines = data.split_inclusive(|&b| b == b'\n').enumerate();
    while let Some((n, line)) = lines.next() {
        let is_good = line.ends_with(b"\n")
            && match n == 0 && line.starts_with(b"{") {
                true => all.begin(line, key),
                false => all.add(line, key),
            }
            .is_some();
        if !is_good {
            all.only_last_is_bad = lines.next().is_none();
            return all;
        }
    }
    all.is_complete = true;
    all
}

/// Why a journal can't be used.
#[derive(Debug, thiserror::Error)]
pub enum Refused {
    /// Something with the file.
    #[error("{0}")]
    File(#[from] io::Error),
    /// The voter may still be there.
    #[error("somebody is using the journal")]
    InUse,
    /// It isn't the signed one of this voter, or somebody has changed it.
    #[error("the journal is damaged somewhere else than at its end, or belongs to another key")]
    Damaged,
    /// It has to be repaired first.
    #[error(
        "the journal doesn't end where the checkpoint says. After a crash, --after-a-crash can \
         repair that"
    )]
    Elsewhere,
    /// Somebody has put back an old one, or the checkpoint is one of another journal.
    #[error(
        "the journal has never been where the checkpoint says. If nobody has mixed them up, \
         somebody has put back an old one: find out who before this voter votes again"
    )]
    Older,
    /// The clock says so.
    #[error("the clock is behind the last decision in the journal")]
    Clock,
}

/// What came of it.
#[derive(Debug)]
pub struct Done {
    /// The new head, for whoever starts the voter. The old one still works until then.
    pub head: Checkpoint,
    /// So many decisions are no longer in it.
    pub gone: usize,
}

/// The journal of a stopped voter, which nobody can start meanwhile.
#[cfg(target_os = "linux")]
struct Stopped<'a> {
    path: &'a Path,
    key: &'a KeeperSecret,
    contents: Contents,
    /// It stays locked until this is over.
    _file: File,
}

#[cfg(target_os = "linux")]
impl<'a> Stopped<'a> {
    fn open(path: &'a Path, key: &'a KeeperSecret) -> Result<Self, Refused> {
        let mut file = super::private::journal(path)?;
        super::private::lock(&file).map_err(|_| Refused::InUse)?;
        let contents = read(&content(&mut file)?, &key.public());
        Ok(Self {
            path,
            key,
            contents,
            _file: file,
        })
    }

    /// Put a shorter one in its place.
    fn replace(self, now: u64) -> Result<Done, Refused> {
        let Contents {
            past,
            records,
            head: before,
            ..
        } = self.contents;
        if before.as_ref().is_some_and(|head| head.at > now) {
            return Err(Refused::Clock);
        }
        let all = records.len();
        let (open, over): (Vec<_>, Vec<_>) = records
            .into_iter()
            .partition(|(_, vote)| vote.ballot.expires > now);
        let mut used = past.used;
        used.extend(over.iter().map(|(a, vote)| (a.id(), vote.ballot.expires)));
        used.retain(|_, expired| now < expired.saturating_add(REMEMBERS_IDS));
        let kept = Kept {
            before,
            domain: past.domain,
            used: used.iter().map(|(id, at)| (b64::encode(id), *at)).collect(),
            open,
        };
        let gone = all - kept.open.len();
        let digest = fingerprint(&kept).ok_or_else(invalid)?;
        let head = Checkpoint::shorten(self.key, kept.before.as_ref(), &digest, now);
        let head = head.ok_or(Refused::Clock)?;
        let mut line = serde_json::to_vec(&Beginning {
            kept,
            head: head.clone(),
        })
        .map_err(io::Error::from)?;
        line.push(b'\n');
        // Whatever it says has to be something that a voter takes.
        if !read(&line, &self.key.public()).is_at(Some(&head)) || line.len() as u64 > MAX_LOG {
            return Err(invalid().into());
        }
        let mut new = self.path.as_os_str().to_owned();
        new.push(".new");
        let new = Path::new(&new);
        match std::fs::remove_file(new) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        crate::keystore::write_private(new, &line).map_err(io::Error::other)?;
        std::fs::rename(new, self.path)?;
        let folder = self.path.parent().filter(|p| !p.as_os_str().is_empty());
        File::open(folder.unwrap_or(Path::new(".")))?.sync_all()?;
        Ok(Done { head, gone })
    }
}

/// Go on with what is still needed. `expected` is the head that was kept elsewhere.
#[cfg(target_os = "linux")]
pub fn shorten(
    path: &Path,
    key: &KeeperSecret,
    expected: Option<&Checkpoint>,
    now: u64,
) -> Result<Done, Refused> {
    let stopped = Stopped::open(path, key)?;
    match &stopped.contents {
        all if all.is_complete && all.is_at(expected) => stopped.replace(now),
        all if all.is_complete && !all.was_at(expected) => Err(Refused::Older),
        all if all.is_complete || all.only_last_is_bad => Err(Refused::Elsewhere),
        _ => Err(Refused::Damaged),
    }
}

/// The same after a crash, when the journal may be ahead of the head that was kept elsewhere.
/// `wait` has to take that long, and `clock` says what time it is after that.
#[cfg(target_os = "linux")]
pub fn repair(
    path: &Path,
    key: &KeeperSecret,
    expected: Option<&Checkpoint>,
    wait: impl FnOnce(std::time::Duration),
    clock: impl Fn() -> u64,
) -> Result<Done, Refused> {
    let stopped = Stopped::open(path, key)?;
    let all = &stopped.contents;
    // Every entry is on the disk before the next one begins.
    if !all.is_complete && !all.only_last_is_bad {
        return Err(Refused::Damaged);
    }
    if !all.was_at(expected) {
        return Err(Refused::Older);
    }
    let begun = clock();
    wait(std::time::Duration::from_secs(ALL_EXPIRED));
    let now = clock();
    if now < begun.saturating_add(ALL_EXPIRED) {
        return Err(Refused::Clock);
    }
    stopped.replace(now)
}

/// What `iams quorum-journal` prints.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct Printed {
    /// To be kept elsewhere.
    pub checkpoint: String,
    /// For people.
    pub summary: String,
}

/// The command for whoever looks after a voter or its service.
#[cfg(target_os = "linux")]
pub fn command(
    journal: &Path,
    key: Option<&Path>,
    checkpoint: Option<&Path>,
    after_a_crash: bool,
) -> Result<Printed, String> {
    fn noted<T: serde::de::DeserializeOwned>(path: Option<&Path>) -> Result<Option<T>, String> {
        let Some(path) = path else { return Ok(None) };
        let failed = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
        let mut text = Vec::new();
        let file = File::open(path).map_err(|e| failed(&e))?;
        file.take(4096)
            .read_to_end(&mut text)
            .map_err(|e| failed(&e))?;
        serde_json::from_slice(&text)
            .map(Some)
            .map_err(|_| failed(&"not a checkpoint of such a journal"))
    }
    let print = |head: &dyn Fn() -> serde_json::Result<String>| head().map_err(|e| e.to_string());
    let Some(key) = key else {
        if !after_a_crash {
            return Err(
                "a journal of local refusals can't be shortened: they are for ever. With \
                        --after-a-crash, it can be repaired"
                    .into(),
            );
        }
        let expected: Option<String> = noted(checkpoint)?;
        let expected = match expected {
            Some(head) => b64::decode(&head).and_then(|head| head.try_into().ok()),
            None => Some([0; 32]),
        };
        let expected = expected.ok_or("not a checkpoint of such a journal")?;
        let (head, new) = super::holds::Holds::repair(journal, expected)
            .map_err(|e| format!("{}: {e}", journal.display()))?;
        return Ok(Printed {
            checkpoint: print(&|| serde_json::to_string(&b64::encode(head)))?,
            summary: format!("the journal is usable; entries after the last checkpoint: {new}"),
        });
    };
    let key = crate::keystore::keeper_identity(key).map_err(|e| e.to_string())?;
    let expected: Option<Checkpoint> = noted(checkpoint)?;
    let clock = || iams_core::Clock::now(&iams_core::SystemClock);
    let done = match after_a_crash {
        true => {
            eprintln!("waiting until nothing counts any more that this voter may have said ...");
            repair(journal, &key, expected.as_ref(), std::thread::sleep, clock)
        }
        false => shorten(journal, &key, expected.as_ref(), clock()),
    };
    let done = done.map_err(|e| format!("{}: {e}", journal.display()))?;
    Ok(Printed {
        checkpoint: print(&|| serde_json::to_string(&done.head))?,
        summary: format!(
            "the journal is usable; decisions no longer in it: {}",
            done.gone
        ),
    })
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::{super::Voter, *};
    use std::{cell::Cell, fs, time::Duration};

    struct Site {
        key: KeeperSecret,
        dir: tempfile::TempDir,
        head: Option<Checkpoint>,
        epoch: u64,
        _turn: parking_lot::RwLockReadGuard<'static, ()>,
    }

    impl Site {
        fn new() -> Self {
            let site = Self {
                key: KeeperSecret::generate(),
                dir: tempfile::tempdir().unwrap(),
                head: None,
                epoch: super::super::tests::vector().domain.epoch,
                _turn: crate::turns::locks_of_files_count(),
            };
            crate::keystore::write_private(&site.path(), b"").unwrap();
            site
        }
        fn path(&self) -> std::path::PathBuf {
            self.dir.path().join("journal")
        }
        fn data(&self) -> Vec<u8> {
            fs::read(self.path()).unwrap()
        }
        fn read(&self) -> Contents {
            read(&self.data(), &self.key.public())
        }
        /// A decision about something with this ID.
        fn decide(&mut self, id: u8, at: u64, expires: u64) -> Checkpoint {
            let mut proposal = super::super::tests::vector();
            proposal.id = [id; 16];
            (proposal.issued, proposal.expires) = (at, expires);
            proposal.domain.epoch = self.epoch;
            let vote = proposal.ballot().sign(&self.key, true);
            let head = Checkpoint::next(&self.key, self.head.as_ref(), &vote, at).unwrap();
            let mut line = serde_json::to_vec(&(proposal, vote, &head)).unwrap();
            line.push(b'\n');
            fs::write(self.path(), [self.data(), line].concat()).unwrap();
            self.head = Some(head.clone());
            head
        }
        fn shorten(&self, expected: Option<&Checkpoint>, now: u64) -> Result<Done, Refused> {
            shorten(&self.path(), &self.key, expected, now)
        }
        fn repair(&self, expected: Option<&Checkpoint>, now: u64) -> Result<Done, Refused> {
            let clock = Cell::new(now);
            let wait = |time: Duration| clock.set(now + time.as_secs());
            repair(&self.path(), &self.key, expected, wait, || clock.get())
        }
    }

    #[test]
    fn only_what_is_over_goes_and_everything_else_counts_as_before() {
        let mut site = Site::new();
        site.decide(1, 100, 110);
        site.decide(2, 105, 130);
        let last = site.decide(3, 106, 110);
        // Left over from somebody who was interrupted.
        fs::write(site.dir.path().join("journal.new"), "half").unwrap();
        let done = site.shorten(Some(&last), 110).unwrap();
        assert_eq!((done.gone, done.head.count, done.head.at), (2, 4, 110));
        assert_eq!(fs::read_dir(site.dir.path()).unwrap().count(), 1);
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(site.path()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        let all = site.read();
        assert!(all.is_complete && all.past.has_used([1; 16]) && all.past.has_used([3; 16]));
        assert!(!all.past.has_used([2; 16]));
        assert_eq!(all.records.len(), 1);
        assert_eq!(all.records[0].0.id(), [2; 16]);
        assert_eq!(all.past.domain.as_ref(), Some(all.records[0].0.domain()));
        // Nobody may have heard of it if there was a crash.
        assert!(all.is_at(Some(&done.head)) && all.is_at(Some(&last)) && !all.is_at(None));
        // As soon as it goes on, they have.
        site.head = Some(done.head.clone());
        let next = site.decide(4, 111, 120);
        let all = site.read();
        assert!(all.is_complete && all.is_at(Some(&next)));
        assert!(!all.is_at(Some(&last)) && !all.is_at(Some(&done.head)));

        // An hour after they have expired, IDs go. Where they belonged to doesn't.
        let done = site.shorten(Some(&next), 110 + REMEMBERS_IDS).unwrap();
        let past = site.read().past;
        assert_eq!(done.gone, 2);
        assert_eq!(
            [1, 2, 3, 4].map(|n| past.has_used([n; 16])),
            [false, true, false, true]
        );
        let done = site.shorten(Some(&done.head), 90_000).unwrap();
        let all = site.read();
        assert!(all.past.used.is_empty() && all.past.domain.is_some() && all.records.is_empty());
        assert_eq!((done.gone, done.head.count), (0, 7));
    }

    /// The vote that is left may be older than the last one, and from an epoch before that.
    #[test]
    fn a_voter_never_goes_back_to_an_epoch_because_a_vote_from_it_is_left() {
        let mut site = Site::new();
        site.decide(1, 100, 130);
        site.epoch += 1;
        let mut head = site.decide(2, 101, 110);
        let newest = site.epoch;
        let voter = |site: &Site, head: &Checkpoint| {
            let file = File::options().read(true).append(true).open(site.path());
            let key = KeeperSecret::from_text(&site.key.to_text()).unwrap();
            Voter::open(key, file.unwrap(), Some(head)).unwrap()
        };
        let epoch = |voter: &Voter| voter.last_domain().unwrap().epoch;
        assert_eq!(epoch(&voter(&site, &head)), newest);
        // However often, and also when nothing is left.
        for (now, left) in [(110, 1), (111, 1), (112, 1), (130, 0), (90_000, 0)] {
            head = site.shorten(Some(&head), now).unwrap().head;
            assert_eq!(site.read().records.len(), left);
            assert_eq!(epoch(&voter(&site, &head)), newest, "{now}");
        }
        // It does go on to the next.
        site.head = Some(head);
        site.epoch += 1;
        let head = site.decide(3, 90_001, 90_010);
        assert_eq!(epoch(&voter(&site, &head)), newest + 1);
    }

    #[test]
    fn only_the_journal_that_is_expected_is_shortened() {
        let mut site = Site::new();
        let [first, second] = [1, 2].map(|id| site.decide(id, 100, 130));
        let whole = site.data();
        let refused = |expected: Option<&Checkpoint>, now| {
            let refused = site.shorten(expected, now).unwrap_err();
            assert_eq!(site.data(), fs::read(site.path()).unwrap());
            refused
        };
        assert!(matches!(refused(Some(&first), 110), Refused::Elsewhere));
        assert!(matches!(refused(None, 110), Refused::Elsewhere));
        assert!(matches!(refused(Some(&second), 99), Refused::Clock));
        let mut other = second.clone();
        other.at += 1;
        assert!(matches!(refused(Some(&other), 110), Refused::Older));
        let locked = super::super::private::journal(&site.path()).unwrap();
        locked.try_lock().unwrap();
        assert!(matches!(refused(Some(&second), 110), Refused::InUse));
        assert!(matches!(
            site.repair(Some(&second), 110),
            Err(Refused::InUse)
        ));
        drop(locked);
        let stranger = KeeperSecret::generate();
        assert!(matches!(
            shorten(&site.path(), &stranger, Some(&second), 110),
            Err(Refused::Damaged)
        ));
        // It ends too early, or somewhere else.
        for (data, expected) in [
            (&whole[..whole.len() - 1], "Elsewhere"),
            (&whole[1..], "Damaged"),
        ] {
            fs::write(site.path(), data).unwrap();
            let refused = site.shorten(Some(&second), 110).unwrap_err();
            assert_eq!(format!("{refused:?}"), expected);
            assert_eq!(site.data(), data);
        }
    }

    #[test]
    fn after_a_crash_it_waits_until_nothing_counts_any_more() {
        let mut site = Site::new();
        let [first, _, third] = [1, 2, 3].map(|id| site.decide(id, 100, 130));
        let whole = site.data();
        // As it was, with the beginning of another entry, or with something else on the disk.
        for rest in [&b""[..], b"[{\"domain\":", b"\0\0\0\0", b"\0\0\"]}\n"] {
            for expected in [None, Some(&first), Some(&third)] {
                fs::write(site.path(), [&whole, rest].concat()).unwrap();
                let done = site.repair(expected, 101).unwrap();
                assert_eq!((done.gone, done.head.count), (3, 4));
                assert_eq!(done.head.at, 101 + ALL_EXPIRED);
                let all = site.read();
                assert!(all.is_complete && all.is_at(Some(&done.head)));
                assert!(all.records.is_empty() && all.past.has_used([3; 16]));
            }
        }
        // Whoever has only heard of what was before it was shortened can go on as well.
        assert!(site.repair(Some(&third), 200).is_ok());
        // Once more, and nobody knows any more whether that is what it was.
        assert!(matches!(
            site.repair(Some(&third), 300),
            Err(Refused::Older)
        ));
    }

    #[test]
    fn a_repair_accepts_no_old_journal_and_no_wrong_time() {
        let mut site = Site::new();
        let first = site.decide(1, 100, 130);
        let old = site.data();
        let second = site.decide(2, 101, 131);
        let whole = site.data();
        fs::write(site.path(), &old).unwrap();
        assert!(matches!(
            site.repair(Some(&second), 500),
            Err(Refused::Older)
        ));
        assert_eq!(site.data(), old);
        fs::write(site.path(), &whole).unwrap();
        // The clock stands still, or goes back.
        for after in [500, 499 + ALL_EXPIRED, 3] {
            let clock = Cell::new(500);
            let wait = |_| clock.set(after);
            let done = repair(&site.path(), &site.key, Some(&first), wait, || clock.get());
            assert!(matches!(done, Err(Refused::Clock)), "{after}");
        }
        assert!(matches!(site.repair(Some(&first), 9), Err(Refused::Clock)));
        // Somewhere else than at the end, nothing gets lost in a crash.
        let mut bad = whole.clone();
        bad[old.len() / 2] ^= 1;
        bad.extend(b"{");
        fs::write(site.path(), &bad).unwrap();
        assert!(matches!(site.repair(None, 500), Err(Refused::Damaged)));
        assert_eq!(site.data(), bad);

        // One that is new has nothing to lose.
        for begun in [&b""[..], b"[{"] {
            let site = Site::new();
            fs::write(site.path(), begun).unwrap();
            let done = site.repair(None, 500).unwrap();
            assert_eq!((done.gone, done.head.count), (0, 1));
            assert!(site.read().is_at(None) && site.read().is_at(Some(&done.head)));
        }
    }

    #[test]
    fn nobody_else_can_change_the_beginning() {
        let mut site = Site::new();
        site.decide(1, 100, 110);
        let last = site.decide(2, 100, 130);
        site.shorten(Some(&last), 115).unwrap();
        let begins: serde_json::Value = serde_json::from_slice(&site.data()).unwrap();
        let read_as = |begins: &serde_json::Value| {
            let line = [serde_json::to_vec(begins).unwrap(), b"\n".to_vec()].concat();
            read(&line, &site.key.public()).is_complete
        };
        let changes: [fn(&mut serde_json::Value); 8] = [
            |all| all["kept"]["used"] = serde_json::json!([]),
            |all| all["kept"]["open"] = serde_json::json!([]),
            |all| all["kept"]["domain"]["epoch"] = 1.into(),
            |all| all["kept"]["before"] = serde_json::Value::Null,
            |all| all["kept"]["before"]["count"] = 1.into(),
            |all| all["head"]["count"] = 9.into(),
            |all| all["head"]["at"] = 116.into(),
            |all| all["kept"]["more"] = 1.into(),
        ];
        for change in changes {
            let mut changed = begins.clone();
            change(&mut changed);
            assert!(!read_as(&changed), "{changed}");
        }
        // It is only ever at the beginning.
        let twice = [site.data(), site.data()].concat();
        assert!(!read(&twice, &site.key.public()).is_complete);
        assert!(read(&site.data(), &site.key.public()).is_complete);
    }

    #[test]
    fn the_command_takes_what_it_has_printed() {
        let mut site = Site::new();
        site.decide(1, 100, 110);
        let [key, noted, holds] = ["key", "noted", "holds"].map(|n| site.dir.path().join(n));
        crate::keystore::write_private(&key, site.key.to_text().as_bytes()).unwrap();
        let journal = site.path();
        let run = |noted| command(&journal, Some(&key), noted, false);
        assert!(run(None).unwrap_err().contains("--after-a-crash"));
        fs::write(&noted, serde_json::to_string(&site.head).unwrap()).unwrap();
        for _ in 0..2 {
            let printed = run(Some(&noted)).unwrap();
            fs::write(&noted, printed.checkpoint).unwrap();
        }
        fs::write(&noted, "[]").unwrap();
        assert!(run(Some(&noted)).unwrap_err().contains("not a checkpoint"));

        // Refusals are for ever.
        crate::keystore::write_private(&holds, b"\x01").unwrap();
        assert!(command(&holds, None, None, false).is_err());
        let printed = command(&holds, None, None, true).unwrap();
        fs::write(&noted, printed.checkpoint).unwrap();
        assert!(fs::read(&holds).unwrap().is_empty());
        command(&holds, None, Some(&noted), true).unwrap();
        fs::write(&noted, "\"AAAA\"").unwrap();
        assert!(command(&holds, None, Some(&noted), true).is_err());
    }
}
