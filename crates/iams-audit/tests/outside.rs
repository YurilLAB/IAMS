//! The audit log outside: what gets there stays there, whoever has the machine that it is
//! from, and nobody has to believe the machine that keeps it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use iams_audit::outside::{
    Alarm, Answer, Books, Checkpoint, Collector, CollectorKey, CollectorSettings, Damaged, Entry,
    Files, NoParcel, Parcel, Problem, Queue, Receipt, Said, Sender, SenderSettings, Trouble, What,
    Wrong, also, merkle,
};
use iams_audit::{AuditLog, Event, JsonlFileSink, Outcome, Record, verify_jsonl};
use iams_crypto::hpke::PrivateKey;
use iams_crypto::{Algorithm, SigningKey};

const MAC: [u8; 32] = [42; 32];
const START: u64 = 1_800_000_000;
const ALARM_AFTER: u64 = 60;
const SILENT_AFTER: u64 = 60;
const MOST_PER_DAY: u64 = 50 * 1024 * 1024;

fn key(n: u8) -> SigningKey {
    SigningKey::from_secret_bytes(Algorithm::EdDSA, &[n; 32]).unwrap()
}

fn reader() -> PrivateKey {
    PrivateKey::derive(&[9; 32])
}

/// The key that the collector has published.
fn published() -> CollectorKey {
    CollectorKey::of("log.example.org", &key(100))
}

// ---------------------------------------------------------------------------
// The machines
// ---------------------------------------------------------------------------

/// The machine of an instance. Everything it has is in `dir`.
struct Machine {
    dir: PathBuf,
    name: &'static str,
    log: AuditLog,
    queue: Arc<Queue>,
    sender: Sender,
}

fn open(path: &Path) -> File {
    let mut options = File::options();
    let options = options.read(true).write(true).create(true).truncate(false);
    options.open(path).unwrap()
}

impl Machine {
    fn start(dir: &Path, name: &'static str, now: u64) -> Self {
        Self::start_with(dir, name, reader().public(), &published(), now)
    }

    fn start_with(
        dir: &Path,
        name: &'static str,
        reader: &[u8],
        collector: &CollectorKey,
        now: u64,
    ) -> Self {
        fs::create_dir_all(dir).unwrap();
        let path = dir.join("audit.jsonl");
        let sink = JsonlFileSink::open(&path, false).unwrap();
        let (records, verified) = verify_jsonl(&MAC, &path).unwrap();
        let files = Files {
            log: File::open(&path).unwrap(),
            tags: open(&dir.join("tags")),
            key: open(&dir.join("key")),
        };
        let next = verified.last.as_ref().map_or(0, |r| r.seq + 1);
        let queue = Arc::new(Queue::open(files, reader, next).unwrap());
        let log = AuditLog::new(
            MAC,
            also(Box::new(sink), queue.clone()),
            verified.last.as_ref(),
        );
        let log = log.begun_with(records.first());
        let settings = SenderSettings {
            collector: collector.clone(),
            name: name.into(),
            key: key(if name == "two" { 2 } else { 1 }),
            reader: reader.into(),
            alarm_after: ALARM_AFTER,
            alarms: &["alarm"],
        };
        let confirmed = open(&dir.join("confirmed"));
        let sender = Sender::open(settings, queue.clone(), confirmed, log.end(), now).unwrap();
        Self {
            dir: dir.into(),
            name,
            log,
            queue,
            sender,
        }
    }

    fn restart(&mut self, now: u64) {
        *self = Self::start(&self.dir, self.name, now);
    }

    fn record(&self, what: &str, now: u64) -> Record {
        let event = Event::new("system", what, Outcome::Success);
        self.log.record(now, event).unwrap()
    }

    fn lines(&self) -> Vec<String> {
        let text = fs::read_to_string(self.dir.join("audit.jsonl")).unwrap();
        text.lines().map(String::from).collect()
    }

    fn parcel(&self, now: u64) -> Option<String> {
        self.sender.parcel(self.log.end(), now * 1000)
    }

    /// Send everything there is. Says what the instance has to say about it.
    fn send(&self, to: &mut Outside, now: u64) -> Vec<Said> {
        let mut said = Vec::new();
        for _ in 0..1_000 {
            let Some(parcel) = self.parcel(now) else {
                return said;
            };
            let answer = to.take(&parcel, now);
            said.extend(self.sender.heard(Ok(&answer), now));
        }
        panic!("it gets nowhere: {said:?}")
    }

    fn waiting(&self) -> u64 {
        self.sender.waiting().0
    }
}

/// The machine of the collector.
struct Outside {
    dir: PathBuf,
    collector: Collector,
    alarms: Vec<Alarm>,
}

fn collector_settings() -> CollectorSettings {
    let instances = [("one", 1), ("two", 2)];
    let instances = instances.map(|(name, n)| (name.into(), key(n).verifying_key().clone()));
    CollectorSettings {
        name: "log.example.org".into(),
        instances: BTreeMap::from(instances),
        silent_after: SILENT_AFTER,
        most_per_day: MOST_PER_DAY,
        fsync: false,
    }
}

impl Outside {
    fn start(dir: &Path, now: u64) -> Self {
        fs::create_dir_all(dir).unwrap();
        let collector = Collector::open(dir, collector_settings(), key(100), now);
        Self {
            dir: dir.into(),
            collector: collector.unwrap(),
            alarms: Vec::new(),
        }
    }

    fn restart(self, now: u64) -> Self {
        let Self {
            dir,
            collector,
            alarms,
        } = self;
        drop(collector);
        Self {
            alarms,
            ..Self::start(&dir, now)
        }
    }

    fn take(&mut self, parcel: &str, now: u64) -> String {
        let answer = self.collector.take(parcel, now, &mut self.alarms);
        serde_json::to_string(&answer.unwrap()).unwrap()
    }

    fn look_around(&mut self, now: u64) {
        let alarms = &mut self.alarms;
        self.collector.look_around(now, alarms).unwrap();
    }

    /// What somebody finds out who has a copy of the files, the published key and the key
    /// to read with: the records of `instance` in order, and what is wrong.
    fn read(&self, instance: &str) -> (Vec<String>, Vec<Problem>) {
        let books = Books::open(&self.dir, &published()).unwrap();
        let mut lines = Vec::new();
        let problems = books.read(&self.dir, &reader(), |entry, some| {
            if entry.instance == instance {
                lines.extend_from_slice(some);
            }
        });
        (lines, problems.unwrap())
    }

    fn whole(&self) -> Vec<Entry> {
        Books::open(&self.dir, &published())
            .unwrap()
            .entries()
            .to_vec()
    }

    fn whats(&self) -> Vec<&What> {
        self.alarms.iter().map(|a| &a.what).collect()
    }

    fn state(&self) -> Checkpoint {
        published().open(self.collector.checkpoint()).unwrap()
    }
}

fn site() -> (tempfile::TempDir, Machine, Outside) {
    let dir = tempfile::tempdir().unwrap();
    let machine = Machine::start(&dir.path().join("one"), "one", START);
    let outside = Outside::start(&dir.path().join("log"), START);
    (dir, machine, outside)
}

/// The first time that a log is there, that is written down, too.
fn is_begin(what: &What) -> bool {
    matches!(what, What::Log { before: None, .. })
}

fn copy_files(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for file in fs::read_dir(from).unwrap() {
        let file = file.unwrap();
        let to = to.join(file.file_name());
        match file.path().is_dir() {
            true => copy_files(&file.path(), &to),
            false => drop(fs::copy(file.path(), to).unwrap()),
        }
    }
}

fn receipt(answer: &str) -> Receipt {
    match serde_json::from_str(answer).unwrap() {
        Answer::Receipt(receipt) => *receipt,
        other => panic!("{other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Nobody is up to anything
// ---------------------------------------------------------------------------

#[test]
fn everything_gets_there_and_can_be_checked_with_the_published_key() {
    let (_dir, one, mut outside) = site();
    // Nothing yet: a sign of life.
    assert_eq!(one.send(&mut outside, START), []);
    for n in 0..5 {
        one.record(&format!("event.{n}"), START + n);
    }
    assert_eq!(one.waiting(), 5);
    assert_eq!(one.send(&mut outside, START + 5), []);
    assert_eq!(one.waiting(), 0);
    one.record("event.5", START + 6);
    assert_eq!(one.send(&mut outside, START + 6), []);
    assert_eq!(outside.whats().len(), 1);
    assert!(is_begin(outside.whats()[0]));
    assert_eq!(outside.read("one"), (one.lines(), vec![]));

    // Whoever has nothing but the key and a proof knows that a record is in there, and
    // since when.
    let books = Books::open(&outside.dir, &published()).unwrap();
    let proof = serde_json::to_string(&books.prove("one", None, 3).unwrap()).unwrap();
    let proof: iams_audit::outside::Proof = serde_json::from_str(&proof).unwrap();
    let lines = one.lines();
    let entry = proof.check(&published(), Some(&lines[3])).unwrap();
    assert_eq!((entry.at, &*entry.instance), (START + 5, "one"));
    assert!(proof.check(&published(), Some(&lines[5])).is_err());
    assert!(
        proof
            .check(&published(), Some(&lines[3].replace("event.3", "event.x")))
            .is_err()
    );
    let other = CollectorKey::of("log.example.org", &key(3));
    assert!(proof.check(&other, None).is_err());
    let mut wrong = proof.clone();
    wrong.entry = wrong.entry.replacen("\"at\":18", "\"at\":17", 1);
    assert_ne!(wrong.entry, proof.entry);
    assert!(wrong.check(&published(), None).is_err());
    assert!(books.prove("one", None, 6).is_err() && books.prove("two", None, 3).is_err());
}

/// The collector only has the size and the time of anything.
#[test]
fn the_collector_cannot_read_it() {
    let (_dir, one, mut outside) = site();
    let event = Event::new("mallory", "auth.login", Outcome::Failure);
    let event = event
        .ip(Some("203.0.113.7".into()))
        .detail("username", "alice");
    one.log.record(START, event).unwrap();
    one.send(&mut outside, START);
    let mut seen = 0;
    for name in [
        "entries.jsonl",
        "sealed.jsonl",
        "signed/checkpoint",
        "signed/numbers",
    ] {
        let text = fs::read_to_string(outside.dir.join(name)).unwrap();
        seen += text.len();
        for secret in ["mallory", "auth.login", "203.0.113", "alice"] {
            assert!(!text.contains(secret), "{secret}");
        }
        // The MAC would let somebody try out what is in the record.
        let mac = &one.log.end().unwrap().to_string()[19..];
        assert!(!text.contains(mac));
    }
    assert!(seen > 500);
    assert_eq!(outside.read("one").0, one.lines());
    let other = PrivateKey::derive(&[8; 32]);
    let books = Books::open(&outside.dir, &published()).unwrap();
    let problems = books.read(&outside.dir, &other, |_, lines| assert!(lines.is_empty()));
    assert_eq!(problems.unwrap().len(), 1);
}

/// The log on the machine is the queue, however long the collector is away and however
/// often the machine starts again.
#[test]
fn nothing_gets_lost_while_the_collector_is_away() {
    let (_dir, mut one, mut outside) = site();
    one.record("first", START);
    one.send(&mut outside, START);
    let mut said = Vec::new();
    let mut now = START;
    for n in 0..1_700 {
        now += 1;
        one.record(&format!("event.{n}"), now);
        if one.parcel(now).is_some() {
            said.extend(one.sender.heard(Err("the connection was refused"), now));
        }
        if n % 600 == 599 {
            one.restart(now);
        }
    }
    let since = |said: &Said| match said {
        Said::NotOutside { since, why, .. } => {
            assert_eq!(why, "the connection was refused");
            *since
        }
        other => panic!("{other:?}"),
    };
    // Once after each start.
    let said: Vec<_> = said.iter().map(since).collect();
    assert_eq!(said, [START, START + 600, START + 1200]);
    assert_eq!(one.waiting(), 1_700);
    let said = one.send(&mut outside, now + 1);
    assert_eq!(
        said,
        [Said::OutsideAgain {
            since: START + 1200
        }]
    );
    assert_eq!(one.waiting(), 0);
    assert_eq!(outside.read("one"), (one.lines(), vec![]));
    assert_eq!(outside.whats().len(), 1);
}

#[test]
fn it_is_said_that_nothing_gets_there_within_a_minute() {
    let (_dir, one, mut outside) = site();
    one.send(&mut outside, START);
    one.record("event", START);
    // Nobody carries parcels at all.
    assert_eq!(one.sender.look_around(START + ALARM_AFTER - 1), None);
    assert!(one.sender.is_current(30, START + 30) && !one.sender.is_current(30, START + 31));
    let said = one.sender.look_around(START + ALARM_AFTER).unwrap();
    assert!(
        matches!(
            said,
            Said::NotOutside {
                since: START,
                waiting: 1,
                ..
            }
        ),
        "{said:?}"
    );
    assert_eq!(one.sender.look_around(START + 9999), None, "once");
    let again = one.send(&mut outside, START + 9999);
    assert_eq!(again, [Said::OutsideAgain { since: START }]);
    assert!(one.sender.is_current(0, START + 9999));
    // Some parcels get there, but not all of what is waiting.
    assert_eq!(one.sender.look_around(START + 9999 + ALARM_AFTER - 1), None);
    let later = START + 20_000;
    for n in 0..600 {
        one.record(&format!("event {n}"), later);
    }
    for (waiting, is_current) in [(100, false), (0, true)] {
        let parcel = one.parcel(later).unwrap();
        one.sender.heard(Ok(&outside.take(&parcel, later)), later);
        assert_eq!(one.waiting(), waiting);
        assert_eq!(one.sender.is_current(30, later), is_current);
    }
}

/// If nothing happens, the collector hears that nothing happens.
#[test]
fn an_instance_that_falls_silent_is_missed() {
    let (_dir, one, mut outside) = site();
    let two = Machine::start(&outside.dir.with_file_name("two"), "two", START);
    let mut now = START;
    for _ in 0..200 {
        now += 1;
        one.send(&mut outside, now);
        two.send(&mut outside, now);
        outside.look_around(now);
    }
    assert_eq!(
        outside.whats(),
        [] as [&What; 0],
        "nobody has recorded anything"
    );
    let last = now;
    for _ in 0..SILENT_AFTER * 3 {
        now += 1;
        two.send(&mut outside, now);
        outside.look_around(now);
    }
    let [Alarm { instance, what }] = &outside.alarms.clone()[..] else {
        panic!("{:?}", outside.alarms);
    };
    let What::Silent { since, goodbye } = what else {
        panic!("{what:?}");
    };
    assert_eq!((&**instance, *goodbye), ("one", false));
    assert!((last - 10..=last).contains(since), "{since}");
    assert_eq!(outside.collector.silent().collect::<Vec<_>>(), ["one"]);
    // That is in the list as well, and so is the end of it.
    one.send(&mut outside, now);
    assert!(matches!(outside.whats()[1], What::Back { since: s } if s == since));
    assert_eq!(outside.collector.silent().count(), 0);
    let books = Books::open(&outside.dir, &published()).unwrap();
    assert_eq!(books.entries().len(), 2);

    // Whoever stops it as they should says so.
    one.sender.say_goodbye();
    one.send(&mut outside, now + 1);
    outside.look_around(now + 1 + SILENT_AFTER);
    let last = outside
        .whats()
        .into_iter()
        .rev()
        .find(|w| matches!(w, What::Silent { goodbye: true, .. }));
    assert!(last.is_some(), "{:?}", outside.alarms);
    // Not while nobody was here to listen.
    two.send(&mut outside, now + 2);
    outside.look_around(now + 2);
    assert_eq!(outside.collector.silent().collect::<Vec<_>>(), ["one"]);
    let mut outside = outside.restart(now + 9999);
    outside.alarms.clear();
    outside.look_around(now + 9999 + SILENT_AFTER - 1);
    assert!(outside.alarms.is_empty());
}

/// That may be the last thing that anybody hears from it.
#[test]
fn a_goodbye_is_repeated_until_it_is_heard() {
    let (_dir, one, mut outside) = site();
    one.record("event", START);
    one.send(&mut outside, START);
    one.sender.say_goodbye();
    // There is nothing to send besides, and it isn't time for a sign of life.
    for _ in 0..3 {
        let parcel = one.parcel(START).expect("a goodbye");
        assert!(parcel.contains("\"goodbye\":true"));
        one.sender.heard(Err("lost"), START);
    }
    // It says so again with whatever comes after it.
    one.send(&mut outside, START);
    assert_eq!(one.parcel(START), None);
    one.record("the end", START);
    let parcel = one.parcel(START).unwrap();
    assert!(parcel.contains("\"goodbye\":true"));
    let answer = outside.take(&parcel, START);
    one.sender.heard(Ok(&answer), START);
    assert_eq!((one.waiting(), one.parcel(START)), (0, None));
}

/// Somebody has lost the key to read with, or wants others to have it.
#[test]
fn from_then_on_somebody_else_can_read_it() {
    let (dir, mut one, mut outside) = site();
    one.record("before", START);
    one.send(&mut outside, START);
    // This one is still waiting.
    one.record("between", START);
    drop(one);
    let new = PrivateKey::derive(&[10; 32]);
    let folder = dir.path().join("one");
    let start = |now| Machine::start_with(&folder, "one", new.public(), &published(), now);
    one = start(START + 1);
    one.record("after", START + 1);
    assert_eq!(one.send(&mut outside, START + 1), []);
    // It is new once, and not at every start.
    drop(one);
    one = start(START + 2);
    one.record("later", START + 2);
    assert_eq!(one.send(&mut outside, START + 2), []);
    let read = |key: &PrivateKey| {
        let books = Books::open(&outside.dir, &published()).unwrap();
        let mut lines = Vec::new();
        let problems = books.read(&outside.dir, key, |_, some| lines.extend_from_slice(some));
        let problems = problems.unwrap().into_iter().map(|p| (p.seq, p.what));
        (lines, problems.collect::<Vec<_>>())
    };
    let all = one.lines();
    let no_key = "this key can't read them".to_string();
    let (lines, problems) = read(&new);
    assert_eq!(lines, all[1..]);
    // The second MAC of what was waiting is from before.
    let [(0, first), (1, not_here), (1, second), (2, third)] = &problems[..] else {
        panic!("{problems:?}");
    };
    assert_eq!(*first, no_key);
    assert!(not_here.contains("what was before it"), "{not_here}");
    assert!(second.contains("the first key is missing"), "{second}");
    assert!(third.contains("a key that is known"), "{third}");
    let (lines, problems) = read(&reader());
    assert_eq!(lines, all[..1]);
    assert_eq!(problems, [(1, no_key.clone()), (3, no_key)]);
}

// ---------------------------------------------------------------------------
// Somebody has the machine of the instance, and everything on it
// ---------------------------------------------------------------------------

/// Write another log in the place of the one that is there. Whoever has the machine has
/// the key for it.
fn forge(dir: &Path, records: &[Record]) {
    let path = dir.join("audit.jsonl");
    fs::remove_file(&path).unwrap();
    let sink = JsonlFileSink::open(&path, false).unwrap();
    let log = AuditLog::new(MAC, Box::new(sink), None);
    for record in records {
        let mut event = Event::new(&record.actor, &record.action, record.outcome);
        event.details.clone_from(&record.details);
        log.record(record.ts, event).unwrap();
    }
    verify_jsonl(&MAC, &path).unwrap();
}

/// What they did can't be taken out again, and trying it shows.
#[test]
fn what_is_outside_cannot_be_rewritten() {
    let (_dir, mut one, mut outside) = site();
    let mut records: Vec<_> = ["start", "break-in", "login", "login"]
        .iter()
        .map(|what| one.record(what, START))
        .collect();
    one.send(&mut outside, START);
    let (truth, state) = (one.lines(), outside.state());

    records[1].action = "login".into();
    forge(&one.dir, &records);
    // Starting it once more before it could say so doesn't help either.
    for _ in 0..2 {
        one.restart(START + 1);
    }
    let said = one.send(&mut outside, START + 10);
    assert_eq!(
        said,
        [Said::LogChanged {
            outside: 4,
            here: 4
        }]
    );
    // There is nothing to send. The next record says what comes before it.
    one.record("login", START + 11);
    one.send(&mut outside, START + 11);
    let forked = |what: &What| {
        matches!(
            what,
            What::Forked {
                first: 4,
                had: 4,
                ..
            }
        )
    };
    assert_eq!(outside.whats().iter().filter(|w| forked(w)).count(), 1);

    // They remove what the instance knows of that as well, and send all of it again.
    fs::remove_file(one.dir.join("confirmed")).unwrap();
    one.restart(START + 12);
    one.send(&mut outside, START + 12);
    let forked = |what: &What| matches!(what, What::Forked { first: 0, .. });
    assert_eq!(outside.whats().iter().filter(|w| forked(w)).count(), 1);

    // The truth is still there, before all of that, and with the time.
    let (lines, problems) = outside.read("one");
    assert_eq!(lines[..4], truth);
    assert!(!problems.is_empty());
    let books = Books::open(&outside.dir, &published()).unwrap();
    assert!(books.goes_on_from(&state));
    let proof = books.prove_later(&state).unwrap();
    assert!(!proof.is_empty());
}

#[test]
fn what_was_cut_off_is_missed_at_once() {
    let (_dir, mut one, mut outside) = site();
    let records = ["start", "login", "break-in"].map(|what| one.record(what, START));
    one.send(&mut outside, START);
    let truth = one.lines();
    forge(&one.dir, &records[..2]);
    assert_eq!(one.lines(), truth[..2]);
    one.restart(START + 1);
    // The program itself is still what it was, so it says so.
    let said = one.send(&mut outside, START + 1);
    assert_eq!(
        said,
        [Said::LogChanged {
            outside: 3,
            here: 2
        }]
    );
    one.record("login", START + 2);
    one.send(&mut outside, START + 2);
    let forked = |what: &&&What| {
        matches!(
            what,
            What::Forked {
                first: 2,
                had: 3,
                ..
            }
        )
    };
    assert_eq!(outside.whats().iter().filter(forked).count(), 1);
    assert_eq!(outside.read("one").0[..3], truth);
}

#[test]
fn another_log_is_no_substitute() {
    let (_dir, mut one, mut outside) = site();
    one.record("start", START);
    one.record("break-in", START);
    one.send(&mut outside, START);
    for file in ["audit.jsonl", "tags", "key", "confirmed"] {
        fs::remove_file(one.dir.join(file)).unwrap();
    }
    one.restart(START + 1);
    one.record("start", START + 2);
    one.send(&mut outside, START + 2);
    let another = |what: &&&What| {
        matches!(
            what,
            What::Log {
                before: Some(_),
                ..
            }
        )
    };
    assert_eq!(outside.whats().iter().filter(another).count(), 1);
    assert_eq!(outside.read("one").0.len(), 3);
}

/// Between the record and the receipt there is a second or so, or hours if the collector
/// is away. Whoever comes in that time can change the log, but not the second MAC.
#[test]
fn what_is_still_waiting_cannot_be_changed_unnoticed() {
    for what in ["nothing", "change", "cut", "cut and go on", "remove all"] {
        let (_dir, mut one, mut outside) = site();
        one.record("start", START);
        one.send(&mut outside, START);
        let mut records = one.lines();
        let mut records: Vec<Record> = records
            .drain(..)
            .map(|l| serde_json::from_str(&l).unwrap())
            .collect();
        records.extend(["login", "break-in", "login"].map(|w| one.record(w, START + 1)));
        // They have the machine from here on, and all keys on it.
        match what {
            "nothing" => {}
            "change" => {
                records[2].action = "login".into();
                forge(&one.dir, &records);
            }
            "cut" | "cut and go on" => forge(&one.dir, &records[..2]),
            _ => {
                forge(&one.dir, &records[..2]);
                fs::remove_file(one.dir.join("tags")).unwrap();
                fs::remove_file(one.dir.join("key")).unwrap();
            }
        }
        one.restart(START + 2);
        if what != "cut" {
            one.record("login", START + 3);
        }
        one.send(&mut outside, START + 3);
        let (lines, problems) = outside.read("one");
        assert_eq!(lines, one.lines());
        let problems: Vec<_> = problems.iter().map(|p| (p.seq, &*p.what)).collect();
        match what {
            // The next record would show it, and that comes with the start.
            "nothing" | "cut" => assert_eq!(problems, []),
            "change" => {
                assert!(problems[0].0 == 2 && problems[0].1.contains("was changed"));
            }
            _ => {
                let begins = |(n, what): &(u64, &str)| *n == 2 && what.contains("another key");
                assert!(problems.iter().any(begins), "{what}: {problems:?}");
            }
        }
    }
}

/// They change the file while the program goes on, which still knows what it has written.
#[test]
fn what_has_just_happened_does_not_come_from_the_file() {
    let (_dir, one, mut outside) = site();
    one.record("start", START);
    one.send(&mut outside, START);
    one.record("break-in", START + 1);
    let truth = one.lines();
    let path = one.dir.join("audit.jsonl");
    let text = fs::read_to_string(&path).unwrap();
    fs::write(&path, text.replace("break-in", "allright")).unwrap();
    assert_eq!(one.send(&mut outside, START + 1), []);
    let (lines, problems) = outside.read("one");
    assert_eq!((lines, problems), (truth, Vec::new()));
}

/// They have the key that the instance signs with, and say whatever they like. All of it is
/// something new, with the time at which it came.
#[test]
fn an_intruder_can_only_add() {
    let (_dir, one, mut outside) = site();
    for what in ["start", "break-in", "login"] {
        one.record(what, START);
    }
    one.send(&mut outside, START);
    let log = one.log.end().unwrap().log();
    let before = fs::read(outside.dir.join("entries.jsonl")).unwrap();
    let sealed = fs::read(outside.dir.join("sealed.jsonl")).unwrap();
    let hash = "ab".repeat(32);
    let parcel = |number, first, after: &str, digests: usize, lost| Parcel {
        to: "log.example.org".into(),
        instance: "one".into(),
        number,
        since: 0,
        log: log.clone(),
        first,
        after: after.into(),
        digests: vec![hash.clone(); digests],
        sealed: (digests > 0).then(|| "x".into()),
        lost,
        goodbye: false,
        alarm: false,
    };
    let mut number = (START + 100) * 1000;
    let mut entries = outside.state().size;
    for (first, after, digests, lost, more) in [
        // In the place of others.
        (0, "", 3, false, 2),
        (1, &*hash, 1, false, 0),
        (2, &*hash, 1, false, 0),
        // The same with another one before it.
        (3, "", 1, false, 2),
        // Later ones, as if there was nothing in between.
        (9, "", 1, false, 0),
        (9, "", 1, true, 2),
        // Nothing at all.
        (0, "", 0, false, 0),
        (99, "", 0, true, 0),
    ] {
        number += 1;
        let packed = parcel(number, first, after, digests, lost).pack(&key(1));
        outside.take(&packed, START + 100);
        let now = outside.state().size;
        assert_eq!(now - entries, more, "{first} {after} {lost}");
        entries = now;
    }
    let now = fs::read(outside.dir.join("entries.jsonl")).unwrap();
    assert!(now.starts_with(&before));
    assert!(
        fs::read(outside.dir.join("sealed.jsonl"))
            .unwrap()
            .starts_with(&sealed)
    );
    // Nor can they do it for others.
    let mut as_two = parcel(number + 1, 0, "", 1, false);
    as_two.instance = "two".into();
    let taken = |outside: &mut Outside, packed: &str| {
        let answer = outside.collector.take(packed, START, &mut Vec::new());
        match answer {
            Err(Trouble::Refused(why)) => why,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(
        taken(&mut outside, &as_two.pack(&key(1))),
        NoParcel::NotSigned
    );
    as_two.instance = "three".into();
    assert_eq!(
        taken(&mut outside, &as_two.pack(&key(1))),
        NoParcel::Stranger
    );
    as_two.instance = "one".into();
    as_two.to = "log.example.net".into();
    assert_eq!(
        taken(&mut outside, &as_two.pack(&key(1))),
        NoParcel::NotForUs
    );
    assert_eq!(outside.state().size, entries);
}

/// Somebody on the way has kept parcels, and sends them again so that nobody misses the
/// instance.
#[test]
fn old_parcels_are_no_sign_of_life() {
    let (_dir, one, mut outside) = site();
    let old = one.parcel(START).unwrap();
    outside.take(&old, START);
    one.sender.heard(Err("lost"), START);
    one.record("event", START + 1);
    let newer = one.parcel(START + 1).unwrap();
    outside.take(&newer, START + 1);
    for now in START + 2..START + 2 + SILENT_AFTER {
        for parcel in [&old, &newer] {
            let answer = outside.take(parcel, now);
            assert!(matches!(
                serde_json::from_str(&answer).unwrap(),
                Answer::Number(_)
            ));
        }
        outside.look_around(now);
    }
    let of_one = outside.alarms.iter().filter(|a| a.instance == "one");
    let of_one: Vec<_> = of_one.map(|a| &a.what).collect();
    let is_missed = |w: &What| matches!(w, What::Silent { since, .. } if *since == START + 1);
    assert!(is_missed(of_one[1]), "{of_one:?}");
    // Also if the collector was away in the meantime.
    let mut outside = outside.restart(START + 100);
    let answer = outside.take(&newer, START + 100);
    assert!(matches!(
        serde_json::from_str(&answer).unwrap(),
        Answer::Number(_)
    ));
}

/// Its clock was wrong, and then it was set right.
#[test]
fn a_clock_that_goes_back_stops_nothing() {
    let (_dir, mut one, mut outside) = site();
    one.record("event", START);
    one.send(&mut outside, START + 1_000_000);
    one.restart(START);
    one.record("event", START + 1);
    assert_eq!(one.send(&mut outside, START + 1), []);
    assert_eq!(one.waiting(), 0);
    assert_eq!(outside.read("one"), (one.lines(), vec![]));
}

#[test]
fn a_flood_ends_somewhere_and_hides_nobody_else() {
    let (_dir, one, mut outside) = site();
    let two = Machine::start(&outside.dir.with_file_name("two"), "two", START);
    // Forks without end cost nothing to make.
    let log = "0123456789abcdef";
    let mut parcel = Parcel {
        to: "log.example.org".into(),
        instance: "one".into(),
        log: log.into(),
        digests: vec!["ab".repeat(32)],
        sealed: Some("x".into()),
        ..Parcel::default()
    };
    let mut was_enough = 0;
    for n in 0..300 {
        parcel.number = START * 1000 + n;
        parcel.digests[0] = format!("{n:064x}");
        let answer = outside.take(&parcel.pack(&key(1)), START);
        let answer: Answer = serde_json::from_str(&answer).unwrap();
        was_enough += u64::from(answer == Answer::TooMuch);
    }
    assert_eq!(was_enough, 100);
    let size = outside.state().size;
    assert!((400..410).contains(&size), "{size}");
    let too_much = |outside: &Outside| {
        let all = outside.whats().into_iter();
        all.filter(|w| **w == What::TooMuch).count()
    };
    assert_eq!(too_much(&outside), 1);
    two.record("event", START);
    assert_eq!(two.send(&mut outside, START), []);
    assert_eq!(two.waiting(), 0);
    // The honest one says so, too, and can go on the next day.
    one.record("event", START + 1);
    for _ in 0..2 {
        // First it hears which numbers are taken.
        let packed = one.parcel(START + 1).unwrap();
        let answer = outside.take(&packed, START + 1);
        one.sender.heard(Ok(&answer), START + 1);
    }
    let said = one.sender.look_around(START + ALARM_AFTER);
    let Some(Said::NotOutside { why, .. }) = said else {
        panic!("{said:?}");
    };
    assert!(why.contains("no more today"));
    let tomorrow = START + 24 * 60 * 60;
    one.send(&mut outside, tomorrow);
    assert_eq!(one.waiting(), 0);
    assert_eq!(too_much(&outside), 1);
}

/// Without any records, but each from another log: that is written down as well.
#[test]
fn logs_that_begin_without_end_are_a_flood_too() {
    let (_dir, _, mut outside) = site();
    let mut parcel = Parcel {
        to: "log.example.org".into(),
        instance: "one".into(),
        ..Parcel::default()
    };
    let mut was_enough = 0;
    for n in 0..300 {
        parcel.number = START * 1000 + n;
        // Two that take turns are as good as many.
        parcel.log = format!("{:016x}", if n < 150 { n } else { n % 2 });
        let answer = outside.take(&parcel.pack(&key(1)), START);
        let answer: Answer = serde_json::from_str(&answer).unwrap();
        was_enough += u64::from(answer == Answer::TooMuch);
    }
    assert_eq!(was_enough, 100);
    let size = outside.state().size;
    assert!((200..210).contains(&size), "{size}");
}

/// The largest number of all is the last one that somebody of this name can use.
#[test]
fn there_is_no_number_after_the_last() {
    let (_dir, _, mut outside) = site();
    let parcel = Parcel {
        to: "log.example.org".into(),
        instance: "one".into(),
        number: u64::MAX,
        ..Parcel::default()
    };
    let packed = parcel.pack(&key(1));
    for number in [None, Some(u64::MAX), Some(u64::MAX)] {
        let answer: Answer = serde_json::from_str(&outside.take(&packed, START)).unwrap();
        let said = match answer {
            Answer::Number(number) => Some(number),
            _ => None,
        };
        assert_eq!(said, number);
    }
}

#[test]
fn so_many_bytes_are_enough_for_a_day() {
    let dir = tempfile::tempdir().unwrap();
    let one = Machine::start(&dir.path().join("one"), "one", START);
    let folder = dir.path().join("log");
    fs::create_dir(&folder).unwrap();
    let settings = CollectorSettings {
        most_per_day: 100_000,
        ..collector_settings()
    };
    let collector = Collector::open(&folder, settings, key(100), START).unwrap();
    let mut outside = Outside {
        dir: folder,
        collector,
        alarms: Vec::new(),
    };
    for n in 0..1_000 {
        one.record(&format!("event.{n}"), START);
    }
    let mut taken = 0;
    while let Some(parcel) = one.parcel(START) {
        let answer = outside.take(&parcel, START);
        if serde_json::from_str::<Answer>(&answer).unwrap() == Answer::TooMuch {
            break;
        }
        one.sender.heard(Ok(&answer), START);
        taken += parcel.len();
    }
    assert!(taken <= 100_000 && one.waiting() > 0, "{taken}");
    assert_eq!(outside.whats().last(), Some(&&What::TooMuch));
}

/// The collector can't read it, but knows that there is one, and tells somebody. It also does
/// if a flood was sent first, so that nothing more is taken.
#[test]
fn an_alarm_is_told_outside_at_once() {
    let (_dir, one, mut outside) = site();
    let alarms = |outside: &Outside| {
        let all = outside.alarms.iter().filter(|a| a.what == What::Alarm);
        all.count()
    };
    // Nobody can cause one with what they write somewhere.
    let quoted = "\"action\":\"alarm\"";
    let event = Event::new(quoted, "x", Outcome::Failure).detail(quoted, quoted);
    one.log.record(START, event).unwrap();
    one.send(&mut outside, START);
    assert_eq!(alarms(&outside), 0);

    let has_alarm = |parcel: &str| parcel.contains("\"alarm\":true");
    one.record("before", START);
    // So long that not all of it is sent.
    let long = Event::new("system", "alarm", Outcome::Denied).detail("x", "y".repeat(100_000));
    one.log.record(START, long).unwrap();
    let parcel = one.parcel(START).unwrap();
    assert!(has_alarm(&parcel));
    assert_eq!(one.sender.handed_over(), one.log.end().unwrap().records());
    let answer = outside.take(&parcel, START);
    assert_eq!(alarms(&outside), 1);
    // The answer gets lost, and the instance says it again.
    one.sender.heard(Err("nobody has answered"), START);
    let parcel = one.parcel(START + 1).unwrap();
    assert!(has_alarm(&parcel));
    outside.take(&parcel, START + 1);
    assert_eq!(alarms(&outside), 1);
    one.sender.heard(Ok(&answer), START + 1);
    one.send(&mut outside, START + 1);
    // That is over then, and others aren't.
    one.record("after", START + 2);
    assert!(!has_alarm(&one.parcel(START + 2).unwrap()));
    let entries = outside.whole();
    let at = entries.iter().position(|e| e.what == What::Alarm).unwrap();
    assert!(matches!(&entries[at + 1].what, What::Records(r) if r.digests.len() == 2));
    let problems = outside.read("one").1;
    assert!(problems.len() == 1 && problems[0].what.contains("too long"));

    let dir = tempfile::tempdir().unwrap();
    let settings = CollectorSettings {
        most_per_day: 1,
        ..collector_settings()
    };
    outside.collector = Collector::open(dir.path(), settings, key(100), START).unwrap();
    outside.alarms.clear();
    let two = Machine::start(&dir.path().join("two"), "two", START);
    two.record("alarm", START);
    let answer = outside.take(&two.parcel(START).unwrap(), START);
    assert_eq!(answer, "\"too_much\"");
    assert_eq!(alarms(&outside), 1);
}

/// Whoever has taken over the server can have something recorded that is as long as they
/// like. That must not be the end of the log outside.
#[test]
fn a_long_record_does_not_hold_up_the_others() {
    let (_dir, one, mut outside) = site();
    for (what, len) in [("\"", 60_000), ("ä", 400_000), ("\u{1}", 20_000), ("x", 10)] {
        for _ in 0..5 {
            let event =
                Event::new("system", "long", Outcome::Failure).detail("x", what.repeat(len));
            one.log.record(START, event).unwrap();
        }
    }
    while let Some(parcel) = one.parcel(START) {
        assert!(
            parcel.len() < iams_audit::outside::LONGEST,
            "{}",
            parcel.len()
        );
        let answer = outside.take(&parcel, START);
        assert_eq!(one.sender.heard(Ok(&answer), START), []);
    }
    assert_eq!(one.waiting(), 0);
    let (lines, problems) = outside.read("one");
    let all = one.lines();
    assert_eq!(lines.len(), all.len());
    assert!(
        lines
            .iter()
            .zip(&all)
            .all(|(there, here)| here.starts_with(there.as_str()))
    );
    let is_long: Vec<_> = all.iter().map(|l| l.len() > 64 * 1024).collect();
    assert!(is_long.iter().filter(|l| **l).count() >= 10);
    // What comes after one can't be compared with it.
    let expected = (0..all.len()).filter_map(|n| match is_long[n] {
        true => Some((n as u64, "too long")),
        false => (n > 0 && is_long[n - 1]).then_some((n as u64, "what was before it")),
    });
    let expected: Vec<_> = expected.collect();
    assert_eq!(problems.len(), expected.len(), "{problems:?}");
    for (problem, (seq, why)) in problems.iter().zip(expected) {
        assert!(
            problem.seq == seq && problem.what.contains(why),
            "{problem:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Somebody has the collector, or is in between
// ---------------------------------------------------------------------------

/// Everything that a collector could answer. Only the truth counts as a receipt.
#[test]
fn the_instance_believes_only_a_true_receipt() {
    let (dir, one, mut outside) = site();
    one.record("one", START);
    one.send(&mut outside, START);
    let copy = dir.path().join("copy");
    copy_files(&outside.dir, &copy);
    one.record("two", START + 1);
    let old = one.parcel(START + 1).unwrap();
    let old = outside.take(&old, START + 1);
    one.sender.heard(Ok(&old), START + 1);
    assert_eq!(one.waiting(), 0);
    one.record("break-in", START + 2);
    let parcel = one.parcel(START + 2).unwrap();
    let later_copy = dir.path().join("later copy");
    copy_files(&outside.dir, &later_copy);

    // Somebody has kept the list from before the last parcel, and goes on with that.
    let mut without = Outside::start(&copy, START + 2);
    let without = without.take(&parcel, START + 2);
    let true_answer = outside.take(&parcel, START + 2);
    let truth = receipt(&true_answer);

    type Lie<'a> = (&'a str, Box<dyn Fn() -> String + 'a>);
    let lie = |change: &dyn Fn(&mut Receipt)| {
        let mut receipt = truth.clone();
        change(&mut receipt);
        serde_json::to_string(&Answer::Receipt(Box::new(receipt))).unwrap()
    };
    let other_key = |receipt: &mut Receipt| {
        let state = published().open(&receipt.checkpoint).unwrap();
        receipt.checkpoint = state.sign(&key(3));
    };
    // Whoever has the collector can also have it add something that nobody has sent, so
    // that every proof is right.
    let made_up = |change: &dyn Fn(&mut Parcel)| {
        let (_, json) = parcel.split_once('\n').unwrap();
        let mut parcel = serde_json::from_str(json).unwrap();
        change(&mut parcel);
        let fresh = tempfile::tempdir().unwrap();
        copy_files(&later_copy, fresh.path());
        let mut settings = collector_settings();
        for known in settings.instances.values_mut() {
            *known = key(7).verifying_key().clone();
        }
        let liar = Collector::open(fresh.path(), settings, key(100), START + 2);
        let packed = parcel.pack(&key(7));
        let answer = liar.unwrap().take(&packed, START + 2, &mut Vec::new());
        serde_json::to_string(&answer.unwrap()).unwrap()
    };
    let nothing = |p: &mut Parcel| (p.digests, p.sealed) = (Vec::new(), None);
    let lies: Vec<Lie> = vec![
        (
            "from somebody else",
            Box::new(|| made_up(&|p| (p.instance, p.lost) = ("two".into(), true))),
        ),
        (
            "of another log",
            Box::new(|| {
                let log = "0123456789abcdef";
                made_up(&|p| (p.log, p.lost) = (log.into(), true))
            }),
        ),
        (
            "other records",
            Box::new(|| made_up(&|p| p.digests[0] = "ab".repeat(32))),
        ),
        (
            "more records",
            Box::new(|| made_up(&|p| p.digests.push("ab".repeat(32)))),
        ),
        ("not taken", Box::new(|| made_up(&nothing))),
        ("an earlier receipt", Box::new(|| old.clone())),
        ("another list", Box::new(|| without.clone())),
        ("no receipt", Box::new(|| "{}".into())),
        ("a page", Box::new(|| "<html>".into())),
        ("another key", Box::new(|| lie(&other_key))),
        (
            "nothing signed",
            Box::new(|| lie(&|r| r.checkpoint.clear())),
        ),
        ("no proof", Box::new(|| lie(&|r| r.inclusion.clear()))),
        (
            "no proof that it goes on",
            Box::new(|| lie(&|r| r.consistency.clear())),
        ),
        ("no entry", Box::new(|| lie(&|r| r.entry = None))),
        (
            "another place",
            Box::new(|| lie(&|r| r.entry.as_mut().unwrap().0 -= 1)),
        ),
        (
            "another entry",
            Box::new(|| {
                lie(&|r| {
                    let entry = &mut r.entry.as_mut().unwrap().1;
                    *entry = entry.replace("\"first\":2", "\"first\":3");
                })
            }),
        ),
        ("too much", Box::new(|| "\"too_much\"".into())),
    ];
    let outside = std::cell::RefCell::new(outside);
    let mut now = START + 2;
    for (what, lie) in lies {
        let fresh = tempfile::tempdir().unwrap();
        for file in ["audit.jsonl", "tags", "key", "confirmed"] {
            fs::copy(one.dir.join(file), fresh.path().join(file)).unwrap();
        }
        now += 1;
        let one = Machine::start(fresh.path(), "one", now);
        assert_eq!(one.waiting(), 1, "{what}");
        one.parcel(now).unwrap();
        let said = one.sender.heard(Ok(&lie()), now);
        // If it says that it has less than before, that comes once more.
        let waiting = if what == "no entry" { 3 } else { 1 };
        assert_eq!(one.waiting(), waiting, "{what}");
        let is_told = said
            .iter()
            .any(|s| matches!(s, Said::CollectorChanged { .. }));
        let is_harmless = ["no receipt", "a page", "too much", "not taken"].contains(&what);
        let differs = ["other records", "more records"].contains(&what);
        assert_eq!(is_told, !is_harmless && !differs, "{what}: {said:?}");
        let is_it = |s: &Said| matches!(s, Said::LogChanged { .. });
        assert_eq!(said.iter().any(is_it), differs, "{what}: {said:?}");
        // It is never outside until the truth comes.
        let later = one.sender.look_around(now + ALARM_AFTER);
        assert!(matches!(later, Some(Said::NotOutside { .. })), "{what}");
        let mut said = one.send(&mut outside.borrow_mut(), now + ALARM_AFTER);
        if differs {
            // Now it has signed two states that don't go together.
            let first = said.remove(0);
            assert!(matches!(first, Said::CollectorChanged { .. }), "{first:?}");
        }
        assert!(
            matches!(said[..], [Said::OutsideAgain { .. }]),
            "{what}: {said:?}"
        );
        assert_eq!(one.waiting(), 0, "{what}");
    }
}

/// It answers every time, and everything it says is true. But it has never got anything.
#[test]
fn a_collector_that_takes_nothing_is_as_good_as_none() {
    let (_dir, one, mut outside) = site();
    one.record("one", START);
    one.send(&mut outside, START);
    one.record("break-in", START);
    let mut answers = 0;
    for now in START + 1..START + ALARM_AFTER {
        let Some(packed) = one.parcel(now) else {
            continue;
        };
        let json = packed.split_once('\n').unwrap().1;
        let mut parcel: Parcel = serde_json::from_str(json).unwrap();
        (parcel.digests, parcel.sealed) = (Vec::new(), None);
        let answer = outside.take(&parcel.pack(&key(1)), now);
        assert_eq!(one.sender.heard(Ok(&answer), now), []);
        assert_eq!(one.sender.look_around(now), None);
        answers += 1;
    }
    assert!(answers > 5, "{answers}");
    let end = START + ALARM_AFTER;
    assert!(!one.sender.is_current(30, end));
    let said = one.sender.look_around(end);
    let is_it = matches!(&said, Some(Said::NotOutside { waiting: 1, .. }));
    assert!(is_it, "{said:?}");
}

/// Somebody has set up a new one, as they should when the old one gets too long.
#[test]
fn another_collector_gets_everything_and_the_keys_for_it() {
    let (dir, one, mut outside) = site();
    one.record("one", START);
    one.record("two", START);
    one.send(&mut outside, START);
    drop(one);
    let new = CollectorKey::of("new.example.org", &key(101));
    let folder = dir.path().join("one");
    let one = Machine::start_with(&folder, "one", reader().public(), &new, START + 1);
    let settings = CollectorSettings {
        name: "new.example.org".into(),
        ..collector_settings()
    };
    let there = dir.path().join("new");
    fs::create_dir(&there).unwrap();
    let mut collector = Collector::open(&there, settings, key(101), START + 1).unwrap();
    one.record("three", START + 1);
    let mut alarms = Vec::new();
    while let Some(parcel) = one.parcel(START + 1) {
        let answer = collector.take(&parcel, START + 1, &mut alarms).unwrap();
        let answer = serde_json::to_string(&answer).unwrap();
        // That is no reason to worry.
        assert_eq!(one.sender.heard(Ok(&answer), START + 1), []);
    }
    assert_eq!((one.waiting(), alarms.len()), (0, 1));
    let books = Books::open(&there, &new).unwrap();
    let mut lines = Vec::new();
    let problems = books.read(&there, &reader(), |_, some| lines.extend_from_slice(some));
    assert_eq!(lines, one.lines());
    // The old one has the key for those from before. This one has the next, and knows that.
    let problems = problems.unwrap();
    assert!(problems.len() == 1 && problems[0].is_from_before);
    assert!(problems[0].what.contains("up to 1 are from before"));
}

/// The log is older than the collector, or the instance has another name there. That is said,
/// but nobody has done anything wrong. Whoever breaks in later can't say the same.
#[test]
fn what_was_there_before_the_collector_is_no_alarm() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("one");
    let path = folder.join("audit.jsonl");
    fs::create_dir(&folder).unwrap();
    let log = AuditLog::new(
        MAC,
        Box::new(JsonlFileSink::open(&path, false).unwrap()),
        None,
    );
    // More than there are in one parcel.
    for n in 0..1_200 {
        let event = Event::new("system", &*format!("before.{n}"), Outcome::Success);
        log.record(START, event).unwrap();
    }
    drop(log);
    let start = |name, collector: &CollectorKey, now| {
        Machine::start_with(&folder, name, reader().public(), collector, now)
    };
    let from_before = |problems: &[Problem], last: u64| {
        let says = format!("up to {last} are from before");
        assert!(
            problems.len() == 1 && problems[0].is_from_before,
            "{problems:?}"
        );
        assert!(problems[0].what.contains(&says), "{problems:?}");
    };
    // Somebody has mistaken the key of the reader, and of the collector.
    let wrong = PrivateKey::derive(&[10; 32]);
    drop(Machine::start_with(
        &folder,
        "one",
        wrong.public(),
        &published(),
        START,
    ));
    let another = CollectorKey::of("new.example.org", &key(101));
    let unsent = start("one", &another, START);
    unsent.record("never sent", START);
    drop(unsent);
    let mut one = start("one", &published(), START);
    let mut outside = Outside::start(&dir.path().join("log"), START);
    one.record("after", START);
    assert_eq!(one.send(&mut outside, START), []);
    let (lines, problems) = outside.read("one");
    assert_eq!(lines, one.lines());
    from_before(&problems, 1_200);

    // It gets another name, and its old key is still good for that.
    let instances = [("one", 1), ("two", 2), ("other", 1)];
    let instances = instances.map(|(name, n)| (name.into(), key(n).verifying_key().clone()));
    let settings = CollectorSettings {
        instances: BTreeMap::from(instances),
        ..collector_settings()
    };
    let there = outside.dir.clone();
    drop(outside);
    outside = Outside {
        collector: Collector::open(&there, settings, key(100), START + 1).unwrap(),
        dir: there,
        alarms: Vec::new(),
    };
    drop(one);
    one = start("other", &published(), START + 1);
    one.record("with another name", START + 1);
    one.send(&mut outside, START + 1);
    let (lines, problems) = outside.read("other");
    assert_eq!(lines, one.lines());
    let theirs: Vec<_> = problems
        .into_iter()
        .filter(|p| p.instance == "other")
        .collect();
    from_before(&theirs, 1_201);

    // Somebody breaks in and begins with keys of their own.
    drop(one);
    fs::remove_file(folder.join("key")).unwrap();
    fs::remove_file(folder.join("tags")).unwrap();
    one = start("other", &published(), START + 2);
    one.record("break-in", START + 2);
    one.send(&mut outside, START + 2);
    let (_, problems) = outside.read("other");
    let is_told = |p: &Problem| !p.is_from_before && p.what.contains("begin with another key");
    assert!(problems.iter().any(is_told), "{problems:?}");

    // Or they write another log, and say that it is older than all that.
    drop(one);
    for file in ["audit.jsonl", "key", "tags"] {
        fs::remove_file(folder.join(file)).unwrap();
    }
    let sink = JsonlFileSink::open(&path, false).unwrap();
    let log = AuditLog::new(MAC, Box::new(sink), None);
    for n in 0..3 {
        let event = Event::new("system", &*format!("made up.{n}"), Outcome::Success);
        log.record(START, event).unwrap();
    }
    drop(log);
    one = start("other", &published(), START + 3);
    one.record("made up", START + 3);
    one.send(&mut outside, START + 3);
    let (lines, all) = outside.read("other");
    assert!(lines.concat().contains("made up"));
    let theirs = |p: &&Problem| p.instance == "other" && p.is_from_before;
    assert_eq!(all.iter().filter(theirs).count(), 1, "{all:?}");
    assert!(all.len() > problems.len());
}

/// Fewer records than the collector has confirmed: IAMS says so itself, even if the first thing
/// that it sends is something new, which the collector takes as a branch.
#[test]
fn a_shorter_log_is_noticed_before_anything_new_is_sent() {
    let (_dir, mut one, mut outside) = site();
    let what = ["start", "break-in", "login"];
    let records = what.map(|what| one.record(what, START));
    one.send(&mut outside, START);
    forge(&one.dir, &records[..2]);
    // Starting it once more before it could say so doesn't help.
    one.restart(START + 1);
    one.restart(START + 1);
    one.record("start", START + 1);
    let said = one.send(&mut outside, START + 1);
    let changed = Said::LogChanged {
        outside: 3,
        here: 2,
    };
    assert_eq!(said, [changed]);
}

/// Somebody copies the whole machine, and has everything that is on it. As soon as both have
/// something to say, that can't be hidden. As long as only one of them has, nobody can tell
/// which one it is: that is the limit of all this.
#[test]
fn a_copy_of_the_whole_machine_can_only_be_the_only_one() {
    for is_first in ["neither", "the copy", "the true one"] {
        let (dir, mut one, mut outside) = site();
        one.record("login", START);
        one.send(&mut outside, START);
        copy_files(&one.dir, &dir.path().join("copy"));
        let copy = Machine::start(&dir.path().join("copy"), "one", START);
        one.restart(START);
        let alarms = |outside: &Outside| {
            let of = outside.alarms.iter().filter(|a| a.instance == "one");
            of.count()
        };
        assert_eq!(alarms(&outside), 1, "it has begun");
        // Both are there, and nothing happens.
        for now in (START..START + 200).step_by(5) {
            for machine in [&one, &copy] {
                assert_eq!(machine.send(&mut outside, now), []);
            }
            outside.look_around(now);
        }
        assert_eq!(alarms(&outside), 1, "{:?}", outside.alarms);

        // One of them goes on. Whichever it is, it has all the keys.
        let now = START + 200;
        let (first, second) = match is_first {
            "the copy" => (&copy, &one),
            _ => (&one, &copy),
        };
        if is_first == "neither" {
            continue;
        }
        first.record("goes on", now);
        assert_eq!(first.send(&mut outside, now), []);
        assert_eq!(alarms(&outside), 1);
        assert_eq!(outside.read("one"), (first.lines(), Vec::new()));

        // The other one hears of it with its next parcel, whatever is in there, and the
        // collector as soon as there is a record.
        let said = second.send(&mut outside, now + 10);
        let changed =
            |s: &&Said| matches!(s, Said::LogChanged { .. } | Said::CollectorChanged { .. });
        assert_eq!(
            said.iter().filter(changed).count(),
            1,
            "{is_first}: {said:?}"
        );
        second.record("goes on elsewhere", now + 11);
        second.send(&mut outside, now + 11);
        let forked = |what: &&What| matches!(what, What::Forked { first: 1, .. });
        let whats = outside.whats();
        assert_eq!(whats.iter().filter(|w| forked(w)).count(), 1, "{whats:?}");
        let (lines, problems) = outside.read("one");
        assert!(lines.concat().contains("goes on elsewhere") && !problems.is_empty());
    }
}

/// Whoever has the collector has its key as well, and makes another list. The instances
/// remember the last one.
#[test]
fn a_collector_that_rewrites_its_list_is_noticed() {
    for restart in [false, true] {
        let (dir, mut one, mut outside) = site();
        one.record("one", START);
        one.record("break-in", START);
        one.send(&mut outside, START);
        drop(outside);
        let folder = dir.path().join("log");
        fs::remove_dir_all(&folder).unwrap();
        let mut outside = Outside::start(&folder, START + 1);
        if restart {
            one.restart(START + 1);
        }
        let said = one.send(&mut outside, START + 11);
        let changed = |s: &&Said| matches!(s, Said::CollectorChanged { .. });
        assert_eq!(said.iter().filter(changed).count(), 1, "{said:?}");
        // It gets all of it once more.
        for now in START + 12..START + 30 {
            one.send(&mut outside, now);
        }
        assert_eq!(one.waiting(), 0);
        one.record("login", START + 30);
        one.record("login", START + 30);
        one.send(&mut outside, START + 30);
        let (lines, problems) = outside.read("one");
        assert_eq!(lines, one.lines());
        // Nobody has the first key any more, so there is another one from now on.
        assert!(
            problems.len() == 1 && problems[0].is_from_before,
            "{problems:?}"
        );
        assert!(problems[0].what.contains("up to 1 are from before"));
    }
}

#[test]
fn a_collector_does_not_go_on_with_files_that_were_changed() {
    let (dir, mut one, mut outside) = site();
    for n in 0..3 {
        one.record("event", START + n);
        one.send(&mut outside, START + n);
    }
    let folder = outside.dir.clone();
    let open = || Collector::open(&folder, collector_settings(), key(100), START);
    // Nor with files that another one is writing to.
    assert!(matches!(open(), Err(Damaged::Io(_))));
    drop(outside);
    let kept = dir.path().join("kept");
    copy_files(&folder, &kept);
    let entries = folder.join("entries.jsonl");
    let text = fs::read_to_string(&entries).unwrap();
    let last = text.trim_end().rfind('\n').unwrap() + 1;
    type Case<'a> = (&'a str, String, fn(&Damaged) -> bool);
    let cases: [Case; 5] = [
        ("cut", text[..last].into(), |d| {
            matches!(
                d,
                Damaged::Changed {
                    signed: 4,
                    there: 3
                }
            )
        }),
        (
            "changed",
            text.replacen("\"first\":1", "\"first\":2", 1),
            |d| {
                matches!(
                    d,
                    Damaged::Changed {
                        signed: 4,
                        there: 4
                    }
                )
            },
        ),
        (
            "another time",
            text.replacen("\"at\":1", "\"at\":2", 1),
            |d| matches!(d, Damaged::Changed { .. }),
        ),
        ("no entry", text.replacen("{\"at\"", "\"at\"", 1), |d| {
            matches!(
                d,
                Damaged::Changed {
                    signed: 4,
                    there: 3
                }
            )
        }),
        ("empty", String::new(), |d| {
            matches!(d, Damaged::Changed { there: 0, .. })
        }),
    ];
    for (what, text, expected) in cases {
        assert_ne!(fs::read_to_string(&entries).unwrap(), text, "{what}");
        fs::write(&entries, &text).unwrap();
        let damaged = open().unwrap_err();
        assert!(expected(&damaged), "{what}: {damaged:?}");
        let wrong = Books::open(&folder, &published()).unwrap_err().to_string();
        let is_short = matches!(damaged, Damaged::Changed { there: ..4, .. });
        assert_eq!(wrong.contains("there were 4"), is_short, "{what}: {wrong}");
        copy_files(&kept, &folder);
    }
    // A line that has no end was about to be written when the power failed. It could be all
    // there but for that, and still nobody has a receipt.
    let last = &text[last..].trim_end();
    for cut in [r#"{"at":"#, last] {
        fs::write(&entries, format!("{text}{cut}")).unwrap();
        let mut outside = Outside::start(&folder, START);
        assert_eq!(outside.state().size, 4);
        // One at a time.
        assert!(matches!(open(), Err(Damaged::Io(_))));
        one.record("event", START + 5);
        assert_eq!(one.send(&mut outside, START + 5), []);
        assert_eq!(outside.state().size, 5);
        assert_eq!(outside.read("one"), (one.lines(), vec![]));
        // What was there is still there, and what comes after it is not an entry.
        let now = fs::read_to_string(&entries).unwrap();
        assert!(
            now.starts_with(&format!("{text}{cut} (cut off)\n")),
            "{now}"
        );
        drop(outside);
        assert_eq!(Outside::start(&folder, START).state().size, 5);
        copy_files(&kept, &folder);
        one.restart(START + 6);
        fs::remove_file(one.dir.join("confirmed")).unwrap();
        one.restart(START + 6);
    }
    // One entry more than was signed is one for which nobody has a receipt.
    let more = text.lines().last().unwrap();
    fs::write(&entries, format!("{text}{more}\n")).unwrap();
    assert!(open().is_ok());
    // Another key or name is another collector.
    copy_files(&kept, &folder);
    let other = Collector::open(&folder, collector_settings(), key(101), START);
    assert!(matches!(other, Err(Damaged::Checkpoint)));
    let mut settings = collector_settings();
    settings.name = "other".into();
    let other = Collector::open(&folder, settings, key(100), START);
    assert!(matches!(other, Err(Damaged::Checkpoint)));
    fs::remove_file(folder.join("signed/checkpoint")).unwrap();
    assert!(matches!(open(), Err(Damaged::Changed { signed: 0, .. })));
}

/// Somebody has kept a state of the list from earlier, and has only a copy of the files.
#[test]
fn whoever_has_kept_a_state_can_tell_whether_anything_was_changed() {
    let (dir, one, mut outside) = site();
    let mut states = vec![outside.state()];
    for n in 0..9 {
        one.record("event", START + n);
        one.send(&mut outside, START + n);
        states.push(outside.state());
    }
    let books = Books::open(&outside.dir, &published()).unwrap();
    for state in &states {
        assert!(books.goes_on_from(state), "{}", state.size);
        books.prove_later(state).unwrap();
    }
    // The same number of entries, all of them signed, and another history.
    let folder = dir.path().join("other");
    let mut other = Outside::start(&folder, START);
    let again = Machine::start(&dir.path().join("again"), "one", START);
    for n in 0..9 {
        again.record("event", START + n);
        again.send(&mut other, START + n + 1);
    }
    let books = Books::open(&folder, &published()).unwrap();
    assert_eq!(books.checkpoint.size, states[9].size);
    assert!(books.goes_on_from(&states[0]));
    for state in &states[1..] {
        assert!(!books.goes_on_from(state) && books.prove_later(state).is_err());
    }
}

/// Whoever reads the log hears of everything that is missing: either nothing can be read at
/// all, or there is a line about it.
#[test]
fn nothing_can_be_left_out_unnoticed() {
    let (dir, one, mut outside) = site();
    for n in 0..4 {
        one.record(&format!("event.{n}"), START + n);
        one.send(&mut outside, START + n);
    }
    let copy = dir.path().join("copy");
    let look = || -> Result<usize, String> {
        let books = Books::open(&copy, &published()).map_err(|e| e.to_string())?;
        let problems = books.read(&copy, &reader(), |_, _| {});
        Ok(problems.map_err(|e| e.to_string())?.len())
    };
    fs::create_dir(&copy).unwrap();
    copy_files(&outside.dir, &copy);
    assert_eq!(look(), Ok(0));
    for file in ["entries.jsonl", "sealed.jsonl", "signed/checkpoint"] {
        let path = copy.join(file);
        let text = fs::read_to_string(&path).unwrap();
        fs::remove_file(&path).unwrap();
        assert!(look().is_err(), "without {file}");
        let lines: Vec<_> = text.lines().collect();
        for n in 0..lines.len() {
            let mut fewer = lines.clone();
            let line = fewer.remove(n);
            fs::write(&path, fewer.join("\n") + "\n").unwrap();
            assert_ne!(look(), Ok(0), "{file} without line {n}: {line}");
        }
        fs::write(&path, "").unwrap();
        assert_ne!(look(), Ok(0), "{file} is empty");
        fs::write(&path, &text).unwrap();
        assert_eq!(look(), Ok(0));
    }
    // One that the collector was about to sign isn't part of the log, but it is there.
    let entries = copy.join("entries.jsonl");
    let text = fs::read_to_string(&entries).unwrap();
    let last = text.lines().last().unwrap();
    fs::write(&entries, format!("{text}{last}\n")).unwrap();
    assert_eq!(look(), Ok(0));
    assert_eq!(Books::open(&copy, &published()).unwrap().unsigned(), 1);
}

/// A later version knows more kinds of entries. An earlier one must neither overlook them
/// nor say that somebody has changed something.
#[test]
fn what_a_later_version_has_written_is_not_overlooked() {
    let (dir, one, mut outside) = site();
    one.record("one", START);
    one.send(&mut outside, START);
    let folder = outside.dir.clone();
    drop(outside);
    let path = folder.join("entries.jsonl");
    let text = fs::read_to_string(&path).unwrap();
    let new = "{\"at\":1800000001,\"instance\":\"one\",\"what\":{\"slept\":{\"well\":true}}}";
    fs::write(&path, format!("{text}{new}\n")).unwrap();
    let open = || Collector::open(&folder, collector_settings(), key(100), START + 2);
    let damaged = open().unwrap_err();
    assert!(matches!(damaged, Damaged::TooNew), "{damaged:?}");
    // Going by the last state, it is not there yet.
    assert_eq!(Books::open(&folder, &published()).unwrap().unsigned(), 1);
    let mut tree = merkle::Tree::new(Vec::new());
    for line in fs::read_to_string(&path).unwrap().lines() {
        tree.add(merkle::leaf(line.as_bytes())).unwrap();
    }
    let state = Checkpoint {
        origin: published().name().into(),
        size: tree.size(),
        root: tree.root(tree.size()).unwrap(),
    };
    fs::write(folder.join("signed/checkpoint"), state.sign(&key(100))).unwrap();
    let wrong = Books::open(&folder, &published()).unwrap_err();
    assert!(matches!(wrong, Wrong::TooNew), "{wrong:?}");
    // If it isn't what was signed, that is what matters.
    fs::write(&path, format!("{text}{}\n", new.replace("true", "false"))).unwrap();
    let wrong = Books::open(&folder, &published()).unwrap_err();
    assert!(matches!(wrong, Wrong::Entries(_)), "{wrong:?}");
    drop(dir);
}

/// Whoever has the machine has its keys, and writes something that is supposed to have
/// happened long ago. It is among the others, but everybody sees when it came.
#[test]
fn history_cannot_be_written_later() {
    const DAY: u64 = 24 * 60 * 60;
    let (_dir, mut one, mut outside) = site();
    one.record("start", START);
    one.send(&mut outside, START);
    let now = START + 7 * DAY;
    one.record("login", now);
    one.send(&mut outside, now);
    assert_eq!(outside.read("one").1, []);
    // It was still there after the last record.
    let (alive, now) = (now + 20, now + 30);
    one.send(&mut outside, alive);
    one.record("consent of the owner", now - 3 * DAY);
    one.send(&mut outside, now + 1);
    let problems = outside.read("one").1;
    assert!(problems.len() == 1 && problems[0].seq == 2, "{problems:?}");
    assert!(
        problems[0].what.contains("came 3 days later"),
        "{problems:?}"
    );
    // It is different if there was no collector for some time.
    let alive = now + 20;
    one.send(&mut outside, alive);
    one.restart(now + 22);
    one.record("login", now + DAY);
    one.record("login", now + 2 * DAY);
    let mut outside = outside.restart(now + 3 * DAY);
    one.send(&mut outside, now + 3 * DAY);
    assert_eq!(outside.read("one").1, problems);
    let away = outside
        .whole()
        .into_iter()
        .filter(|e| e.instance.is_empty());
    let away: Vec<_> = away.map(|e| (e.at, e.what)).collect();
    let since = alive;
    assert_eq!(away, [(now + 3 * DAY, What::Away { since })]);
}

/// The records themselves aren't part of the tree, but what stands for them is.
#[test]
fn records_that_were_changed_outside_are_found() {
    let (dir, one, mut outside) = site();
    for n in 0..4 {
        one.record(&format!("event.{n}"), START + n);
        one.send(&mut outside, START + n);
    }
    let sealed = outside.dir.join("sealed.jsonl");
    let text = fs::read_to_string(&sealed).unwrap();
    let mut lines: Vec<_> = text.lines().collect();
    let gone = "the records themselves are gone";
    let not_here = "nobody can check what was before it: that isn't here";
    let problems = |lines: &[&str]| {
        fs::write(&sealed, format!("{}\n", lines.join("\n"))).unwrap();
        let (read, problems) = outside.read("one");
        let missing = problems.iter().filter(|p| p.what == gone).count();
        assert_eq!(read.len(), 4 - missing);
        problems.into_iter().map(|p| (p.seq, p.what)).collect()
    };
    let expected = |all: &[(u64, &str)]| -> Vec<(u64, String)> {
        all.iter().map(|(n, what)| (*n, what.to_string())).collect()
    };
    let check = |lines: &[&str], all: &[(u64, &str)]| {
        let problems: Vec<_> = problems(lines);
        assert_eq!(problems, expected(all));
    };
    check(&lines, &[]);
    // One more that nobody has got a receipt for.
    lines.insert(2, "x");
    check(&lines, &[]);
    lines.remove(2);
    let first = lines.remove(1);
    check(&lines, &[(1, gone), (2, not_here)]);
    // In another order.
    lines.insert(2, first);
    check(&lines, &[(2, gone), (3, not_here)]);
    drop(dir);
}

// ---------------------------------------------------------------------------
// Whatever goes wrong without anybody being up to something
// ---------------------------------------------------------------------------

/// From a seed: always the same sequence.
struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: u64) -> u64 {
        // SplitMix64.
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % sides
    }
}

/// Parcels and answers get lost, come twice or late, both machines start again at any
/// moment, and the power fails before everything is on the disk. In the end, everything is
/// there once, in order, and nobody has raised an alarm without a reason.
#[test]
fn whatever_happens_everything_is_there_once() {
    let seeds = std::env::var("IAMS_TEST_SEED").ok();
    let seeds = match seeds.and_then(|s| s.parse().ok()) {
        Some(seed) => seed..seed + 1,
        None => 0..30_u64,
    };
    for seed in seeds {
        println!("seed {seed}");
        let (dir, mut one, mut outside) = site();
        let mut dice = Dice(seed);
        let mut now = START;
        let mut on_the_way: Vec<String> = Vec::new();
        let mut saved: Option<Vec<u8>> = None;
        let accuses =
            |said: &Said| !matches!(said, Said::NotOutside { .. } | Said::OutsideAgain { .. });
        for step in 0..200 {
            now += dice.roll(3);
            match dice.roll(12) {
                0..4 => {
                    for _ in 0..=dice.roll(4) {
                        one.record(&format!("event.{step}"), now);
                    }
                }
                // As it should be.
                4..7 => {
                    if let Some(parcel) = one.parcel(now) {
                        let answer = outside.take(&parcel, now);
                        let said = one.sender.heard(Ok(&answer), now);
                        assert!(!said.iter().any(accuses), "{said:?}");
                        on_the_way.push(parcel);
                    }
                }
                // The parcel or the answer gets lost.
                7 | 8 => {
                    if let Some(parcel) = one.parcel(now) {
                        if dice.roll(2) == 0 {
                            outside.take(&parcel, now);
                        }
                        on_the_way.push(parcel);
                        let said = one.sender.heard(Err("lost"), now);
                        assert!(!said.iter().any(accuses), "{said:?}");
                    }
                }
                // An old one comes once more.
                9 if !on_the_way.is_empty() => {
                    let which = dice.roll(on_the_way.len() as u64) as usize;
                    outside.take(&on_the_way[which], now);
                }
                10 => {
                    // What the disk has of these files may be older than the log.
                    let file = one.dir.join("key");
                    if let Some(key) = saved.take()
                        && dice.roll(2) == 0
                    {
                        let next = |text: &[u8]| {
                            let text = String::from_utf8(text[65..85].to_vec()).unwrap();
                            text.parse::<u64>().unwrap()
                        };
                        assert!(next(&key) <= one.queue.next());
                        fs::write(&file, key).unwrap();
                    }
                    one.restart(now);
                    saved = Some(fs::read(&file).unwrap());
                }
                _ => outside = outside.restart(now),
            }
            outside.look_around(now);
        }
        let said = one.send(&mut outside, now + 10);
        assert!(!said.iter().any(accuses), "seed {seed}: {said:?}");
        assert_eq!(one.waiting(), 0, "seed {seed}");
        let (lines, problems) = outside.read("one");
        assert_eq!(lines, one.lines(), "seed {seed}");
        assert_eq!(problems, [], "seed {seed}");
        let whats = outside.whats().into_iter();
        let whats = whats.filter(|w| !matches!(w, What::Silent { .. } | What::Back { .. }));
        let whats: Vec<_> = whats.collect();
        assert!(
            whats.len() <= 1 && whats.iter().all(|w| is_begin(w)),
            "seed {seed}: {whats:?}"
        );
        drop(dir);
    }
}

/// Entries are lines of JSON that say what they are, for whoever has other tools.
#[test]
fn entries_can_be_read_by_other_programs() {
    let (_dir, one, mut outside) = site();
    one.record("event", START);
    one.send(&mut outside, START);
    let text = fs::read_to_string(outside.dir.join("entries.jsonl")).unwrap();
    let lines: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let log = one.log.end().unwrap().log();
    assert_eq!(
        lines[0],
        serde_json::json!({
            "at": START, "instance": "one", "what": { "log": { "log": log, "before": null } },
        })
    );
    assert_eq!(lines[1]["what"]["records"]["first"], 0);
    let entry: Entry = serde_json::from_value(lines[1].clone()).unwrap();
    assert!(matches!(entry.what, What::Records(r) if r.digests.len() == 1));
}
