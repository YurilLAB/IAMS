//! What to do with a collector on the command line: run it, connect an instance, and read
//! or check what it has.

use std::fmt::Write as _;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::Subcommand;
use iams_audit::outside::{Books, Checkpoint, CollectorKey, Entry, Proof, What, is_later};
use iams_crypto::hash::sha256;
use iams_crypto::hpke::PrivateKey;
use iams_crypto::{b64, random};
use jiff::tz::TimeZone;
use zeroize::Zeroizing;

use super::CollectorConfig;
use super::server::{CHECKPOINT, CONSISTENCY, Later, Opened};
use crate::config::Config;
use crate::keystore::{self, MasterKeyFrom, write_private};
use crate::{sending, when};

/// `iams collector …`
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Keep the audit logs of other machines. For a machine of its own, that others look
    /// after than those with IAMS.
    Serve {
        /// Configuration file of the collector.
        #[arg(short, long, default_value = "collector.toml")]
        config: PathBuf,
    },
    /// Show the public key of a collector, for `audit_collector.key` in the configuration
    /// file of each instance of IAMS. Publish it: with it, anybody can check what the
    /// collector says.
    Key {
        /// Configuration file of the collector.
        #[arg(short, long, default_value = "collector.toml")]
        config: PathBuf,
    },
    /// Generate the key that the records are read with. Run this on neither of the two
    /// machines, and keep the file where only those get at it who may read the audit log.
    NewReaderKey {
        /// File to create for the private part. The public part is printed, for
        /// `audit_collector.reader_key`.
        output: PathBuf,
    },
    /// Show what goes into the configuration file of the collector, so that it takes the
    /// audit log of this instance. Run it where IAMS runs, once for each instance.
    Instance {
        /// Configuration file of IAMS.
        #[arg(short, long, default_value = "iams.toml")]
        config: PathBuf,
    },
    /// Print the audit log of an instance, as the collector has it, and say what is wrong
    /// with it. Fails if anything is. It takes a copy of the files, or the machine that
    /// has them.
    Read {
        #[command(flatten)]
        copy: Copy,
        /// The file with the private part of the key to read with.
        #[arg(long)]
        reader_key: PathBuf,
        /// Only this instance. Can be left out if there is one.
        #[arg(long)]
        instance: Option<String>,
    },
    /// Check that the files of a collector are what it has signed. Prints that state: keep it
    /// somewhere else, for the next time.
    Verify {
        #[command(flatten)]
        copy: Copy,
        /// A state from earlier. Everything from then has to be there still.
        #[arg(long)]
        since: Option<PathBuf>,
    },
    /// Print what shows to anybody with the published key that a record was in the audit log,
    /// and when it got to the collector. It says nothing about others.
    Prove {
        #[command(flatten)]
        copy: Copy,
        /// Whose audit log.
        #[arg(long)]
        instance: String,
        /// Which one, if the instance has had several.
        #[arg(long)]
        log: Option<String>,
        /// The number of the record (`seq`).
        seq: u64,
    },
    /// Check what `prove` has printed.
    CheckProof {
        /// The public key of the collector.
        #[arg(long)]
        key: String,
        /// The file with it.
        proof: PathBuf,
        /// A file with the record, as it is in the audit log.
        record: PathBuf,
    },
    /// Ask a collector for its state, and check that it goes on from the one in a file, which
    /// is replaced then. Run it every hour or so on a third machine: a collector that has
    /// removed or changed something can't hide that from it.
    Witness {
        /// Where the collector is.
        #[arg(long)]
        url: String,
        /// Its public key.
        #[arg(long)]
        key: String,
        /// Its certificate, if that is not from somebody that this machine knows.
        #[arg(long)]
        certificate: Option<PathBuf>,
        /// The file with the last state. It is created the first time.
        state: PathBuf,
    },
}

/// The files of a collector, and whose they should be.
#[derive(Debug, clap::Args)]
pub struct Copy {
    /// The folder `log` in the `data_dir` of the collector, or a copy of it.
    #[arg(long)]
    files: PathBuf,
    /// The public key of the collector.
    #[arg(long)]
    key: String,
}

fn public(key: &str) -> Result<CollectorKey, String> {
    let is_no_key = "that is not the key of a collector: `iams collector key` shows it";
    CollectorKey::parse(key.trim()).ok_or_else(|| is_no_key.into())
}

impl Copy {
    fn open(&self) -> Result<Books, String> {
        let books = Books::open(&self.files, &public(&self.key)?);
        books.map_err(|e| format!("{}: {e}", self.files.display()))
    }
}

/// Do it. Serving goes on until what `stop` returns is done, which is made on the async
/// runtime. [`Command::Instance`] takes the files of an instance, see [`instance_entry`].
pub fn run<F: Future<Output = ()>>(
    command: Command,
    stop: impl FnOnce() -> F,
) -> Result<(), String> {
    match command {
        Command::Serve { config } => serve(CollectorConfig::load(&config)?, stop),
        Command::Key { config } => {
            println!("{}", CollectorConfig::load(&config)?.public_key()?);
            Ok(())
        }
        Command::NewReaderKey { output } => new_reader_key(&output),
        Command::Instance { config } => {
            let cfg = Config::load(&config).map_err(|e| e.to_string())?;
            print!("{}", instance_entry(&cfg)?);
            Ok(())
        }
        Command::Read {
            copy,
            reader_key,
            instance,
        } => read(&copy, &reader_key, instance.as_deref()),
        Command::Verify { copy, since } => verify(&copy, since.as_deref()),
        Command::Prove {
            copy,
            instance,
            log,
            seq,
        } => {
            let proof = copy.open()?.prove(&instance, log.as_deref(), seq);
            let proof = proof.map_err(|e| e.to_string())?;
            let json = serde_json::to_string_pretty(&proof).map_err(|e| e.to_string())?;
            println!("{json}");
            Ok(())
        }
        Command::CheckProof { key, proof, record } => check_proof(&key, &proof, &record),
        Command::Witness {
            url,
            key,
            certificate,
            state,
        } => witness(&url, &key, certificate.as_deref(), &state),
    }
}

fn serve<F: Future<Output = ()>>(
    cfg: CollectorConfig,
    stop: impl FnOnce() -> F,
) -> Result<(), String> {
    let opened = Opened::new(cfg)?;
    opened.confine()?;
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    let runtime = runtime.worker_threads(2).enable_all().build();
    let runtime = runtime.map_err(|e| e.to_string())?;
    let done = runtime.block_on(async {
        #[cfg(target_os = "linux")]
        crate::pulse::of_this_process("the collector").map_err(|e| e.to_string())?;
        opened.serve(stop()).await
    });
    // Somebody may be sending something still.
    runtime.shutdown_timeout(Duration::from_secs(1));
    done
}

fn new_reader_key(output: &Path) -> Result<(), String> {
    let seed = random::bytes::<32>();
    let key = PrivateKey::derive(&*seed);
    let text = Zeroizing::new(format!("{}\n", b64::encode(*seed)));
    write_private(output, text.as_bytes()).map_err(|e| e.to_string())?;
    println!("{}", b64::encode(key.public()));
    if io::stderr().is_terminal() {
        eprintln!(
            "This goes into audit_collector.reader_key. Without {}, nobody can read what the \
             collector has: keep a copy.",
            output.display()
        );
    }
    Ok(())
}

fn reader_key(path: &Path) -> Result<PrivateKey, String> {
    let bad = |e: &str| format!("{}: {e}", path.display());
    let text = fs::read_to_string(path).map_err(|e| bad(&e.to_string()))?;
    let text = Zeroizing::new(text);
    let seed = b64::decode(text.trim()).map(Zeroizing::new);
    let seed = seed.filter(|s| s.len() == 32);
    let seed = seed.ok_or_else(|| bad("that is not what `iams collector new-reader-key` makes"))?;
    Ok(PrivateKey::derive(&seed))
}

/// What a collector has to know of this instance.
pub fn instance_entry(cfg: &Config) -> Result<String, String> {
    let from = MasterKeyFrom::configured(&cfg.server).map_err(|e| e.to_string())?;
    let data = &cfg.server.data_dir;
    let secrets = keystore::load_secrets(data, &from).map_err(|e| e.to_string())?;
    let key = keystore::sender_key(data, &secrets).map_err(|e| e.to_string())?;
    let key = key.verifying_key();
    let name = cfg
        .audit_collector
        .as_ref()
        .and_then(|c| c.instance.clone());
    let name = name.unwrap_or_else(|| sending::default_name(key));
    let mut text = String::from("[[instances]]\n");
    let _ = writeln!(
        text,
        "name = {name:?}\nkey = \"{}\"",
        b64::encode(key.to_bytes())
    );
    Ok(text)
}

/// Something that isn't a record, for whoever reads them.
fn remark(entry: &Entry) -> String {
    let at = when::describe(entry.at, &TimeZone::UTC);
    let what = match &entry.what {
        What::Records(records) => format!("{} records came", records.digests.len()),
        What::Log { log, before: None } => format!("the first audit log begins: {log}"),
        What::Log { log, .. } => format!("another audit log goes on: {log}"),
        What::Forked { log, first, had } => format!(
            "CHANGED THERE: it had {had} records in {log}, and sends others, beginning at number \
             {first}"
        ),
        What::Missing { log, first, until } => format!(
            "REMOVED THERE: records {first} to {} of {log}",
            until.saturating_sub(1)
        ),
        What::Silent { since, goodbye } => format!(
            "SILENT since {}{}",
            when::describe(*since, &TimeZone::UTC),
            if *goodbye { ", after saying so" } else { "" }
        ),
        What::Back { .. } => "it is there again".into(),
        What::TooMuch => "IT SENDS TOO MUCH, and nothing is taken for a while".into(),
        What::Alarm => "ALARM, in the records that come next".into(),
        What::Away { since } => {
            let since = when::describe(*since, &TimeZone::UTC);
            return format!("{at}: the collector was not there since {since}");
        }
    };
    format!("{at}, {}: {what}", entry.instance)
}

fn read(copy: &Copy, key: &Path, instance: Option<&str>) -> Result<(), String> {
    let (books, key) = (copy.open()?, reader_key(key)?);
    let names = books.entries().iter().map(|e| &*e.instance);
    let mut names: Vec<_> = names.filter(|name| !name.is_empty()).collect();
    names.sort_unstable();
    names.dedup();
    let name = match (instance, &*names) {
        (Some(name), _) if names.contains(&name) => name,
        (None, [name]) => name,
        _ => return Err(format!("say which --instance: {}", names.join(", "))),
    };
    let (mut out, mut gone) = (io::stdout().lock(), false);
    let problems = books.read(&copy.files, &key, |entry, lines| {
        let is_for_all = entry.instance.is_empty();
        if !is_for_all && entry.instance != name || gone {
            return;
        }
        if !matches!(entry.what, What::Records(_)) {
            eprintln!("{}", remark(entry));
        }
        for line in lines {
            // Whoever reads this may have seen enough.
            gone |= writeln!(out, "{line}").is_err();
        }
    });
    let problems = problems.map_err(|e| e.to_string())?;
    let (problems, mut others): (Vec<_>, Vec<_>) =
        problems.iter().partition(|p| p.instance == name);
    others.retain(|p| !p.is_from_before);
    if !others.is_empty() {
        eprintln!(
            "There are {} problems with other instances: read them, too.",
            others.len()
        );
    }
    if books.unsigned() > 0 {
        eprintln!(
            "{} entries that came last were not signed yet, and are not in here.",
            books.unsigned()
        );
    }
    eprintln!(
        "The first MAC of each record (`mac`) was not checked. Only the instance has the key for \
         that: `iams audit verify` checks it there."
    );
    for p in &problems {
        eprintln!("record {} of {}: {}", p.seq, p.log, p.what);
    }
    let problems: Vec<_> = problems.iter().filter(|p| !p.is_from_before).collect();
    let is_change = |e: &&Entry| {
        let what = &e.what;
        e.instance == name && matches!(what, What::Forked { .. } | What::Missing { .. })
    };
    match (
        problems.len(),
        books.entries().iter().filter(is_change).count(),
    ) {
        (0, 0) => Ok(()),
        (0, n) => Err(format!(
            "somebody has changed the audit log there, {n} times: see above"
        )),
        (n, _) => Err(format!("{n} problems, see above")),
    }
}

/// A file with a state of the collector.
fn state(path: &Path, key: &CollectorKey) -> Result<Checkpoint, String> {
    let bad = |e: &str| format!("{}: {e}", path.display());
    let note = fs::read_to_string(path).map_err(|e| bad(&e.to_string()))?;
    key.open(&note).map_err(|e| bad(&e.to_string()))
}

fn verify(copy: &Copy, since: Option<&Path>) -> Result<(), String> {
    let (books, key) = (copy.open()?, public(&copy.key)?);
    if let Some(path) = since {
        let earlier = state(path, &key)?;
        if !books.goes_on_from(&earlier) {
            return Err(format!(
                "the collector has signed {} entries before, and these don't begin with them: \
                 something was removed or changed",
                earlier.size
            ));
        }
    }
    let last = books
        .entries()
        .last()
        .map(|e| when::describe(e.at, &TimeZone::UTC));
    eprintln!(
        "{} entries, the last one from {}: they are what the collector has signed",
        books.entries().len(),
        last.as_deref().unwrap_or("nobody")
    );
    let note = fs::read_to_string(copy.files.join("signed/checkpoint"));
    print!("{}", note.map_err(|e| e.to_string())?);
    Ok(())
}

fn check_proof(key: &str, proof: &Path, record: &Path) -> Result<(), String> {
    let read = |path: &Path| {
        let text = fs::read_to_string(path);
        text.map_err(|e| format!("{}: {e}", path.display()))
    };
    let parsed = serde_json::from_str::<Proof>(&read(proof)?);
    let parsed = parsed.map_err(|e| format!("{}: {e}", proof.display()))?;
    let entry = parsed.check(&public(key)?, Some(&read(record)?));
    let entry = entry.map_err(|e| e.to_string())?;
    println!(
        "This record was in the audit log of {}, and got to the collector on {}.",
        entry.instance,
        when::describe(entry.at, &TimeZone::UTC)
    );
    Ok(())
}

/// How long a collector may take to answer a witness.
const ANSWERS_WITHIN: Duration = Duration::from_secs(30);

fn witness(url: &str, key: &str, certificate: Option<&Path>, path: &Path) -> Result<(), String> {
    let key = public(key)?;
    let agent = sending::agent(certificate, ANSWERS_WITHIN)?;
    let ask = |what: &str| sending::get(&agent, &format!("{}{what}", url.trim_end_matches('/')));
    let (note, entries) = if path.exists() {
        let before = state(path, &key)?;
        let later = ask(&format!("{CONSISTENCY}?from={}", before.size))?;
        let later: Later = serde_json::from_str(&later).map_err(|_| "that was no answer")?;
        let now = key.open(&later.checkpoint).map_err(|e| e.to_string())?;
        let hashes = later.path.iter().map(|h| b64::decode(h)?.try_into().ok());
        let hashes = hashes
            .collect::<Option<Vec<[u8; 32]>>>()
            .unwrap_or_default();
        if !is_later(&before, &now, &hashes) {
            return Err(format!(
                "it had {} entries, and now it has {}, which don't begin with those: something \
                 was removed or changed. The state from before is still in {}",
                before.size,
                now.size,
                path.display()
            ));
        }
        (later.checkpoint, now.size)
    } else {
        let note = ask(CHECKPOINT)?;
        let now = key.open(&note).map_err(|e| e.to_string())?;
        (note, now.size)
    };
    // Whole, or not at all.
    let id: String = sha256(note.as_bytes())[..4]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut new = path.to_path_buf().into_os_string();
    new.push(format!(".{id}"));
    let written = fs::write(&new, &note).and_then(|()| fs::rename(&new, path));
    written.map_err(|e| format!("{}: {e}", path.display()))?;
    println!("{entries} entries; everything from before is still there");
    Ok(())
}
