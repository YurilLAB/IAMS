//! The porter: a third process, which makes every connection to the outside.
//!
//! ```text
//!              ┌───────────────┐ who is this?  ┌───────────────────┐
//! internet ──► │ server        │ ────────────► │ keeper            │
//!              │ HTTP, sign-in │ tokens, please│ keys, audit log   │
//!              └──────┬────────┘               └─────────▲─────────┘
//!                     │ look this up,                    │ sent, failed
//!                     ▼ send that                        │
//!              ┌───────────────┐                         │
//!              │ porter        │ ────────────────────────┘
//!              │ store, mail,  │ ──► database, mail server, Have I Been Pwned
//!              │ leaked words  │
//!              └───────────────┘
//! ```
//!
//! Whoever finds a hole in a server that faces the internet needs a way out next:
//! to fetch tools, to carry off what they find, to look around in the network
//! behind it. Here, that process has none. It has no files, no way to open a
//! connection, and has never seen the passwords for the database and the mail
//! server: it can only answer those who connect to it, and ask the other two
//! processes for a few things by name. The porter does what the server asks for,
//! and no more, because one day an intruder may be asking.
//!
//! `iams serve` starts as a program that has seen the passwords. It starts the
//! porter, which inherits them, and then replaces itself with a new copy of the
//! program that has not. After that there is no trace of them in its memory.

#![cfg(target_os = "linux")]

pub mod credentials;
pub mod grant;

use std::convert::Infallible;
use std::ffi::OsString;
use std::io::{self, PipeWriter};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use iams_audit::{AuditLog, Recorder};
use iams_core::breached::PasswordScreen;
use iams_core::model::User;
use iams_core::{Clock, MemoryStore, Store, SystemClock};
use iams_crypto::Secret;
use iams_fault::Mutex;
use iams_oidc::alert::AlertSink;
use iams_oidc::logout::{SignOuts, news};
use iams_oidc::unused::WARNING_SECS;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, OnceCell};
use tokio::time::MissedTickBehavior;

use crate::anchor::Anchor;
use crate::checks::{Checks, PublicKeys};
use crate::config::{Backend, Config, MetricsConfig};
use crate::confine::{self, Needs};
use crate::errands::{self, Client, Errands, arguments, result, use_store};
use crate::keeper::{self, Reporter};
use crate::logout::Messenger;
use crate::mail::Mailer;
use crate::metrics::{HASH_ENV, Token};
use crate::mistakes::{LOOKS_EVERY, Mistakes};
use crate::notices::{LOOK_AROUND_EVERY, Notices, UnusedReport};
use crate::others::{Others, Saved};
use crate::sending::{self, Way};
use crate::{output, pulse, runtime, stock};

/// Tells a server that its porter is waiting at its standard input.
pub const FLAG: &str = "--with-porter";

/// What a server gets to know of its surroundings.
pub(crate) const HARMLESS: &[&str] = &[
    "CREDENTIALS_DIRECTORY",
    "GLIBC_TUNABLES",
    "MALLOC_ARENA_MAX",
    "NO_COLOR",
    "RUST_BACKTRACE",
    "RUST_LOG",
    "TOKIO_WORKER_THREADS",
];

/// After the end of the server, mail that is on its way may take this long.
const LAST_MAIL_WITHIN: Duration = Duration::from_secs(5);
/// And after that, the end of the audit log.
const LAST_PARCEL_WITHIN: Duration = Duration::from_millis(1500);
/// For everything together. The keeper doesn't wait for it as long as that.
const ENDS_WITHIN: Duration = Duration::from_secs(15);

/// What the server says first, before anybody can have taken it over.
#[derive(Debug, Serialize, Deserialize)]
struct Start(PublicKeys);

/// The answer to that.
#[derive(Debug, Serialize, Deserialize)]
enum Started {
    /// It is confined, except for this.
    Confined(Vec<String>),
    /// It did not work.
    Failed(String),
}

/// Start a porter, and become a server that knows none of its secrets. Only
/// returns if that is impossible. Call it while there is only one thread. Of the
/// token for the metrics, the server only gets the hash, and the porter nothing.
pub fn launch(config: &Path, metrics: Option<(&MetricsConfig, &Token)>) -> io::Result<Infallible> {
    let (ours, theirs) = UnixStream::pair()?;
    // This very program, even if a newer one has been put in its place.
    let program = || {
        let mut command = Command::new("/proc/self/exe");
        command.arg0("iams");
        command
    };
    let mut porter = program();
    porter
        .arg("porter")
        .arg("--config")
        .arg(config)
        // It has nothing to do with the master key.
        .env_remove("CREDENTIALS_DIRECTORY")
        .env_remove(metrics.map_or(HASH_ENV, |(cfg, _)| &cfg.token_env))
        // Ctrl-C is for the server, which then has things to finish.
        .process_group(0)
        .stdin(OwnedFd::from(theirs))
        .stdout(Stdio::null());
    porter.spawn()?;
    // Closes our copy of its end, or we would not notice when it is gone.
    drop(porter);
    let kept = |(name, _): &(OsString, OsString)| HARMLESS.iter().any(|h| name == h);
    let error = program()
        .arg("serve")
        .arg("--config")
        .arg(config)
        .arg(FLAG)
        .env_clear()
        .envs(std::env::vars_os().filter(kept))
        .envs(metrics.map(|(_, token)| (HASH_ENV, token.hash())))
        .stdin(OwnedFd::from(ours))
        .exec();
    Err(error)
}

/// A porter that is ready to work.
#[derive(Debug)]
pub struct Hired {
    screening: Option<UnixDatagram>,
    line: UnixStream,
    /// What whoever takes it over could still do.
    pub gaps: Vec<String>,
}

/// What the porter gets from whoever starts the server.
#[derive(Debug)]
pub struct Introduction {
    /// The keeper has the other end.
    pub audit: OwnedFd,
    /// Where its own lines for the system's log go.
    pub output: PipeWriter,
}

/// The connection to the porter that [`launch`] has started. Get it before
/// anything else becomes of the standard input.
pub fn line() -> io::Result<UnixStream> {
    // For `ps` and `top`, which would show "exe".
    let _ = rustix::thread::set_name(c"iams");
    Ok(io::stdin().as_fd().try_clone_to_owned()?.into())
}

/// Meet the porter. It opens the file store, if that is what it is to use, and
/// confines itself.
pub fn meet(
    mut line: UnixStream,
    introduction: Introduction,
    keys: PublicKeys,
) -> io::Result<Result<Hired, String>> {
    keeper::send(&mut line, &Start(keys))?;
    let Introduction { audit, output } = introduction;
    keeper::pass_on(&line, &[audit, output.into()])?;
    Ok(match keeper::receive(&mut line)? {
        Some(Started::Confined(gaps)) => Ok(Hired {
            line,
            gaps,
            screening: None,
        }),
        Some(Started::Failed(why)) => Err(why),
        None => return Err(io::Error::other("the porter has ended early")),
    })
}

impl Hired {
    // keeper::hire has already replaced stdin. Drop the last direct application
    // descriptor as soon as the scanner takes it over.
    pub(crate) fn screen(&mut self) -> io::Result<()> {
        let (ours, theirs) = UnixStream::pair()?;
        let direct = std::mem::replace(&mut self.line, ours);
        let (receive, send) = UnixDatagram::pair()?;
        receive.set_nonblocking(true)?;
        send.set_nonblocking(true)?;
        self.screening = Some(receive);
        let _scanner = Command::new("/proc/self/exe")
            .arg0("iams")
            .arg("scanner")
            .env_clear()
            .process_group(0)
            .stdin(OwnedFd::from(theirs))
            .stdout(OwnedFd::from(direct))
            .stderr(OwnedFd::from(send))
            .spawn()?;
        Ok(())
    }

    /// The porter of another machine.
    pub(crate) fn from_afar(line: UnixStream) -> Self {
        Self {
            line,
            gaps: Vec::new(),
            screening: None,
        }
    }

    /// Have it open the store. From here on, the server ends when the porter
    /// does. Call it on the async runtime.
    pub async fn begin(self) -> Result<Client, String> {
        let text = |e: io::Error| e.to_string();
        self.line.set_nonblocking(true).map_err(text)?;
        let line = tokio::net::UnixStream::from_std(self.line).map_err(text)?;
        let at_once = self.screening.as_ref().map(|_| errands::SCREENED);
        let client = Client::with_screening(line, at_once, move |why| {
            if let Some(status) = self.screening {
                if let Some((reason, number)) = crate::scanner::stopped(&status) {
                    if reason == crate::scanner::PORTER_GONE {
                        keeper::lost("the porter", "it has ended");
                    }
                    keeper::lost("the scanner", &format!("reason={reason} request={number}"));
                }
                keeper::lost("the scanner", "disconnected");
            }
            keeper::lost("the porter", &why);
        });
        client.ready().await?;
        let silent = || keeper::lost("the porter", "it doesn't answer any more");
        client.keep_in_touch(silent).map_err(text)?;
        Ok(client)
    }
}

// ---------------------------------------------------------------------------
// The porter's side
// ---------------------------------------------------------------------------

/// What it works with.
#[derive(Debug)]
struct Open {
    store: Arc<dyn Store>,
    mailer: Option<Mailer>,
    /// Tells applications who was signed out. The server has no part in this,
    /// either.
    messenger: Option<Messenger>,
    /// The store was gone, and is back.
    back: Arc<Notify>,
}

#[derive(Debug)]
struct Porter {
    cfg: Config,
    checks: Checks,
    /// Until it is open.
    file_store: Mutex<Option<MemoryStore>>,
    screen: Option<Arc<dyn PasswordScreen>>,
    audit: Arc<AuditLog>,
    keeper: Reporter,
    open: OnceCell<Result<Open, String>>,
    notices: Mutex<Notices>,
    unused: Mutex<UnusedReport>,
    anchor: tokio::sync::Mutex<Anchor>,
    others: tokio::sync::Mutex<Others>,
    /// What the keepers of other instances should know.
    saved: Mutex<Saved>,
    /// To the collector of the audit log.
    way: Option<Arc<Way>>,
}

/// The life of a porter process: `iams porter`, which only `iams serve` starts.
pub fn run(cfg: Config) -> Result<(), String> {
    let text = |e: io::Error| e.to_string();
    let mut line = line().map_err(text)?;
    let _ = rustix::thread::set_name(c"iams-porter");
    let started_by_iams = line.peer_addr().is_ok();
    let keys = match keeper::receive(&mut line) {
        Ok(Some(Start(keys))) => keys,
        // It couldn't start, and has said why.
        Ok(None) if started_by_iams => return Ok(()),
        _ => return Err("`iams serve` starts this by itself; there is no need to".into()),
    };
    let mut passed = keeper::take_over(&line).map_err(text)?.into_iter();
    let (Some(to_keeper), Some(output)) = (passed.next(), passed.next()) else {
        return Err("the server has not passed on what it should".into());
    };
    keeper::ignore_signals()?;
    let ready = Porter::prepare(cfg, &keys, Reporter::new(to_keeper.into())).and_then(|porter| {
        let limits = confine::confine(&Needs::of_porter(&porter.cfg))?;
        Ok((porter, limits))
    });
    let (porter, limits) = match ready {
        Ok(ready) => ready,
        Err(why) => {
            // The server reports it.
            let _ = keeper::send(&mut line, &Started::Failed(why));
            return Ok(());
        }
    };
    let gaps = limits.gaps().into_iter().map(str::to_string).collect();
    keeper::send(&mut line, &Started::Confined(gaps)).map_err(text)?;
    output::replace(&PipeWriter::from(output)).map_err(text)?;

    let mut builder = tokio::runtime::Builder::new_multi_thread();
    if std::env::var_os("TOKIO_WORKER_THREADS").is_none() {
        // It mostly waits for others.
        builder.worker_threads(2);
    }
    let runtime = builder.enable_all().build().map_err(text)?;
    runtime.block_on(async {
        line.set_nonblocking(true).map_err(text)?;
        let line = tokio::net::UnixStream::from_std(line).map_err(text)?;
        pulse::of_this_process("the porter").map_err(text)?;
        let porter = Arc::new(porter);
        let mut by_itself = vec![
            tokio::spawn(remind(porter.clone())),
            tokio::spawn(own_up(porter.clone())),
            tokio::spawn(look_around(porter.clone())),
            tokio::spawn(take_stock(porter.clone())),
        ];
        if let Some(way) = porter.way.clone() {
            by_itself.push(tokio::spawn(sending::carry(way, porter.keeper.clone())));
        }
        let served = errands::serve(line, porter.clone()).await;
        pulse::ends_within(ENDS_WITHIN, "the porter");
        by_itself.iter().for_each(tokio::task::JoinHandle::abort);
        if let Err(e) = served {
            tracing::error!(error = %e, "cannot understand the server any more");
            porter.keeper.alarm("confuse the porter");
        }
        // Somebody may have ended the server because of what it has noticed.
        porter.tell_contacts().await;
        let rest = async |within| {
            if let Some(way) = porter.way.clone() {
                sending::carry_rest(way, porter.keeper.clone(), within).await;
            }
        };
        if let Some(Ok(Open {
            mailer, messenger, ..
        })) = porter.open.get()
        {
            let mails = async {
                if let Some(mailer) = mailer {
                    mailer.drain(LAST_MAIL_WITHIN).await;
                }
            };
            let sign_outs = async {
                if let Some(messenger) = messenger {
                    messenger.drain(LAST_MAIL_WITHIN).await;
                }
            };
            tokio::join!(mails, sign_outs, rest(LAST_MAIL_WITHIN));
        }
        // Also what became of the mail.
        rest(LAST_PARCEL_WITHIN).await;
        Ok(())
    })
}

/// Have it recorded if this process has made a mistake.
async fn own_up(porter: Arc<Porter>) {
    let mistakes = Mistakes::default();
    loop {
        tokio::time::sleep(LOOKS_EVERY).await;
        for event in mistakes.new_ones("the porter") {
            if let Err(e) = porter.keeper.record(event) {
                tracing::error!(error = %e, "cannot record a mistake");
            }
        }
    }
}

/// Tell the administrator, once a day, if the list of leaked passwords is old.
async fn remind(porter: Arc<Porter>) {
    let mut tick = tokio::time::interval(Duration::from_secs(24 * 60 * 60));
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if let Some(advice) = runtime::outdated_list(&porter.cfg, SystemTime::now()) {
            tracing::warn!("{advice}");
        }
    }
}

/// Have security contacts told what is going on. The server has no part in it:
/// somebody who has taken it over would keep that to themselves.
async fn look_around(porter: Arc<Porter>) {
    let mut tick = tokio::time::interval(LOOK_AROUND_EVERY);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        porter.tell_contacts().await;
    }
}

/// See now and then whether something has been taken out of the store. This happens
/// at the start as well, in [`Porter::open`].
async fn take_stock(porter: Arc<Porter>) {
    let mut pause = stock::SOONEST;
    loop {
        let open = porter.open.get().and_then(|open| open.as_ref().ok());
        // After an outage, it may be a copy that lacks something, or a backup.
        let back = async {
            match open {
                Some(open) => open.back.notified().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = tokio::time::sleep(pause) => {}
            () = back => {}
        }
        if let Some(Ok(Open { store, .. })) = porter.open.get() {
            pause = stock::take_again(store.as_ref(), &porter.keeper).await;
        }
    }
}

impl Porter {
    async fn tell_contacts(&self) {
        // What the keeper hands out is gone there.
        let Some(Ok(Open { store, mailer, .. })) = self.open.get() else {
            return;
        };
        let (mailer, now) = (mailer.as_ref(), SystemClock.now());
        let anchor = &mut *self.anchor.lock().await;
        let end = self.keeper.audit_end();
        let mail_every = self.cfg.audit_log_mail_secs();
        let passed_on = anchor.pass_on(end, store.as_ref(), mailer, mail_every, now);
        passed_on.await;
        let ask = || self.keeper.notices();
        let new = stock::notices(ask, store.as_ref(), &self.keeper).await;
        if self.notices.lock().pass_on(new, mailer, anchor.known()) {
            anchor.was_mailed(now);
        }
        if let Some(mailer) = mailer {
            self.unused.lock().pass_on(mailer);
        }
        // Even if the keeper has already ended: nothing here waits for long.
        if self.cfg.storage.backend == Backend::Postgres {
            let saved = self.saved.lock().take();
            let others = &mut *self.others.lock().await;
            others.go(&self.keeper, store.as_ref(), saved, now).await;
        }
    }

    /// Everything that takes files which are out of reach later.
    fn prepare(cfg: Config, keys: &PublicKeys, keeper: Reporter) -> Result<Self, String> {
        let text = |e: runtime::StartupError| e.to_string();
        let days = cfg.security.unused_accounts_days;
        let unused_after = (days > 0).then(|| u64::from(days) * 24 * 60 * 60 - WARNING_SECS);
        let issuer = &cfg.server.issuer;
        let checks = Checks::new(keys, keeper.mail_key()?, issuer, unused_after)?
            .with_console(cfg.console.as_ref().map(|c| c.url.clone()));
        let way = cfg.audit_collector.as_ref().map(Way::new);
        Ok(Self {
            checks: match cfg.storage.backend {
                Backend::Postgres => checks.among_others(),
                Backend::File => checks,
            },
            file_store: Mutex::new(runtime::file_store(&cfg).map_err(text)?),
            screen: runtime::password_screen(&cfg).map_err(text)?,
            audit: Arc::new(AuditLog::held_elsewhere(Box::new(keeper.clone()))),
            keeper,
            open: OnceCell::new(),
            notices: Mutex::default(),
            unused: Mutex::default(),
            anchor: tokio::sync::Mutex::default(),
            others: tokio::sync::Mutex::default(),
            saved: Mutex::default(),
            way: way.transpose()?.map(Arc::new),
            cfg,
        })
    }

    async fn open(&self) -> Result<Open, String> {
        let file_store = self.file_store.lock().take();
        let store = runtime::open_to_serve(&self.cfg, file_store).await;
        let mailer = self.cfg.email.as_ref().map(|email| {
            let clock = Arc::new(SystemClock);
            Mailer::new(email, &self.cfg.server.issuer, self.audit.clone(), clock)
        });
        let (store, back) = store.map_err(|e| e.to_string())?;
        // Before any of this says something else.
        let ends = store.audit_ends().await.map_err(|e| e.to_string())?;
        self.keeper.audit_ends(ends)?;
        stock::take(store.as_ref(), &self.keeper).await?;
        let messenger = (!self.cfg.server.app_ports.is_empty()).then(|| {
            Messenger::new(
                store.clone(),
                self.checks.records().clone(),
                Box::new(self.keeper.clone()),
                self.audit.clone(),
                Arc::new(SystemClock),
            )
        });
        Ok(Open {
            store,
            mailer: mailer.transpose().map_err(|e| e.to_string())?,
            messenger,
            back,
        })
    }

    async fn look_up<T: Serialize + Send + 'static>(
        &self,
        what: impl FnOnce(&dyn PasswordScreen) -> io::Result<T> + Send + 'static,
    ) -> Option<errands::Bytes> {
        let screen = self.screen.clone()?;
        let looked = iams_fault::blocking(move || what(&*screen)).await;
        let looked = looked.map_err(io::Error::other).flatten();
        result(&looked.map_err(|e| e.to_string()))
    }

    /// Nothing if it makes no sense. For everything else that it shouldn't have,
    /// says what the server tried.
    async fn errand(
        &self,
        name: &str,
        json: &[u8],
    ) -> Result<Option<errands::Bytes>, &'static str> {
        if self.cfg.server.scan_errands && !crate::scanner::schema(name, json) {
            return Err("confuse the porter");
        }
        if name == "ready" {
            let open = self.open.get_or_init(|| self.open()).await;
            return Ok(result(&open.as_ref().map(|_| ())));
        }
        let Some(Ok(Open {
            store,
            mailer,
            messenger,
            ..
        })) = self.open.get()
        else {
            return Ok(None);
        };
        let store = store.as_ref();
        Ok(match name {
            "open" => {
                self.checks.open();
                result(&())
            }
            "show" => {
                let Some(token) = arguments::<Secret>(json) else {
                    return Ok(None);
                };
                result(&self.checks.show(store, &token).await?)
            }
            "near" => match arguments(json) {
                Some(prefix) => self.look_up(move |list| list.near(prefix)).await,
                None => None,
            },
            "edition" => self.look_up(|list| list.edition()).await,
            "deliver" => {
                let (Some(mailer), Some(alert)) = (mailer, arguments(json)) else {
                    return Ok(None);
                };
                let is_on_its_way = match self.checks.alert(store, alert).await? {
                    Some(alert) => mailer.try_deliver(alert).await,
                    None => false,
                };
                result(&is_on_its_way)
            }
            "unused" => {
                let Some(accounts) = arguments(json) else {
                    return Ok(None);
                };
                let (found, more) = self.checks.unused(store, accounts).await;
                let zone = runtime::time_zone(&self.cfg);
                self.unused.lock().add(&found, more, &zone);
                result(&())
            }
            "swap_counts" => {
                let (Some(mailer), Some((elsewhere, most))) = (mailer, arguments(json)) else {
                    return Ok(None);
                };
                result(&mailer.swap_counts(elsewhere, most))
            }
            "drain" => {
                let (Some(mailer), Some(millis)) = (mailer, arguments(json)) else {
                    return Ok(None);
                };
                mailer.drain(Duration::from_millis(millis)).await;
                result(&())
            }
            "update_user" => {
                self.checks.allow(name, json)?;
                let Some((user,)) = arguments::<(User,)>(json) else {
                    return Ok(None);
                };
                let before = self.checks.before_update(store, &user).await;
                let saved = store.update_user(user.clone()).await;
                if saved.is_ok() {
                    self.saved.lock().add(&user);
                }
                if let (Ok(()), Some(messenger)) = (&saved, messenger) {
                    for what in news(before.as_ref(), &user, SystemClock.now()) {
                        messenger.signed_out(&user, what);
                    }
                }
                result(&saved)
            }
            _ => {
                self.checks.allow(name, json)?;
                use_store(store, name, json).await
            }
        })
    }
}

#[async_trait]
impl Errands for Porter {
    async fn run(&self, name: &str, json: &[u8]) -> Option<errands::Bytes> {
        let done = self.errand(name, json).await;
        let done = done.and_then(|result| result.ok_or("have the porter do something else"));
        // An honest server never gets here, so nobody waits for an answer.
        done.inspect_err(|tried_to| self.keeper.alarm_by(errands::asked_by(), tried_to))
            .ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::NonZeroUsize;

    use iams_core::TenantId;
    use iams_core::model::{Tenant, User};
    use iams_oidc::authority::Proof;
    use serde_json::json;

    use crate::keeper::{a_front, beside_a_porter};
    use crate::keystore::MasterKeyFrom;
    use crate::runtime::{Held, KeySettings};

    /// A porter at work, and the keeper that it reports to.
    async fn porter() -> (Porter, Held, tempfile::TempDir) {
        let folder = tempfile::tempdir().unwrap();
        let data = folder.path().join("data");
        let cfg = format!(
            "[server]\nissuer = \"https://id.example.com\"\ndata_dir = {data:?}\n\
             [email]\nsmtp_host = \"localhost\"\nsmtp_port = 1\nsecurity = \"none\"\n\
             from = \"iams@example.com\"\n"
        );
        let cfg = Config::parse(&cfg).unwrap();
        let settings = KeySettings::new(&cfg, MasterKeyFrom::Folder, NonZeroUsize::MIN);
        let (keeper, _, held) = beside_a_porter(settings);
        let keys = PublicKeys::of(&held.records, &held.keys);
        let porter = Porter::prepare(cfg, &keys, keeper).unwrap();
        (porter, held, folder)
    }

    async fn ask(porter: &Porter, name: &str, arguments: serde_json::Value) -> bool {
        let answer = porter.run(name, arguments.to_string().as_bytes()).await;
        answer.is_some()
    }

    fn alarms(folder: &tempfile::TempDir) -> Vec<String> {
        let path = runtime::audit_path(&folder.path().join("data"));
        let records = iams_audit::read_jsonl(&path).unwrap().0;
        let alarms = records.iter().filter(|r| r.action == "system.keeper_alarm");
        alarms.map(|r| r.details["tried_to"].clone()).collect()
    }

    /// Somebody has to know which of several machines to take off the network.
    #[tokio::test]
    async fn an_alarm_says_which_machine_has_asked() {
        let (porter, _held, folder) = porter().await;
        assert!(ask(&porter, "ready", json!(null)).await);
        let (ours, theirs) = tokio::net::UnixStream::pair().unwrap();
        tokio::spawn(errands::serve(theirs, Arc::new(porter)));
        let client = errands::Client::new(ours, |_| ());
        for (name, front) in [
            ("something", Some(0)),
            ("list_records", None),
            // There is no such machine.
            ("keep_audit_end", Some(5)),
        ] {
            let len = u8::try_from(name.len()).unwrap();
            let question = [&[len], name.as_bytes(), b"null"].concat();
            // Nobody gets an answer to that.
            let asked = client.pass_on(front, &question);
            let asked = tokio::time::timeout(Duration::from_millis(500), asked).await;
            assert!(asked.is_err());
        }
        let path = runtime::audit_path(&folder.path().join("data"));
        let records = iams_audit::read_jsonl(&path).unwrap().0;
        let alarms = records.iter().filter(|r| r.action == "system.keeper_alarm");
        let named: Vec<_> = alarms.map(|r| r.details.get("front").cloned()).collect();
        assert_eq!(named, [Some(a_front().to_string()), None, None]);
    }

    /// Somebody has taken over the server, and asks for things that it never
    /// does by itself.
    #[tokio::test]
    async fn an_intruder_gets_nothing_and_is_reported() {
        let (porter, held, folder) = porter().await;
        // It has not even been told to open the store.
        assert!(!ask(&porter, "list_tenants", json!([])).await);
        let mut attempts = vec!["have the porter do something else"];
        assert_eq!(alarms(&folder), attempts);
        assert!(ask(&porter, "ready", json!(null)).await);

        let tenant = Tenant {
            id: TenantId::generate(),
            slug: "acme".into(),
            name: "Acme".into(),
            created_at: 1,
        };
        assert!(ask(&porter, "create_tenant", json!([tenant])).await);
        let mut alice = User::new(tenant.id, "alice".into(), 1);
        alice.email = Some("alice@acme.example".into());
        let alice = Box::new(alice);
        let alice = held.authority.change_user(None, alice, Proof::Setup);
        let alice = alice.unwrap();
        assert!(ask(&porter, "create_user", json!([alice])).await);
        assert!(ask(&porter, "list_users", json!([tenant.id])).await);
        assert!(ask(&porter, "open", json!(null)).await);
        assert!(ask(&porter, "user", json!([alice.id])).await);
        assert_eq!(alarms(&folder), attempts);

        let mut taken = alice.clone();
        taken.email = Some("eve@evil.example".into());
        let alert = |to: &str, code: &str| {
            json!({
                "to": to,
                "user": alice.id,
                "tenant": tenant.id,
                "username": "alice",
                "organisation": "Acme",
                "kind": { "SignInCode": { "code": code } },
                "at": 1,
                "ip": null,
                "user_agent": null,
                "from_known_network": false,
                "link": "https://id.example.com/security/alert?t=v1.a",
            })
        };
        for (name, arguments, tried_to) in [
            ("update_user", json!([taken]), "save what nobody has signed"),
            (
                "purge_expired",
                json!([u64::MAX]),
                "pretend that it is another time",
            ),
            (
                "list_tenants",
                json!([]),
                "read which organisations there are",
            ),
            (
                "list_users",
                json!([tenant.id]),
                "read a whole list without an administrator",
            ),
            (
                "show",
                json!("made.up.token"),
                "pretend that an administrator is there",
            ),
            (
                "deliver",
                alert("eve@evil.example", "12345678"),
                "write to an address that nobody has",
            ),
            (
                "deliver",
                alert("alice@acme.example", "12345678"),
                "send a code that it made up",
            ),
            (
                "run_program",
                json!(["/bin/sh"]),
                "have the porter do something else",
            ),
        ] {
            assert!(!ask(&porter, name, arguments).await, "{name}");
            // The same thing twice is one alarm.
            if !attempts.contains(&tried_to) {
                attempts.push(tried_to);
            }
        }
        assert_eq!(alarms(&folder), attempts);
        // The store is as it was.
        let Some(Ok(open)) = porter.open.get() else {
            panic!("not open");
        };
        let kept = open.store.user(alice.id).await.unwrap().unwrap();
        assert_eq!(kept.email.as_deref(), Some("alice@acme.example"));
    }

    /// Only the first one who asks gets it, and that is the porter.
    #[tokio::test]
    async fn the_key_for_codes_is_handed_out_once() {
        let (porter, _, folder) = porter().await;
        assert!(porter.keeper.mail_key().is_err());
        assert_eq!(alarms(&folder), ["do more than a porter does"]);
    }
}
