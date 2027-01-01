//! What the server has the porter do, and how it asks (see [`crate::porter`]).
//!
//! ```text
//! question:  length │ number │ length of the name │ name │ arguments (JSON)
//! answer:    length │ number │ result (JSON)
//! ```
//!
//! Many can be under way at the same time. Answers carry the number of their
//! question, because the quick ones don't wait for the slow ones.

#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::io;
use std::sync::{
    Arc,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};

use std::time::{Duration, Instant};

use async_trait::async_trait;
use iams_core::breached::{Near, PasswordScreen};
use iams_core::model::{
    AuthCode, Browser, ChangeRequest, OAuthClient, PendingAuthorization, RefreshToken, Role,
    Tenant, User, Wrong,
};
use iams_core::policy::LockoutPolicy;
use iams_core::store::{
    FoundUsers, IdleUsers, InstanceMessage, Listed, LoginGate, RecordKind, Redemption, Store,
    StoreError,
};
use iams_core::{TenantId, UserId};
use iams_fault::Mutex;
use iams_oidc::alert::{Alert, AlertSink};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use zeroize::Zeroizing;

use crate::link;
use crate::mail::Sent;
use crate::notices::UnusedAccounts;
use crate::pulse::{BEAT_EVERY, Pulse};

/// More than any question needs. It may be an intruder who asks.
pub(crate) const LONGEST_QUESTION: usize = 1024 * 1024;
/// All accounts of a large organisation.
pub(crate) const LONGEST_ANSWER: usize = 1024 * 1024 * 1024;
/// Questions that the porter works on at the same time. More have to wait.
pub(crate) const AT_ONCE: usize = 1024;
/// Shorter than any message can be.
pub(crate) const HEAD: usize = 8;

/// May hold passwords' hashes, tokens and codes.
pub type Bytes = Zeroizing<Vec<u8>>;

pub(crate) fn frame(number: u64, parts: &[&[u8]]) -> io::Result<Bytes> {
    let len = HEAD + parts.iter().map(|p| p.len()).sum::<usize>();
    let short = u32::try_from(len).map_err(io::Error::other)?;
    let mut frame = Zeroizing::new(Vec::with_capacity(len + 4));
    frame.extend_from_slice(&short.to_le_bytes());
    frame.extend_from_slice(&number.to_le_bytes());
    parts.iter().for_each(|part| frame.extend_from_slice(part));
    Ok(frame)
}

/// The next message, or nothing if the other side is gone.
pub(crate) async fn receive(
    from: &mut (impl AsyncRead + Unpin),
    longest: usize,
) -> io::Result<Option<(u64, Bytes)>> {
    let len = match from.read_u32_le().await {
        Ok(len) => len as usize,
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) if e.kind() == io::ErrorKind::ConnectionReset => return Ok(None),
        Err(e) => return Err(e),
    };
    if !(HEAD..=longest).contains(&len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "impossible length",
        ));
    }
    let number = from.read_u64_le().await?;
    let mut rest = Zeroizing::new(vec![0; len - HEAD]);
    from.read_exact(&mut rest).await?;
    Ok(Some((number, rest)))
}

/// Write what comes through `messages`, as much of it at once as there is.
async fn write_all(
    mut messages: mpsc::UnboundedReceiver<Bytes>,
    mut to: impl AsyncWrite + Unpin,
) -> io::Result<()> {
    while let Some(first) = messages.recv().await {
        to.write_all(&first).await?;
        while let Ok(more) = messages.try_recv() {
            to.write_all(&more).await?;
        }
        to.flush().await?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The server's side
// ---------------------------------------------------------------------------

/// Questions at the same time, if they go through a scanner.
pub const SCREENED: usize = 256;
/// The same, if a restricted porter takes one after the other.
pub const ONE_BY_ONE: usize = 32;
/// As many more may be alerts. Whoever keeps the server busy must not keep people from
/// hearing of it.
const SCREENED_ALERTS: usize = 256;
/// So long, a question waits for others to be answered. Then it is better to give up than to
/// keep people waiting.
const ROOM_WITHIN: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 10 });

/// The server's connection to the porter.
#[derive(Debug, Clone)]
pub struct Client(Arc<Inner>);

/// Whoever waits for an answer, and the place that they take up until it is there.
type Asked = (oneshot::Sender<Bytes>, Option<OwnedSemaphorePermit>);

#[derive(Debug)]
struct Inner {
    questions: mpsc::UnboundedSender<Bytes>,
    waiting: Arc<Mutex<HashMap<u64, Asked>>>,
    next: Mutex<u64>,
    /// If there is a scanner: places for questions, and for alerts.
    room: Option<[Arc<Semaphore>; 2]>,
    /// How many there are for questions.
    at_once: Option<usize>,
    peak: AtomicUsize,
    full: AtomicU64,
    /// Any answer is a sign of life.
    pulse: Pulse,
}

impl Client {
    /// Use a connection. If it breaks, `lost` hears why. Call it on the async
    /// runtime.
    pub fn new(line: UnixStream, lost: impl FnOnce(String) + Send + 'static) -> Self {
        Self::with_screening(line, None, lost)
    }

    /// For an inherited connection to a scanner, bound outstanding requests
    /// (to [`SCREENED`] or [`ONE_BY_ONE`]) and enforce sequencing on the remote
    /// relay as well.
    pub fn with_screening(
        line: UnixStream,
        at_once: Option<usize>,
        lost: impl FnOnce(String) + Send + 'static,
    ) -> Self {
        // Unlike the halves from `into_split`, these don't end the line for others who have it.
        let (from, to) = tokio::io::split(line);
        let (questions, to_send) = mpsc::unbounded_channel();
        let waiting: Arc<Mutex<HashMap<u64, Asked>>> = Arc::default();
        let answers = waiting.clone();
        let pulse = Pulse::default();
        let heard = pulse.clone();
        tokio::spawn(async move {
            let read = async {
                let mut from = tokio::io::BufReader::new(from);
                while let Some((number, answer)) = receive(&mut from, LONGEST_ANSWER).await? {
                    heard.beat();
                    let whose = answers.lock().remove(&number);
                    if let Some((whose, _)) = whose {
                        // They may have stopped waiting.
                        let _ = whose.send(answer);
                    }
                }
                Ok::<_, io::Error>(())
            };
            let ended = tokio::select! {
                read = read => read,
                written = write_all(to_send, tokio::io::BufWriter::new(to)) => match written {
                    // Nobody has any more questions.
                    Ok(()) => return,
                    Err(e) => Err(e),
                },
            };
            // Whoever is waiting for an answer gets none.
            answers.lock().clear();
            lost(ended.map_or_else(|e| e.to_string(), |()| "it has ended".into()));
        });
        Self(Arc::new(Inner {
            questions,
            waiting,
            next: Mutex::new(0),
            room: at_once.map(|n| [n, SCREENED_ALERTS].map(|n| Semaphore::new(n).into())),
            at_once,
            peak: AtomicUsize::new(0),
            full: AtomicU64::new(0),
            pulse,
        }))
    }

    /// A place for a question, or for an alert, if there is one now.
    fn seat_now(&self, is_alert: bool) -> io::Result<Option<OwnedSemaphorePermit>> {
        let Some(room) = &self.0.room else {
            return Ok(None);
        };
        let seat = room[usize::from(is_alert)].clone().try_acquire_owned();
        seat.map(Some).map_err(|_| self.is_full())
    }

    /// The same, as soon as there is one.
    async fn seat(&self) -> io::Result<Option<OwnedSemaphorePermit>> {
        let Some([room, _]) = &self.0.room else {
            return Ok(None);
        };
        let seat = tokio::time::timeout(ROOM_WITHIN, room.clone().acquire_owned()).await;
        let seat = seat.ok().and_then(Result::ok);
        seat.map(Some).ok_or_else(|| self.is_full())
    }

    fn is_full(&self) -> io::Error {
        self.0.full.fetch_add(1, Ordering::Relaxed);
        io::ErrorKind::WouldBlock.into()
    }

    /// At once, or not at all.
    #[cfg(test)]
    fn ask(&self, name: &str, arguments: &impl Serialize) -> io::Result<oneshot::Receiver<Bytes>> {
        self.ask_from(self.seat_now(false)?, name, arguments)
    }

    /// Without waiting for the answer. It must not get lost because others ask so much.
    fn tell(&self, name: &str, arguments: &impl Serialize) -> io::Result<()> {
        self.ask_from(self.seat_now(true)?, name, arguments)?;
        Ok(())
    }

    fn ask_from(
        &self,
        seat: Option<OwnedSemaphorePermit>,
        name: &str,
        arguments: &impl Serialize,
    ) -> io::Result<oneshot::Receiver<Bytes>> {
        let arguments = Zeroizing::new(serde_json::to_vec(arguments)?);
        if arguments.len() > LONGEST_QUESTION - 1024 {
            return Err(io::Error::other("too long"));
        }
        // It would end the service. One question that fails is better.
        if self.screened() && !crate::scanner::schema(name, &arguments) {
            return Err(io::Error::other("not a question that the scanner knows"));
        }
        let len = u8::try_from(name.len()).map_err(io::Error::other)?;
        self.enqueue(&[&[len], name.as_bytes(), &arguments], seat)
            .map(|(_, rx)| rx)
    }

    // Assign correlation numbers in wire order, even with concurrent callers.
    fn enqueue(
        &self,
        parts: &[&[u8]],
        seat: Option<OwnedSemaphorePermit>,
    ) -> io::Result<(u64, oneshot::Receiver<Bytes>)> {
        let mut next = self.0.next.lock();
        let number = *next;
        let following = number
            .checked_add(1)
            .ok_or_else(|| io::Error::other("number exhausted"))?;
        let question = frame(number, parts)?;
        let (answer, rx) = oneshot::channel();
        let mut waiting = self.0.waiting.lock();
        self.0
            .questions
            .send(question)
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        waiting.insert(number, (answer, seat));
        if self.screened() {
            self.0.peak.fetch_max(waiting.len(), Ordering::Relaxed);
        }
        *next = following;
        Ok((number, rx))
    }

    /// Outstanding frames, high water mark and refusals on this process's
    /// own connection. A remote front cannot attest to the back's condition.
    pub fn scan_pressure(&self) -> Option<(usize, usize, u64)> {
        self.screened().then(|| {
            (
                self.0.waiting.lock().len(),
                self.0.peak.load(Ordering::Relaxed),
                self.0.full.load(Ordering::Relaxed),
            )
        })
    }

    pub(crate) fn screened(&self) -> bool {
        self.0.room.is_some()
    }

    /// How many questions there can be at the same time, if there is a scanner.
    pub(crate) fn at_once(&self) -> Option<usize> {
        self.0.at_once
    }

    /// Have something done for a server on another machine: `question` is what it sent,
    /// without the number. A screened request occupies its slot until the
    /// reply arrives, even if the remote client disconnects in the meantime.
    pub(crate) async fn pass_on(&self, front: Option<u8>, question: &[u8]) -> io::Result<Bytes> {
        struct Waiting<'a>(&'a Inner, u64);
        impl Drop for Waiting<'_> {
            fn drop(&mut self) {
                if self.0.room.is_none() {
                    self.0.waiting.lock().remove(&self.1);
                }
            }
        }
        let seat = self.seat().await?;
        let asked_by = front.map(link::asked_by);
        let (number, answer) = self.enqueue(&[asked_by.as_slice(), question], seat)?;
        let _waiting = Waiting(&self.0, number);
        answer.await.map_err(io::Error::other)
    }

    /// Have something done, and wait for the result.
    async fn run<T: DeserializeOwned>(
        &self,
        name: &str,
        arguments: &impl Serialize,
    ) -> io::Result<T> {
        let answer = self.ask_from(self.seat().await?, name, arguments)?.await;
        understood(&answer.map_err(io::Error::other)?)
    }

    /// The same, for a thread that may be held up.
    fn run_blocking<T: DeserializeOwned>(
        &self,
        name: &str,
        arguments: &impl Serialize,
    ) -> io::Result<T> {
        let until = Instant::now() + ROOM_WITHIN;
        let seat = loop {
            match &self.0.room {
                None => break None,
                Some([room, _]) => match room.clone().try_acquire_owned() {
                    Ok(seat) => break Some(seat),
                    Err(_) if Instant::now() >= until => return Err(self.is_full()),
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                },
            }
        };
        let answer = self.ask_from(seat, name, arguments)?.blocking_recv();
        understood(&answer.map_err(io::Error::other)?)
    }

    /// The first question: whether the store can be used.
    pub async fn ready(&self) -> Result<(), String> {
        let ready: io::Result<Result<(), String>> = self.run("ready", &()).await;
        ready.map_err(|e| e.to_string())?
    }

    /// From now on, ask now and then whether the porter is still there. If it doesn't answer
    /// anything any more, call `lost`. Call it on the async runtime, after [`Self::ready`].
    pub fn keep_in_touch(&self, lost: impl FnOnce() + Send + 'static) -> io::Result<()> {
        self.0.pulse.watch(lost)?;
        let porter = Arc::downgrade(&self.0);
        tokio::spawn(async move {
            while let Some(porter) = porter.upgrade() {
                // If there is no place left for a question, there are others to be answered.
                let _ = Self(porter).tell("ready", &());
                tokio::time::sleep(BEAT_EVERY).await;
            }
        });
        Ok(())
    }

    /// The server is about to listen to strangers. From then on, it gets less.
    pub async fn open_for_business(&self) -> Result<(), String> {
        let done: io::Result<()> = self.run("open", &()).await;
        done.map_err(|e| e.to_string())
    }

    /// An administrator is at work, with this token. Without one, nobody gets
    /// to read whole lists. Returns whether the porter sees one, too.
    pub async fn show(&self, token: &str) -> bool {
        let shown = self.run("show", &token).await;
        shown.unwrap_or_else(|e| {
            tracing::error!(error = %e, "cannot say who is at work");
            false
        })
    }

    /// Have the security contacts told about accounts that nobody uses. The
    /// porter looks at them itself, and finds the words.
    pub fn tell_of_unused(&self, found: &UnusedAccounts) {
        if let Err(e) = self.tell("unused", found) {
            tracing::error!(error = %e, "cannot write to the security contacts");
        }
    }

    /// See [`crate::mail::Mailer::swap_counts`].
    pub async fn swap_counts(&self, elsewhere: Vec<Sent>, most: usize) -> Vec<Sent> {
        let swapped = self.run("swap_counts", &(elsewhere, most)).await;
        swapped.unwrap_or_else(|e| {
            tracing::error!(error = %e, "cannot count e-mails together with other instances");
            Vec::new()
        })
    }

    /// See [`crate::mail::Mailer::drain`].
    pub async fn drain(&self, limit: Duration) {
        let done: io::Result<()> = self.run("drain", &limit.as_millis()).await;
        if let Err(e) = done {
            tracing::error!(error = %e, "cannot wait for e-mails");
        }
    }
}

#[async_trait]
impl AlertSink for Client {
    fn deliver(&self, alert: Alert) {
        if let Err(e) = self.tell("deliver", &alert) {
            tracing::error!(error = %e, alert = alert.kind.code(), "cannot send an alert");
        }
    }

    async fn try_deliver(&self, alert: Alert) -> bool {
        let is_on_its_way = self.run("deliver", &alert).await;
        is_on_its_way.unwrap_or_else(|e| {
            tracing::error!(error = %e, alert = alert.kind.code(), "cannot send an alert");
            false
        })
    }
}

/// Failed look-ups are errors here, as they are there.
type Looked<T> = Result<T, String>;

impl PasswordScreen for Client {
    fn near(&self, prefix: u32) -> io::Result<Option<Near>> {
        let near: Looked<_> = self.run_blocking("near", &prefix)?;
        near.map_err(io::Error::other)
    }

    fn edition(&self) -> io::Result<Option<String>> {
        let edition: Looked<_> = self.run_blocking("edition", &())?;
        edition.map_err(io::Error::other)
    }
}

// ---------------------------------------------------------------------------
// The porter's side
// ---------------------------------------------------------------------------

tokio::task_local! {
    /// Which of the machines in front of this one wants something, if it is one of those.
    static ASKED_BY: Option<u8>;
}

/// The same, for whoever is doing it.
pub(crate) fn asked_by() -> Option<u8> {
    ASKED_BY.try_with(|front| *front).ok().flatten()
}

/// Whoever does what the server asks for.
#[async_trait]
pub trait Errands: Send + Sync + 'static {
    /// The result as JSON, or nothing if the server has no business asking.
    async fn run(&self, name: &str, arguments: &[u8]) -> Option<Bytes>;
}

/// Instead of a result, if there was a mistake in the porter. No result looks like that.
const MISTAKE: &[u8] = b"\"mistake\"";

fn understood<T: DeserializeOwned>(answer: &[u8]) -> io::Result<T> {
    if answer == MISTAKE {
        return Err(io::Error::other(iams_fault::Fault));
    }
    Ok(serde_json::from_slice(answer)?)
}

/// A result, to be sent.
pub fn result(result: &impl Serialize) -> Option<Bytes> {
    let json = serde_json::to_vec(result).map(Zeroizing::new);
    json.inspect_err(|e| tracing::error!(error = %e, "cannot pass on a result"))
        .ok()
}

/// Whether this has the form of a question, which begins with the name of the errand. Who has
/// asked is for others to say.
pub(crate) fn is_question(question: &[u8]) -> bool {
    let (None, question) = link::who_asks(question) else {
        return false;
    };
    let named = question.split_first();
    let name = named.and_then(|(len, rest)| rest.get(..usize::from(*len)));
    name.is_some_and(|name| str::from_utf8(name).is_ok())
}

/// Arguments that make sense.
pub fn arguments<'a, T: Deserialize<'a>>(json: &'a [u8]) -> Option<T> {
    serde_json::from_slice(json).ok()
}

/// The restricted Porter has exactly one scanner and one outstanding
/// operation. Recheck frame numbering independently, and close on an
/// unauthorized method instead of waiting for a reply that will never come.
/// These endpoints acknowledge writes. They never return records.
pub(crate) async fn serve_restricted(line: UnixStream, errands: &impl Errands) -> io::Result<()> {
    serve_scoped(line, errands, 1024).await
}

/// A single correlated exchange with a role-specific answer limit.
/// The evidence-only Porter can also return a bounded signed record.
pub(crate) async fn serve_scoped(
    line: UnixStream,
    errands: &impl Errands,
    max_reply: usize,
) -> io::Result<()> {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let mut line = BufReader::new(line);
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    for expected in 0..u64::MAX {
        if line.fill_buf().await?.is_empty() {
            return Ok(());
        }
        let turn = async {
            let (number, question) = receive(&mut line, LONGEST_QUESTION)
                .await?
                .ok_or_else(invalid)?;
            if number != expected {
                return Err(invalid());
            }
            let (_, asked) = link::who_asks(&question);
            let (&len, rest) = asked.split_first().ok_or_else(invalid)?;
            let (name, args) = rest.split_at_checked(len.into()).ok_or_else(invalid)?;
            let name = str::from_utf8(name).map_err(|_| invalid())?;
            let result = errands.run(name, args).await.ok_or_else(invalid)?;
            if result.len() > max_reply {
                return Err(invalid());
            }
            line.write_all(&frame(number, &[&result])?).await
        };
        tokio::time::timeout(Duration::from_secs(15), turn)
            .await
            .map_err(|_| io::ErrorKind::TimedOut)??;
    }
    Err(invalid())
}

/// Do what the server asks for, until it is gone. The error is that it makes no
/// sense any more.
pub async fn serve(line: UnixStream, errands: Arc<impl Errands>) -> io::Result<()> {
    let (from, to) = line.into_split();
    let (answers, to_send) = mpsc::unbounded_channel();
    let writing = write_all(to_send, tokio::io::BufWriter::new(to));
    let room = Arc::new(Semaphore::new(AT_ONCE));
    // Whatever is still going on when this ends is given up.
    let mut under_way = tokio::task::JoinSet::new();
    let reading = async move {
        let mut from = tokio::io::BufReader::new(from);
        let nonsense = || io::Error::new(io::ErrorKind::InvalidData, "not a question");
        while let Some((number, question)) = receive(&mut from, LONGEST_QUESTION).await? {
            let (front, asked) = link::who_asks(&question);
            let (len, rest) = asked.split_first().ok_or_else(nonsense)?;
            let (name, arguments) = rest.split_at_checked(*len as usize).ok_or_else(nonsense)?;
            let name = String::from_utf8(name.to_vec()).map_err(|_| nonsense())?;
            let arguments = question.len() - arguments.len()..;
            let seat = room.clone().acquire_owned().await;
            let (errands, answers) = (errands.clone(), answers.clone());
            while under_way.try_join_next().is_some() {}
            under_way.spawn(async move {
                let done = errands.run(&name, &question[arguments]);
                let done = ASKED_BY.scope(front, iams_fault::contained(done)).await;
                let done = done.unwrap_or_else(|_| Some(Zeroizing::new(MISTAKE.to_vec())));
                if let Some(result) = done
                    && let Ok(answer) = frame(number, &[&result])
                {
                    // Nobody is there any more otherwise.
                    let _ = answers.send(answer);
                }
                drop(seat);
            });
        }
        Ok(())
    };
    let ended = tokio::select! {
        read = reading => read,
        written = writing => written,
    };
    // A server that ends may still have been asking for something, or waiting for
    // an answer.
    ended.or_else(|e| match e.kind() {
        io::ErrorKind::InvalidData => Err(e),
        _ => Ok(()),
    })
}

/// The store, once for each side.
macro_rules! store {
    ($($name:ident($($arg:ident: $ty:ty),*) -> $out:ty = [$($own:ty),*] ($($pass:expr),*);)*) => {
        #[async_trait]
        impl Store for Client {
            $(async fn $name(&self, $($arg: $ty),*) -> Result<$out, StoreError> {
                let result = self.run(stringify!($name), &($(&$arg,)*)).await;
                result.unwrap_or_else(|e| Err(match e.kind() {
                    io::ErrorKind::WouldBlock => StoreError::Busy,
                    _ => StoreError::Backend(e.to_string()),
                }))
            })*
        }

        #[cfg(test)]
        const ALL_METHODS: &[&str] = &[$(stringify!($name)),*];

        pub(crate) fn store_schema(name: &str, json: &[u8]) -> bool {
            match name {
                $(stringify!($name) => crate::scanner::canonical::<($($own,)*)>(json),)*
                _ => false,
            }
        }

        /// Do something with `store`. Nothing if there is no such function, or
        /// the arguments are not for it.
        pub async fn use_store(store: &dyn Store, name: &str, json: &[u8]) -> Option<Bytes> {
            match name {
                $(stringify!($name) => {
                    let ($($arg,)*): ($($own,)*) = arguments(json)?;
                    result(&store.$name($($pass),*).await)
                })*
                _ => None,
            }
        }
    };
}

/// All functions of the store for `$use`: the name, what it takes, what it returns, and how
/// somebody passes on what they got.
macro_rules! store_functions {
    ($use:ident) => {
        $use! {
            create_tenant(tenant: Tenant) -> () = [Tenant](tenant);
            tenant(id: TenantId) -> Option<Tenant> = [TenantId](id);
            tenant_by_slug(slug: &str) -> Option<Tenant> = [String](&slug);
            list_tenants() -> Vec<Tenant> = []();
            create_user(user: User) -> () = [User](user);
            user(id: UserId) -> Option<User> = [UserId](id);
            user_by_username(tenant: TenantId, username: &str) -> Option<User> =
                [TenantId, String](tenant, &username);
            update_user(user: User) -> () = [User](user);
            reserve_login_attempt(user: UserId, from: Browser, now: u64, policy: &LockoutPolicy)
                -> LoginGate = [UserId, Browser, u64, LockoutPolicy](user, from, now, &policy);
            fail_login_attempt(
                user: UserId, from: Browser, wrong: Wrong, now: u64, policy: &LockoutPolicy
            ) -> Option<User> =
                [UserId, Browser, Wrong, u64, LockoutPolicy](user, from, wrong, now, &policy);
            release_login_attempt(user: UserId, from: Browser) -> () = [UserId, Browser](user, from);
            count_for_nobody(now: u64) -> () = [u64](now);
            hold_back(user: UserId, now: u64) -> bool = [UserId, u64](user, now);
            record_login_success(user: UserId, from: Browser, now: u64) -> () =
                [UserId, Browser, u64](user, from, now);
            list_users(tenant: TenantId) -> Vec<User> = [TenantId](tenant);
            find_users(tenant: TenantId, text: &str, after: Option<&str>, most: usize) -> FoundUsers =
                [TenantId, String, Option<String>, usize](tenant, &text, after.as_deref(), most);
            idle_users(then: u64, after: Option<UserId>, most: usize) -> IdleUsers =
                [u64, Option<UserId>, usize](then, after, most);
            create_role(role: Role) -> () = [Role](role);
            role_by_name(tenant: TenantId, name: &str) -> Option<Role> =
                [TenantId, String](tenant, &name);
            update_role(role: Role) -> () = [Role](role);
            list_roles(tenant: TenantId) -> Vec<Role> = [TenantId](tenant);
            create_client(client: OAuthClient) -> () = [OAuthClient](client);
            client(client_id: &str) -> Option<OAuthClient> = [String](&client_id);
            update_client(client: OAuthClient) -> () = [OAuthClient](client);
            list_clients(tenant: TenantId) -> Vec<OAuthClient> = [TenantId](tenant);
            create_pending(pending: PendingAuthorization) -> () = [PendingAuthorization](pending);
            pending(id: &str) -> Option<PendingAuthorization> = [String](&id);
            update_pending(pending: PendingAuthorization) -> () = [PendingAuthorization](pending);
            take_pending(id: &str) -> Option<PendingAuthorization> = [String](&id);
            put_code(code: AuthCode) -> () = [AuthCode](code);
            redeem_code(code_hash: &str) -> Redemption<AuthCode> = [String](&code_hash);
            put_refresh(token: RefreshToken) -> () = [RefreshToken](token);
            refresh(token_hash: &str) -> Option<RefreshToken> = [String](&token_hash);
            consume_refresh(token_hash: &str) -> Redemption<RefreshToken> = [String](&token_hash);
            family_marked(mark: &str) -> Option<RefreshToken> = [String](&mark);
            revoke_family(family_id: &str, now: u64) -> usize = [String, u64](&family_id, now);
            revoke_user_tokens(user: UserId) -> usize = [UserId](user);
            create_change_request(request: ChangeRequest) -> () = [ChangeRequest](request);
            change_request(id: &str) -> Option<ChangeRequest> = [String](&id);
            list_change_requests(tenant: TenantId) -> Vec<ChangeRequest> = [TenantId](tenant);
            delete_change_request(id: &str) -> bool = [String](&id);
            first_time(what: &str, purpose: &str, until: u64, now: u64) -> bool =
                [String, String, u64, u64](&what, &purpose, until, now);
            spend(budget: &str, most: u32, secs: u64, now: u64) -> Option<u64> =
                [String, u32, u64, u64](&budget, most, secs, now);
            tell_instances(body: &str, now: u64) -> () = [String, u64](&body, now);
            told_instances(after: i64, since: u64, most: u32) -> Vec<InstanceMessage> =
                [i64, u64, u32](after, since, most);
            keep_audit_end(log: &str, body: &str, now: u64) -> () = [String, String, u64](&log, &body, now);
            audit_ends() -> Vec<String> = []();
            list_records(kind: RecordKind, after: Option<&str>, most: usize) -> Vec<Listed> =
                [RecordKind, Option<String>, usize](kind, after.as_deref(), most);
            tell_keepers(body: &str, now: u64) -> () = [String, u64](&body, now);
            told_keepers(after: i64, most: u32) -> Vec<InstanceMessage> = [i64, u32](after, most);
            show_keeper(name: &str, body: &str, now: u64) -> () = [String, String, u64](&name, &body, now);
            keepers() -> Vec<String> = []();
            give_order(body: &str, now: u64) -> () = [String, u64](&body, now);
            orders(most: u32) -> Vec<String> = [u32](most);
            purge_expired(now: u64) -> usize = [u64](now);
            ping() -> () = []();
        }
    };
}
pub(crate) use store_functions;

store_functions!(store);

#[cfg(test)]
mod tests {
    use super::*;
    use iams_core::MemoryStore;

    #[derive(Debug)]
    struct OnlyStore(MemoryStore);

    #[async_trait]
    impl Errands for OnlyStore {
        async fn run(&self, name: &str, arguments: &[u8]) -> Option<Bytes> {
            use_store(&self.0, name, arguments).await
        }
    }

    fn connected() -> (Client, oneshot::Receiver<String>) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        tokio::spawn(serve(theirs, Arc::new(OnlyStore(MemoryStore::new()))));
        let (lost, why) = oneshot::channel();
        let client = Client::new(ours, |e| {
            let _ = lost.send(e);
        });
        (client, why)
    }

    #[tokio::test]
    async fn a_store_behind_a_line_is_as_good_as_any() {
        iams_core::conformance::run(|| async { Arc::new(connected().0) as Arc<dyn Store> }).await;
    }

    /// Instances that wait for their keys send them. The server has nothing to do with those.
    #[tokio::test]
    async fn no_letters_go_this_way() {
        let server = connected().0;
        assert!(server.send_letter("give me the keys", 1).await.is_err());
        assert!(server.letters(5).await.is_err());
    }

    /// Even if there is nothing else to ask. Otherwise its silence would mean nothing.
    #[tokio::test(start_paused = true)]
    async fn the_porter_is_asked_now_and_then_whether_it_is_still_there() {
        #[derive(Debug, Default)]
        struct Counts(AtomicU64);
        #[async_trait]
        impl Errands for Counts {
            async fn run(&self, name: &str, _: &[u8]) -> Option<Bytes> {
                assert_eq!(name, "ready");
                self.0.fetch_add(1, Ordering::SeqCst);
                result(&Ok::<_, StoreError>(()))
            }
        }
        let (ours, theirs) = UnixStream::pair().unwrap();
        let counts = Arc::new(Counts::default());
        tokio::spawn(serve(theirs, counts.clone()));
        let client = Client::new(ours, |_| ());
        client.keep_in_touch(|| ()).unwrap();
        tokio::time::sleep(BEAT_EVERY * 10).await;
        let times = counts.0.load(Ordering::SeqCst);
        assert!((3..=11).contains(&times), "{times}");
    }

    /// Nobody waits for an answer that never comes, and nobody takes it for one.
    #[tokio::test]
    async fn a_mistake_in_the_porter_costs_one_answer() {
        #[derive(Debug)]
        struct Clumsy;
        #[async_trait]
        impl Errands for Clumsy {
            async fn run(&self, name: &str, _: &[u8]) -> Option<Bytes> {
                assert_eq!(name, "ping", "on purpose");
                result(&Ok::<_, StoreError>(()))
            }
        }
        let (ours, theirs) = UnixStream::pair().unwrap();
        tokio::spawn(serve(theirs, Arc::new(Clumsy)));
        let client = Client::new(ours, |_| ());
        let lost = tokio::time::timeout(Duration::from_secs(20), client.list_tenants());
        let lost = lost.await.expect("it says so").unwrap_err();
        assert!(lost.to_string().contains("mistake"), "{lost}");
        assert!(client.purge_expired(1).await.is_err());
        assert!(client.run::<()>("drain", &1).await.is_err());
        assert!(client.run::<String>("anything", &1).await.is_err());
        client.ping().await.unwrap();
    }

    #[tokio::test]
    async fn scanner_matches_the_typed_encoder_for_every_store_method() {
        use std::collections::BTreeSet;
        type Seen = Arc<Mutex<BTreeSet<String>>>;
        struct Observed(MemoryStore, Seen);

        #[async_trait]
        impl Errands for Observed {
            async fn run(&self, name: &str, arguments: &[u8]) -> Option<Bytes> {
                let private = matches!(
                    name,
                    "list_records"
                        | "keep_audit_end"
                        | "audit_ends"
                        | "tell_keepers"
                        | "told_keepers"
                        | "show_keeper"
                        | "keepers"
                        | "give_order"
                        | "orders"
                );
                if crate::scanner::schema(name, arguments) == private {
                    self.1.lock().insert(format!("wrong decision for {name}"));
                }
                let mut extra = arguments.to_vec();
                extra.push(b' ');
                if crate::scanner::schema(name, &extra) {
                    self.1.lock().insert(format!("noncanonical {name}"));
                }
                self.1.lock().insert(name.to_string());
                use_store(&self.0, name, arguments).await
            }
        }

        let seen = Seen::default();
        // The generic store suite does not exercise this counter.
        let (ours, theirs) = UnixStream::pair().unwrap();
        tokio::spawn(serve(
            theirs,
            Arc::new(Observed(MemoryStore::new(), seen.clone())),
        ));
        Client::new(ours, |_| {}).count_for_nobody(1).await.unwrap();
        iams_core::conformance::run(|| {
            let seen = seen.clone();
            async move {
                let (ours, theirs) = UnixStream::pair().unwrap();
                tokio::spawn(serve(theirs, Arc::new(Observed(MemoryStore::new(), seen))));
                Arc::new(Client::new(ours, |_| {})) as Arc<dyn Store>
            }
        })
        .await;
        assert_eq!(
            *seen.lock(),
            ALL_METHODS.iter().map(|n| n.to_string()).collect()
        );
    }

    #[tokio::test]
    async fn questions_do_not_wait_for_each_other() {
        struct Slow;
        #[async_trait]
        impl Errands for Slow {
            async fn run(&self, _: &str, millis: &[u8]) -> Option<Bytes> {
                let millis: u64 = arguments(millis)?;
                tokio::time::sleep(Duration::from_millis(millis)).await;
                result(&millis)
            }
        }
        let (ours, theirs) = UnixStream::pair().unwrap();
        tokio::spawn(serve(theirs, Arc::new(Slow)));
        let client = Client::new(ours, |_| ());
        let wait = async |millis: u64| client.run::<u64>("wait", &millis).await.unwrap();
        let slow = wait(30_000);
        let quick = async {
            for millis in [20, 0, 10] {
                assert_eq!(wait(millis).await, millis);
            }
        };
        tokio::select! {
            _ = slow => panic!("the others waited for it"),
            () = quick => {}
        }
        // Whoever gives up waiting leaves nothing behind but the number.
        assert_eq!(client.0.waiting.lock().len(), 1);
    }

    #[tokio::test]
    async fn what_makes_no_sense_ends_the_conversation() {
        // Too long, too short, and a name that is longer than the message.
        let long = u32::try_from(LONGEST_QUESTION + 1).unwrap().to_le_bytes();
        let short = 7u32.to_le_bytes();
        let nameless = frame(1, &[&[200], b"abc"]).unwrap();
        let empty = frame(1, &[]).unwrap();
        for bytes in [&long[..], &short, &nameless, &empty] {
            let (mut ours, theirs) = UnixStream::pair().unwrap();
            let store = Arc::new(OnlyStore(MemoryStore::new()));
            let served = tokio::spawn(serve(theirs, store));
            ours.write_all(bytes).await.unwrap();
            let ended = served.await.unwrap().unwrap_err();
            assert_eq!(ended.kind(), io::ErrorKind::InvalidData, "{bytes:?}");
        }
        // Without an answer, the other side finds out that nobody is there.
        let (ours, theirs) = UnixStream::pair().unwrap();
        drop(theirs);
        let (lost, why) = oneshot::channel();
        let _client = Client::new(ours, |e| lost.send(e).unwrap());
        assert_eq!(why.await.unwrap(), "it has ended");
    }

    #[tokio::test]
    async fn what_is_too_long_is_refused_and_nothing_else_breaks() {
        let (client, _why) = connected();
        let name = "x".repeat(LONGEST_QUESTION);
        let err = client.tenant_by_slug(&name).await.unwrap_err();
        assert!(matches!(err, StoreError::Backend(_)), "{err}");
        assert_eq!(client.tenant_by_slug("acme").await, Ok(None));
    }
    #[tokio::test]
    async fn screening_has_bounded_admission_even_after_cancellation() {
        let (line, _other) = UnixStream::pair().unwrap();
        let client = Client::with_screening(line, Some(SCREENED), |_| {});
        for _ in 0..SCREENED {
            drop(client.ask("ping", &()).unwrap());
        }
        assert_eq!(
            client.ask("ping", &()).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(*client.0.next.lock(), SCREENED as u64);
        assert_eq!(client.scan_pressure(), Some((SCREENED, SCREENED, 1)));
    }

    fn an_alert() -> Alert {
        Alert {
            to: "user@example.test".into(),
            tenant: TenantId::generate(),
            user: UserId::generate(),
            username: "user".into(),
            organisation: "example".into(),
            kind: iams_oidc::alert::AlertKind::NewSignIn,
            at: 1,
            ip: None,
            from_known_network: false,
            user_agent: None,
            link: "https://id.example/security/alert?t=v1.abc".into(),
        }
    }

    /// Reads questions, and answers when it is told to.
    async fn answer(line: &mut UnixStream, times: usize) -> Vec<String> {
        let mut names = Vec::new();
        for _ in 0..times {
            let (number, question) = receive(line, LONGEST_QUESTION).await.unwrap().unwrap();
            let len = usize::from(question[0]);
            names.push(String::from_utf8(question[1..=len].to_vec()).unwrap());
            let answer = frame(number, &[b"{\"Ok\":null}"]).unwrap();
            line.write_all(&answer).await.unwrap();
        }
        names
    }

    #[tokio::test]
    async fn a_question_waits_for_a_place_and_an_alert_has_one() {
        let (line, mut other) = UnixStream::pair().unwrap();
        let client = Client::with_screening(line, Some(SCREENED), |_| {});
        for _ in 0..SCREENED {
            drop(client.ask("ping", &()).unwrap());
        }
        // Somebody who keeps the server busy must not keep the owner from hearing of it.
        client.deliver(an_alert());
        client.tell_of_unused(&UnusedAccounts::default());
        let waiting = tokio::spawn({
            let client = client.clone();
            async move { client.ping().await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waiting.is_finished());
        assert_eq!(*client.0.next.lock(), SCREENED as u64 + 2);
        let names = answer(&mut other, SCREENED + 3).await;
        assert_eq!(names[SCREENED..], ["deliver", "unused", "ping"]);
        assert_eq!(waiting.await.unwrap(), Ok(()));
        assert_eq!(client.scan_pressure(), Some((0, SCREENED + 2, 0)));
    }

    #[tokio::test]
    async fn nobody_waits_for_a_place_for_ever() {
        let (line, other) = UnixStream::pair().unwrap();
        let client = Client::with_screening(line, Some(SCREENED), |_| {});
        for _ in 0..SCREENED {
            drop(client.ask("ping", &()).unwrap());
        }
        let refused = tokio::time::timeout(ROOM_WITHIN * 3, client.ping()).await;
        assert_eq!(refused, Ok(Err(StoreError::Busy)));
        assert_eq!(client.scan_pressure().unwrap().2, 1);
        // The connection breaks while somebody waits.
        let waits = client.ping();
        let breaks = async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            drop(other);
        };
        let (refused, ()) = tokio::join!(waits, breaks);
        assert!(matches!(refused, Err(StoreError::Backend(_))));
    }

    /// The scanner would end the service because of it.
    #[tokio::test]
    async fn what_the_scanner_refuses_is_an_error_for_one_request() {
        let (line, mut other) = UnixStream::pair().unwrap();
        let client = Client::with_screening(line, Some(SCREENED), |_| {});
        let asks = async {
            let refused = client.client(&"x".repeat(600 * 1024)).await;
            assert!(matches!(refused, Err(StoreError::Backend(_))));
            assert!(!client.show(&"x".repeat(9000)).await);
        };
        // Nobody answers, in case that they are sent.
        tokio::time::timeout(ROOM_WITHIN, asks).await.unwrap();
        let (done, names) = tokio::join!(client.ping(), answer(&mut other, 1));
        assert_eq!((done, names), (Ok(()), vec!["ping".to_string()]));
        assert_eq!(client.scan_pressure(), Some((0, 1, 0)));
    }
}
