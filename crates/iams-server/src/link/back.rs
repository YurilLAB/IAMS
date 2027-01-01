//! The back machine's end of the connection.
//!
//! By the time that a front gets in, the start is over, and the key keeper and the
//! porter take nobody's word any more. What a front asks is passed on to them as it is:
//! they have to cope with everything that somebody may ask who has taken over a server.
//! This process only sees to it that
//!
//! * nobody else gets in, and each front once;
//! * only whole questions get there, and whoever leaves in the middle leaves nothing
//!   behind that would confuse the next one;
//! * key keeper and porter know which front it is that asks.
//!
//! Several fronts take turns, so that one which was taken over can't keep the others waiting for
//! longer than it takes to answer what it has asked already. It gets no more lines because there
//! are others.
//!
//! Key keeper and porter stay when a front goes, so nobody gets another try at anything
//! by connecting once more.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use iams_audit::{Event, Outcome, Recorder};
use iams_core::{Clock, SystemClock};
use iams_crypto::{hash, random};
use iams_fault::Mutex;
use iams_oidc::defence::{FRONT_CONNECTED, FRONT_GONE, FRONT_REFUSED};
use serde_json::Value;
use tokio::io::{AsyncWriteExt, BufReader, BufWriter};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::{JoinSet, spawn_blocking};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use super::frames::{self, hear, say};
use super::{
    CLOCKS_SECS, Hello, LANGUAGE, LinkKey, Opening, Peer, Reception, SILENCE, Sign, VERSION,
    Welcome, What,
};
use crate::errands;
use crate::keeper::{self, Reporter};
use crate::runtime::Found;

/// Until somebody has shown who they are, and what for they are here.
const INTRODUCED_WITHIN: Duration = Duration::from_secs(5);
/// So many at the same time. Those who have are not among them.
const MOST_STRANGERS: usize = 256;
/// More of them are on record together.
const STRANGERS_EVERY: Duration = Duration::from_secs(60);
/// Questions for the porter that a front can have under way.
const MOST_ERRANDS: usize = 1024;
/// A front that doesn't take its answers gets no more of them, in bytes.
const MOST_UNREAD: usize = 64 * 1024 * 1024;
/// It takes one within this time.
const TAKEN_WITHIN: Duration = Duration::from_secs(60);

type Stream = TlsStream<TcpStream>;

/// What every front gets to know.
#[derive(Debug, Clone)]
pub struct Notes {
    /// Of the configuration (see [`super::view`]).
    pub config: Value,
    /// By this, it recognises whoever may read its numbers.
    pub metrics: Option<String>,
    /// What the start has found out.
    pub found: Found,
}

/// Those who do the work.
#[derive(Debug, Clone)]
pub struct Workers {
    /// The key keeper.
    pub keeper: keeper::Client,
    /// The porter.
    pub porter: errands::Client,
}

struct Office {
    fronts: Vec<Peer>,
    notes: Notes,
    started: keeper::Started,
    workers: Workers,
    own: Reporter,
    /// Lines for these.
    passwords: usize,
    /// Those with such a question wait here, and get their turn in the order in which they came.
    /// The lines to the key keeper are for whoever is quickest.
    turns: Arc<Semaphore>,
    /// One for each of them, while it is there.
    sessions: Mutex<Vec<Option<Arc<Session>>>>,
    strangers: Mutex<Strangers>,
}

/// A front that is connected.
#[derive(Debug)]
struct Session {
    /// Which of them.
    front: u8,
    token: String,
    from: SocketAddr,
    over: watch::Sender<bool>,
    lines: Mutex<HashMap<What, usize>>,
}

#[derive(Debug, Default)]
struct Strangers {
    told_at: Option<Instant>,
    since_then: u32,
}

impl Strangers {
    /// How many there are to tell of now, if it is time for that.
    fn another(&mut self, now: Instant) -> Option<u32> {
        self.since_then = self.since_then.saturating_add(1);
        let is_time = |at: Instant| now.saturating_duration_since(at) >= STRANGERS_EVERY;
        if !self.told_at.is_none_or(is_time) {
            return None;
        }
        self.told_at = Some(now);
        Some(std::mem::take(&mut self.since_then))
    }
}

impl fmt::Debug for Office {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Office").finish_non_exhaustive()
    }
}

/// Threads that may be waiting for the key keeper at the same time.
pub fn waiting_threads(at_once: usize, fronts: usize) -> usize {
    // For each front two more lines, those of the one before it, which has just gone, and what
    // this process itself has to say.
    at_once + 4 * fronts + 16
}

/// Serve these `fronts` until somebody asks to stop. Everything that belongs to a start
/// has to be over.
pub async fn serve(
    listener: std::net::TcpListener,
    key: &LinkKey,
    fronts: &[Peer],
    (workers, held): (Workers, &crate::runtime::Held),
    notes: Notes,
    stop: impl Future<Output = ()>,
) -> Result<(), String> {
    let text = |e: io::Error| e.to_string();
    let own = workers.keeper.own().cloned();
    let own = own.ok_or("the key keeper expects no other machines")?;
    let tls = super::accepts(key, fronts).map_err(|e| e.to_string())?;
    let tls = TlsAcceptor::from(Arc::new(tls));
    listener.set_nonblocking(true).map_err(text)?;
    let listener = TcpListener::from_std(listener).map_err(text)?;
    let passwords = workers.keeper.hard_at_once();
    let office = Arc::new(Office {
        fronts: fronts.to_vec(),
        notes,
        started: keeper::Started::of(held),
        passwords,
        turns: Arc::new(Semaphore::new(passwords)),
        workers,
        own,
        sessions: Mutex::new(vec![None; fronts.len()]),
        strangers: Mutex::default(),
    });
    let room = Arc::new(Semaphore::new(MOST_STRANGERS));
    let mut stop = std::pin::pin!(stop);
    loop {
        let (tcp, from) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(e) => {
                    tracing::warn!(error = %e, "cannot take a connection from a front machine");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            () = &mut stop => break,
        };
        let Ok(seat) = room.clone().try_acquire_owned() else {
            continue;
        };
        let (office, tls) = (office.clone(), tls.clone());
        tokio::spawn(async move {
            let _ = tcp.set_nodelay(true);
            let introduced = timeout(INTRODUCED_WITHIN, office.introduced(&tls, tcp, from)).await;
            drop(seat);
            if let Ok(Some((front, opening, stream))) = introduced {
                office.receive(front, opening, stream, from).await;
            }
        });
    }
    tracing::info!("shutting down");
    for session in office.sessions.lock().iter_mut().filter_map(Option::take) {
        session.over.send_replace(true);
    }
    Ok(())
}

impl Office {
    /// Who that is, and what they want. Whoever isn't one of the fronts hears nothing.
    async fn introduced(
        self: &Arc<Self>,
        tls: &TlsAcceptor,
        tcp: TcpStream,
        from: SocketAddr,
    ) -> Option<(u8, Opening, Stream)> {
        let mut stream = match tls.accept(tcp).await {
            Ok(stream) => stream,
            Err(e) => {
                // Something that only looks whether anybody is there.
                if !frames::is_over(&e) {
                    let shown = e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>());
                    let why = match shown {
                        Some(rustls::Error::InvalidCertificate(_)) => {
                            "showed another key than theirs"
                        }
                        _ => "did not show who it is",
                    };
                    self.refused(None, from.ip(), why).await;
                }
                return None;
            }
        };
        let shown = stream.get_ref().1.peer_certificates()?.first()?;
        let front = u8::try_from(super::whose(&self.fronts, shown)?).ok()?;
        let opening = hear(&mut stream, frames::LONGEST).await.ok()?;
        Some((front, opening, stream))
    }

    /// What this one is called.
    fn name(&self, front: u8) -> String {
        let peer = self.fronts.get(usize::from(front));
        peer.map_or_else(String::new, Peer::to_string)
    }

    async fn refused(self: &Arc<Self>, front: Option<u8>, from: IpAddr, why: &str) {
        let times = self.strangers.lock().another(Instant::now());
        let Some(times) = times else {
            return;
        };
        tracing::warn!(%from, "a connection that is only for front machines was refused: it {why}");
        let mut event = Event::new("system", FRONT_REFUSED, Outcome::Denied)
            .ip(Some(from.to_string()))
            .detail("why", why)
            .detail("times", times);
        if let Some(front) = front {
            event = event.target(self.name(front));
        }
        self.record(event).await;
    }

    async fn record(self: &Arc<Self>, event: Event) {
        let office = self.clone();
        let recorded = spawn_blocking(move || office.own.record(event)).await;
        if let Ok(Err(e)) = recorded {
            tracing::error!(error = %e, "cannot record what happens with a front machine");
        }
    }

    async fn alarm(self: &Arc<Self>, front: u8, tried_to: &'static str) {
        let office = self.clone();
        let _ = spawn_blocking(move || office.own.alarm_by(Some(front), tried_to)).await;
    }

    async fn receive(
        self: &Arc<Self>,
        front: u8,
        opening: Opening,
        mut stream: Stream,
        from: SocketAddr,
    ) {
        match opening {
            Opening::Hello(hello) => self.session(front, &hello, stream, from).await,
            Opening::Line { session, what } => {
                let session = self.line(front, &session, what);
                let known = say(&mut stream, &session.is_some()).await;
                let (Some(session), Ok(())) = (session, known) else {
                    return;
                };
                let mut over = session.over.subscribe();
                let work = async {
                    match what {
                        What::Keeper(lane) => self.for_keeper(front, lane, stream).await,
                        What::Porter => self.for_porter(front, stream).await,
                    }
                };
                tokio::select! {
                    // Without one of its lines, a server can do nothing right.
                    _ = work => drop(session.over.send_replace(true)),
                    _ = over.wait_for(|over| *over) => {}
                }
            }
        }
    }

    /// The session that this line belongs to, if there may be one more of these.
    fn line(&self, front: u8, token: &str, what: What) -> Option<Arc<Session>> {
        let session = self.sessions.lock().get(usize::from(front))?.clone()?;
        if !hash::ct_eq(session.token.as_bytes(), token.as_bytes()) {
            return None;
        }
        let most = match what {
            What::Keeper(keeper::Lane::Passwords) => self.passwords,
            What::Keeper(_) | What::Porter => 1,
        };
        let is_one_too_many = {
            let mut lines = session.lines.lock();
            let there = lines.entry(what).or_default();
            *there += 1;
            *there > most
        };
        (!is_one_too_many).then_some(session)
    }

    /// Whether this server and this machine understand each other.
    fn problem(hello: &Hello) -> Option<String> {
        if hello.language != LANGUAGE || hello.version != VERSION {
            return Some(format!(
                "the back machine has IAMS {VERSION}, and this one {}; both need the same version",
                hello.version
            ));
        }
        let apart = hello.now.abs_diff(SystemClock.now());
        (apart > CLOCKS_SECS).then(|| {
            format!(
                "the clocks of the back machine and of this one are {apart} seconds apart; set \
                 them right, for example with NTP"
            )
        })
    }

    async fn session(
        self: &Arc<Self>,
        front: u8,
        hello: &Hello,
        mut stream: Stream,
        from: SocketAddr,
    ) {
        if let Some(why) = Self::problem(hello) {
            tracing::warn!(%from, "a front machine can't be let in: {why}");
            let _ = say(&mut stream, &Reception::No(why)).await;
            return;
        }
        let session = Arc::new(Session {
            front,
            token: random::token(),
            from,
            over: watch::channel(false).0,
            lines: Mutex::default(),
        });
        let there = {
            let mut sessions = self.sessions.lock();
            let Some(current) = sessions.get_mut(usize::from(front)) else {
                return;
            };
            let there = current.clone();
            current.get_or_insert_with(|| session.clone());
            there
        };
        if let Some(there) = there {
            let _ = say(&mut stream, &Reception::Taken).await;
            self.look_again(&there, from).await;
            return;
        }
        let name = self.name(front);
        let office = self.clone();
        // Before it can ask anything.
        let _ = spawn_blocking(move || office.own.arrives(front)).await;
        let welcome = Welcome {
            session: session.token.clone(),
            passwords: self.passwords,
            config: self.notes.config.clone(),
            metrics: self.notes.metrics.clone(),
            found: self.notes.found.clone(),
            started: self.started.clone(),
        };
        tracing::info!(%from, front = name, "a front machine is connected");
        let event = Event::new("system", FRONT_CONNECTED, Outcome::Success)
            .ip(Some(from.ip().to_string()))
            .target(&name);
        self.record(event).await;
        let how = match say(&mut stream, &Reception::Welcome(Box::new(welcome))).await {
            Ok(()) => signs_of_life(&mut stream, &session).await,
            Err(_) => "the connection was lost",
        };
        session.over.send_replace(true);
        if let Some(current) = self.sessions.lock().get_mut(usize::from(front)) {
            current.take_if(|current| Arc::ptr_eq(current, &session));
        }
        tracing::info!(%from, front = name, "a front machine has gone: {how}");
        let event = Event::new("system", FRONT_GONE, Outcome::Success)
            .ip(Some(from.ip().to_string()))
            .target(&name)
            .detail("how", how);
        self.record(event).await;
    }

    /// Somebody has shown the key of a front that is connected. That may be the same one
    /// after a restart, but then the other connection is not alive.
    async fn look_again(self: &Arc<Self>, there: &Arc<Session>, from: SocketAddr) {
        tokio::time::sleep(SILENCE + SILENCE / 2).await;
        if *there.over.borrow() {
            return;
        }
        tracing::warn!(
            %from,
            connected = %there.from,
            front = self.name(there.front),
            "two machines have the key of the front machine; only one can be connected"
        );
        self.refused(
            Some(there.front),
            from.ip(),
            "showed the key of a front machine that was connected at the same time",
        )
        .await;
    }

    /// Pass on questions to the key keeper, one after the other.
    async fn for_keeper(
        self: &Arc<Self>,
        front: u8,
        lane: keeper::Lane,
        stream: Stream,
    ) -> io::Result<()> {
        let mut stream = BufReader::new(stream);
        while let Some(question) = frames::whole(&mut stream, frames::LONGEST).await? {
            let office = self.clone();
            let turn = match lane {
                keeper::Lane::Passwords => Some(self.turns.clone().acquire_owned().await),
                // Each of them has one of these.
                keeper::Lane::Keys | keeper::Lane::Log => None,
            };
            // Even if the front goes away meanwhile, the keeper gets to say all of it.
            let answer = spawn_blocking(move || {
                let _until_then = turn;
                let keeper = &office.workers.keeper;
                keeper.pass_on(front, lane, &question)
            });
            let answer = answer.await.map_err(io::Error::other)?;
            let taken = timeout(TAKEN_WITHIN, frames::send(&mut stream, &answer)).await;
            taken.map_err(io::Error::other)??;
        }
        Ok(())
    }

    /// Pass on what the porter is asked for, many things at the same time.
    async fn for_porter(self: &Arc<Self>, front: u8, stream: Stream) -> io::Result<()> {
        let porter = &self.workers.porter;
        // With a scanner, half of what fits, so that nothing is turned away there.
        let most = porter.at_once().map_or(MOST_ERRANDS, |n| n / 2);
        let whose = Share {
            front,
            at_once: (most / self.fronts.len()).max(1),
        };
        forward_porter(stream, porter, whose, || {
            self.alarm(front, "confuse the porter")
        })
        .await
    }
}

/// What one of the fronts gets of the porter.
#[derive(Debug, Clone, Copy)]
pub struct Share {
    /// Its number.
    pub front: u8,
    /// How many errands it can have under way at the same time.
    pub at_once: usize,
}

/// Forward typed errands on an already authenticated Porter line. The caller
/// owns peer admission, session lifetime and the independent alarm channel.
pub async fn forward_porter<F: Future<Output = ()>>(
    stream: Stream,
    client: &errands::Client,
    Share { front, at_once }: Share,
    alarm: impl Fn() -> F,
) -> io::Result<()> {
    let (from, to) = tokio::io::split(stream);
    let (answers, mut to_send) = mpsc::unbounded_channel::<errands::Bytes>();
    let (unread, mut is_read) = watch::channel(0_usize);
    let unread = Arc::new(unread);
    let counted = unread.clone();
    let writing = async move {
        let mut to = BufWriter::new(to);
        while let Some(first) = to_send.recv().await {
            let mut next = Some(first);
            while let Some(answer) = next {
                to.write_all(&answer).await?;
                counted.send_modify(|n| *n -= answer.len());
                next = to_send.try_recv().ok();
            }
            to.flush().await?;
        }
        Ok::<_, io::Error>(())
    };
    // Whatever is still going on when this ends is given up.
    let mut under_way = JoinSet::new();
    let screened = client.screened();
    let room = Arc::new(Semaphore::new(at_once));
    let (failed, mut failures) = mpsc::channel::<()>(1);
    let reading = async {
        let mut from = BufReader::new(from);
        let mut expected = 0u64;
        loop {
            let is_little = is_read.wait_for(|n| *n < MOST_UNREAD).await;
            is_little.map_err(io::Error::other)?;
            // It gets longer by what says who has asked. If it were too long then, that would be
            // the end of the porter.
            let next = errands::receive(&mut from, errands::LONGEST_QUESTION - 1).await?;
            let Some((number, question)) = next else {
                return Ok(());
            };
            // The scanner would end this service, and not only the connection to that machine.
            let is_strange = screened && (number != expected || !crate::scanner::valid(&question));
            if is_strange || !errands::is_question(&question) {
                alarm().await;
                return Err(io::Error::other("not a question"));
            }
            expected = expected
                .checked_add(1)
                .ok_or_else(|| io::Error::other("request number exhausted"))?;
            let failed = failed.clone();
            let seat = room.clone().acquire_owned().await;
            let porter = client.clone();
            let (answers, unread) = (answers.clone(), unread.clone());
            while under_way.try_join_next().is_some() {}
            under_way.spawn(async move {
                if let Ok(answer) = porter.pass_on(Some(front), &question).await
                    && let Ok(answer) = errands::frame(number, &[&answer])
                {
                    unread.send_modify(|n| *n += answer.len());
                    let _ = answers.send(answer);
                } else if screened {
                    let _ = failed.try_send(());
                }
                drop(seat);
            });
        }
    };
    tokio::select! {
        read = reading => read,
        written = writing => written,
        _ = failures.recv() => Err(io::Error::other("screened request unavailable")),
    }
}

/// Between the end of a line and the news that the front is leaving.
const LAST_WORD_WITHIN: Duration = Duration::from_secs(1);

/// Wait until there are none any more. Says how it ended.
async fn signs_of_life(stream: &mut Stream, session: &Session) -> &'static str {
    let mut over = session.over.subscribe();
    let mut may_go_on = true;
    loop {
        let sign = {
            let has_ended = async {
                let _ = over.wait_for(|over| *over).await;
            };
            let mut sign = std::pin::pin!(timeout(SILENCE, hear::<Sign>(stream, frames::LONGEST)));
            tokio::select! {
                sign = &mut sign => Some(sign),
                // It says so before it closes them, but that may have taken longer to get here.
                () = has_ended => timeout(LAST_WORD_WITHIN, sign).await.ok(),
            }
        };
        let sign = match sign {
            Some(Ok(Ok(Sign::Here))) if !may_go_on => None,
            sign => sign,
        };
        let Some(sign) = sign else {
            return "one of its lines has ended";
        };
        may_go_on = !*session.over.borrow();
        match sign {
            Ok(Ok(Sign::Here)) => {
                if say(stream, &Sign::Here).await.is_err() {
                    return "the connection was lost";
                }
            }
            Ok(Ok(Sign::Leaving)) => {
                // It closes the lines itself.
                let _ = tokio::select! {
                    end = timeout(SILENCE, hear::<Sign>(stream, frames::LONGEST)) => end.is_ok(),
                    end = over.wait_for(|over| *over) => end.is_ok(),
                };
                return "as asked";
            }
            Ok(Err(_)) => return "the connection was lost",
            Err(_) => return "nothing was heard of it any more",
        }
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;

    use iams_core::MemoryStore;
    use tokio::io::AsyncReadExt;
    use tokio_rustls::TlsConnector;

    use super::*;
    use crate::config::Config;
    use crate::keeper::{GOODBYE, Lane};
    use crate::keystore::MasterKeyFrom;
    use crate::link::{connects, name};
    use crate::runtime::{KeySettings, audit_path};

    #[test]
    fn strangers_do_not_fill_the_audit_log() {
        let (mut strangers, start) = (Strangers::default(), Instant::now());
        let mut at = |secs| strangers.another(start + Duration::from_secs(secs));
        assert_eq!(at(0), Some(1));
        assert_eq!((at(1), at(2), at(59)), (None, None, None));
        assert_eq!(at(60), Some(4));
        assert_eq!(at(61), None);
        assert_eq!(at(1000), Some(2));
    }

    struct OnlyStore(MemoryStore);

    #[async_trait::async_trait]
    impl errands::Errands for OnlyStore {
        async fn run(&self, name: &str, arguments: &[u8]) -> Option<errands::Bytes> {
            if name == "who" {
                return errands::result(&errands::asked_by());
            }
            if name == "wait" {
                std::future::pending::<()>().await;
            }
            errands::use_store(&self.0, name, arguments).await
        }
    }

    /// Somebody who has a front machine, and with it the key.
    #[derive(Clone)]
    struct Intruder {
        at: SocketAddr,
        tls: TlsConnector,
        key: Peer,
        dir: Arc<tempfile::TempDir>,
    }

    type Line = tokio_rustls::client::TlsStream<TcpStream>;

    impl Intruder {
        async fn new() -> Self {
            let [one, _] = Self::two(|keeper| keeper).await;
            one
        }

        /// On two machines in front of the same one.
        async fn two(change: impl FnOnce(keeper::Client) -> keeper::Client) -> [Self; 2] {
            let dir = Arc::new(tempfile::tempdir().unwrap());
            let [back, one, two] = [(); 3].map(|()| LinkKey::generate());
            let fronts = [one.public(), two.public()];
            let data = dir.path().join("data");
            let cfg = format!(
                "[server]\nissuer = \"https://id.example.com\"\ndata_dir = {data:?}\n\
                 audit_fsync = false"
            );
            let cfg = Config::parse(&cfg).unwrap();
            let settings = KeySettings::new(&cfg, MasterKeyFrom::Folder, NonZeroUsize::MIN);
            let (keeper, held) = keeper::behind(&fronts, settings);
            held.authority.open_for_business().unwrap();
            let keeper = change(keeper);
            let (ours, theirs) = tokio::net::UnixStream::pair().unwrap();
            let store = Arc::new(OnlyStore(MemoryStore::new()));
            tokio::spawn(errands::serve(theirs, store));
            let porter = errands::Client::new(ours, |_| ());
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let at = listener.local_addr().unwrap();
            let both = [one, two].map(|front| Self {
                at,
                tls: TlsConnector::from(Arc::new(connects(&front, back.public()).unwrap())),
                key: front.public(),
                dir: dir.clone(),
            });
            tokio::spawn(async move {
                let notes = Notes {
                    config: Value::Null,
                    metrics: None,
                    found: Found::default(),
                };
                let workers = (Workers { keeper, porter }, &held);
                let forever = std::future::pending();
                serve(listener, &back, &fronts, workers, notes, forever).await
            });
            both
        }

        async fn connect(&self) -> Line {
            let tcp = TcpStream::connect(self.at).await.unwrap();
            self.tls.connect(name().unwrap(), tcp).await.unwrap()
        }

        async fn say_hello(&self, version: &str, now: u64) -> (Reception, Line) {
            let mut line = self.connect().await;
            let hello = Opening::Hello(Hello {
                version: version.into(),
                language: LANGUAGE,
                now,
            });
            say(&mut line, &hello).await.unwrap();
            (hear(&mut line, 1024 * 1024).await.unwrap(), line)
        }

        async fn hello(&self) -> (Welcome, Line) {
            match self.say_hello(VERSION, SystemClock.now()).await {
                (Reception::Welcome(welcome), line) => (*welcome, line),
                (other, _) => panic!("{other:?}"),
            }
        }

        async fn line(&self, session: &str, what: What) -> Option<Line> {
            let mut line = self.connect().await;
            let session = session.to_string();
            let opening = Opening::Line { session, what };
            say(&mut line, &opening).await.unwrap();
            let is_open: bool = hear(&mut line, 100).await.unwrap();
            is_open.then_some(line)
        }

        fn events(&self, action: &str) -> Vec<iams_audit::Record> {
            let path = audit_path(&self.dir.path().join("data"));
            let mut records = iams_audit::read_jsonl(&path).unwrap().0;
            records.retain(|r| r.action == action);
            records
        }
    }

    async fn is_over(mut line: Line) {
        let end = timeout(Duration::from_secs(5), line.read(&mut [0])).await;
        assert!(matches!(end.unwrap(), Ok(0) | Err(_)));
    }

    const TENANTS: &[u8] = b"\x0clist_tenantsnull";

    /// The answer to one question for the porter.
    async fn errand(porter: &mut Line, question: &[u8]) -> String {
        let question = errands::frame(1, &[question]).unwrap();
        porter.write_all(&question).await.unwrap();
        // There may be a lot before it that hasn't left yet.
        porter.flush().await.unwrap();
        let answer = errands::receive(porter, 1000).await.unwrap().unwrap();
        String::from_utf8(answer.1.to_vec()).unwrap()
    }

    /// The answer to one question for the key keeper.
    async fn question(line: &mut Line, question: Value) -> Value {
        say(line, &question).await.unwrap();
        hear(line, frames::LONGEST).await.unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn whoever_has_the_front_gets_no_more_lines_than_a_server() {
        let intruder = Intruder::new().await;
        let (welcome, mut control) = intruder.hello().await;
        assert_eq!(welcome.passwords, 2);
        let keys = What::Keeper(Lane::Keys);
        assert!(intruder.line("made up", keys).await.is_none());
        let line = async |what| intruder.line(&welcome.session, what).await;
        let mut keys = line(keys).await.unwrap();
        let mut porter = line(What::Porter).await.unwrap();
        let passwords = What::Keeper(Lane::Passwords);
        let _two = (
            line(passwords).await.unwrap(),
            line(passwords).await.unwrap(),
        );
        for what in [What::Keeper(Lane::Keys), What::Porter, passwords] {
            assert!(line(what).await.is_none(), "{what:?}");
        }
        // These work, side by side, and the numbers are those of whoever asks.
        for number in [7, 7, u64::MAX] {
            let question = errands::frame(number, &[TENANTS]).unwrap();
            porter.write_all(&question).await.unwrap();
            let answer = errands::receive(&mut porter, 1000).await.unwrap().unwrap();
            assert_eq!((answer.0, &answer.1[..]), (number, &b"{\"Ok\":[]}"[..]));
        }
        frames::send(&mut keys, GOODBYE).await.unwrap();
        let refused = frames::whole(&mut keys, 1000).await.unwrap().unwrap();
        assert_eq!(&refused[..], b"\"Refused\"");
        assert_eq!(intruder.events("system.keeper_alarm").len(), 1);
        say(&mut control, &Sign::Here).await.unwrap();
        hear::<Sign>(&mut control, 100).await.unwrap();

        // What would end the porter doesn't get there.
        let nonsense = errands::frame(1, &[&[200], b"abc"]).unwrap();
        porter.write_all(&nonsense).await.unwrap();
        is_over(porter).await;
        is_over(keys).await;
        is_over(control).await;
        let tried = intruder.events("system.keeper_alarm");
        assert_eq!(tried[1].details["tried_to"], "confuse the porter");
        // And the next one finds everything as it was.
        let (welcome, _control) = intruder.hello().await;
        let porter = intruder.line(&welcome.session, What::Porter).await;
        let question = errands::frame(1, &[TENANTS]).unwrap();
        let mut porter = porter.unwrap();
        porter.write_all(&question).await.unwrap();
        errands::receive(&mut porter, 1000).await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn half_a_question_goes_nowhere() {
        let intruder = Intruder::new().await;
        for bytes in [
            &b"\x10\0\0\0\"Good"[..],
            b"\x01",
            // Longer than any may be.
            b"\xff\xff\xff\x7f",
        ] {
            let (welcome, control) = intruder.hello().await;
            let keys = What::Keeper(Lane::Keys);
            let mut keys = intruder.line(&welcome.session, keys).await.unwrap();
            keys.write_all(bytes).await.unwrap();
            keys.shutdown().await.unwrap();
            is_over(control).await;
        }
        let (welcome, _control) = intruder.hello().await;
        let keys = What::Keeper(Lane::Keys);
        let mut keys = intruder.line(&welcome.session, keys).await.unwrap();
        frames::send(&mut keys, b"\"Nonsense\"").await.unwrap();
        let answer = frames::whole(&mut keys, 1000).await.unwrap().unwrap();
        assert_eq!(&answer[..], b"\"Refused\"");
        assert_eq!(intruder.events(FRONT_CONNECTED).len(), 4);
        assert_eq!(intruder.events(FRONT_GONE).len(), 3);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn its_last_word_may_come_after_the_end_of_a_line() {
        let intruder = Intruder::new().await;
        let keys = What::Keeper(Lane::Keys);
        for says_so in [true, false] {
            let (welcome, mut control) = intruder.hello().await;
            drop(intruder.line(&welcome.session, keys).await.unwrap());
            tokio::time::sleep(Duration::from_millis(200)).await;
            if says_so {
                say(&mut control, &Sign::Leaving).await.unwrap();
            }
            is_over(control).await;
        }
        let gone = intruder.events(FRONT_GONE);
        let how: Vec<_> = gone.iter().map(|r| r.details["how"].clone()).collect();
        assert_eq!(how, ["as asked", "one of its lines has ended"]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn both_have_to_understand_each_other() {
        let intruder = Intruder::new().await;
        let now = SystemClock.now();
        for (version, now, why) in [
            ("0.0.1", now, "need the same version"),
            (VERSION, now - 2 * CLOCKS_SECS, "seconds apart"),
            (VERSION, now + 2 * CLOCKS_SECS, "seconds apart"),
        ] {
            let answer = intruder.say_hello(version, now).await.0;
            assert!(
                matches!(&answer, Reception::No(said) if said.contains(why)),
                "{answer:?}"
            );
        }
        let (_, _control) = intruder.hello().await;
        let (second, _) = intruder.say_hello(VERSION, SystemClock.now()).await;
        assert!(matches!(second, Reception::Taken), "{second:?}");
    }

    /// As with a load balancer: each of them has all that a server needs, and nobody has to do
    /// with what becomes of the other.
    #[tokio::test(flavor = "multi_thread")]
    async fn two_fronts_are_there_at_the_same_time() {
        let [one, two] = Intruder::two(|keeper| keeper).await;
        let ((first, _here), (second, mut there)) = (one.hello().await, two.hello().await);
        let (keys, passwords) = (What::Keeper(Lane::Keys), What::Keeper(Lane::Passwords));
        // Neither can have lines in the name of the other, even if it knows what to say.
        assert!(two.line(&first.session, keys).await.is_none());
        let mut lines = Vec::new();
        for (front, session) in [(&one, &first.session), (&two, &second.session)] {
            for what in [keys, What::Porter, passwords, passwords] {
                lines.push(front.line(session, what).await.expect("a line"));
            }
            assert!(front.line(session, passwords).await.is_none());
        }
        // Who it is that asks, nobody can say but the machine between them.
        for (n, whose) in [(1, "0"), (5, "1")] {
            assert_eq!(errand(&mut lines[n], b"\x03whonull").await, whose);
        }
        let connected = one.events(FRONT_CONNECTED);
        let names = connected.iter().map(|r| r.target.clone().unwrap());
        let keys = [&one, &two].map(|front| front.key.to_string());
        assert_eq!(names.collect::<Vec<_>>(), keys);

        // One of them is up to something, and goes.
        frames::send(&mut lines[0], GOODBYE).await.unwrap();
        frames::whole(&mut lines[0], 1000).await.unwrap().unwrap();
        let nonsense = errands::frame(1, &[&[200], b"abc"]).unwrap();
        lines[1].write_all(&nonsense).await.unwrap();
        is_over(lines.remove(1)).await;
        for alarm in one.events("system.keeper_alarm") {
            assert_eq!(alarm.details["front"], keys[0], "{alarm:?}");
        }
        assert_eq!(one.events("system.keeper_alarm").len(), 2);
        let gone = loop {
            match one.events(FRONT_GONE).pop() {
                Some(gone) => break gone,
                None => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        };
        assert_eq!(gone.target.as_ref(), Some(&keys[0]));
        // The other one doesn't even notice.
        say(&mut there, &Sign::Here).await.unwrap();
        hear::<Sign>(&mut there, 100).await.unwrap();
        assert_eq!(errand(&mut lines[4], b"\x03whonull").await, "1");
        let (_, _again) = one.hello().await;
        assert!(matches!(
            two.say_hello(VERSION, SystemClock.now()).await.0,
            Reception::Taken
        ));
    }

    /// With what says who has asked, it would be longer than the porter takes, and that would be
    /// the end of everybody.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_longest_question_of_one_front_does_not_end_the_porter() {
        let [one, two] = Intruder::two(|keeper| keeper).await;
        let (welcome, _control) = two.hello().await;
        let porter = two.line(&welcome.session, What::Porter).await;
        let mut others = porter.unwrap();
        // The number counts as well.
        for len in [errands::LONGEST_QUESTION - 8, errands::LONGEST_QUESTION - 9] {
            let (welcome, control) = one.hello().await;
            let porter = one.line(&welcome.session, What::Porter).await;
            let mut porter = porter.unwrap();
            let name = b"\x03who";
            let question = [&name[..], &vec![b' '; len - name.len()]].concat();
            if len == errands::LONGEST_QUESTION - 9 {
                assert_eq!(errand(&mut porter, &question).await, "0");
                continue;
            }
            let question = errands::frame(1, &[&question]).unwrap();
            // It may be gone before it has got all of it.
            let _ = porter.write_all(&question).await;
            is_over(porter).await;
            is_over(control).await;
        }
        assert_eq!(errand(&mut others, b"\x03whonull").await, "1");
    }

    /// Only this machine says who has asked. Two of these one after the other would be the end of
    /// the scanner, and of the porter for everybody.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_front_does_not_say_by_itself_who_has_asked() {
        let [one, two] = Intruder::two(|keeper| keeper).await;
        let (welcome, _control) = two.hello().await;
        let porter = two.line(&welcome.session, What::Porter).await;
        let mut others = porter.unwrap();
        for (tried, by) in [0, 1].into_iter().enumerate() {
            let (welcome, control) = one.hello().await;
            let porter = one.line(&welcome.session, What::Porter).await;
            let mut porter = porter.unwrap();
            // So long that it could be a name as well.
            let forged = [&[super::super::asked_by(by)], &b"\x03who"[..], &[b' '; 200]].concat();
            let forged = errands::frame(1, &[&forged]).unwrap();
            porter.write_all(&forged).await.unwrap();
            is_over(porter).await;
            is_over(control).await;
            if tried == 0 {
                let alarm = one.events("system.keeper_alarm").remove(0);
                assert_eq!(alarm.details["tried_to"], "confuse the porter");
                assert_eq!(alarm.details["front"], one.key.to_string());
            }
        }
        assert_eq!(errand(&mut others, b"\x03whonull").await, "1");

        // The same at the key keeper.
        let (welcome, _control) = one.hello().await;
        let keys = What::Keeper(Lane::Keys);
        let mut keys = one.line(&welcome.session, keys).await.unwrap();
        frames::send(&mut keys, b"\x81\"Alive\"").await.unwrap();
        let answer = frames::whole(&mut keys, 1000).await.unwrap().unwrap();
        assert_eq!(&answer[..], b"\"Refused\"");
        let alarms = one.events("system.keeper_alarm");
        let last = &alarms.last().unwrap().details;
        assert_eq!(last["tried_to"], "confuse the key keeper");
        assert_eq!(last["front"], one.key.to_string());
    }

    /// However much one of them wants, there is room for the others.
    #[tokio::test(flavor = "multi_thread")]
    async fn one_front_gets_no_more_of_the_porter_than_its_share() {
        let [one, two] = Intruder::two(|keeper| keeper).await;
        let porter = async |front: &Intruder| {
            let (welcome, control) = front.hello().await;
            let porter = front.line(&welcome.session, What::Porter).await;
            (porter.unwrap(), control)
        };
        let (mut here, _control) = porter(&one).await;
        let (mut there, _other_control) = porter(&two).await;
        for number in 0..MOST_ERRANDS / 2 - 1 {
            let question = errands::frame(2 + number as u64, &[b"\x04waitnull"]).unwrap();
            here.write_all(&question).await.unwrap();
        }
        assert_eq!(errand(&mut here, b"\x03whonull").await, "0");
        let last = errands::frame(0, &[b"\x04waitnull"]).unwrap();
        here.write_all(&last).await.unwrap();
        let too_many = timeout(
            Duration::from_millis(500),
            errand(&mut here, b"\x03whonull"),
        );
        assert!(too_many.await.is_err());
        assert_eq!(errand(&mut there, b"\x03whonull").await, "1");
    }

    /// Otherwise the limits for strangers would count for each machine, and there would be more
    /// guesses behind a load balancer.
    #[tokio::test(flavor = "multi_thread")]
    async fn fronts_hear_what_the_others_have_seen() {
        let [one, two] = Intruder::two(|keeper| keeper).await;
        let keys = async |front: &Intruder| {
            let (welcome, control) = front.hello().await;
            let keys = What::Keeper(Lane::Keys);
            let line = front.line(&welcome.session, keys).await.unwrap();
            (line, control)
        };
        let (mut here, control) = keys(&one).await;
        let (mut there, _control) = keys(&two).await;
        let exchange = |say: Option<&str>, heard: &[&Value]| {
            let (say, heard) = (say.map(String::from), heard.to_vec());
            serde_json::json!({ "Ask": { "Exchange": { "say": say, "heard": heard } } })
        };
        let exchanged = |answer: Value| answer["Reply"]["Ok"]["Exchange"].clone();
        let told = question(&mut here, exchange(Some("seen here"), &[])).await;
        let told = exchanged(told)["to_tell"].clone();
        assert!(told.is_string());
        let heard = async |line: &mut Line| {
            let answer = exchanged(question(line, exchange(None, &[&told])).await);
            assert_eq!(answer["strange"], 0);
            let said = answer["heard"].as_array().unwrap().iter();
            said.map(|t| (t["said"].clone(), t["is_first"].clone()))
                .collect::<Vec<_>>()
        };
        let once = [("seen here".into(), false.into())];
        assert_eq!(heard(&mut there).await, once);
        assert_eq!(heard(&mut there).await, []);
        assert_eq!(heard(&mut here).await, [], "its own");
        // One that has been started again knows nothing any more.
        drop(here);
        is_over(control).await;
        let (mut here, _control) = keys(&one).await;
        assert_eq!(heard(&mut here).await, once);
    }

    /// Checking a password takes long, and there are only a few lines for that. All who wait for
    /// one would take up the threads that everybody needs.
    #[test]
    fn whoever_waits_for_a_password_holds_up_nothing_else() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .max_blocking_threads(3)
            .enable_all()
            .build()
            .unwrap();
        // Two lines, where every answer takes a while.
        const LONG: Duration = Duration::from_millis(1500);
        let slow = |_| {
            let (ours, mut theirs) = std::os::unix::net::UnixStream::pair().unwrap();
            std::thread::spawn(move || {
                while let Ok(Some(_)) = keeper::receive_bytes(&mut theirs, 1024 * 1024) {
                    std::thread::sleep(LONG);
                    keeper::send(&mut theirs, &"done").unwrap();
                }
            });
            ours
        };
        let lines: Vec<_> = (0..2).map(slow).collect();
        runtime.block_on(async {
            let [one, two] = Intruder::two(|keeper| keeper.with_passwords(lines)).await;
            let mut waiting = JoinSet::new();
            let (mut keys, mut controls) = (Vec::new(), Vec::new());
            for front in [&one, &two] {
                let (welcome, control) = front.hello().await;
                let line = async |what| front.line(&welcome.session, what).await.unwrap();
                keys.push(line(What::Keeper(Lane::Keys)).await);
                for _ in 0..2 {
                    let mut line = line(What::Keeper(Lane::Passwords)).await;
                    waiting.spawn(async move {
                        let answer = question(&mut line, "a password".into()).await;
                        // Without it, this front would have gone.
                        (answer, line)
                    });
                }
                controls.push(control);
            }
            tokio::time::sleep(LONG / 5).await;
            let since = Instant::now();
            for line in &mut keys {
                let answer = question(line, serde_json::json!({ "Ask": { "WatchKey": {} } }));
                assert!(answer.await["Reply"]["Ok"].is_object());
            }
            assert!(since.elapsed() < LONG / 3, "{:?}", since.elapsed());
            let mut lines = Vec::new();
            while let Some(answered) = waiting.join_next().await {
                let (answer, line) = answered.unwrap();
                assert_eq!(answer, "done");
                lines.push(line);
            }
            // Two at a time, and no more.
            assert!(since.elapsed() > LONG, "{:?}", since.elapsed());
        });
    }
}
