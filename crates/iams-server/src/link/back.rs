//! The back machine's end of the connection.
//!
//! By the time that a front gets in, the start is over, and the key keeper and the
//! porter take nobody's word any more. What a front asks is passed on to them as it is:
//! they have to cope with everything that somebody may ask who has taken over a server.
//! This process only sees to it that
//!
//! * nobody else gets in, and the front once;
//! * only whole questions get there, and whoever leaves in the middle leaves nothing
//!   behind that would confuse the next one.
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
use iams_oidc::defence::{FRONT_CONNECTED, FRONT_GONE, FRONT_REFUSED};
use parking_lot::Mutex;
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
    front: Peer,
    notes: Notes,
    started: keeper::Started,
    workers: Workers,
    own: Reporter,
    /// Lines for these.
    passwords: usize,
    session: Mutex<Option<Arc<Session>>>,
    strangers: Mutex<Strangers>,
}

/// A front that is connected.
#[derive(Debug)]
struct Session {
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
pub fn waiting_threads(at_once: usize) -> usize {
    // Two more lines, those of a front that has just gone, and what this process itself
    // has to say.
    2 * (at_once + 2) + 16
}

/// Serve this `front` until somebody asks to stop. Everything that belongs to a start
/// has to be over.
pub async fn serve(
    listener: std::net::TcpListener,
    key: &LinkKey,
    front: Peer,
    (workers, held): (Workers, &crate::runtime::Held),
    notes: Notes,
    stop: impl Future<Output = ()>,
) -> Result<(), String> {
    let text = |e: io::Error| e.to_string();
    let own = workers.keeper.own().cloned();
    let own = own.ok_or("the key keeper expects no other machines")?;
    let tls = super::accepts(key, front).map_err(|e| e.to_string())?;
    let tls = TlsAcceptor::from(Arc::new(tls));
    listener.set_nonblocking(true).map_err(text)?;
    let listener = TcpListener::from_std(listener).map_err(text)?;
    let office = Arc::new(Office {
        front,
        notes,
        started: keeper::Started::of(held),
        passwords: workers.keeper.hard_at_once(),
        workers,
        own,
        session: Mutex::default(),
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
            if let Ok(Some((opening, stream))) = introduced {
                office.receive(opening, stream, from).await;
            }
        });
    }
    tracing::info!("shutting down");
    if let Some(session) = office.session.lock().take() {
        session.over.send_replace(true);
    }
    Ok(())
}

impl Office {
    /// Who that is, and what they want. Whoever isn't the front hears nothing.
    async fn introduced(
        self: &Arc<Self>,
        tls: &TlsAcceptor,
        tcp: TcpStream,
        from: SocketAddr,
    ) -> Option<(Opening, Stream)> {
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
                    self.refused(from.ip(), why).await;
                }
                return None;
            }
        };
        let opening = hear(&mut stream, frames::LONGEST).await.ok()?;
        Some((opening, stream))
    }

    async fn refused(self: &Arc<Self>, from: IpAddr, why: &str) {
        let times = self.strangers.lock().another(Instant::now());
        let Some(times) = times else {
            return;
        };
        tracing::warn!(%from, "a connection that is only for front machines was refused: it {why}");
        let event = Event::new("system", FRONT_REFUSED, Outcome::Denied)
            .ip(Some(from.to_string()))
            .detail("why", why)
            .detail("times", times);
        self.record(event).await;
    }

    async fn record(self: &Arc<Self>, event: Event) {
        let office = self.clone();
        let recorded = spawn_blocking(move || office.own.record(event)).await;
        if let Ok(Err(e)) = recorded {
            tracing::error!(error = %e, "cannot record what happens with a front machine");
        }
    }

    async fn alarm(self: &Arc<Self>, tried_to: &'static str) {
        let office = self.clone();
        let _ = spawn_blocking(move || office.own.alarm(tried_to)).await;
    }

    async fn receive(self: &Arc<Self>, opening: Opening, mut stream: Stream, from: SocketAddr) {
        match opening {
            Opening::Hello(hello) => self.session(&hello, stream, from).await,
            Opening::Line { session, what } => {
                let session = self.line(&session, what);
                let known = say(&mut stream, &session.is_some()).await;
                let (Some(session), Ok(())) = (session, known) else {
                    return;
                };
                let mut over = session.over.subscribe();
                let work = async {
                    match what {
                        What::Keeper(lane) => self.for_keeper(lane, stream).await,
                        What::Porter => self.for_porter(stream).await,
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
    fn line(&self, token: &str, what: What) -> Option<Arc<Session>> {
        let session = self.session.lock().clone()?;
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

    async fn session(self: &Arc<Self>, hello: &Hello, mut stream: Stream, from: SocketAddr) {
        if let Some(why) = Self::problem(hello) {
            tracing::warn!(%from, "a front machine can't be let in: {why}");
            let _ = say(&mut stream, &Reception::No(why)).await;
            return;
        }
        let session = Arc::new(Session {
            token: random::token(),
            from,
            over: watch::channel(false).0,
            lines: Mutex::default(),
        });
        let there = {
            let mut current = self.session.lock();
            let there = current.clone();
            current.get_or_insert_with(|| session.clone());
            there
        };
        if let Some(there) = there {
            let _ = say(&mut stream, &Reception::Taken).await;
            self.look_again(&there, from).await;
            return;
        }
        let front = self.front;
        let welcome = Welcome {
            session: session.token.clone(),
            passwords: self.passwords,
            config: self.notes.config.clone(),
            metrics: self.notes.metrics.clone(),
            found: self.notes.found.clone(),
            started: self.started.clone(),
        };
        tracing::info!(%from, %front, "a front machine is connected");
        let event = Event::new("system", FRONT_CONNECTED, Outcome::Success)
            .ip(Some(from.ip().to_string()))
            .target(front);
        self.record(event).await;
        let how = match say(&mut stream, &Reception::Welcome(Box::new(welcome))).await {
            Ok(()) => signs_of_life(&mut stream, &session).await,
            Err(_) => "the connection was lost",
        };
        session.over.send_replace(true);
        self.session
            .lock()
            .take_if(|current| Arc::ptr_eq(current, &session));
        tracing::info!(%from, %front, "a front machine has gone: {how}");
        let event = Event::new("system", FRONT_GONE, Outcome::Success)
            .ip(Some(from.ip().to_string()))
            .target(front)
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
            "two machines have the key of the front machine; only one can be connected"
        );
        self.refused(
            from.ip(),
            "showed the key of a front machine that was connected at the same time",
        )
        .await;
    }

    /// Pass on questions to the key keeper, one after the other.
    async fn for_keeper(self: &Arc<Self>, lane: keeper::Lane, stream: Stream) -> io::Result<()> {
        let mut stream = BufReader::new(stream);
        while let Some(question) = frames::whole(&mut stream, frames::LONGEST).await? {
            let office = self.clone();
            // Even if the front goes away meanwhile, the keeper gets to say all of it.
            let answer = spawn_blocking(move || {
                let keeper = &office.workers.keeper;
                keeper.pass_on(lane, &question)
            });
            let answer = answer.await.map_err(io::Error::other)?;
            let taken = timeout(TAKEN_WITHIN, frames::send(&mut stream, &answer)).await;
            taken.map_err(io::Error::other)??;
        }
        Ok(())
    }

    /// Pass on what the porter is asked for, many things at the same time.
    async fn for_porter(self: &Arc<Self>, stream: Stream) -> io::Result<()> {
        forward_porter(stream, &self.workers.porter, || {
            self.alarm("confuse the porter")
        })
        .await
    }
}

/// Forward typed errands on an already authenticated Porter line. The caller
/// owns peer admission, session lifetime and the independent alarm channel.
pub async fn forward_porter<F: Future<Output = ()>>(
    stream: Stream,
    client: &errands::Client,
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
    // With a scanner, half of what fits, so that nothing is turned away there.
    let most = client.at_once().map_or(MOST_ERRANDS, |n| n / 2);
    let room = Arc::new(Semaphore::new(most));
    let (failed, mut failures) = mpsc::channel::<()>(1);
    let reading = async {
        let mut from = BufReader::new(from);
        let mut expected = 0u64;
        loop {
            let is_little = is_read.wait_for(|n| *n < MOST_UNREAD).await;
            is_little.map_err(io::Error::other)?;
            let next = errands::receive(&mut from, errands::LONGEST_QUESTION).await?;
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
                if let Ok(answer) = porter.pass_on(&question).await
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
            errands::use_store(&self.0, name, arguments).await
        }
    }

    /// Somebody who has the front machine, and with it the key.
    struct Intruder {
        at: SocketAddr,
        tls: TlsConnector,
        dir: tempfile::TempDir,
    }

    type Line = tokio_rustls::client::TlsStream<TcpStream>;

    impl Intruder {
        async fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let data = dir.path().join("data");
            let cfg = format!(
                "[server]\nissuer = \"https://id.example.com\"\ndata_dir = {data:?}\n\
                 audit_fsync = false"
            );
            let cfg = Config::parse(&cfg).unwrap();
            let settings = KeySettings::new(&cfg, MasterKeyFrom::Folder, NonZeroUsize::MIN);
            let (keeper, held) = keeper::behind_a_front(settings);
            held.authority.open_for_business().unwrap();
            let (ours, theirs) = tokio::net::UnixStream::pair().unwrap();
            let store = Arc::new(OnlyStore(MemoryStore::new()));
            tokio::spawn(errands::serve(theirs, store));
            let porter = errands::Client::new(ours, |_| ());
            let [back, front] = [(); 2].map(|()| LinkKey::generate());
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let at = listener.local_addr().unwrap();
            let tls = connects(&front, back.public()).unwrap();
            tokio::spawn(async move {
                let notes = Notes {
                    config: Value::Null,
                    metrics: None,
                    found: Found::default(),
                };
                let workers = (Workers { keeper, porter }, &held);
                let forever = std::future::pending();
                serve(listener, &back, front.public(), workers, notes, forever).await
            });
            Self {
                at,
                tls: TlsConnector::from(Arc::new(tls)),
                dir,
            }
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
}
