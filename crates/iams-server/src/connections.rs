//! How many connections there can be at the same time, and how long each may
//! take.
//!
//! A connection costs a stranger next to nothing, but the server a file and
//! some memory. If anybody could keep as many as they like, nobody else would
//! get one. So
//!
//! * a request has to arrive and be answered in [`REQUEST_WITHIN`]. A slow phone
//!   needs a fraction of that;
//! * a connection without a request is closed after [`IDLE_FOR`];
//! * a request is kept in memory until all of it is there. One in 16
//!   connections can exceed 16 KiB, up to [`Limits::longest`].
//!   Those that browsers send are far below that;
//! * there are never more than [`Limits::most`] of them, and never more than a
//!   quarter of that from one address, except for trusted proxies.
//!
//! Whoever comes when there are too many is let in all the same. Those go
//! instead that have kept the server waiting longest. People only notice that a
//! page takes a moment longer, because their browser connects again. Somebody
//! who wants to keep others out would have to replace all connections in the
//! time that an ordinary request takes, again and again.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::serve::Listener;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use iams_fault::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, oneshot, watch};
use tokio::time::{Instant, Sleep};
use tower::ServiceExt;

use crate::limits::{Cidr, bucket_key};

/// From the first byte of a request to the answer, and between two pieces of an
/// answer. Working it out takes at most half of that.
pub const REQUEST_WITHIN: Duration = Duration::from_secs(60);
/// Longer than the usual proxies keep a connection that they don't need. If
/// both sides closed it at the same time, a request could get lost.
pub const IDLE_FOR: Duration = Duration::from_secs(150);

/// Enough for tens of thousands of people who sign in at the same time.
const MOST: usize = 10_000;
/// What one takes on average if all of them send as much as they can.
const BYTES_EACH: u64 = 64 * 1024;
/// Every request may have that many bytes, with its headers.
const SHORT: u64 = 16 * 1024;
/// More than the server accepts, so that it can still say so.
const LONGEST: u64 = 2 * crate::app::BODY_LIMIT as u64;
/// If the system doesn't say how many files there can be.
const FEW_FILES: u64 = 256;

/// How much of the server connections may take up.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Connections at the same time.
    pub most: usize,
    /// Of these, from one address.
    pub from_one: usize,
    /// They pass on the requests of many people, so the limit for one address
    /// is not for them. They also know better when to close a connection.
    pub trusted_proxies: Vec<Cidr>,
    /// See [`REQUEST_WITHIN`].
    pub request_within: Duration,
    /// See [`IDLE_FOR`].
    pub idle_for: Duration,
    /// Maximum bytes per request, including headers.
    pub longest: u64,
}

impl Limits {
    /// For a process that can have `files` open, `others` of them for something
    /// else than connections, on a machine with so many bytes of `memory`.
    pub fn new(files: Option<u64>, others: u32, memory: Option<u64>, proxies: Vec<Cidr>) -> Self {
        let files = files.unwrap_or(FEW_FILES);
        // Looking passwords up, sending mail, writing the store.
        let others = u64::from(others) + (files / 4).min(1024);
        let by_memory = memory.map_or(u64::MAX, |all| all / 8 / BYTES_EACH);
        let most = files.saturating_sub(others).min(by_memory);
        let most = usize::try_from(most).unwrap_or(MOST).clamp(16, MOST);
        Self::of(most, proxies)
    }

    fn of(most: usize, trusted_proxies: Vec<Cidr>) -> Self {
        Self {
            most,
            from_one: (most / 4).max(1),
            trusted_proxies,
            request_within: REQUEST_WITHIN,
            idle_for: IDLE_FOR,
            longest: LONGEST,
        }
    }

    /// For a listener that hardly anybody uses.
    pub fn few() -> Self {
        Self::of(16, Vec::new())
    }

    /// For pages that only administrators open. All of them may come through one proxy.
    pub fn for_pages() -> Self {
        Self {
            from_one: 256,
            ..Self::of(256, Vec::new())
        }
    }

    /// For the instances that send something to a collector, up to so many bytes at a time.
    /// Many of them may come through one address, and none waits longer than `within` for an
    /// answer.
    pub fn for_parcels(longest: usize, within: Duration) -> Self {
        Self {
            // With headers, and what TLS adds.
            longest: longest as u64 * 9 / 8 + SHORT,
            request_within: within * 2,
            ..Self::of(1024, Vec::new())
        }
    }

    /// Set some aside for another listener, which strangers can't use up then.
    #[must_use]
    pub fn set_aside(&mut self) -> Self {
        let aside = Self::of(self.most / 8, self.trusted_proxies.clone());
        *self = Self::of(self.most - aside.most, self.trusted_proxies.clone());
        aside
    }
}

/// A listener that keeps to its [`Limits`].
#[derive(Debug)]
pub struct Connections {
    listener: TcpListener,
    room: Arc<Room>,
}

impl Connections {
    /// Nobody is connected yet.
    pub fn new(listener: TcpListener, limits: Limits) -> Self {
        let room = Room {
            opened: Instant::now(),
            long_requests: Arc::new(Semaphore::new(limits.most.div_ceil(16))),
            limits,
            here: Mutex::default(),
            one_left: Notify::new(),
        };
        Self {
            listener,
            room: Arc::new(room),
        }
    }

    /// To close what is still open in the end.
    pub fn room(&self) -> Arc<Room> {
        self.room.clone()
    }
}

impl Listener for Connections {
    type Io = Connection;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Connection, SocketAddr) {
        let (stream, peer) = Listener::accept(&mut self.listener).await;
        (self.room.enter(stream, peer.ip()).await, peer)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
}

/// Answer whoever comes, until `stop`, and then finish what has begun.
///
/// It is what [`axum::serve()`] does, except for one thing: if there is a mistake in anything
/// that a connection goes through, only that connection ends (see [`iams_fault`]).
pub async fn serve<L>(mut listener: L, app: Router, stop: impl Future<Output = ()>)
where
    L: Listener<Addr = SocketAddr>,
{
    let mut stop = pin!(stop);
    let ending = watch::Sender::new(false);
    loop {
        let (stream, peer) = tokio::select! {
            next = listener.accept() => next,
            () = &mut stop => break,
        };
        let (app, mut has_to_end) = (app.clone(), ending.subscribe());
        iams_fault::spawn(async move {
            let answer = service_fn(|mut request: hyper::Request<Incoming>| {
                request.extensions_mut().insert(ConnectInfo(peer));
                app.clone().oneshot(request.map(Body::new))
            });
            let answers = http1::Builder::new().serve_connection(TokioIo::new(stream), answer);
            let mut answers = pin!(answers);
            tokio::select! {
                // If it breaks, it has only one end, too.
                _ = &mut answers => return,
                _ = has_to_end.wait_for(|e| *e) => answers.as_mut().graceful_shutdown(),
            }
            let _ = answers.await;
        });
    }
    // Nobody else gets in.
    drop(listener);
    ending.send_replace(true);
    ending.closed().await;
}

/// Everybody who is connected.
#[derive(Debug)]
pub struct Room {
    limits: Limits,
    opened: Instant,
    /// How many more connections can send a long request.
    long_requests: Arc<Semaphore>,
    here: Mutex<Here>,
    one_left: Notify,
}

#[derive(Debug, Default)]
struct Here {
    next: u64,
    all: HashMap<u64, Guest>,
    from: HashMap<IpAddr, usize>,
}

#[derive(Debug)]
struct Guest {
    from: IpAddr,
    /// Milliseconds after the room was opened.
    waiting_since: Arc<AtomicU64>,
    /// Taken when it has been asked to leave.
    leave: Option<oneshot::Sender<()>>,
    /// When that was.
    asked: Option<Instant>,
}

/// Whoever can leave has left by then. The others are in the middle of something, and
/// nobody else should have to wait for them.
const LEAVES_WITHIN: Duration = Duration::from_millis(5);

impl Here {
    /// Ask one in 32 of those to leave that have been waiting longest: a few at
    /// a time, or a flood would mean looking through all of them each time.
    fn make_room(&mut self, from: Option<IpAddr>, stalled: bool) {
        // One notification can wake the listener while the other members
        // of the same batch are still leaving. Do not ask for another batch
        // on every such wakeup. Those that have not left soon do not count,
        // or one slow request would hold up everybody who wants to get in.
        let is_leaving = |g: &Guest| g.asked.is_some_and(|at| at.elapsed() < LEAVES_WITHIN);
        if !stalled
            && self
                .all
                .values()
                .any(|g| is_leaving(g) && from.is_none_or(|ip| g.from == ip))
        {
            return;
        }
        let guests = self.all.iter_mut().filter(|(_, g)| g.leave.is_some());
        let mut guests: Vec<_> = guests
            .filter(|(_, g)| from.is_none_or(|ip| g.from == ip))
            .map(|(id, g)| (g.waiting_since.load(Ordering::Relaxed), *id, g))
            .collect();
        guests.sort_unstable_by_key(|(since, id, _)| (*since, *id));
        let some = guests.len().div_ceil(32);
        for (_, _, guest) in guests.into_iter().take(some) {
            guest.leave.take().map(|leave| leave.send(()));
            guest.asked = Some(Instant::now());
        }
    }
}

impl Room {
    async fn enter(self: &Arc<Self>, stream: TcpStream, peer: IpAddr) -> Connection {
        let from = bucket_key(peer);
        let proxies = &self.limits.trusted_proxies;
        let is_proxy = proxies.iter().any(|p| p.contains(peer));
        let (leave, asked_to_leave) = oneshot::channel();
        let waiting_since = Arc::new(AtomicU64::new(self.now()));
        let wait = LEAVES_WITHIN;
        let mut next_batch = Instant::now() + wait;
        let id = loop {
            // An unrelated departure may wake this listener. It must not
            // restart the wait for a slow guest on the constrained address.
            let stalled = Instant::now() >= next_batch;
            if stalled {
                next_batch = Instant::now() + wait;
            }
            {
                let mut here = self.here.lock();
                let same = here.from.get(&from).copied().unwrap_or_default();
                if here.all.len() >= self.limits.most {
                    here.make_room(None, stalled);
                } else if same >= self.limits.from_one && !is_proxy {
                    here.make_room(Some(from), stalled);
                } else {
                    let id = here.next;
                    here.next += 1;
                    let guest = Guest {
                        from,
                        waiting_since: waiting_since.clone(),
                        leave: Some(leave),
                        asked: None,
                    };
                    here.all.insert(id, guest);
                    *here.from.entry(from).or_default() += 1;
                    break id;
                }
            }
            // They go at once, unless they are in the middle of something.
            let left = self.one_left.notified();
            let _ = tokio::time::timeout_at(next_batch, left).await;
        };
        let idle_for = (!is_proxy).then_some(self.limits.idle_for);
        let mut connection = Connection {
            stream,
            place: Place {
                room: self.clone(),
                id,
                from,
                waiting_since,
            },
            asked_to_leave,
            has_ended: false,
            doing: Doing::Nothing,
            received: 0,
            long_request: None,
            idle_for,
            over: None,
        };
        connection.now(Doing::Nothing);
        connection
    }

    fn now(&self) -> u64 {
        u64::try_from(self.opened.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// How many there are, and can be.
    pub fn taken(&self) -> (usize, usize) {
        (self.here.lock().all.len(), self.limits.most)
    }

    /// Close all of them.
    pub fn close(&self) {
        for guest in self.here.lock().all.values_mut() {
            guest.leave.take().map(|leave| leave.send(()));
        }
    }
}

/// Belongs to one connection for as long as that is open.
#[derive(Debug)]
struct Place {
    room: Arc<Room>,
    id: u64,
    from: IpAddr,
    waiting_since: Arc<AtomicU64>,
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut here = self.room.here.lock();
        here.all.remove(&self.id);
        if let Some(n) = here.from.get_mut(&self.from) {
            *n -= 1;
            if *n == 0 {
                here.from.remove(&self.from);
            }
        }
        self.room.one_left.notify_one();
    }
}

/// What a connection is waiting for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Doing {
    /// The next request.
    Nothing,
    /// The rest of it, or the beginning of the answer.
    Request,
    /// Somebody who takes the next piece of the answer.
    Answer,
}

/// A connection that ends when its time is up.
#[derive(Debug)]
pub struct Connection {
    // Dropped in this order: only when it is closed there is room again.
    stream: TcpStream,
    place: Place,
    asked_to_leave: oneshot::Receiver<()>,
    has_ended: bool,
    doing: Doing,
    /// Bytes since the last answer.
    received: u64,
    /// Kept until the end, like the memory for it.
    long_request: Option<OwnedSemaphorePermit>,
    idle_for: Option<Duration>,
    over: Option<Pin<Box<Sleep>>>,
}

impl Connection {
    /// Something else happens from now on.
    fn now(&mut self, doing: Doing) {
        self.doing = doing;
        self.received = 0;
        let room = &self.place.room;
        self.place
            .waiting_since
            .store(room.now(), Ordering::Relaxed);
        let within = match doing {
            Doing::Nothing => self.idle_for,
            Doing::Request | Doing::Answer => Some(room.limits.request_within),
        };
        let until = within.map(|t| Instant::now() + t);
        match (until, &mut self.over) {
            (Some(until), Some(over)) => over.as_mut().reset(until),
            (Some(until), over) => *over = Some(Box::pin(tokio::time::sleep_until(until))),
            (None, over) => *over = None,
        }
    }

    /// Fails when it has to end, and sees to it that somebody looks again then.
    fn may_go_on(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        // It is asked to leave once, and waiting for that again would be the
        // end of the whole server.
        if !self.has_ended {
            let over = self.over.as_mut();
            let is_over = over.is_some_and(|o| o.as_mut().poll(cx).is_ready());
            self.has_ended = is_over || Pin::new(&mut self.asked_to_leave).poll(cx).is_ready();
        }
        match self.has_ended {
            true => Err(io::ErrorKind::TimedOut.into()),
            false => Ok(()),
        }
    }

    /// How many more bytes the request may have.
    fn may_send(&mut self) -> io::Result<u64> {
        if self.received < SHORT {
            return Ok(SHORT - self.received);
        }
        if self.long_request.is_none() {
            let one = self.place.room.long_requests.clone().try_acquire_owned();
            self.long_request = Some(one.map_err(|_| io::ErrorKind::QuotaExceeded)?);
        }
        match self.place.room.limits.longest.saturating_sub(self.received) {
            0 => Err(io::ErrorKind::QuotaExceeded.into()),
            more => Ok(more),
        }
    }

    fn written(
        &mut self,
        cx: &mut Context<'_>,
        result: Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        match result {
            // That may have been all of it.
            Poll::Ready(Ok(_)) => self.now(Doing::Nothing),
            Poll::Pending if self.doing != Doing::Answer => self.now(Doing::Answer),
            _ => return result,
        }
        self.may_go_on(cx)?;
        result
    }
}

impl AsyncRead for Connection {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.may_go_on(cx)?;
        let before = buf.filled().len();
        let more = this.may_send()?;
        let mut stream = (&mut this.stream).take(more);
        let read = Pin::new(&mut stream).poll_read(cx, buf);
        let received = buf.filled().len() - before;
        // One byte now and then doesn't give it more time.
        if this.doing == Doing::Nothing && received > 0 {
            this.now(Doing::Request);
            this.may_go_on(cx)?;
        }
        this.received += received as u64;
        read
    }
}

impl AsyncWrite for Connection {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.may_go_on(cx)?;
        let written = Pin::new(&mut this.stream).poll_write(cx, buf);
        this.written(cx, written)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.may_go_on(cx)?;
        let written = Pin::new(&mut this.stream).poll_write_vectored(cx, bufs);
        this.written(cx, written)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::routing::{get, post};
    use tokio::io::AsyncWriteExt;

    const HEAD: &[u8] = b"GET / HTTP/1.1\r\nhost: x\r\n";
    const HALF: Duration = Duration::from_millis(300);

    fn limits(most: usize) -> Limits {
        Limits {
            request_within: 2 * HALF,
            idle_for: 6 * HALF,
            ..Limits::of(most, vec!["127.0.0.9".parse().unwrap()])
        }
    }

    async fn server(limits: Limits) -> (SocketAddr, Arc<Room>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new()
            .route("/", get(|| async { "hello" }))
            .route("/long", get(|| async { "x".repeat(50_000_000) }))
            .route("/", post(|body: String| async { body }));
        let connections = Connections::new(listener, limits);
        let room = connections.room();
        tokio::spawn(serve(connections, app, std::future::pending()));
        (address, room)
    }

    async fn connect(to: SocketAddr, from: &str) -> TcpStream {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(format!("{from}:0").parse().unwrap()).unwrap();
        socket.connect(to).await.unwrap()
    }

    /// Whether the answer to a request comes. Leaves the connection open.
    async fn answers(stream: &mut TcpStream, rest: &[u8]) -> bool {
        if stream.write_all(rest).await.is_err() {
            return false;
        }
        let mut buf = [0; 1000];
        let read = tokio::time::timeout(10 * HALF, stream.read(&mut buf)).await;
        let n = read.expect("it hangs").unwrap_or_default();
        buf[..n].starts_with(b"HTTP/1.1 200")
    }

    async fn is_closed(stream: &mut TcpStream) -> bool {
        let read = tokio::time::timeout(Duration::from_millis(5), stream.read_u8()).await;
        matches!(read, Ok(Err(_)))
    }

    /// The rest of the program is not the only one that can have mistakes in it.
    #[tokio::test]
    async fn a_connection_that_fails_costs_nobody_else_theirs() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = listener.local_addr().unwrap();
        let mistake = async || {
            assert!(!iams_fault::is_contained(), "on purpose");
            "this would have ended IAMS"
        };
        let app = Router::new()
            .route("/", get(|| async { "hello" }))
            .route("/mistake", get(mistake));
        let connections = Connections::new(listener, limits(4));
        let room = connections.room();
        let (stop, stopped) = oneshot::channel::<()>();
        let stopped = async { drop(stopped.await) };
        let serving = tokio::spawn(serve(connections, app, stopped));
        let mut other = connect(to, "127.0.0.2").await;
        assert!(answers(&mut other, &[HEAD, b"\r\n"].concat()).await);
        // More than there are places.
        for _ in 0..10 {
            let mut fails = connect(to, "127.0.0.3").await;
            let asked = fails.write_all(b"GET /mistake HTTP/1.1\r\nhost: x\r\n\r\n");
            asked.await.unwrap();
            assert_eq!(fails.read(&mut [0; 100]).await.unwrap_or_default(), 0);
        }
        assert!(answers(&mut other, &[HEAD, b"\r\n"].concat()).await);
        assert_eq!(room.taken().0, 1);

        // Whoever is there without wanting anything doesn't hold up the end.
        drop(stop);
        tokio::time::timeout(HALF, serving).await.unwrap().unwrap();
        assert!(is_closed(&mut other).await);
    }

    /// Whoever is in the middle of something gets an answer.
    #[tokio::test]
    async fn what_has_begun_is_finished() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = listener.local_addr().unwrap();
        let slow = async || {
            tokio::time::sleep(HALF).await;
            "hello"
        };
        let app = Router::new().route("/", get(slow));
        let (stop, stopped) = oneshot::channel::<()>();
        let stopped = async { drop(stopped.await) };
        let connections = Connections::new(listener, limits(4));
        let serving = tokio::spawn(serve(connections, app, stopped));
        let mut open = connect(to, "127.0.0.2").await;
        open.write_all(&[HEAD, b"\r\n"].concat()).await.unwrap();
        tokio::time::sleep(HALF / 3).await;
        drop(stop);
        tokio::time::sleep(HALF / 3).await;
        assert!(!serving.is_finished());
        let late = tokio::net::TcpSocket::new_v4().unwrap().connect(to).await;
        assert!(late.is_err(), "somebody new got in");
        assert!(answers(&mut open, b"").await);
        serving.await.unwrap();
    }

    /// Somebody has two requests there that take long, and goes on connecting. That is no
    /// reason for everybody else to wait.
    #[tokio::test]
    async fn slow_requests_at_one_address_hold_up_nobody_else() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = listener.local_addr().unwrap();
        let slow = async || {
            tokio::time::sleep(Duration::from_secs(60)).await;
            "done"
        };
        let app = Router::new()
            .route("/", get(|| async { "hello" }))
            .route("/slow", get(slow));
        let connections = Connections::new(listener, Limits::of(168, vec![]));
        tokio::spawn(serve(connections, app, std::future::pending()));
        let mut held = Vec::new();
        for _ in 0..2 {
            let mut busy = connect(to, "127.0.0.1").await;
            // With the next request there already, nobody looks at the line meanwhile.
            let two = [b"GET /slow HTTP/1.1\r\nhost: x\r\n\r\n", HEAD, b"\r\n"].concat();
            busy.write_all(&two).await.unwrap();
            held.push(busy);
        }
        tokio::time::sleep(HALF).await;
        for _ in 0..42 {
            held.push(connect(to, "127.0.0.1").await);
        }
        tokio::time::sleep(HALF).await;
        for _ in 0..300 {
            held.push(connect(to, "127.0.0.1").await);
        }
        let began = Instant::now();
        let mut other = connect(to, "127.0.0.2").await;
        other.write_all(HEAD).await.unwrap();
        assert!(answers(&mut other, b"\r\n").await);
        // It takes a few milliseconds. If everybody had to wait for the two, it would be many
        // seconds.
        assert!(
            began.elapsed() < Duration::from_secs(2),
            "{:?}",
            began.elapsed()
        );
    }

    #[tokio::test]
    async fn a_request_has_to_arrive_in_time() {
        let (to, _) = server(limits(100)).await;
        let mut slow = connect(to, "127.0.0.1").await;
        // As on a bad line: in pieces, but not without end.
        for piece in [&HEAD[..5], &HEAD[5..]] {
            slow.write_all(piece).await.unwrap();
            tokio::time::sleep(HALF / 2).await;
        }
        assert!(answers(&mut slow, b"\r\n").await);
        // The time in between is not part of the next one.
        tokio::time::sleep(4 * HALF).await;
        slow.write_all(HEAD).await.unwrap();
        tokio::time::sleep(HALF).await;
        assert!(answers(&mut slow, b"\r\n").await);

        // One byte now and then doesn't help.
        for begin in [
            HEAD,
            b"POST / HTTP/1.1\r\nhost: x\r\ncontent-length: 99\r\n\r\n",
        ] {
            let mut endless = connect(to, "127.0.0.1").await;
            endless.write_all(begin).await.unwrap();
            let mut sent = 0;
            while !is_closed(&mut endless).await {
                let _ = endless.write_all(b"a").await;
                tokio::time::sleep(HALF / 5).await;
                sent += 1;
                assert!(sent < 20, "without end");
            }
            assert!(sent > 5, "{sent}");
        }
    }

    #[tokio::test]
    async fn a_connection_without_a_request_is_closed_later() {
        let (to, room) = server(limits(100)).await;
        let mut idle = connect(to, "127.0.0.1").await;
        let mut used = connect(to, "127.0.0.1").await;
        let mut proxy = connect(to, "127.0.0.9").await;
        assert!(answers(&mut used, b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").await);
        tokio::time::sleep(4 * HALF).await;
        assert!(!is_closed(&mut idle).await && !is_closed(&mut used).await);
        tokio::time::sleep(3 * HALF).await;
        assert!(is_closed(&mut idle).await && is_closed(&mut used).await);
        // It knows when to close it.
        assert!(answers(&mut proxy, b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").await);
        assert_eq!(room.here.lock().all.len(), 1);
    }

    #[tokio::test]
    async fn an_answer_that_nobody_reads_does_not_wait_forever() {
        let (to, room) = server(limits(100)).await;
        let mut deaf = connect(to, "127.0.0.1").await;
        let long = b"GET /long HTTP/1.1\r\nhost: x\r\n\r\n";
        deaf.write_all(long).await.unwrap();
        tokio::time::sleep(HALF).await;
        assert_eq!(room.here.lock().all.len(), 1);
        tokio::time::sleep(3 * HALF).await;
        assert_eq!(room.here.lock().all.len(), 0);
        // A slow reader gets all of it.
        let mut slow = connect(to, "127.0.0.1").await;
        slow.write_all(long).await.unwrap();
        let (mut all, mut buf) = (0, vec![0; 10_000_000]);
        while all < 50_000_000 {
            let n = slow.read(&mut buf).await.unwrap();
            assert!(n > 0, "closed after {all}");
            all += n;
            if all % 7 == 0 {
                tokio::time::sleep(HALF / 3).await;
            }
        }
    }

    #[tokio::test]
    async fn strangers_cannot_take_up_all_connections() {
        let mut limits = limits(64);
        limits.request_within = Duration::from_secs(60);
        limits.idle_for = Duration::from_secs(60);
        let (to, room) = server(limits).await;
        let mut honest = connect(to, "127.0.0.2").await;
        assert!(answers(&mut honest, b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").await);
        // One address can only get in its own way...
        let mut open = Vec::new();
        for _ in 0..200 {
            let mut stream = connect(to, "127.0.0.3").await;
            stream.write_all(HEAD).await.unwrap();
            open.push(stream);
        }
        assert!(answers(&mut honest, b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").await);
        assert!(room.here.lock().all.len() <= 17);
        // ...and its latest connection works.
        assert!(answers(open.last_mut().unwrap(), b"\r\n").await);
        // Many of them can't keep anybody out.
        for i in 0..400 {
            let mut stream = connect(to, &format!("127.0.1.{}", i % 200)).await;
            stream.write_all(HEAD).await.unwrap();
            open.push(stream);
            if i % 40 == 0 {
                let mut new = connect(to, "127.0.0.2").await;
                assert!(answers(&mut new, b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").await);
            }
        }
        let here = room.here.lock();
        assert!(here.all.len() <= 64 && here.from.len() <= 64);
        assert_eq!(here.from.values().sum::<usize>(), here.all.len());
    }

    /// A departure notifies the listener before the rest of that batch
    /// has necessarily been dropped. Model that schedule without sleeps.
    #[test]
    fn an_incomplete_departure_batch_does_not_evict_the_whole_room() {
        let mut here = Here::default();
        let source = IpAddr::from([127, 0, 0, 1]);
        let mut listeners = Vec::new();
        let mut add = |here: &mut Here, id: u64| {
            let (leave, answer) = oneshot::channel();
            listeners.push(answer);
            here.all.insert(
                id,
                Guest {
                    from: source,
                    waiting_since: Arc::new(AtomicU64::new(id)),
                    leave: Some(leave),
                    asked: None,
                },
            );
        };
        for id in 0..168 {
            add(&mut here, id);
        }
        // Only one of the connections asked to leave gets its turn.
        // The listener immediately fills that place with the next guest.
        for id in 0..30 {
            here.make_room(None, false);
            assert!(here.all.remove(&id).unwrap().leave.is_none());
            add(&mut here, id + 168);
            let pending = here.all.values().filter(|g| g.leave.is_none()).count();
            assert!(pending < 168_usize.div_ceil(32), "{pending} still leaving");
        }
    }

    #[test]
    fn a_busy_departure_cannot_stall_other_addresses_or_the_listener() {
        let mut here = Here::default();
        let first = IpAddr::from([127, 0, 0, 1]);
        let second = IpAddr::from([127, 0, 0, 2]);
        let mut receivers = Vec::new();
        for (id, from) in [first, first, second, second].into_iter().enumerate() {
            let (leave, rx) = oneshot::channel();
            receivers.push(rx);
            here.all.insert(
                id as u64,
                Guest {
                    from,
                    waiting_since: Arc::new(AtomicU64::new(id as u64)),
                    leave: Some(leave),
                    asked: None,
                },
            );
        }
        here.make_room(Some(first), false);
        here.make_room(Some(first), false);
        here.make_room(Some(second), false);
        assert!(receivers[0].try_recv().is_ok());
        assert!(receivers[2].try_recv().is_ok());
        assert!(receivers[1].try_recv().is_err());
        assert!(receivers[3].try_recv().is_err());
        // Neither of the first two has left. The time budget ran out.
        here.make_room(None, true);
        assert!(receivers[1].try_recv().is_ok());
        assert!(receivers[3].try_recv().is_err());
    }

    /// Somebody who has just begun is not the one who has to go.
    #[tokio::test]
    async fn those_go_that_have_waited_longest() {
        let mut limits = limits(64);
        limits.request_within = Duration::from_secs(60);
        let (to, _) = server(limits).await;
        let mut open = Vec::new();
        for i in 0..75 {
            let mut stream = connect(to, &format!("127.0.1.{i}")).await;
            stream.write_all(HEAD).await.unwrap();
            // So that they don't all begin in the same millisecond.
            tokio::time::sleep(Duration::from_millis(3)).await;
            open.push(stream);
        }
        for stream in &mut open[..11] {
            assert!(is_closed(stream).await);
        }
        for stream in &mut open[40..] {
            assert!(answers(stream, b"\r\n").await);
        }
    }

    /// Otherwise, each of them could keep as much memory as many others.
    #[tokio::test]
    async fn long_requests_do_not_take_up_the_memory() {
        let (to, room) = server(limits(64)).await;
        let headers = |n: usize| [HEAD, b"x: ", "y".repeat(n).as_bytes()].concat();
        let mut open = Vec::new();
        for _ in 0..10 {
            let mut long = connect(to, "127.0.0.3").await;
            long.write_all(&headers(20_000)).await.unwrap();
            open.push(long);
        }
        tokio::time::sleep(HALF / 2).await;
        assert_eq!(room.here.lock().all.len(), 4);
        // Ordinary ones still get in, one after the other.
        let mut other = connect(to, "127.0.0.2").await;
        for _ in 0..3 {
            let request = [&headers(12_000)[..], b"\r\n\r\n"].concat();
            assert!(answers(&mut other, &request).await);
        }
        drop((open, other));
        tokio::time::sleep(HALF / 2).await;
        assert_eq!(room.here.lock().all.len(), 0);

        // With room for it, a long one is all right, but not without end.
        let mut long = connect(to, "127.0.0.3").await;
        let request = [&headers(60_000)[..], b"\r\n\r\n"].concat();
        assert!(answers(&mut long, &request).await);
        let mut endless = connect(to, "127.0.0.3").await;
        let _ = endless.write_all(&headers(300_000)).await;
        tokio::time::sleep(HALF / 2).await;
        assert_eq!(room.here.lock().all.len(), 1);
    }

    /// Whoever reads the request notices that it has ended, and wants to answer.
    #[tokio::test]
    async fn a_connection_that_has_ended_stays_so() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = listener.local_addr().unwrap();
        let mut connections = Connections::new(listener, limits(16));
        let mut other = connect(to, "127.0.0.1").await;
        let (mut connection, _) = connections.accept().await;
        other.write_all(b"xyz").await.unwrap();
        assert_eq!(connection.read_u8().await.unwrap(), b'x');
        connections.room().close();
        for _ in 0..2 {
            assert!(connection.read_u8().await.is_err());
            assert!(connection.write_all(b"HTTP/1.1 400").await.is_err());
        }
    }

    #[tokio::test]
    async fn a_trusted_proxy_can_have_all_of_them() {
        let (to, room) = server(limits(64)).await;
        let mut open = Vec::new();
        for _ in 0..60 {
            let mut stream = connect(to, "127.0.0.9").await;
            assert!(answers(&mut stream, b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").await);
            open.push(stream);
        }
        assert_eq!(room.here.lock().all.len(), 60);
        // In the end, nobody can hold up the others.
        room.close();
        tokio::time::sleep(HALF).await;
        assert_eq!(room.here.lock().all.len(), 0);
        assert!(room.here.lock().from.is_empty());
    }

    #[test]
    fn there_are_as_many_as_the_machine_can_take() {
        let most = |files, memory| Limits::new(files, 10, memory, Vec::new()).most;
        let gib = Some(1 << 30);
        assert_eq!(most(Some(1024), gib), 1024 - 256 - 10);
        assert_eq!(most(Some(1 << 20), Some(1 << 40)), MOST);
        assert_eq!(most(Some(1 << 20), Some(256 << 20)), 512);
        assert_eq!(most(Some(0), Some(0)), 16);
        assert_eq!(most(None, None), 256 - 64 - 10);
        let mut limits = Limits::new(Some(1024), 0, gib, Vec::new());
        let aside = limits.set_aside();
        assert_eq!((limits.most, aside.most), (672, 96));
        assert_eq!((limits.from_one, aside.from_one), (168, 24));
    }
}
