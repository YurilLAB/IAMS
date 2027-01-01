//! Bounded one-shot vote relay. Each TLS connection presents both pinned
//! transport keys and carries exactly one typed request. No shared application
//! sockets, file access or keeper secret are required by the relay.
pub mod process;
pub(crate) mod submission;
mod survey;
use super::{LinkKey, Peer, accepts, connects, name};
use crate::operators::quorum::{
    Context, Question, Request, Voter,
    collect::{Collector, Counts, Responses, Stop},
    readiness::Probe,
};
use iams_core::{Clock, SystemClock};
use iams_crypto::keeper::{
    KeeperKey,
    vote::{Presence, Vote},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::{HashMap, VecDeque},
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UnixStream},
    sync::{mpsc, oneshot},
    task::{AbortHandle, JoinSet},
    time::{Instant, sleep, timeout, timeout_at},
};
use tokio_rustls::{TlsAcceptor, TlsConnector, server::TlsStream};
use zeroize::Zeroizing;

const PROTOCOL: &[u8] = b"iams-keeper-vote/1";
const STATUS: &[u8] = b"iams-keeper-status/1";
const PROBE: usize = 160;
pub(crate) const QUESTION: usize = 16_384;
const ANSWER: usize = 1024;
const LIMIT: Duration = Duration::from_secs(4);
const CONNECTIONS: usize = 8;
/// Connections of whoever hasn't shown yet that they have the right key. Anybody can make
/// some, so they must not take up the places of the coordinator.
const STRANGERS: usize = 64;
const WAITING: usize = 4;

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn encode(t: &impl Serialize, max: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let buf = Zeroizing::new(serde_json::to_vec(t).map_err(|_| invalid())?);
    if buf.len() > max {
        return Err(invalid());
    }
    Ok(buf)
}

fn decode<T: DeserializeOwned + Serialize>(buf: &[u8]) -> io::Result<T> {
    let value = serde_json::from_slice::<T>(buf).map_err(|_| invalid())?;
    if encode(&value, buf.len())?.as_slice() != buf {
        return Err(invalid());
    }
    Ok(value)
}

async fn put(to: &mut (impl AsyncWrite + Unpin), v: &impl Serialize, max: usize) -> io::Result<()> {
    let buf = encode(v, max)?;
    to.write_u16(u16::try_from(buf.len()).map_err(|_| invalid())?)
        .await?;
    to.write_all(&buf).await?;
    to.flush().await
}

async fn get<T: DeserializeOwned + Serialize>(
    from: &mut (impl AsyncRead + Unpin),
    max: usize,
) -> io::Result<T> {
    let n = usize::from(from.read_u16().await?);
    if !(1..=max).contains(&n) {
        return Err(invalid());
    }
    let mut buf = Zeroizing::new(vec![0; n]);
    from.read_exact(&mut buf).await?;
    decode(&buf)
}

// Preserve the vote encoding. No health message has a ballot or can
// enter the decision journal. The network peers use disjoint ALPNs.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum Input {
    Observe(Probe),
    Decide(Question),
}

/// Only call after pinning the snapshot and confining the voting process.
/// This private endpoint cannot contact the network. Its socket carries no
/// keys, provisioning changes, or generic requests.
pub(crate) fn private(
    mut line: crate::operators::quorum::wire::Wire,
    mut voter: Voter,
    view: Context<'_>,
    window: std::ops::Range<u64>,
    root: [u8; 32],
) -> io::Result<()> {
    while let Some(input) = line.accept::<Input>(QUESTION)? {
        let now = SystemClock.now();
        let request = match input {
            Input::Decide(r) => r,
            Input::Observe(probe) => {
                let reply = if window.contains(&now) {
                    voter.presence(view, root, probe, now, window.end)
                } else {
                    None
                };
                let at = SystemClock.now();
                line.send(&reply.filter(|_| now <= at && window.contains(&at)), ANSWER)?;
                continue;
            }
        };
        let answer = if window.contains(&now) {
            voter.answer(view, &request, now)?
        } else {
            None
        };
        // A slow durable write can cross the end of the lease.
        let vote = answer.filter(|v| {
            let at = SystemClock.now();
            window.contains(&at) && now <= at && at < v.ballot.expires
        });
        line.send(&vote, ANSWER)?;
    }
    Ok(())
}

#[derive(Clone)]
pub struct Remote {
    address: SocketAddr,
    connector: TlsConnector,
    status: TlsConnector,
    identity: KeeperKey,
    pin: Peer,
}
impl std::fmt::Debug for Remote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Remote").finish_non_exhaustive()
    }
}

impl Remote {
    /// The transport pin and the keeper identity are independent keys.
    pub fn new(
        local: &LinkKey,
        address: SocketAddr,
        pin: Peer,
        identity: KeeperKey,
    ) -> io::Result<Self> {
        let mut tls = connects(local, pin).map_err(|_| invalid())?;
        tls.alpn_protocols = vec![STATUS.to_vec()];
        let status = TlsConnector::from(Arc::new(tls.clone()));
        tls.alpn_protocols = vec![PROTOCOL.to_vec()];
        Ok(Self {
            status,
            address,
            connector: TlsConnector::from(Arc::new(tls)),
            identity,
            pin,
        })
    }
    pub async fn ask(&self, request: &Request) -> Option<Vote> {
        self.question(&Question::Grant(Box::new(request.clone())))
            .await
    }
    pub async fn question(&self, request: &Question) -> Option<Vote> {
        timeout(LIMIT, self.exchange(request)).await.ok()?.ok()?
    }

    async fn exchange(&self, request: &Question) -> io::Result<Option<Vote>> {
        let socket = TcpStream::connect(self.address).await?;
        socket.set_nodelay(true)?;
        let mut line = self.connector.connect(name()?, socket).await?;
        if line.get_ref().1.alpn_protocol() != Some(PROTOCOL) {
            return Err(invalid());
        }
        put(&mut line, request, QUESTION).await?;
        let reply: Option<Vote> = get(&mut line, ANSWER).await?;
        Ok(reply.filter(|v| v.ballot == request.ballot() && v.authentic(&self.identity)))
    }
}

/// One bounded collector shared across requests for this independently
/// provisioned set. Duplicate relay pins or vote identities are a startup
/// error. At every use the collector requires exactly the current roster.
#[derive(Debug)]
pub struct Network {
    peers: [Remote; 5],
    collector: Collector,
    surveying: tokio::sync::Semaphore,
}
impl Network {
    pub fn new(peers: [Remote; 5]) -> io::Result<Self> {
        for (i, r) in peers.iter().enumerate() {
            if peers[..i]
                .iter()
                .any(|other| other.identity == r.identity || other.pin == r.pin)
            {
                return Err(invalid());
            }
        }
        Ok(Self {
            peers,
            collector: Collector::default(),
            surveying: tokio::sync::Semaphore::new(1),
        })
    }
    pub fn counts(&self) -> Counts {
        self.collector.counts()
    }
    pub async fn ask(&self, context: Context<'_>, question: &Question) -> Result<Responses, Stop> {
        let calls = self.peers.each_ref().map(|remote| {
            let remote = remote.clone();
            let q = question.clone();
            (
                remote.identity.clone(),
                async move { remote.question(&q).await },
            )
        });
        self.collector.ask(context, question, calls, LIMIT).await
    }
}

enum Call {
    Decide(Question, oneshot::Sender<Option<Vote>>),
    Observe(Probe, oneshot::Sender<Option<Presence>>),
}

impl Call {
    async fn forward(self, line: &mut UnixStream) -> io::Result<()> {
        async fn exchange<T: Serialize + DeserializeOwned>(
            line: &mut UnixStream,
            input: &impl Serialize,
            bound: usize,
            reply: oneshot::Sender<Option<T>>,
        ) -> io::Result<()> {
            if !reply.is_closed() {
                put(line, input, bound).await?;
                let response = get::<Option<T>>(line, ANSWER).await?;
                let _ = reply.send(response);
            }
            Ok(())
        }
        match self {
            Self::Decide(q, reply) => exchange(line, &q, QUESTION, reply).await,
            Self::Observe(q, reply) => exchange(line, &q, PROBE, reply).await,
        }
    }
}

/// Ends well only for whoever has the key that this relay knows.
async fn greet(socket: TcpStream, acceptor: TlsAcceptor) -> io::Result<TlsStream<TcpStream>> {
    socket.set_nodelay(true)?;
    let line = acceptor.accept(socket).await?;
    match line.get_ref().1.alpn_protocol() {
        Some(PROTOCOL | STATUS) => Ok(line),
        _ => Err(invalid()),
    }
}

/// Of those that are still at it, the first one from the address that has the most.
fn in_the_way(greeted: &mut VecDeque<(IpAddr, AbortHandle)>) -> Option<AbortHandle> {
    greeted.retain(|(_, task)| !task.is_finished());
    if greeted.len() < STRANGERS {
        return None;
    }
    let mut from = HashMap::<_, usize>::new();
    for (address, _) in &*greeted {
        *from.entry(*address).or_default() += 1;
    }
    let most = from.values().max().copied()?;
    let at = greeted.iter().position(|(a, _)| from[a] == most)?;
    greeted.remove(at).map(|(_, task)| task)
}

async fn one(mut line: TlsStream<TcpStream>, queue: mpsc::Sender<Call>) -> io::Result<()> {
    async fn respond<T: Serialize>(
        queue: mpsc::Sender<Call>,
        line: &mut (impl AsyncWrite + Unpin),
        request: impl FnOnce(oneshot::Sender<Option<T>>) -> Call,
    ) -> io::Result<()> {
        let (send, receive) = oneshot::channel();
        queue
            .try_send(request(send))
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        let answer = receive.await.map_err(|_| io::ErrorKind::BrokenPipe)?;
        put(line, &answer, ANSWER).await
    }
    match line.get_ref().1.alpn_protocol() {
        Some(PROTOCOL) => {
            let q = get::<Question>(&mut line, QUESTION).await?;
            respond(queue, &mut line, |tx| Call::Decide(q, tx)).await
        }
        Some(STATUS) => {
            let q = get::<Probe>(&mut line, PROBE).await?;
            respond(queue, &mut line, |tx| Call::Observe(q, tx)).await
        }
        _ => Err(invalid()),
    }
}

/// A single internal dispatcher always finishes a private exchange, including
/// after a coordinator disconnect. A partial or timed out private reply ends
/// this relay. A future connection must never consume a previous answer.
pub async fn relay(
    listener: TcpListener,
    local: &LinkKey,
    pin: Peer,
    mut private: UnixStream,
) -> io::Result<()> {
    let mut tls = accepts(local, &[pin]).map_err(|_| invalid())?;
    tls.alpn_protocols = vec![PROTOCOL.to_vec(), STATUS.to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let (send, mut queue) = mpsc::channel::<Call>(WAITING);
    let serve = async move {
        let mut peers = JoinSet::new();
        let mut strangers = JoinSet::new();
        let mut greeted = VecDeque::new();
        loop {
            tokio::select! {
                next = listener.accept() => {
                    let Ok((socket, from)) = next else {
                        // They have gone again, or there are too many open files.
                        sleep(Duration::from_millis(50)).await;
                        continue;
                    };
                    if let Some(task) = in_the_way(&mut greeted) {
                        task.abort();
                    }
                    let until = Instant::now() + LIMIT;
                    let work = greet(socket, acceptor.clone());
                    let task = strangers.spawn(async move {
                        Some((timeout_at(until, work).await.ok()?.ok()?, until))
                    });
                    greeted.push_back((from.ip(), task));
                }
                Some(_) = peers.join_next(), if !peers.is_empty() => {}
                Some(done) = strangers.join_next(), if !strangers.is_empty() => {
                    // Some may have ended while this was waiting for something else.
                    while peers.try_join_next().is_some() {}
                    if let Ok(Some((line, until))) = done && peers.len() < CONNECTIONS {
                        peers.spawn(timeout_at(until, one(line, send.clone())));
                    }
                }
            }
        }
    };
    let dispatch = async move {
        while let Some(call) = queue.recv().await {
            timeout(LIMIT, call.forward(&mut private))
                .await
                .map_err(|_| io::ErrorKind::TimedOut)??;
        }
        Ok(())
    };
    tokio::select! {
        result = serve => result,
        result = dispatch => result,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    #[tokio::test]
    async fn no_general_errands_and_no_partial_or_excess_frames() {
        for bytes in [
            b"\x00\x02{}".as_slice(),
            b"\x00\x09\x04pingnull",
            b"\x00\x08{}",
            b"\xff\xff",
            b"\x00\x00",
        ] {
            assert!(get::<Question>(&mut &bytes[..], QUESTION).await.is_err());
        }
        let probe = encode(&Probe { observe: [8; 32] }, PROBE).unwrap();
        assert!(matches!(decode::<Input>(&probe), Ok(Input::Observe(_))));
        assert!(decode::<Question>(&probe).is_err());
        for malformed in [
            br#"{"observe":[]}"#.as_slice(),
            br#"{"observe":"vote","grant":{}}"#,
            br#"{"ping":[]}"#,
        ] {
            assert!(decode::<Input>(malformed).is_err());
        }
        assert!(decode::<Option<Vote>>(b"null ").is_err());
        assert!(decode::<Option<Vote>>(b"null").unwrap().is_none());
    }

    /// Whoever can reach the port can connect as often as they like.
    #[tokio::test]
    async fn strangers_cannot_keep_the_coordinator_out() {
        let (relay_key, coordinator) = (LinkKey::generate(), LinkKey::generate());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (private, _voter) = UnixStream::pair().unwrap();
        let (pin, own) = (coordinator.public(), relay_key.public());
        let running = tokio::spawn(async move { relay(listener, &relay_key, pin, private).await });
        let identity = iams_crypto::keeper::KeeperSecret::generate().public();
        let connect = |key: &LinkKey| {
            let remote = Remote::new(key, address, own, identity.clone()).unwrap();
            async move {
                let socket = TcpStream::connect(address).await?;
                let mut line = remote.connector.connect(name()?, socket).await?;
                // There is no place for whom it hangs up on before they have said anything.
                if let Ok(early) = timeout(LIMIT / 20, line.read_u8()).await {
                    return Err(io::Error::other(format!("{early:?}")));
                }
                // Not a question: the relay hangs up, but only on whom it has listened to.
                put(&mut line, &"hello", QUESTION).await?;
                line.read_u8().await
            }
        };
        let is_heard = |answer: Result<io::Result<u8>, _>| {
            // It has hung up in good order, after the handshake.
            let Ok(Err(e)) = answer else { return false };
            e.kind() == io::ErrorKind::UnexpectedEof
        };
        let mut idle = Vec::new();
        for _ in 0..5 {
            for _ in 0..STRANGERS {
                idle.push(TcpStream::connect(address).await.unwrap());
            }
            let answer = timeout(LIMIT / 2, connect(&coordinator)).await;
            assert!(is_heard(answer), "kept out by {}", idle.len());
        }
        // Another key is no good, whoever is there.
        let answer = timeout(LIMIT / 2, connect(&LinkKey::generate())).await;
        assert!(!is_heard(answer));
        assert!(!running.is_finished());
        running.abort();
    }

    #[tokio::test]
    async fn whoever_makes_the_most_connections_loses_the_first_one() {
        let address = |n: u8| IpAddr::from([192, 0, 2, n]);
        let mut greeted = VecDeque::new();
        let add = |all: &mut VecDeque<_>, n| {
            let task = tokio::spawn(std::future::pending::<()>());
            all.push_back((address(n), task.abort_handle()));
            task
        };
        let honest = add(&mut greeted, 1);
        let mut others: Vec<_> = (1..STRANGERS - 1).map(|_| add(&mut greeted, 2)).collect();
        assert!(in_the_way(&mut greeted).is_none());
        others.push(add(&mut greeted, 2));
        let first = in_the_way(&mut greeted).unwrap();
        assert_eq!(first.id(), others[0].id());
        assert_eq!(greeted.len(), STRANGERS - 1);
        assert_eq!(greeted[0].1.id(), honest.id());
        // Those that are over count for nothing.
        others[1].abort();
        while !others[1].is_finished() {
            tokio::task::yield_now().await;
        }
        assert!(in_the_way(&mut greeted).is_none());
        assert_eq!(greeted.len(), STRANGERS - 2);
    }
}
