//! Tells applications that somebody was signed out (OpenID Connect Back-Channel
//! Logout 1.0; see [`iams_oidc::logout`]).
//!
//! The address comes from the signed record of the application, and has to be on
//! the same server as the page that people come back to after signing in. Even
//! so, nobody gets IAMS to talk to what only this machine can reach: the address
//! behind the name is looked at when the connection is made, not before, and
//! nothing that an answer says is followed or passed on.

use std::collections::HashMap;
use std::fmt::Debug;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use iams_audit::{AuditLog, Event, Outcome};
use iams_core::model::{OAuthClient, User};
use iams_core::{Clock, Store, UserId};
use iams_crypto::VerifyingKey;
use iams_oidc::authority::records::is_genuine;
use iams_oidc::authority::{Authority, Refusal};
use iams_oidc::logout::{Ended, SignOuts, TELL_WITHIN};
use parking_lot::Mutex;
use tokio::sync::{Semaphore, watch};
use ureq::http::Uri;
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

/// Applications that are told at the same time.
const AT_ONCE: usize = 8;
/// Messages that wait, at most. More of them are recorded as failures.
const MOST_WAITING: usize = 10_000;
/// How long an application may take to answer.
const ANSWER_WITHIN: Duration = Duration::from_secs(5);
/// Pauses before trying again. All of them together are less than
/// [`TELL_WITHIN`].
const PAUSES: [Duration; 4] = [
    Duration::from_secs(3),
    Duration::from_secs(20),
    Duration::from_secs(120),
    Duration::from_secs(360),
];

/// `uri`, if IAMS can get there: the process that makes connections can only
/// reach the ports that it knew of when it started.
pub fn at_known_port(uri: String, ports: &[u16]) -> Result<String, String> {
    if ports.is_empty() {
        return Err("backchannel_logout_uri: switched off by an empty server.app_ports".into());
    }
    let port = url::Url::parse(&uri).ok();
    let port = port.and_then(|u| u.port_or_known_default());
    let port = port.ok_or("backchannel_logout_uri: has no port")?;
    if !ports.contains(&port) {
        return Err(format!(
            "backchannel_logout_uri: add port {port} to server.app_ports in the configuration \
             file and restart IAMS, or it can't get there"
        ));
    }
    Ok(uri)
}

/// Makes the messages. Only the key keeper can.
pub trait Signer: Debug + Send + Sync {
    /// Something by which this application knows that `user` was signed out, and
    /// of which session if it isn't all of them.
    fn logout_token(
        &self,
        user: &User,
        client: &OAuthClient,
        session: Option<&str>,
    ) -> Result<String, Refusal>;
}

/// An authority in the same process.
#[derive(Debug)]
pub struct Here(pub Arc<dyn Authority>);

impl Signer for Here {
    fn logout_token(
        &self,
        user: &User,
        client: &OAuthClient,
        session: Option<&str>,
    ) -> Result<String, Refusal> {
        let (user, client) = (Box::new(user.clone()), Box::new(client.clone()));
        self.0
            .logout_token(user, client, session.map(str::to_string))
    }
}

/// What became of a message.
#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Done,
    /// It may work later.
    NotNow(String),
    /// It won't.
    No(String),
}

#[derive(Debug)]
struct Inner {
    store: Arc<dyn Store>,
    records: VerifyingKey,
    signer: Box<dyn Signer>,
    audit: Arc<AuditLog>,
    clock: Arc<dyn Clock>,
    agent: ureq::Agent,
    pauses: [Duration; 4],
    slots: Semaphore,
    waiting: AtomicUsize,
    /// Whether IAMS is about to stop.
    is_ending: watch::Sender<bool>,
    /// Up to when somebody was signed out, as far as applications know: everywhere, or
    /// of one session.
    told: Mutex<HashMap<(UserId, Option<String>), u64>>,
}

/// Tells applications, in the background.
#[derive(Debug, Clone)]
pub struct Messenger(Arc<Inner>);

impl Messenger {
    /// `records` belongs to whoever signs accounts and applications.
    pub fn new(
        store: Arc<dyn Store>,
        records: VerifyingKey,
        signer: Box<dyn Signer>,
        audit: Arc<AuditLog>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        // As for Have I Been Pwned, if this network has a proxy.
        let agent = agent(ureq::Proxy::try_from_env());
        Self::with(store, records, signer, audit, clock, agent, PAUSES)
    }

    fn with(
        store: Arc<dyn Store>,
        records: VerifyingKey,
        signer: Box<dyn Signer>,
        audit: Arc<AuditLog>,
        clock: Arc<dyn Clock>,
        agent: ureq::Agent,
        pauses: [Duration; 4],
    ) -> Self {
        Self(Arc::new(Inner {
            store,
            records,
            signer,
            audit,
            clock,
            agent,
            pauses,
            slots: Semaphore::new(AT_ONCE),
            waiting: AtomicUsize::new(0),
            is_ending: watch::Sender::new(false),
            told: Mutex::default(),
        }))
    }

    /// Wait for the messages on their way, up to `limit`. Used at the end: there
    /// is only one more try for each.
    pub async fn drain(&self, limit: Duration) {
        self.0.is_ending.send_replace(true);
        let left = || self.0.waiting.load(Ordering::SeqCst);
        let finished = async {
            while left() > 0 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        if tokio::time::timeout(limit, finished).await.is_err() {
            tracing::warn!(
                lost = left(),
                "not every application has heard who was signed out"
            );
        }
    }
}

impl SignOuts for Messenger {
    /// Call it on the async runtime.
    fn signed_out(&self, user: &User, what: Ended) {
        let session = match what {
            Ended::Everywhere => None,
            Ended::Session(id) => Some(id),
        };
        let mut ended = user.ended_sessions.iter();
        let at = match &session {
            None => Some(user.tokens_valid_after),
            Some(id) => ended.find(|s| s.id == *id).map(|s| s.at),
        };
        let Some(at) = at else {
            return;
        };
        {
            // Whoever has taken over the server could save the account as it was,
            // and then as it is, again and again.
            let now = self.0.clock.now();
            let mut told = self.0.told.lock();
            told.retain(|_, at| now <= at.saturating_add(TELL_WITHIN));
            let whom = (user.id, session.clone());
            if told.get(&whom).is_some_and(|told| *told >= at) {
                return;
            }
            told.insert(whom, at);
        }
        let inner = self.0.clone();
        let user = Arc::new(Whom {
            user: user.clone(),
            session,
        });
        inner.waiting.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(async move {
            match inner.store.list_clients(user.user.tenant_id).await {
                Ok(clients) => {
                    for client in clients {
                        inner.clone().tell(user.clone(), client);
                    }
                }
                Err(e) => inner.failed(&user, None, 0, &format!("cannot look them up: {e}")),
            }
            inner.waiting.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

/// Who was signed out, if only of one session.
#[derive(Debug)]
struct Whom {
    user: User,
    session: Option<String>,
}

impl Inner {
    /// Tell one application, unless it doesn't want to hear.
    fn tell(self: Arc<Self>, user: Arc<Whom>, client: OAuthClient) {
        if client.backchannel_logout_uri.is_none()
            || client.tenant_id != user.user.tenant_id
            || !is_genuine(&self.records, &client)
        {
            return;
        }
        if self.waiting.fetch_add(1, Ordering::SeqCst) >= MOST_WAITING {
            self.waiting.fetch_sub(1, Ordering::SeqCst);
            self.failed(&user, Some(&client), 0, "too many are waiting");
            return;
        }
        tokio::spawn(async move {
            let mut pauses = self.pauses.iter();
            let mut ending = self.is_ending.subscribe();
            let mut tries = 0;
            loop {
                tries += 1;
                let is_last = *ending.borrow();
                let answer = self.clone().send(&user, &client).await;
                let (problem, pause) = match answer {
                    Answer::Done => {
                        self.record(&user, Some(&client), "logout.sent", Outcome::Success, |e| {
                            e.detail("tries", tries)
                        });
                        break;
                    }
                    Answer::NotNow(problem) if is_last => (problem, None),
                    Answer::NotNow(problem) => (problem, pauses.next()),
                    Answer::No(problem) => (problem, None),
                };
                let Some(pause) = pause else {
                    self.failed(&user, Some(&client), tries, &problem);
                    break;
                };
                // Or until IAMS stops, if that is earlier.
                let _ = tokio::time::timeout(*pause, ending.wait_for(|e| *e)).await;
            }
            self.waiting.fetch_sub(1, Ordering::SeqCst);
        });
    }

    async fn send(self: Arc<Self>, whom: &Whom, client: &OAuthClient) -> Answer {
        let Ok(_slot) = self.slots.acquire().await else {
            return Answer::NotNow("it is over".into());
        };
        // A new one each time: the last one may have arrived after all.
        let session = whom.session.as_deref();
        let token = match self.signer.logout_token(&whom.user, client, session) {
            Ok(token) => token,
            Err(why) => return Answer::No(format!("the key keeper says: {why}")),
        };
        let uri = client.backchannel_logout_uri.clone().unwrap_or_default();
        let agent = self.agent.clone();
        let posted = tokio::task::spawn_blocking(move || post(&agent, &uri, &token));
        posted
            .await
            .unwrap_or_else(|e| Answer::NotNow(e.to_string()))
    }

    fn failed(&self, user: &Whom, client: Option<&OAuthClient>, tries: usize, problem: &str) {
        // The name of a server can be anything.
        let problem: String = problem.chars().filter(|c| !c.is_control()).collect();
        let problem: String = problem.chars().take(200).collect();
        self.record(user, client, "logout.failed", Outcome::Failure, |e| {
            e.detail("tries", tries).detail("problem", problem)
        });
    }

    fn record(
        &self,
        whom: &Whom,
        client: Option<&OAuthClient>,
        action: &str,
        outcome: Outcome,
        more: impl FnOnce(Event) -> Event,
    ) {
        let mut event = Event::new("system", action, outcome)
            .tenant(whom.user.tenant_id)
            .target(whom.user.id);
        if let Some(session) = &whom.session {
            event = event.detail("session", session);
        }
        if let Some(client) = client {
            event = event
                .detail("client_id", &client.client_id)
                .detail("application", &client.name);
        }
        if let Err(e) = self.audit.record(self.clock.now(), more(event)) {
            tracing::error!(error = %e, "cannot audit who heard of a sign-out");
        }
    }
}

fn agent(proxy: Option<ureq::Proxy>) -> ureq::Agent {
    let config = crate::hibp::https()
        .proxy(proxy)
        .timeout_global(Some(ANSWER_WITHIN))
        // Where it leads to is nobody's business but that of the application.
        .max_redirects(0)
        .http_status_as_error(false)
        .max_idle_connections(0)
        .build();
    ureq::Agent::with_parts(config, DefaultConnector::default(), Outside)
}

/// This machine, for trying it out. The address says so plainly.
fn is_here(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
}

/// Why nothing is sent to an address.
const NOT_OUTSIDE: &str = "this address is not for applications";

fn post(agent: &ureq::Agent, uri: &str, token: &str) -> Answer {
    // With a proxy, nobody here looks at the address behind a name. That is for
    // the proxy to do; but this one is plain to see.
    let written = uri.parse::<Uri>().ok();
    let is_said = written.is_some_and(|uri| uri.host().is_some_and(is_here));
    let address = url::Url::parse(uri).ok().and_then(|uri| match uri.host() {
        Some(url::Host::Ipv4(a)) => Some(IpAddr::V4(a)),
        Some(url::Host::Ipv6(a)) => Some(IpAddr::V6(a)),
        _ => None,
    });
    let is_inside = !is_said && address.is_some_and(|a| !is_outside(a));
    if is_inside {
        return Answer::No(NOT_OUTSIDE.into());
    }
    let sent = agent.post(uri).send_form([("logout_token", token)]);
    let status = match sent {
        // What else it says doesn't matter.
        Ok(answer) => answer.status(),
        Err(e) => return Answer::NotNow(e.to_string()),
    };
    match status.as_u16() {
        200..=299 => Answer::Done,
        // It has understood that, and won't change its mind.
        status @ (300..=407 | 409..=428 | 430..=499) => {
            Answer::No(format!("the application answers {status}"))
        }
        status => Answer::NotNow(format!("the application answers {status}")),
    }
}

/// Looks up names, but not those of what is only there for this machine.
#[derive(Debug)]
struct Outside;

/// Whether an application can be there. Private networks are fine: that is where
/// those of a company are.
fn is_outside(address: IpAddr) -> bool {
    /// Where cloud providers hand out the keys of a machine, besides the usual
    /// link-local address.
    const METADATA: [IpAddr; 3] = [
        IpAddr::V6(Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254)),
        IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)),
        IpAddr::V4(Ipv4Addr::new(192, 0, 0, 192)),
    ];
    let address = address.to_canonical();
    let special = match address {
        IpAddr::V4(a) => a.is_link_local() || a.is_broadcast() || a.octets()[0] == 0,
        IpAddr::V6(a) => a.is_unicast_link_local(),
    };
    !special
        && !address.is_loopback()
        && !address.is_unspecified()
        && !address.is_multicast()
        && !METADATA.contains(&address)
}

impl Resolver for Outside {
    fn resolve(
        &self,
        uri: &Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let found = DefaultResolver::default().resolve(uri, config, timeout)?;
        let host = uri.host().unwrap_or_default();
        // A proxy is where whoever runs IAMS says it is.
        if config.proxy().is_some_and(|p| p.uri() == uri) {
            return Ok(found);
        }
        let fits = |a: &&SocketAddr| match is_here(host) {
            true => a.ip().to_canonical().is_loopback(),
            false => is_outside(a.ip()),
        };
        let mut allowed = self.empty();
        found.iter().filter(fits).for_each(|a| allowed.push(*a));
        if allowed.is_empty() {
            return Err(ureq::Error::Io(std::io::Error::other(NOT_OUTSIDE)));
        }
        Ok(allowed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpListener, ToSocketAddrs};
    use std::sync::atomic::AtomicU64;

    use iams_audit::MemorySink;
    use iams_core::model::{Card, ClientKind, Tenant};
    use iams_core::{MemoryStore, TenantId};
    use iams_oidc::authority::Proof;

    use crate::config::Config;
    use crate::keystore::MasterKeyFrom;
    use crate::runtime::{Held, KeySettings, open_keys};

    const NOW: u64 = 1_800_000_000;

    #[derive(Debug, Default)]
    struct Time(AtomicU64);

    impl Clock for Time {
        fn now(&self) -> u64 {
            NOW + self.0.load(Ordering::SeqCst)
        }
    }

    /// Counts what it is asked for.
    #[derive(Debug, Default)]
    struct Numbers(AtomicU64);

    impl Signer for Numbers {
        fn logout_token(
            &self,
            user: &User,
            client: &OAuthClient,
            _: Option<&str>,
        ) -> Result<String, Refusal> {
            let n = self.0.fetch_add(1, Ordering::SeqCst);
            Ok(format!("{}.{}.{n}", client.client_id, user.id))
        }
    }

    /// An application that answers one request after the other with these.
    struct App {
        port: u16,
        heard: Arc<Mutex<Vec<String>>>,
    }

    fn app(answers: &'static [&'static str]) -> App {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let heard = Arc::new(Mutex::new(Vec::new()));
        let all = heard.clone();
        std::thread::spawn(move || {
            for answer in answers.iter().chain(std::iter::repeat(&"200 OK")) {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let (mut head, mut length) = (String::new(), 0);
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(n) = line.to_lowercase().strip_prefix("content-length: ") {
                        length = n.trim().parse().unwrap();
                    }
                    head += &line;
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                all.lock()
                    .push(format!("{head}\n{}", String::from_utf8(body).unwrap()));
                if answer.is_empty() {
                    // Hangs up without a word.
                    continue;
                }
                write!(stream, "HTTP/1.1 {answer}\r\ncontent-length: 0\r\n\r\n").unwrap();
            }
        });
        App { port, heard }
    }

    struct Site {
        messenger: Messenger,
        store: Arc<MemoryStore>,
        audit: Arc<MemorySink>,
        clock: Arc<Time>,
        held: Held,
        _folder: tempfile::TempDir,
        alice: User,
    }

    fn tenant(slug: &str) -> Tenant {
        Tenant {
            id: TenantId::generate(),
            slug: slug.into(),
            name: slug.into(),
            created_at: 1,
        }
    }

    async fn site(pause: Duration) -> Site {
        let folder = tempfile::tempdir().unwrap();
        let data = folder.path().join("data");
        let cfg = format!("[server]\nissuer = \"https://id.example.com\"\ndata_dir = {data:?}");
        let cfg = Config::parse(&cfg).unwrap();
        let settings = KeySettings::new(&cfg, MasterKeyFrom::Folder, std::num::NonZeroUsize::MIN);
        let (held, _) = open_keys(settings).unwrap();
        let store = Arc::new(MemoryStore::new());
        let tenant = tenant("acme");
        store.create_tenant(tenant.clone()).await.unwrap();
        let clock = Arc::new(Time::default());
        let audit = Arc::new(MemorySink::default());
        let log = AuditLog::new([1; 32], Box::new(audit.clone()), None);
        let messenger = Messenger::with(
            store.clone(),
            held.records.clone(),
            Box::new(Numbers::default()),
            Arc::new(log),
            clock.clone(),
            agent(None),
            [pause; 4],
        );
        let mut alice = User::new(tenant.id, "alice".into(), 1);
        alice.tokens_valid_after = NOW;
        Site {
            messenger,
            store,
            audit,
            clock,
            held,
            _folder: folder,
            alice,
        }
    }

    impl Site {
        fn client(&self, name: &str, uri: Option<String>) -> OAuthClient {
            self.client_of(self.alice.tenant_id, name, uri)
        }

        fn client_of(&self, tenant: TenantId, name: &str, uri: Option<String>) -> OAuthClient {
            let client = OAuthClient {
                client_id: name.into(),
                tenant_id: tenant,
                name: format!("The {name}"),
                kind: ClientKind::Public,
                redirect_uris: uri.iter().cloned().collect(),
                allowed_scopes: ["openid".to_string()].into(),
                backchannel_logout_uri: uri,
                networks: Vec::new(),
                post_logout_redirect_uris: Vec::new(),
                own_sign_in: false,
                created_at: 1,
                card: Card::default(),
            };
            let authority = &self.held.authority;
            authority.change_client(None, client, Proof::Setup).unwrap()
        }

        async fn add(&self, name: &str, app: &App) {
            let uri = format!("http://localhost:{}/logout?of=iams", app.port);
            let client = self.client(name, Some(uri));
            self.store.create_client(client).await.unwrap();
        }

        async fn done(&self) {
            self.messenger.drain(Duration::from_secs(20)).await;
            assert_eq!(self.messenger.0.waiting.load(Ordering::SeqCst), 0);
        }

        fn records(&self, action: &str) -> Vec<iams_audit::Record> {
            let all = self.audit.records().into_iter();
            all.filter(|r| r.action == action).collect()
        }
    }

    #[tokio::test]
    async fn every_application_that_wants_to_hear_does_and_only_once() {
        let s = site(Duration::ZERO).await;
        let (shop, wiki, other) = (app(&[]), app(&["204 No Content"]), app(&[]));
        s.add("shop", &shop).await;
        s.add("wiki", &wiki).await;
        let silent = s.client("silent", None);
        s.store.create_client(silent).await.unwrap();
        let uri = format!("http://localhost:{}/", other.port);
        // Of somebody else, and one that nobody has signed.
        let another = tenant("other");
        s.store.create_tenant(another.clone()).await.unwrap();
        let elsewhere = s.client_of(another.id, "elsewhere", Some(uri.clone()));
        s.store.create_client(elsewhere.clone()).await.unwrap();
        let mut planted = s.client("planted", None);
        planted.backchannel_logout_uri = Some(uri);
        s.store.create_client(planted).await.unwrap();

        for _ in 0..3 {
            s.messenger.signed_out(&s.alice, Ended::Everywhere);
        }
        // Even if the store says that it belongs here.
        let inner = s.messenger.0.clone();
        let whom = Whom {
            user: s.alice.clone(),
            session: None,
        };
        inner.tell(Arc::new(whom), elsewhere);
        s.done().await;
        for (name, app) in [("shop", &shop), ("wiki", &wiki)] {
            let heard = app.heard.lock();
            let [request] = &heard[..] else {
                panic!("{heard:?}")
            };
            let (head, body) = request.split_once("\n\n").unwrap();
            assert!(head.starts_with("POST /logout?of=iams HTTP/1.1"), "{head}");
            let kind = "content-type: application/x-www-form-urlencoded";
            assert!(head.to_lowercase().contains(kind), "{head}");
            let token = format!("logout_token={name}.{}.", s.alice.id);
            assert!(body.starts_with(&token), "{body}");
        }
        assert!(other.heard.lock().is_empty());
        let sent = s.records("logout.sent");
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0].target, Some(s.alice.id.to_string()));
        assert!(s.records("logout.failed").is_empty());

        // Another time, they hear of it again.
        s.clock.0.store(5, Ordering::SeqCst);
        let mut again = s.alice.clone();
        again.tokens_valid_after = NOW + 5;
        s.messenger.signed_out(&again, Ended::Everywhere);
        // The version from before comes late.
        s.messenger.signed_out(&s.alice, Ended::Everywhere);
        s.done().await;
        assert_eq!(shop.heard.lock().len(), 2);
    }

    #[tokio::test]
    async fn it_tries_again_only_where_that_helps() {
        for (answers, tries, ends_well) in [
            (&["503 Busy", "", "429 Slow", "200 OK"][..], 4, true),
            (
                &["500 No", "500 No", "500 No", "500 No", "500 No"],
                5,
                false,
            ),
            (&["400 Bad Request"], 1, false),
            (&["404 Not Found"], 1, false),
            // It could lead anywhere.
            (&["302 Found\r\nlocation: http://localhost:1/x"], 1, false),
        ] {
            let s = site(Duration::from_millis(5)).await;
            let shop = app(answers);
            s.add("shop", &shop).await;
            s.messenger.signed_out(&s.alice, Ended::Everywhere);
            while s.messenger.0.waiting.load(Ordering::SeqCst) > 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            s.done().await;
            let heard = shop.heard.lock().clone();
            assert_eq!(heard.len(), tries, "{answers:?}");
            // Each time with a new token.
            let all: std::collections::HashSet<_> = heard.iter().collect();
            assert_eq!(all.len(), tries);
            let (sent, failed) = (s.records("logout.sent"), s.records("logout.failed"));
            assert_eq!(
                (sent.len(), failed.len()),
                match ends_well {
                    true => (1, 0),
                    false => (0, 1),
                }
            );
            let record = sent.first().or(failed.first()).unwrap();
            assert_eq!(record.details["tries"], tries.to_string());
            assert_eq!(record.details["application"], "The shop");
        }
    }

    /// Whoever can register an application, or answers for its name, must not
    /// get IAMS to talk to this machine or to the one that hands out its keys.
    #[tokio::test]
    async fn names_do_not_lead_to_this_machine() {
        for inside in [
            "127.0.0.1",
            "127.8.8.8",
            "0.0.0.0",
            "0.1.2.3",
            "169.254.169.254",
            "224.0.0.1",
            "255.255.255.255",
            "100.100.100.200",
            "192.0.0.192",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "fe80::1",
            "ff02::1",
            "fd00:ec2::254",
        ] {
            assert!(!is_outside(inside.parse().unwrap()), "{inside}");
        }
        for outside in [
            "10.0.0.7",
            "192.168.1.2",
            "203.0.113.9",
            "2001:db8::1",
            "fd12::1",
        ] {
            assert!(is_outside(outside.parse().unwrap()), "{outside}");
        }
        let direct = agent(None);
        let inside = app(&[]);
        let port = inside.port;
        let proxy = ureq::Proxy::new(&format!("http://127.0.0.1:{port}")).unwrap();
        // Written in ways that a list of names would overlook.
        for host in [
            "127.0.0.2",
            "0.0.0.0",
            "[::ffff:127.0.0.1]",
            "2130706433",
            "0x7f.1",
        ] {
            for agent in [direct.clone(), agent(Some(proxy.clone()))] {
                let answer = post(&agent, &format!("http://{host}:{port}/"), "x");
                assert_eq!(answer, Answer::No(NOT_OUTSIDE.into()), "{host}");
            }
        }
        // A name that turns out to be this machine.
        let answer = post(&direct, &format!("http://LOCALHOST:{port}/"), "x");
        let Answer::NotNow(why) = answer else {
            panic!("{answer:?}")
        };
        // To musl, capitals make another name of it, which leads nowhere.
        let is_known = ("LOCALHOST", 0).to_socket_addrs().is_ok();
        assert!(is_known || cfg!(target_env = "musl"));
        assert!(!is_known || why.contains(NOT_OUTSIDE), "{why}");
        assert!(inside.heard.lock().is_empty());
        let answer = post(&direct, &format!("http://localhost:{port}/"), "x");
        assert_eq!(answer, Answer::Done, "but they may say so");
    }

    #[tokio::test]
    async fn when_iams_stops_there_is_one_more_try() {
        for (answers, tries, sent, failed) in [
            (&["503 Busy", "200 OK"][..], 2, 1, 0),
            (&["503 Busy", "503 Busy"], 2, 0, 1),
        ] {
            let s = site(Duration::from_secs(3600)).await;
            let shop = app(answers);
            s.add("shop", &shop).await;
            s.messenger.signed_out(&s.alice, Ended::Everywhere);
            while shop.heard.lock().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            s.done().await;
            assert_eq!(shop.heard.lock().len(), tries);
            assert_eq!(s.records("logout.sent").len(), sent);
            assert_eq!(s.records("logout.failed").len(), failed);
        }
    }

    #[tokio::test]
    async fn more_than_can_wait_are_recorded() {
        let s = site(Duration::ZERO).await;
        let shop = app(&[]);
        s.add("shop", &shop).await;
        s.messenger.0.waiting.store(MOST_WAITING, Ordering::SeqCst);
        s.messenger.signed_out(&s.alice, Ended::Everywhere);
        let failed = async {
            while s.records("logout.failed").is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), failed)
            .await
            .unwrap();
        assert!(shop.heard.lock().is_empty());
    }

    #[test]
    fn it_only_takes_addresses_that_it_can_reach() {
        let at = |uri: &str, ports: &[u16]| at_known_port(uri.into(), ports);
        assert!(at("https://app.example/x", &[443]).is_ok());
        assert!(at("https://app.example:8443/x", &[443, 8443]).is_ok());
        let why = at("https://app.example:8443/x", &[443]).unwrap_err();
        assert!(why.contains("add port 8443 to server.app_ports"), "{why}");
        assert!(at("http://localhost/x", &[443]).unwrap_err().contains("80"));
        let why = at("https://app.example/x", &[]).unwrap_err();
        assert!(why.contains("switched off"), "{why}");
        // All tries together are over before the key keeper has had enough.
        assert!(PAUSES.iter().sum::<Duration>().as_secs() + 5 * 5 < TELL_WITHIN);
    }
}
