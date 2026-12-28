//! Takes the audit log to a collector on another machine (see [`iams_audit::outside`]),
//! where nobody can change it who takes over this one.
//!
//! The key keeper makes the parcels and checks the receipts. The process that has the
//! connections carries them, once in a second if there is something new. It can lose
//! them, which shows after a minute, and nothing else.

use std::fmt::Display;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use iams_audit::outside::{CollectorKey, Queue, Sender, SenderSettings, is_name};
use iams_audit::{End, Sink};
use iams_crypto::{b64, hpke};
use iams_oidc::authority::{Authority, URGENT};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use ureq::tls::{Certificate, PemItem, RootCerts};

use crate::config::AuditCollectorConfig;
use crate::hibp;
use crate::keystore::{self, Secrets};
use crate::runtime::StartupError;

/// Where parcels go, after the address of the collector.
pub const PARCELS: &str = "/v1/parcels";
/// How often to look whether there is something to send.
const EVERY: Duration = Duration::from_secs(1);
/// How often to ask whether there is something that can't wait.
const LOOK_EVERY: Duration = Duration::from_millis(100);
/// The same as [`EVERY`] if nothing got there for a while.
const LATER: Duration = Duration::from_secs(5);
/// The collector writes to its disk before it answers.
pub(crate) const ANSWERS_WITHIN: Duration = Duration::from_secs(10);
/// How often to try again at the end.
const LAST_TRIES: u32 = 3;
/// Of what somebody answers instead.
const LONGEST_REASON: usize = 200;
/// More than any answer has.
const LONGEST_ANSWER: u64 = 512 * 1024;

/// Whom to send it to. For whoever has the audit log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Destination {
    /// See [`AuditCollectorConfig`], also for the others.
    pub key: String,
    /// The same.
    pub reader_key: String,
    /// The same.
    pub instance: Option<String>,
    /// The same.
    pub alarm_after_secs: u64,
    /// The same.
    pub needed_for_new_powers: bool,
}

/// What an instance is called at the collector if the settings don't say so.
pub fn default_name(key: &iams_crypto::VerifyingKey) -> String {
    let id = iams_crypto::hash::sha256(key.to_bytes());
    let id: String = id[..4].iter().map(|b| format!("{b:02x}")).collect();
    format!("iams-{id}")
}

/// Somebody's public key to read with.
pub fn reader_key(text: &str) -> Option<Vec<u8>> {
    b64::decode(text).filter(|key| hpke::is_public_key(key))
}

impl Destination {
    /// As configured.
    pub fn of(cfg: &AuditCollectorConfig) -> Self {
        Self {
            key: cfg.key.clone(),
            reader_key: cfg.reader_key.clone(),
            instance: cfg.instance.clone(),
            alarm_after_secs: cfg.alarm_after_secs,
            needed_for_new_powers: cfg.needed_for_new_powers,
        }
    }

    /// Open what it takes. The log has `next` records, and what goes to `sink` from here on
    /// goes to the collector as well.
    pub(crate) fn open(
        &self,
        data: &Path,
        secrets: &Secrets,
        sink: Box<dyn Sink>,
        next: u64,
    ) -> Result<(Box<dyn Sink>, Ready), StartupError> {
        let other = |e: &str| StartupError::Other(format!("audit_collector: {e}"));
        let reader = reader_key(&self.reader_key).ok_or_else(|| other("reader_key is no key"))?;
        let collector = CollectorKey::parse(&self.key).ok_or_else(|| other("key is no key"))?;
        let files = keystore::open_sender(data, secrets)?;
        let queue = Queue::open(files.queue, &reader, next);
        let queue = Arc::new(queue.map_err(|e| other(&e.to_string()))?);
        let name = self.instance.clone();
        let name = name.unwrap_or_else(|| default_name(files.key.verifying_key()));
        let settings = SenderSettings {
            collector,
            name,
            key: files.key,
            reader,
            alarm_after: self.alarm_after_secs,
            alarms: URGENT,
        };
        let ready = Ready {
            settings,
            queue: queue.clone(),
            confirmed: files.confirmed,
        };
        Ok((iams_audit::outside::also(sink, queue), ready))
    }
}

/// Everything is open.
#[derive(Debug)]
pub(crate) struct Ready {
    settings: SenderSettings,
    queue: Arc<Queue>,
    confirmed: std::fs::File,
}

impl Ready {
    /// Go on, with a log that ends there.
    pub(crate) fn begin(self, end: Option<End>, now: u64) -> Result<Sender, StartupError> {
        let Self {
            settings,
            queue,
            confirmed,
        } = self;
        let (name, to) = (settings.name.clone(), settings.collector.name().to_string());
        let sender = Sender::open(settings, queue, confirmed, end, now);
        let sender = sender.map_err(|e| StartupError::Other(format!("audit_collector: {e}")))?;
        let waiting = sender.waiting().0;
        tracing::info!(
            instance = name,
            collector = to,
            waiting,
            "the audit log goes to a collector as well"
        );
        Ok(sender)
    }
}

/// Whoever makes the parcels, and checks the answers.
pub trait Parcels: Send + Sync + 'static {
    /// The next one, if there is something to send.
    fn next(&self) -> Result<Option<String>, String>;
    /// The answer to it, or why there is none. Says whether there is more to send.
    fn answered(&self, answer: Result<String, String>) -> Result<bool, String>;
    /// Whether the end of the server is on record. After that, there is nothing more but what
    /// became of the last mail.
    fn is_over(&self) -> bool;
    /// Whether there is something that shouldn't wait for its turn.
    fn is_urgent(&self) -> bool;
}

impl Parcels for Arc<dyn Authority> {
    fn next(&self) -> Result<Option<String>, String> {
        self.parcel().map_err(|e| e.to_string())
    }

    fn answered(&self, answer: Result<String, String>) -> Result<bool, String> {
        self.parcel_answered(answer).map_err(|e| e.to_string())
    }

    /// There is no other process that would say so.
    fn is_over(&self) -> bool {
        true
    }

    /// Whoever has taken over this process can stop it here, too.
    fn is_urgent(&self) -> bool {
        false
    }
}

/// The way to the collector.
#[derive(Debug)]
pub struct Way {
    agent: ureq::Agent,
    url: String,
}

/// Read certificates.
fn certificates(path: &Path) -> Result<Vec<Certificate<'static>>, String> {
    let text = std::fs::read(path).map_err(|e| e.to_string())?;
    let mut found = Vec::new();
    for item in ureq::tls::parse_pem(&text) {
        if let PemItem::Certificate(certificate) = item.map_err(|e| e.to_string())? {
            found.push(certificate);
        }
    }
    match found.is_empty() {
        true => Err("there is no certificate in it".into()),
        false => Ok(found),
    }
}

/// Somebody who can ask a collector. If there is a `certificate`, only that one is good, or
/// one that it has issued.
pub(crate) fn agent(certificate: Option<&Path>, within: Duration) -> Result<ureq::Agent, String> {
    let roots = match certificate {
        None => RootCerts::PlatformVerifier,
        Some(path) => {
            let found = certificates(path);
            let found = found.map_err(|e| format!("{}: {e}", path.display()))?;
            RootCerts::Specific(Arc::new(found))
        }
    };
    let agent = hibp::https_with(roots)
        .timeout_global(Some(within))
        .max_redirects(0)
        .http_status_as_error(false)
        .build();
    Ok(agent.new_agent())
}

/// What somebody else says about a problem, for people and logs.
fn in_short(text: &str) -> String {
    let words = text.split(|c: char| c.is_control() || c.is_whitespace());
    let words: Vec<_> = words.filter(|w| !w.is_empty()).collect();
    words.join(" ").chars().take(LONGEST_REASON).collect()
}

fn problem_with(e: ureq::Error) -> String {
    match e {
        ureq::Error::Timeout(_) => "it doesn't answer in time".into(),
        other => in_short(&other.to_string()),
    }
}

fn answer(answer: Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<String, String> {
    let mut answer = answer.map_err(problem_with)?;
    let status = answer.status();
    let body = answer.body_mut().with_config().limit(LONGEST_ANSWER);
    let body = body.read_to_string().map_err(problem_with)?;
    match status.as_u16() {
        200 => Ok(body),
        _ => Err(format!("it answers {status}: {}", in_short(&body))),
    }
}

/// Ask for something.
pub(crate) fn get(agent: &ureq::Agent, url: &str) -> Result<String, String> {
    answer(agent.get(url).call())
}

impl Way {
    /// Reads the certificate, if there is to be only one. Nobody is asked anything yet.
    pub fn new(cfg: &AuditCollectorConfig) -> Result<Self, String> {
        Ok(Self {
            agent: agent(cfg.certificate.as_deref(), ANSWERS_WITHIN)?,
            url: format!("{}{PARCELS}", cfg.url),
        })
    }

    /// Carry one parcel there, and the answer back.
    fn send(&self, parcel: &str, within: Duration) -> Result<String, String> {
        let request = self.agent.post(&self.url).config();
        let request = request.timeout_global(Some(within)).build();
        let request = request.content_type("text/plain; charset=utf-8");
        answer(request.send(parcel))
    }

    /// Carry the next parcel, if there is one. Says whether there may be more right now.
    fn go(&self, parcels: &impl Parcels, within: Duration) -> Result<bool, String> {
        let Some(parcel) = parcels.next()? else {
            return Ok(false);
        };
        let answer = self.send(&parcel, within);
        let problem = answer.as_ref().err().cloned();
        let has_more = parcels.answered(answer)?;
        match problem {
            Some(problem) => Err(problem),
            None => Ok(has_more),
        }
    }
}

/// How it is going, for the system's log: once, and not every second.
#[derive(Debug, Default)]
struct Told(bool);

impl Told {
    fn say(&mut self, went: &Result<bool, impl Display>) {
        match went {
            Err(e) if !self.0 => {
                tracing::error!(error = %e, "the audit log does not get to its collector");
                self.0 = true;
            }
            Ok(_) if self.0 => {
                tracing::info!("the audit log gets to its collector again");
                self.0 = false;
            }
            _ => {}
        }
    }
}

/// Carry what there is, for as long as this process runs.
pub async fn carry(way: Arc<Way>, parcels: impl Parcels) {
    let (parcels, mut told) = (Arc::new(parcels), Told::default());
    loop {
        let (way, carried) = (way.clone(), parcels.clone());
        let went = tokio::task::spawn_blocking(move || way.go(&*carried, ANSWERS_WITHIN));
        let went = went.await.map_err(|e| e.to_string()).flatten();
        told.say(&went);
        match went {
            Ok(true) => {}
            Ok(false) => pause(&parcels, EVERY).await,
            Err(_) => pause(&parcels, LATER).await,
        }
    }
}

/// Wait, but not if there is something urgent.
async fn pause(parcels: &Arc<impl Parcels>, time: Duration) {
    let until = Instant::now() + time;
    while Instant::now() < until {
        tokio::time::sleep(LOOK_EVERY).await;
        let parcels = parcels.clone();
        let is_urgent = tokio::task::spawn_blocking(move || parcels.is_urgent());
        if is_urgent.await.unwrap_or(false) {
            return;
        }
    }
}

/// Carry the rest at the end, if that is possible within this time. What can't be sent now is
/// sent after the next start, so nobody waits for a collector that isn't there.
pub async fn carry_rest(way: Arc<Way>, parcels: impl Parcels, within: Duration) {
    let (parcels, until) = (Arc::new(parcels), Instant::now() + within);
    let mut failed = 0;
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return;
        }
        let (way, parcels) = (way.clone(), parcels.clone());
        let went = tokio::task::spawn_blocking(move || {
            let is_over = parcels.is_over();
            (way.go(&*parcels, left), is_over)
        });
        match went.await {
            Ok((Ok(true), _)) => {}
            Ok((Ok(false), true)) => return,
            Ok((Err(_), true)) if failed >= LAST_TRIES => return,
            Ok((went, _)) => {
                failed += u32::from(went.is_err());
                tokio::time::sleep(EVERY / 5).await;
            }
            Err(_) => return,
        }
    }
}

/// What is wrong with the settings.
pub(crate) fn problem(cfg: &AuditCollectorConfig) -> Option<String> {
    let url = url::Url::parse(&cfg.url).ok();
    let is_origin = |u: &url::Url| u.origin().ascii_serialization() == cfg.url;
    let is_safe = |u: &url::Url| match (u.scheme(), u.host()) {
        ("https", Some(_)) => true,
        ("http", Some(url::Host::Ipv4(ip))) => ip.is_loopback(),
        ("http", Some(url::Host::Ipv6(ip))) => ip.is_loopback(),
        _ => false,
    };
    if !url.is_some_and(|u| is_origin(&u) && is_safe(&u)) {
        return Some(format!(
            "audit_collector.url {:?} must be an https:// URL with a name and perhaps a port, such \
             as https://audit.example.net:8447",
            cfg.url
        ));
    }
    if CollectorKey::parse(&cfg.key).is_none() {
        return Some("audit_collector.key is not what `iams collector key` shows".into());
    }
    if reader_key(&cfg.reader_key).is_none() {
        return Some(
            "audit_collector.reader_key is not what `iams collector new-reader-key` shows".into(),
        );
    }
    if cfg.instance.as_ref().is_some_and(|name| !is_name(name)) {
        return Some(
            "audit_collector.instance must have up to 100 letters, digits and signs, and no spaces"
                .into(),
        );
    }
    // The collector hears something every ten seconds.
    let is_time = (20..=24 * 60 * 60).contains(&cfg.alarm_after_secs);
    (!is_time).then(|| "audit_collector.alarm_after_secs must be from 20 to 86400".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use iams_crypto::{Algorithm, SigningKey};
    use parking_lot::Mutex;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};

    const SOON: Duration = Duration::from_millis(500);

    /// Somebody who says the same to everybody, after a while.
    fn collector(says: Vec<u8>, after: Duration) -> (Way, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let got = Arc::new(Mutex::new(Vec::new()));
        let has_got = got.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let (mut stream, mut request) = (stream.unwrap(), String::new());
                let mut some = [0; 4096];
                while !request.ends_with("parcel") {
                    match stream.read(&mut some) {
                        Ok(n) if n > 0 => request += std::str::from_utf8(&some[..n]).unwrap(),
                        _ => break,
                    }
                }
                has_got.lock().push(request);
                std::thread::sleep(after);
                let _ = stream.write_all(&says);
            }
        });
        let cfg = AuditCollectorConfig { url, ..settings() };
        (Way::new(&cfg).unwrap(), got)
    }

    fn http(status: &str, body: &str) -> Vec<u8> {
        let head = "location: /elsewhere\r\nconnection: close";
        let length = body.len();
        format!("HTTP/1.1 {status}\r\n{head}\r\ncontent-length: {length}\r\n\r\n{body}").into()
    }

    /// Has so many parcels, and keeps the answers.
    struct Waiting {
        left: Mutex<usize>,
        answers: Mutex<Vec<Result<String, String>>>,
        over: Mutex<usize>,
        is_urgent: AtomicBool,
    }

    impl Waiting {
        fn new(left: usize, asked_until_over: usize) -> Arc<Self> {
            Arc::new(Self {
                left: Mutex::new(left),
                answers: Mutex::default(),
                over: Mutex::new(asked_until_over),
                is_urgent: AtomicBool::new(false),
            })
        }
    }

    impl Parcels for Arc<Waiting> {
        fn next(&self) -> Result<Option<String>, String> {
            Ok((*self.left.lock() > 0).then(|| "parcel".into()))
        }

        fn answered(&self, answer: Result<String, String>) -> Result<bool, String> {
            if answer.is_ok() {
                *self.left.lock() -= 1;
            }
            self.answers.lock().push(answer);
            Ok(*self.left.lock() > 0)
        }

        /// The last one comes just before that.
        fn is_over(&self) -> bool {
            let left = &mut *self.over.lock();
            if *left == 1 {
                *self.left.lock() += 1;
            }
            *left = left.saturating_sub(1);
            *left == 0
        }

        fn is_urgent(&self) -> bool {
            self.is_urgent.swap(false, Ordering::SeqCst)
        }
    }

    fn settings() -> AuditCollectorConfig {
        let key = SigningKey::generate(Algorithm::EdDSA);
        let reader = hpke::PrivateKey::derive(&[1; 32]);
        AuditCollectorConfig {
            url: "https://log.example.org".into(),
            key: CollectorKey::of("log.example.org", &key).to_string(),
            reader_key: b64::encode(reader.public()),
            instance: None,
            certificate: None,
            alarm_after_secs: 60,
            needed_for_new_powers: false,
        }
    }

    #[test]
    fn settings_that_cannot_work_are_noticed() {
        type Change = fn(&mut AuditCollectorConfig);
        let problem = |change: Change| {
            let mut cfg = settings();
            change(&mut cfg);
            problem(&cfg).unwrap_or_default()
        };
        let good: [Change; 7] = [
            |_| {},
            |c| c.url = "https://log.example.org:8447".into(),
            |c| c.url = "http://127.0.0.1:8447".into(),
            |c| c.url = "http://[::1]:8447".into(),
            |c| c.instance = Some("berlin-1.example.org".into()),
            |c| c.alarm_after_secs = 20,
            |c| c.alarm_after_secs = 86_400,
        ];
        for change in good {
            assert_eq!(problem(change), "");
        }
        // Anybody between here and there could answer, or the rest would be left out.
        let bad: [(Change, &str); 13] = [
            (|c| c.url = "http://log.example.org".into(), ".url"),
            (|c| c.url = "http://localhost:8447".into(), ".url"),
            (|c| c.url = "http://10.0.0.1".into(), ".url"),
            (|c| c.url = "https://log.example.org/".into(), ".url"),
            (|c| c.url = "https://log.example.org/x?y".into(), ".url"),
            (|c| c.url = "https://me@log.example.org".into(), ".url"),
            (|c| c.url = "file:///etc".into(), ".url"),
            (|c| c.url = "log.example.org".into(), ".url"),
            (|c| c.key.truncate(30), ".key"),
            (|c| c.reader_key = b64::encode([0; 32]), ".reader_key"),
            (|c| c.instance = Some("a b".into()), ".instance"),
            (|c| c.alarm_after_secs = 19, ".alarm_after_secs"),
            (|c| c.alarm_after_secs = 86_401, ".alarm_after_secs"),
        ];
        for (change, about) in bad {
            let said = problem(change);
            assert!(
                said.starts_with(&format!("audit_collector{about} ")),
                "{about}: {said}"
            );
        }
        // The keys can't be taken for each other.
        assert!(!problem(|c| c.reader_key = c.key.clone()).is_empty());
        assert!(!problem(|c| c.key = c.reader_key.clone()).is_empty());
    }

    /// Nor does it wait after something went wrong.
    #[tokio::test]
    async fn an_alarm_does_not_wait_for_its_turn() {
        let parcels = Arc::new(Waiting::new(0, 0));
        let time = Duration::from_secs(20);
        let started = Instant::now();
        parcels.is_urgent.store(true, Ordering::SeqCst);
        pause(&parcels, time).await;
        assert!(started.elapsed() < time / 2);
        pause(&parcels, 3 * LOOK_EVERY).await;
        assert!(started.elapsed() >= 3 * LOOK_EVERY);
    }

    #[test]
    fn an_answer_is_carried_as_it_is() {
        let (way, got) = collector(http("200 OK", "an answer"), Duration::ZERO);
        let parcels = Waiting::new(2, 0);
        assert_eq!(way.go(&parcels, SOON), Ok(true));
        assert_eq!(way.go(&parcels, SOON), Ok(false));
        assert_eq!(way.go(&parcels, SOON), Ok(false));
        assert_eq!(*parcels.answers.lock(), vec![Ok("an answer".into()); 2]);
        assert_eq!(got.lock().len(), 2);
        assert!(got.lock()[0].starts_with("POST /v1/parcels HTTP/1.1\r\n"));

        // Whatever else comes is no answer, and nobody is sent somewhere else.
        let long = "x".repeat(usize::try_from(LONGEST_ANSWER).unwrap() + 1);
        let short = format!("it answers 502 Bad Gateway: {}", "ä".repeat(200));
        for (says, why) in [
            (http("302 Found", ""), "it answers 302 Found: "),
            (
                http("403 Forbidden", "no\n"),
                "it answers 403 Forbidden: no",
            ),
            (
                http("500 Internal Server Error", "a\r\nb\u{1b}[2J\u{0} \t c"),
                "it answers 500 Internal Server Error: a b [2J c",
            ),
            (http("502 Bad Gateway", &"ä".repeat(100_000)), &short),
            (http("200 OK", &long), ""),
            (b"\0\0\0\0\r\n\r\n".to_vec(), ""),
            (Vec::new(), ""),
        ] {
            let (way, got) = collector(says, Duration::ZERO);
            let parcels = Waiting::new(1, 0);
            let said = way.go(&parcels, SOON).unwrap_err();
            assert!(why.is_empty() || said == why, "{said}");
            assert_eq!(*parcels.answers.lock(), [Err(said)]);
            assert_eq!(got.lock().len(), 1);
        }
        let (way, _) = collector(http("200 OK", "late"), 4 * SOON);
        let parcels = Waiting::new(1, 0);
        let late = way.go(&parcels, SOON).unwrap_err();
        assert_eq!(late, "it doesn't answer in time");
    }

    #[tokio::test]
    async fn the_last_ones_are_waited_for() {
        // Nothing is waiting, but the end isn't on record yet.
        let (way, got) = collector(http("200 OK", "an answer"), Duration::ZERO);
        let (way, parcels) = (Arc::new(way), Waiting::new(0, 3));
        let started = Instant::now();
        carry_rest(way.clone(), parcels.clone(), 20 * SOON).await;
        assert_eq!(got.lock().len(), 1);
        assert!(started.elapsed() < 10 * SOON);
        // If it never is, nobody waits longer than that.
        let nobody = AuditCollectorConfig {
            url: "http://127.0.0.1:9".into(),
            ..settings()
        };
        let nobody = Arc::new(Way::new(&nobody).unwrap());
        let started = Instant::now();
        carry_rest(nobody.clone(), Waiting::new(1, usize::MAX), 2 * SOON).await;
        let took = started.elapsed();
        assert!((2 * SOON..6 * SOON).contains(&took), "{took:?}");
        // If it is, and nobody is there, a few tries will do.
        let started = Instant::now();
        let parcels = Waiting::new(usize::MAX, 0);
        carry_rest(nobody, parcels.clone(), 60 * SOON).await;
        assert!(started.elapsed() < 10 * SOON);
        assert_eq!(parcels.answers.lock().len(), 4);
        let (slow, _) = collector(http("200 OK", "an answer"), 20 * SOON);
        let started = Instant::now();
        carry_rest(Arc::new(slow), Waiting::new(1, 0), SOON).await;
        assert!(started.elapsed() < 4 * SOON);
    }

    #[test]
    fn only_the_certificate_in_the_settings_is_good() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cert.pem");
        let way = |path: &Path| {
            let cfg = AuditCollectorConfig {
                certificate: Some(path.into()),
                ..settings()
            };
            Way::new(&cfg).map(drop)
        };
        assert!(way(&path).unwrap_err().contains("cert.pem"));
        for text in ["", "hello", "-----BEGIN CERTIFICATE-----\nAAAA\n"] {
            std::fs::write(&path, text).unwrap();
            assert!(way(&path).unwrap_err().contains("cert.pem"), "{text}");
        }
    }
}
