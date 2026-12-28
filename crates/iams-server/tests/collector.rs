//! A collector that everybody on the network can reach: the instances, whoever has taken
//! one over, and strangers.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use iams_audit::outside::{Answer, CollectorKey, Files, Queue, Said, Sender, SenderSettings, also};
use iams_audit::{AuditLog, Event, MemorySink, Outcome};
use iams_core::{Clock, SystemClock};
use iams_crypto::{Algorithm, SigningKey, b64, hpke};
use iams_server::collector::{CollectorConfig, Opened};
use tokio::sync::oneshot;

#[path = "common/certificate.rs"]
mod certificate;

fn key(n: u8) -> SigningKey {
    SigningKey::from_secret_bytes(Algorithm::EdDSA, &[n; 32]).unwrap()
}

/// One that runs, without the walls: those are for a whole process.
struct Running {
    at: SocketAddr,
    key: CollectorKey,
    stop: Option<oneshot::Sender<()>>,
    runtime: Option<tokio::runtime::Runtime>,
    ended: Option<tokio::task::JoinHandle<Result<(), String>>>,
}

impl Running {
    fn start(dir: &Path, rest: &str) -> Self {
        Self::start_on(tokio::runtime::Runtime::new().unwrap(), dir, rest)
    }

    fn start_on(runtime: tokio::runtime::Runtime, dir: &Path, rest: &str) -> Self {
        let one = b64::encode(key(1).verifying_key().to_bytes());
        let two = b64::encode(key(2).verifying_key().to_bytes());
        let text = format!(
            "name = \"log.example.org\"\nbind = \"127.0.0.1:0\"\ndata_dir = {:?}\n{rest}\n\
             [[instances]]\nname = \"one\"\nkey = \"{one}\"\n\
             [[instances]]\nname = \"two\"\nkey = \"{two}\"\n",
            dir.join("data")
        );
        let cfg = CollectorConfig::parse(&text).unwrap();
        let key = cfg.public_key().unwrap();
        let opened = Opened::new(cfg).unwrap();
        let at = opened.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel();
        let ended = runtime.spawn(opened.serve(async {
            let _ = stopped.await;
        }));
        Self {
            at,
            key,
            stop: Some(stop),
            runtime: Some(runtime),
            ended: Some(ended),
        }
    }

    fn stop(mut self) {
        self.stop.take().unwrap().send(()).unwrap();
        let runtime = self.runtime.take().unwrap();
        runtime
            .block_on(self.ended.take().unwrap())
            .unwrap()
            .unwrap();
        runtime.shutdown_background();
    }

    /// Status and body.
    fn ask(&self, how: &str, body: &[u8]) -> (u16, String) {
        try_ask(self.at, how, body).unwrap()
    }

    fn send(&self, parcel: &str) -> (u16, String) {
        self.ask("POST /v1/parcels", parcel.as_bytes())
    }
}

fn try_ask(at: SocketAddr, how: &str, body: &[u8]) -> std::io::Result<(u16, String)> {
    let mut stream = TcpStream::connect(at)?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    let head = format!(
        "{how} HTTP/1.1\r\nhost: x\r\nconnection: close\r\ncontent-type: text/plain\r\n\
         content-length: {}\r\n\r\n",
        body.len()
    );
    // It may answer before it has everything.
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let mut answer = Vec::new();
    let read = stream.read_to_end(&mut answer);
    let answer = String::from_utf8(answer).unwrap();
    let Some((head, body)) = answer.split_once("\r\n\r\n") else {
        read?;
        return Err(std::io::ErrorKind::UnexpectedEof.into());
    };
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    Ok((status, body.into()))
}

/// An instance.
struct Instance {
    log: AuditLog,
    sender: Sender,
}

impl Instance {
    fn new(collector: &Running, name: &str, key: SigningKey) -> Self {
        let file = || tempfile::tempfile().unwrap();
        let reader = hpke::PrivateKey::derive(&[42; 32]).public().to_vec();
        let files = Files {
            log: file(),
            tags: file(),
            key: file(),
        };
        let queue = Arc::new(Queue::open(files, &reader, 0).unwrap());
        let settings = SenderSettings {
            collector: collector.key.clone(),
            name: name.into(),
            key,
            reader,
            alarm_after: 60,
            alarms: &[],
        };
        let sink = also(Box::new(MemorySink::default()), queue.clone());
        let sender = Sender::open(settings, queue, file(), None, SystemClock.now());
        Self {
            log: AuditLog::new([7; 32], sink, None),
            sender: sender.unwrap(),
        }
    }

    fn record(&self, detail: &str) {
        let event = Event::new("system", "test", Outcome::Success).detail("x", detail);
        self.log.record(SystemClock.now(), event).unwrap();
    }

    fn parcel(&self) -> Option<String> {
        self.sender.parcel(self.log.end(), SystemClock.now() * 1000)
    }

    fn send(&self, to: &Running) -> Vec<Said> {
        let mut said = Vec::new();
        while let Some(parcel) = self.parcel() {
            let (status, answer) = to.send(&parcel);
            assert_eq!(status, 200, "{answer}");
            said.extend(self.sender.heard(Ok(&answer), SystemClock.now()));
        }
        said
    }

    fn waiting(&self) -> u64 {
        self.sender.waiting().0
    }
}

fn size(collector: &Running) -> u64 {
    let (status, note) = collector.ask("GET /v1/checkpoint", b"");
    assert_eq!(status, 200);
    collector.key.open(&note).unwrap().size
}

#[test]
fn only_instances_can_add_something() {
    let dir = tempfile::tempdir().unwrap();
    let collector = Running::start(dir.path(), "");
    let one = Instance::new(&collector, "one", key(1));
    one.record("a");
    let parcel = one.parcel().unwrap();
    let begun = size(&collector);

    // Nobody whom it doesn't know, nor somebody who only says so, nor another instance.
    for (name, by) in [("three", 1), ("one", 3), ("one", 2), ("two", 1)] {
        let stranger = Instance::new(&collector, name, key(by));
        stranger.record("b");
        let (status, why) = collector.send(&stranger.parcel().unwrap());
        assert_eq!(status, 403, "{why}");
    }
    let (half, _) = parcel.split_at(parcel.len() / 2);
    let changed = parcel.replace("\"one\"", "\"two\"");
    for text in ["", "x", "{}\n", half, &changed, &"\n".repeat(100_000)] {
        let (status, why) = collector.send(text);
        assert_eq!(status, 403, "{why}");
        // It says why, and nothing that it was sent.
        assert!(why.len() < 100, "{why}");
    }
    assert_eq!(collector.ask("POST /v1/parcels", b"\xff\xfe").0, 400);
    assert_eq!(size(&collector), begun);

    let (status, answer) = collector.send(&parcel);
    assert_eq!(status, 200);
    let has = size(&collector);
    assert!(has > begun);
    // The same once more, from whoever has seen it on its way.
    let (status, again) = collector.send(&parcel);
    assert_eq!(status, 200);
    let again: Answer = serde_json::from_str(&again).unwrap();
    assert!(matches!(again, Answer::Number(_)), "{again:?}");
    assert_eq!(size(&collector), has);
    assert!(one.sender.heard(Ok(&answer), SystemClock.now()).is_empty());
    assert_eq!(one.waiting(), 0);

    // There is no other way in, and none to take something away.
    for how in [
        "GET /v1/parcels",
        "PUT /v1/parcels",
        "DELETE /v1/parcels",
        "POST /v1/checkpoint",
        "DELETE /v1/checkpoint",
        "POST /v1/consistency?from=1",
    ] {
        assert_eq!(collector.ask(how, b"").0, 405, "{how}");
    }
    for how in ["GET /", "GET /v1", "GET /v1/entries", "GET /../key"] {
        assert_eq!(collector.ask(how, b"").0, 404, "{how}");
    }
    collector.stop();
}

#[test]
fn everybody_can_ask_for_its_state() {
    let dir = tempfile::tempdir().unwrap();
    let collector = Running::start(dir.path(), "");
    let one = Instance::new(&collector, "one", key(1));
    let note = || collector.ask("GET /v1/checkpoint", b"").1;
    let before = note();
    for text in ["a", "b", "c"] {
        one.record(text);
        assert_eq!(one.send(&collector), []);
    }
    let path = |from: &str| collector.ask(&format!("GET /v1/consistency?from={from}"), b"");
    let from = collector.key.open(&before).unwrap().size + 1;
    let (status, later) = path(&from.to_string());
    assert_eq!(status, 200);
    let later: serde_json::Value = serde_json::from_str(&later).unwrap();
    let there = collector.key.open(later["checkpoint"].as_str().unwrap());
    assert!(there.unwrap().size > from);
    assert_ne!(later["path"], serde_json::json!([]));
    let empty = serde_json::json!([]);
    for more in ["1000", "18446744073709551615"] {
        let (status, later) = path(more);
        let later: serde_json::Value = serde_json::from_str(&later).unwrap();
        assert_eq!((status, &later["path"]), (200, &empty));
    }
    for bad in ["", "-1", "x", "18446744073709551616"] {
        assert_eq!(path(bad).0, 400, "{bad}");
    }
    collector.stop();
}

/// Of many records and long ones. More than that is nobody's parcel.
#[test]
fn long_parcels_arrive_and_longer_ones_do_not() {
    let dir = tempfile::tempdir().unwrap();
    let collector = Running::start(dir.path(), "");
    let one = Instance::new(&collector, "one", key(1));
    for _ in 0..20 {
        one.record(&"x".repeat(60_000));
    }
    for _ in 0..1200 {
        one.record("short");
    }
    let longest = {
        let parcel = one.parcel().unwrap();
        one.sender.heard(Err("lost"), SystemClock.now());
        parcel.len()
    };
    assert!(longest > 200_000, "{longest}");
    assert_eq!(one.send(&collector), []);
    assert_eq!(one.waiting(), 0);
    let has = size(&collector);
    // It hears that it is too long, or nothing.
    let answer = try_ask(collector.at, "POST /v1/parcels", &vec![b'x'; 3_000_000]);
    assert!(
        answer.is_err() || matches!(answer, Ok((413, _))),
        "{answer:?}"
    );
    let answer = try_ask(collector.at, "POST /v1/parcels", &vec![b'x'; 950_000]);
    assert!(
        answer.is_err() || matches!(answer, Ok((413, _))),
        "{answer:?}"
    );
    assert_eq!(size(&collector), has);
    collector.stop();
}

/// Strangers can open as many connections as they like and say nothing, or be slow.
#[test]
fn strangers_keep_no_instance_waiting() {
    let dir = tempfile::tempdir().unwrap();
    let (certificate, secret) = certificate::for_localhost();
    let (cert_path, key_path) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
    std::fs::write(&cert_path, certificate).unwrap();
    std::fs::write(&key_path, secret).unwrap();
    let encrypted = format!("certificate = {cert_path:?}\ncertificate_key = {key_path:?}");
    for rest in ["", &encrypted] {
        let dir = tempfile::tempdir().unwrap();
        let collector = Running::start(dir.path(), rest);
        let mut strangers = Vec::new();
        for n in 0..600 {
            let mut stream = TcpStream::connect(collector.at).unwrap();
            let some: &[u8] = match (n % 3, rest) {
                (0, _) => b"",
                (1, "") => {
                    b"POST /v1/parcels HTTP/1.1\r\nhost: x\r\ncontent-length: 50000\r\n\r\nx"
                }
                (_, "") => b"GET /v1/check",
                // It begins like one who wants to agree on a key.
                (_, _) => &[22, 3, 1, 1, 0, 1, 0, 0, 252],
            };
            let _ = stream.write_all(some);
            strangers.push(stream);
        }
        let started = Instant::now();
        if rest.is_empty() {
            let one = Instance::new(&collector, "one", key(1));
            for n in 0..20 {
                one.record(&n.to_string());
                assert_eq!(one.send(&collector), []);
            }
        } else {
            let agent = certified(&cert_path);
            let url = format!("https://localhost:{}/v1/checkpoint", collector.at.port());
            for _ in 0..20 {
                let note = agent.get(&url).call().unwrap().body_mut().read_to_string();
                collector.key.open(&note.unwrap()).unwrap();
            }
        }
        let took = started.elapsed();
        assert!(took < Duration::from_secs(10), "{took:?}");
        // Those who don't go on are gone after a while.
        if !rest.is_empty() {
            std::thread::sleep(Duration::from_secs(11).saturating_sub(started.elapsed()));
            for mut stream in strangers.drain(..) {
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let read = stream.read(&mut [0; 100]);
                let is_open =
                    matches!(&read, Err(e) if e.kind() != std::io::ErrorKind::ConnectionReset);
                assert!(!is_open, "{read:?}");
            }
        }
        collector.stop();
    }
}

#[allow(deprecated, reason = "the same as in IAMS")]
fn certified(path: &Path) -> ureq::Agent {
    let text = std::fs::read(path).unwrap();
    let certificate = ureq::tls::Certificate::from_pem(&text).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = ureq::tls::TlsConfig::builder()
        .unversioned_rustls_crypto_provider(provider)
        .root_certs(ureq::tls::RootCerts::Specific(Arc::new(vec![certificate])))
        .build();
    let config = ureq::Agent::config_builder().tls_config(tls).proxy(None);
    config.build().new_agent()
}

/// Somebody in between, who has a certificate as well, or none.
#[test]
fn an_instance_talks_to_nobody_else() {
    let dir = tempfile::tempdir().unwrap();
    let pair = |name: &str| {
        let (certificate, secret) = certificate::for_localhost();
        let paths = [format!("{name}.pem"), format!("{name}-key.pem")];
        let paths = paths.map(|p| dir.path().join(p));
        std::fs::write(&paths[0], certificate).unwrap();
        std::fs::write(&paths[1], secret).unwrap();
        paths
    };
    let [theirs, secret] = pair("theirs");
    let [other, _] = pair("other");
    let rest = format!("certificate = {theirs:?}\ncertificate_key = {secret:?}");
    let collector = Running::start(dir.path(), &rest);
    let get = |known: &Path, at: String| certified(known).get(&at).call().map(drop);
    let port = collector.at.port();
    get(&theirs, format!("https://localhost:{port}/v1/checkpoint")).unwrap();
    get(&other, format!("https://localhost:{port}/v1/checkpoint")).unwrap_err();
    // The name has to be right as well.
    get(&theirs, format!("https://127.0.0.1:{port}/v1/checkpoint")).unwrap_err();
    get(&theirs, format!("http://localhost:{port}/v1/checkpoint")).unwrap_err();
    // Certificate and key that don't belong together are noticed at the start.
    let mixed = format!(
        "name = \"x\"\nbind = \"127.0.0.1:0\"\ndata_dir = {:?}\ncertificate = {other:?}\n\
         certificate_key = {secret:?}\n",
        dir.path().join("mixed")
    );
    let cfg = CollectorConfig::parse(&mixed).unwrap();
    assert!(
        Opened::new(cfg)
            .unwrap_err()
            .contains("does not go with the key")
    );
    collector.stop();
}

/// Two programs that write the same log would spoil it.
#[test]
fn a_second_one_does_not_start() {
    let dir = tempfile::tempdir().unwrap();
    let collector = Running::start(dir.path(), "");
    let text = format!(
        "name = \"log.example.org\"\nbind = \"127.0.0.1:0\"\ndata_dir = {:?}\n",
        dir.path().join("data")
    );
    let cfg = CollectorConfig::parse(&text).unwrap();
    let why = Opened::new(cfg.clone()).unwrap_err();
    assert!(why.contains("another"), "{why}");
    collector.stop();
    // Nor under another name than everything is signed with.
    let renamed = CollectorConfig::parse(&text.replace("log.example.org", "else")).unwrap();
    Opened::new(renamed).unwrap_err();
    Opened::new(cfg).unwrap();
}

/// The disk is slow. Somebody sends a parcel and doesn't wait for the answer, and at that
/// moment the collector is stopped. Once it says that it has, everything is written down, and the
/// next one can have the files.
#[test]
fn whoever_comes_next_can_have_the_files() {
    let dir = tempfile::tempdir().unwrap();
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    let runtime = runtime.worker_threads(2).max_blocking_threads(1);
    let runtime = runtime.enable_all().build().unwrap();
    // Whatever has to do with the disk waits behind this.
    let (go_on, held) = std::sync::mpsc::channel::<()>();
    runtime.spawn_blocking(move || held.recv());
    let collector = Running::start_on(runtime, dir.path(), "");
    let one = Instance::new(&collector, "one", key(1));
    one.record("the last one");
    let parcel = one.parcel().unwrap();
    let mut stream = TcpStream::connect(collector.at).unwrap();
    let head = format!(
        "POST /v1/parcels HTTP/1.1\r\nhost: x\r\ncontent-length: {}\r\n\r\n",
        parcel.len()
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(parcel.as_bytes()).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    drop(stream);
    std::thread::sleep(Duration::from_millis(300));
    let data = dir.path().join("data");
    let entries = || std::fs::read_to_string(data.join("log/entries.jsonl")).unwrap();
    let before = entries();
    let later = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(500));
        go_on.send(()).unwrap();
    });
    collector.stop();
    let after = entries();
    assert!(after.len() > before.len(), "{after}");
    let text = format!("name = \"log.example.org\"\nbind = \"127.0.0.1:0\"\ndata_dir = {data:?}\n");
    Opened::new(CollectorConfig::parse(&text).unwrap()).unwrap();
    later.join().unwrap();
}
