//! Have I Been Pwned's free Pwned Passwords service.
//!
//! **Lookups** use its range API, which never learns the password: IAMS sends
//! the first five hex digits of the password's SHA-1 hash, gets back every
//! leaked hash starting with them (about two thousand), and compares here. Padding
//! hides even how many there were from anyone watching the connection.
//!
//! **Downloads** fetch all 1,048,576 ranges into one compact file that
//! [`iams_core::breached::BreachedPasswords`] can search offline.

use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use iams_core::breached::{Entry, ListWriter, Near, PasswordScreen};
use parking_lot::Mutex;
use ureq::tls::{RootCerts, TlsConfig};

/// The public service.
pub const DEFAULT_URL: &str = "https://api.pwnedpasswords.com/range/";

/// Real answers are around 80 KB, and compressed on the way.
const MAX_BODY: u64 = 1024 * 1024;
/// People wait for this while signing in or changing a password.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);
/// After this many failures in a row, don't keep making people wait...
const FAILURES_TO_PAUSE: u32 = 3;
/// ...until this much time has passed.
const PAUSE: Duration = Duration::from_secs(300);

/// Client for the range API, or a mirror of it.
#[derive(Debug)]
pub struct PwnedPasswords {
    agent: ureq::Agent,
    base: String,
    health: Mutex<Health>,
}

#[derive(Debug, Default)]
struct Health {
    failures: u32,
    paused_until: Option<Instant>,
}

/// The TLS implementation the PostgreSQL driver and the mailer use as well.
#[allow(
    deprecated,
    reason = "deprecated for lacking post-quantum key exchange, which protects traffic that is \
              worth recording for decades; five digits of a hash are not, and what goes to a \
              collector is encrypted before that"
)]
pub(crate) fn tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// How IAMS makes connections with TLS to anybody.
pub(crate) fn https() -> ureq::config::ConfigBuilder<ureq::typestate::AgentScope> {
    https_with(RootCerts::PlatformVerifier)
}

/// The same with somebody whose certificate comes from one of these.
pub(crate) fn https_with(
    roots: RootCerts,
) -> ureq::config::ConfigBuilder<ureq::typestate::AgentScope> {
    let tls = TlsConfig::builder()
        .unversioned_rustls_crypto_provider(tls_provider())
        .root_certs(roots)
        .build();
    ureq::Agent::config_builder()
        .tls_config(tls)
        // Nothing about this deployment.
        .user_agent("IAMS")
}

fn agent(timeout: Duration, connections: usize) -> ureq::Agent {
    https()
        .timeout_global(Some(timeout))
        .max_redirects(0)
        .max_idle_connections(connections)
        .max_idle_connections_per_host(connections)
        .build()
        .new_agent()
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// One line of an answer: 35 hex digits and how often it was seen.
fn parse(line: &str) -> Option<(&str, u64)> {
    let (suffix, count) = line.split_once(':')?;
    let ok = suffix.len() == 35 && suffix.bytes().all(|b| b.is_ascii_hexdigit());
    let count = count.trim().parse().ok()?;
    ok.then_some((suffix, count))
}

impl PwnedPasswords {
    /// Client for looking up one password at a time.
    pub fn new(base: &str) -> Self {
        Self::with_agent(base, agent(LOOKUP_TIMEOUT, 4))
    }

    fn with_agent(base: &str, agent: ureq::Agent) -> Self {
        Self {
            agent,
            base: format!("{}/", base.trim_end_matches('/')),
            health: Mutex::default(),
        }
    }

    /// Every leaked hash starting with `prefix`, checked line by line: a
    /// captive portal or broken proxy also answers "200 OK".
    fn range(&self, prefix: &str, padded: bool) -> io::Result<String> {
        let mut request = self.agent.get(format!("{}{prefix}", self.base));
        if padded {
            request = request.header("Add-Padding", "true");
        }
        let mut response = request.call().map_err(io::Error::other)?;
        // `call` already refuses 4xx and 5xx; redirects are not followed.
        if response.status() != 200 {
            return Err(invalid("unexpected answer"));
        }
        let mut body = String::new();
        response
            .body_mut()
            .as_reader()
            .take(MAX_BODY)
            .read_to_string(&mut body)?;
        let mut lines = body.lines().peekable();
        if lines.peek().is_none() || !lines.all(|l| parse(l).is_some()) {
            return Err(invalid("the answer is not a list of hashes"));
        }
        Ok(body)
    }

    fn lookup(&self, prefix: u32) -> io::Result<Near> {
        let answer = self.range(&format!("{prefix:05X}"), true)?;
        let found = answer.lines().filter_map(parse);
        // Padding looks like a result with a count of zero.
        let found = found.filter(|(_, count)| *count > 0);
        // `parse` has made sure that these are digits.
        let start = |suffix: &str| u64::from_str_radix(&suffix[..16], 16).ok();
        Ok(Near {
            bits: u64::BITS,
            values: found.filter_map(|(suffix, _)| start(suffix)).collect(),
        })
    }
}

impl PasswordScreen for PwnedPasswords {
    /// New leaks are added all the time and nobody says when. Answers are
    /// only reused for a day anyway.
    fn edition(&self) -> io::Result<Option<String>> {
        Ok(Some("online".into()))
    }

    fn near(&self, prefix: u32) -> io::Result<Option<Near>> {
        let paused = self.health.lock().paused_until;
        if paused.is_some_and(|until| Instant::now() < until) {
            return Ok(None);
        }
        match self.lookup(prefix) {
            Ok(found) => {
                *self.health.lock() = Health::default();
                Ok(Some(found))
            }
            Err(e) => {
                let mut h = self.health.lock();
                h.failures += 1;
                if h.failures >= FAILURES_TO_PAUSE {
                    h.paused_until = Some(Instant::now() + PAUSE);
                }
                drop(h);
                tracing::warn!(error = %e, "Have I Been Pwned is unreachable; password not screened");
                Ok(None)
            }
        }
    }
}

/// What to download, and how.
#[derive(Debug, Clone)]
pub struct DownloadOptions {
    /// Range API address.
    pub url: String,
    /// Parallel requests.
    pub workers: usize,
    /// Leave out passwords seen fewer times than this.
    pub min_count: u64,
    /// Number of ranges ([`iams_core::breached::PREFIXES`] for all of them).
    pub ranges: u32,
    /// Tries per range before giving up.
    pub attempts: u32,
}

/// Where a download is written until it is complete.
pub fn partial_path(output: &Path) -> PathBuf {
    let mut p = output.as_os_str().to_owned();
    p.push(".part");
    p.into()
}

/// The entries of one range, in the form a compact list wants.
fn fetch(api: &PwnedPasswords, n: u32, opts: &DownloadOptions) -> io::Result<Vec<Entry>> {
    let prefix = format!("{n:05X}");
    let mut wait = Duration::from_millis(500);
    let mut attempt = 1;
    let body = loop {
        match api.range(&prefix, false) {
            Ok(body) => break body,
            Err(e) if attempt >= opts.attempts => {
                return Err(io::Error::new(e.kind(), format!("range {prefix}: {e}")));
            }
            Err(_) => {
                std::thread::sleep(wait);
                wait = (wait * 2).min(Duration::from_secs(30));
                attempt += 1;
            }
        }
    };
    body.lines()
        .filter_map(parse)
        .filter(|(_, count)| *count >= opts.min_count.max(1))
        // `parse` has made sure that these are 35 hex digits.
        .map(|(suffix, _)| {
            let digits = u64::from_str_radix(&suffix[..12], 16).map_err(io::Error::other)?;
            let [_, _, entry @ ..] = digits.to_be_bytes();
            Ok(entry)
        })
        .collect()
}

/// Download the list to `output`, in compact form. An interrupted download
/// carries on where it stopped. `progress` is told how many ranges are done.
/// Returns the number of passwords.
pub fn download(
    output: &Path,
    opts: &DownloadOptions,
    mut progress: impl FnMut(u32),
) -> io::Result<u64> {
    if output.exists() {
        // It may be the list in use.
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "the file already exists",
        ));
    }
    let partial = partial_path(output);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&partial)?;
    let mut list = ListWriter::resume(file, opts.min_count.max(1))?;
    let mut next = list.next_block();

    let workers = opts.workers.clamp(1, 256);
    let api = PwnedPasswords::with_agent(&opts.url, agent(Duration::from_secs(30), workers));
    while next < opts.ranges {
        let end = opts
            .ranges
            .min(next.saturating_add(u32::try_from(workers * 16).unwrap_or(u32::MAX)));
        let todo = Mutex::new(next..end);
        let done: Vec<Mutex<Vec<Entry>>> = (next..end).map(|_| Mutex::default()).collect();
        let failed: Mutex<Option<io::Error>> = Mutex::default();
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| {
                    while failed.lock().is_none() {
                        let Some(n) = todo.lock().next() else { return };
                        match fetch(&api, n, opts) {
                            Ok(entries) => *done[(n - next) as usize].lock() = entries,
                            Err(e) => *failed.lock() = Some(e),
                        }
                    }
                });
            }
        });
        if let Some(e) = failed.into_inner() {
            list.flush()?;
            return Err(e);
        }
        for entries in done {
            list.push(entries.into_inner())?;
        }
        list.flush()?;
        next = end;
        progress(next);
    }
    let passwords = list.passwords();
    list.finish()?.get_ref().sync_all()?;
    fs::rename(&partial, output)?;
    Ok(passwords)
}

#[cfg(test)]
mod tests {
    use super::*;
    use iams_core::breached::{BreachedPasswords, Screening, sha1_hex};
    use std::io::{BufRead, BufReader, Write as _};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A tiny HTTP server; `answer` maps a request path to status and body.
    fn serve(
        answer: impl Fn(&str, bool) -> (u16, String) + Send + Sync + 'static,
    ) -> (String, Arc<AtomicU32>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/range/", listener.local_addr().unwrap());
        let hits = Arc::new(AtomicU32::new(0));
        let (answer, count) = (Arc::new(answer), hits.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let (mut stream, answer, count) = (stream.unwrap(), answer.clone(), count.clone());
                std::thread::spawn(move || {
                    let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
                    let first = lines.next().unwrap().unwrap();
                    let headers: Vec<String> = lines
                        .map_while(Result::ok)
                        .take_while(|l| !l.is_empty())
                        .collect();
                    let padded = headers
                        .iter()
                        .any(|h| h.eq_ignore_ascii_case("add-padding: true"));
                    count.fetch_add(1, Ordering::SeqCst);
                    let path = first.split(' ').nth(1).unwrap();
                    let (status, body) = answer(path, padded);
                    let _ = write!(
                        stream,
                        "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nlocation: /elsewhere\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                });
            }
        });
        (url, hits)
    }

    fn line(password: &str, count: u32) -> String {
        format!("{}:{count}\r\n", &sha1_hex(password)[5..])
    }

    const OTHER: &str = "0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n";

    #[test]
    fn only_the_first_five_digits_are_sent() {
        // SHA-1("password") = 5BAA6 1E4C9...
        let (url, hits) = serve(|path, padded| {
            assert_eq!(path, "/range/5BAA6", "nothing else may leave the server");
            assert!(padded);
            (200, format!("{OTHER}{}", line("password", 52_256_179)))
        });
        let api = PwnedPasswords::new(&url);
        assert_eq!(api.screen("password").unwrap(), Screening::Breached);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn padding_is_not_a_match() {
        let (url, _) = serve(|_, _| (200, format!("{OTHER}{}", line("password", 0))));
        let api = PwnedPasswords::new(&url);
        assert_eq!(api.screen("password").unwrap(), Screening::NotFound);
    }

    #[test]
    fn odd_answers_are_unavailable_never_a_clean_bill_of_health() {
        for (status, body) in [
            (503, "busy"),
            (200, "<html>Please sign in to the airport Wi-Fi</html>"),
            (200, ""),
            (200, "0018A45C4D1DEF81644B54AB7F969B88D65"),
            (302, OTHER),
            (404, OTHER),
        ] {
            let (url, _) = serve(move |_, _| (status, body.to_string()));
            let api = PwnedPasswords::new(&url);
            assert_eq!(
                api.screen("password").unwrap(),
                Screening::Unavailable,
                "{status} {body}"
            );
        }
    }

    #[test]
    fn an_outage_stops_costing_time() {
        let (url, hits) = serve(|_, _| (500, String::new()));
        let api = PwnedPasswords::new(&url);
        for _ in 0..10 {
            assert_eq!(api.screen("x").unwrap(), Screening::Unavailable);
        }
        assert_eq!(hits.load(Ordering::SeqCst), FAILURES_TO_PAUSE);
        // It is tried again once the pause is over.
        api.health.lock().paused_until = Some(Instant::now());
        api.screen("x").unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), FAILURES_TO_PAUSE + 1);
    }

    fn options(url: String, ranges: u32) -> DownloadOptions {
        DownloadOptions {
            url,
            workers: 8,
            min_count: 1,
            ranges,
            attempts: 3,
        }
    }

    /// A made-up list: three hashes per range, the first one seen once. Out
    /// of order, because nobody promises otherwise.
    fn made_up(path: &str) -> String {
        let n = u32::from_str_radix(path.strip_prefix("/range/").unwrap(), 16).unwrap();
        (0..3)
            .rev()
            .map(|i| format!("{:08X}{n:027X}:{}\r\n", n * 7 + i * 1000, i * 50 + 1))
            .collect()
    }

    #[test]
    fn a_download_can_be_searched() {
        let (url, _) = serve(|path, padded| {
            assert!(!padded);
            (200, made_up(path))
        });
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("list.txt");
        let mut seen = Vec::new();
        let n = download(&out, &options(url.clone(), 300), |n| seen.push(n)).unwrap();
        assert_eq!((n, &seen[..]), (900, &[128, 256, 300][..]));
        let b = BreachedPasswords::open(&out).unwrap();
        assert_eq!(b.describe().unwrap(), "900 passwords");
        assert!(!partial_path(&out).exists());
        // Never overwritten: it may be in use.
        let before = fs::read(&out).unwrap();
        assert!(download(&out, &options(url.clone(), 300), |_| {}).is_err());
        assert!(fs::read(&out).unwrap() == before);

        let common = dir.path().join("common.txt");
        let opts = DownloadOptions {
            min_count: 50,
            ..options(url, 300)
        };
        assert_eq!(download(&common, &opts, |_| {}).unwrap(), 600);
    }

    /// What the service says and what the finished list finds must agree,
    /// whichever way the digits are cut up in between.
    #[test]
    fn downloaded_passwords_are_found() {
        // SHA-1 of these starts with 00000 to 00100.
        let leaked: Vec<String> = (0..150_000)
            .map(|i| format!("pw{i}"))
            .filter(|p| sha1_hex(p).as_str() < "00100")
            .collect();
        assert!(leaked.len() > 20, "{}", leaked.len());
        let known: Vec<String> = leaked.iter().step_by(2).map(|p| sha1_hex(p)).collect();
        let (url, _) = serve(move |path, _| {
            let prefix = path.strip_prefix("/range/").unwrap();
            let lines = known.iter().filter_map(|h| h.strip_prefix(prefix));
            let lines: String = lines.map(|rest| format!("{rest}:3\r\n")).collect();
            (
                200,
                if lines.is_empty() {
                    OTHER.into()
                } else {
                    lines
                },
            )
        });
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("list");
        download(&out, &options(url, 0x100), |_| {}).unwrap();
        let b = BreachedPasswords::open(&out).unwrap();
        for (i, p) in leaked.iter().enumerate() {
            assert_eq!(b.contains(p).unwrap(), i % 2 == 0, "{p}");
        }
    }

    #[test]
    fn an_interrupted_download_carries_on() {
        let broken = Arc::new(AtomicU32::new(1));
        let b = broken.clone();
        let (url, hits) = serve(move |path, _| {
            if path == "/range/000C8" && b.load(Ordering::SeqCst) == 1 {
                return (500, String::new());
            }
            (200, made_up(path))
        });
        let dir = tempfile::tempdir().unwrap();
        let (out, whole) = (dir.path().join("a"), dir.path().join("b"));
        let e = download(&out, &options(url.clone(), 300), |_| {}).unwrap_err();
        assert!(e.to_string().contains("range 000C8"), "{e}");
        assert!(!out.exists(), "an incomplete list must not look finished");
        // A crash can also leave half a block behind.
        let partial = partial_path(&out);
        let len = fs::metadata(&partial).unwrap().len();
        OpenOptions::new()
            .write(true)
            .open(&partial)
            .unwrap()
            .set_len(len - 9)
            .unwrap();

        broken.store(0, Ordering::SeqCst);
        let before = hits.load(Ordering::SeqCst);
        download(&out, &options(url.clone(), 300), |_| {}).unwrap();
        assert!(hits.load(Ordering::SeqCst) - before < 200, "started over");
        download(&whole, &options(url, 300), |_| {}).unwrap();
        assert!(fs::read(&out).unwrap() == fs::read(&whole).unwrap());
    }
}
