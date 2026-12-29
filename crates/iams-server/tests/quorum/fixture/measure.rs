//! Opt-in microbenchmarks. One fresh synthetic account per sample, local
//! Axum requests, PostgreSQL 16, Linux scanners and pinned loopback relays.
//! Launch and database setup are outside the measured operation.
use super::*;
use iams_core::Store;
use iams_crypto::{KeyRing, SealKey, SigningKey};
use iams_server::{
    checks::{Checks, PublicKeys},
    errands::{self, Client, Errands},
};
use iams_store_postgres::{PostgresOptions, PostgresStore};
use sqlx_core::query::query;
use sqlx_postgres::PgPool;
use std::{fs, sync::Arc, time::Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Case {
    Existing,
    Screened,
    Five,
    Four,
    Three,
    SlowFive,
    SlowThree,
    Recovered,
}
use Case::*;

impl Case {
    pub fn voters(self) -> bool {
        !matches!(self, Existing | Screened)
    }
    pub fn setup(self, c: &partitions::Connections) {
        c.reachable(match self {
            Four => 4,
            Three | SlowThree => 3,
            _ => 5,
        });
        match self {
            SlowFive => {
                c.delay(0, 100);
                c.delay(1, 100);
            }
            SlowThree => c.delay(2, 100),
            _ => {}
        }
    }
}

#[derive(Default)]
pub(super) struct Sample {
    elapsed: Duration,
    cpu_ns: u64,
    rss_kib: u64,
    scan: Option<usize>,
    full: u64,
    pub voter_peak: usize,
    pub timeouts: u64,
}
pub(super) struct Start {
    pids: Vec<u32>,
    start: Instant,
    usage: (u64, u64),
}
fn usage(pids: &[u32]) -> (u64, u64) {
    let (mut cpu, mut rss) = (0, 0);
    for pid in pids {
        let root = format!("/proc/{pid}");
        let status = fs::read_to_string(format!("{root}/status")).unwrap();
        rss += status
            .lines()
            .find_map(|s| s.strip_prefix("VmRSS:"))
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        for thread in fs::read_dir(format!("{root}/task")).unwrap() {
            let ns = match fs::read_to_string(thread.unwrap().path().join("schedstat")) {
                // A short-lived runtime thread can exit between enumeration
                // and reading. Its CPU is absent from this endpoint sample.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                other => other.unwrap(),
            };
            cpu += ns
                .split_whitespace()
                .next()
                .unwrap()
                .parse::<u64>()
                .unwrap()
        }
    }
    (cpu, rss)
}
impl Start {
    pub fn new(mut pids: Vec<u32>) -> Self {
        pids.push(std::process::id());
        pids.sort_unstable();
        pids.dedup();
        let usage = usage(&pids);
        Self {
            pids,
            usage,
            start: Instant::now(),
        }
    }
    pub fn finish(self, client: &Client) -> Sample {
        let elapsed = self.start.elapsed();
        let (cpu, rss) = usage(&self.pids);
        let pressure = client.scan_pressure();
        Sample {
            elapsed,
            cpu_ns: cpu.saturating_sub(self.usage.0),
            rss_kib: rss.max(self.usage.1),
            scan: pressure.map(|p| p.1),
            full: pressure.map_or(0, |p| p.2),
            ..Default::default()
        }
    }
}

fn report(case: Case, op: &str, values: &mut [Sample]) {
    let n = values.len();
    values.sort_by_key(|s| s.elapsed);
    let percentile = |pct: usize| values[(n * pct).div_ceil(100) - 1].elapsed.as_micros();
    let rate = n as f64
        / values
            .iter()
            .map(|s| s.elapsed)
            .sum::<Duration>()
            .as_secs_f64();
    let cpu = values.iter().map(|s| s.cpu_ns).sum::<u64>() as f64 / 1e6 / n as f64;
    let rss = values.iter().map(|s| s.rss_kib).max().unwrap();
    let scan = values
        .iter()
        .filter_map(|s| s.scan)
        .max()
        .map_or("-".to_string(), |v| v.to_string());
    let votes = values.iter().map(|s| s.voter_peak).max().unwrap();
    let full = values.iter().map(|s| s.full).sum::<u64>();
    let timeouts = values.iter().map(|s| s.timeouts).sum::<u64>();
    println!(
        "SAMPLE {case:?} {op} n={n} rate={rate:.2} p50_us={} p95_us={} p99_us={} cpu_ms={cpu:.2} rss_kib={rss} scan_peak={scan} vote_peak={votes} full={full} timeouts={timeouts}",
        percentile(50),
        percentile(95),
        percentile(99)
    );
}

pub(super) async fn store(url: &str, schema: &str) -> Arc<PostgresStore> {
    Arc::new(
        PostgresStore::connect(
            url,
            PostgresOptions {
                schema: Some(schema.into()),
                max_connections: 4,
                ..Default::default()
            },
        )
        .await
        .unwrap(),
    )
}
pub(super) fn schema() -> String {
    format!("b{}", UserId::generate()).replace('-', "")
}
pub(super) async fn discard(pool: &PgPool, schema: &str) {
    query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(pool)
        .await
        .unwrap();
}

/// Ordinary control arm. No quorum code ever dispatches to this adapter.
struct Ordinary {
    store: Arc<dyn Store>,
    checks: Checks,
}
#[async_trait::async_trait]
impl Errands for Ordinary {
    async fn run(&self, name: &str, json: &[u8]) -> Option<errands::Bytes> {
        self.checks.allow(name, json).unwrap();
        errands::use_store(&*self.store, name, json).await
    }
}
pub(super) struct Route {
    task: tokio::task::JoinHandle<io::Result<()>>,
    scanner: Option<Child>,
}
impl Route {
    pub fn pids(&self) -> Vec<u32> {
        self.scanner.iter().map(Child::id).collect()
    }
    pub async fn stop(self) {
        self.task.await.unwrap().unwrap();
        if let Some(mut scanner) = self.scanner {
            assert!(scanner.wait().unwrap().success())
        }
    }
}
pub(super) async fn ordinary(raw: Arc<dyn Store>, screen: bool) -> (Client, Route) {
    let record = SigningKey::from_secret_bytes(Algorithm::EdDSA, &[6; 32]).unwrap();
    let public = PublicKeys::of(
        record.verifying_key(),
        &KeyRing::new(SigningKey::generate(Algorithm::EdDSA)),
    );
    let checks = Checks::new(&public, SealKey::new(&[5; 32]), crate::common::ISSUER, None).unwrap();
    checks.open();
    let porter = Arc::new(Ordinary { store: raw, checks });
    if screen {
        let (client, (task, child)) = ordering::channel(false, porter).await;
        (
            client,
            Route {
                task,
                scanner: Some(child),
            },
        )
    } else {
        let (front, back) = tokio::net::UnixStream::pair().unwrap();
        let task = tokio::spawn(errands::serve(back, porter));
        (
            Client::new(front, |_| {}),
            Route {
                task,
                scanner: None,
            },
        )
    }
}

async fn run(url: &str, n: usize) {
    let pool = PgPool::connect(url).await.unwrap();
    let cases = [
        Existing, Screened, Five, Four, Three, SlowFive, SlowThree, Recovered,
    ];
    let mut samples: Vec<[Vec<Sample>; 3]> = cases.iter().map(|_| Default::default()).collect();
    for trial in 0..n {
        // Rotate the first condition so a single mode does not always run cold.
        for offset in 0..cases.len() {
            let i = (trial + offset) % cases.len();
            let case = cases[i];
            let (signin, refresh) = issuance::flows::measure(url, &pool, case).await;
            let role = ordering::live::measure(url, &pool, case).await;
            for (bucket, sample) in samples[i].iter_mut().zip([signin, refresh, role]) {
                bucket.push(sample);
            }
        }
        println!("completed round {} of {n}", trial + 1);
    }
    for (case, mut results) in cases.into_iter().zip(samples) {
        for (values, op) in results.iter_mut().zip(["signin", "refresh", "role"]) {
            report(case, op, values);
        }
    }
    pool.close().await;
}
pub(super) fn benchmark(url: &str) {
    let n = std::env::var("IAMS_BENCH_N").map_or(24, |n| n.parse().unwrap());
    assert!((1..=1000).contains(&n));
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(run(url, n))
}
