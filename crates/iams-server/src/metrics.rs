//! Numbers for a monitoring system, in the text format of Prometheus.
//!
//! They say how IAMS is doing, and whether somebody is trying to break in. No
//! names, addresses or organisations are among them, but an attacker would still
//! like to know whether they have been noticed. So they have an address of their
//! own, which is off unless the configuration has one, and which only answers
//! whoever has the token if other machines can reach it.

#[cfg(target_os = "linux")]
mod quorum;

use std::collections::{BTreeMap, HashMap};
use std::fmt::{Display, Write as _};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{OnceLock, Weak};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{MatchedPath, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use iams_audit::{Outcome, Tally};
use iams_core::{Clock, SystemClock};
use iams_crypto::b64;
use iams_crypto::hash::{ct_eq, sha256};
use iams_fault::Mutex;
use iams_oidc::authority::{OutsideLog, Refusal};
use iams_oidc::defence::NOTABLE;

use crate::app::Shared;
use crate::config::{ConfigError, MetricsConfig};
use crate::connections::Room;
use crate::http::authorization;

/// Upper ends, in milliseconds. A sign-in takes 400 on purpose, unless that has
/// been changed.
const BUCKETS: [u64; 10] = [5, 25, 100, 250, 500, 1_000, 2_500, 5_000, 10_000, 30_000];
/// Events that somebody may want to be woken up by.
const ALWAYS_THERE: [(&[&str], &[Outcome]); 2] = [
    (
        NOTABLE,
        &[Outcome::Success, Outcome::Failure, Outcome::Denied],
    ),
    (
        &["alert.email", "auth.login", "auth.password", "auth.mfa"],
        &[Outcome::Success, Outcome::Failure],
    ),
];
/// Requests for something that doesn't exist.
const NOWHERE: &str = "none";

/// What this process counts itself. The key keeper counts the records of the
/// audit log.
#[derive(Debug)]
pub struct Metrics {
    started: u64,
    /// By route, as it is in the code, and by status.
    requests: Mutex<HashMap<String, BTreeMap<u16, u64>>>,
    /// How many took no longer than that, and longer than the one before.
    took: [AtomicU64; BUCKETS.len()],
    took_longer: AtomicU64,
    took_micros: AtomicU64,
    rooms: OnceLock<Vec<(&'static str, Weak<Room>)>>,
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            started: SystemClock.now(),
            requests: Mutex::default(),
            took: Default::default(),
            took_longer: AtomicU64::default(),
            took_micros: AtomicU64::default(),
            rooms: OnceLock::default(),
        }
    }
}

impl Metrics {
    /// Whoever is connected is in one of these.
    pub fn watch(&self, rooms: Vec<(&'static str, Weak<Room>)>) {
        let _ = self.rooms.set(rooms);
    }

    fn count(&self, route: &str, status: StatusCode, took: Duration) {
        {
            let requests = &mut *self.requests.lock();
            if !requests.contains_key(route) {
                requests.insert(route.to_string(), BTreeMap::new());
            }
            if let Some(by_status) = requests.get_mut(route) {
                *by_status.entry(status.as_u16()).or_default() += 1;
            }
        }
        let bucket = BUCKETS
            .iter()
            .position(|most| took <= Duration::from_millis(*most));
        let bucket = bucket.map_or(&self.took_longer, |n| &self.took[n]);
        bucket.fetch_add(1, Ordering::Relaxed);
        let micros = u64::try_from(took.as_micros()).unwrap_or(u64::MAX);
        self.took_micros.fetch_add(micros, Ordering::Relaxed);
    }
}

/// Counts every request that gets an answer.
pub async fn count(State(s): State<Shared>, req: Request, next: Next) -> Response {
    let route = req.extensions().get::<MatchedPath>().cloned();
    let began = Instant::now();
    let res = next.run(req).await;
    let route = route.as_ref().map_or(NOWHERE, MatchedPath::as_str);
    s.metrics.count(route, res.status(), began.elapsed());
    res
}

/// The text that it all ends up in.
#[derive(Default)]
struct Page(String);

impl Page {
    /// Begin with another metric: its samples have to follow.
    fn metric(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.0, "# HELP {name} {help}\n# TYPE {name} {kind}");
    }

    fn sample(&mut self, name: &str, labels: &[(&str, &dyn Display)], value: impl Display) {
        self.0.push_str(name);
        for (n, (label, is)) in labels.iter().enumerate() {
            let is = is.to_string();
            let is = is.replace('\\', "\\\\").replace('"', "\\\"");
            let is = is.replace('\n', "\\n");
            let before = if n == 0 { '{' } else { ',' };
            let _ = write!(self.0, "{before}{label}=\"{is}\"");
        }
        let end = if labels.is_empty() { "" } else { "}" };
        let _ = writeln!(self.0, "{end} {value}");
    }

    fn one(&mut self, name: &str, kind: &str, help: &str, value: impl Display) {
        self.metric(name, kind, help);
        self.sample(name, &[], value);
    }
}

/// Everything there is to say right now.
pub async fn page(s: &Shared) -> String {
    let (p, m, now) = (&s.provider, &s.metrics, s.provider.now());
    let mut page = Page::default();
    page.metric("iams_build_info", "gauge", "The version that is running.");
    let version = env!("CARGO_PKG_VERSION");
    page.sample("iams_build_info", &[("version", &version)], 1);

    // No production activation exists. Never infer enforcement from the
    // number of configured public keys or a healthy scanner connection.
    page.one(
        "iams_keeper_quorum_enforced",
        "gauge",
        "Whether this runtime enforces per-effect keeper approvals.",
        0,
    );
    #[cfg(target_os = "linux")]
    if let Some((pending, peak, full)) = s
        .porter
        .as_ref()
        .and_then(crate::errands::Client::scan_pressure)
    {
        page.one(
            "iams_scanner_pending",
            "gauge",
            "Outstanding requests on this screened connection.",
            pending,
        );
        page.one(
            "iams_scanner_peak",
            "gauge",
            "Most simultaneous requests since startup.",
            peak,
        );
        page.one(
            "iams_scanner_busy_total",
            "counter",
            "Requests refused because the screened connection was full.",
            full,
        );
    }
    let help = "When this server has started, in Unix time.";
    page.one("iams_started_timestamp_seconds", "gauge", help, m.started);
    let health = s.ready.look(p).await;
    let help = "Whether the store answers and takes changes.";
    page.one("iams_store_up", "gauge", help, u8::from(health.store));
    let help = "Whether events can be recorded. If not, nobody can sign in.";
    let is_up = u8::from(health.audit_log);
    page.one("iams_audit_log_up", "gauge", help, is_up);
    if let Some(places) = &s.places {
        let lanes = places.pressure();
        let name = "iams_store_waiting";
        page.metric(name, "gauge", "Requests that wait for the store, by kind.");
        for (lane, waiting, _) in lanes {
            page.sample(name, &[("kind", &lane)], waiting);
        }
        let name = "iams_store_refused_total";
        let help = "Requests that were told to come back later, because of too many others.";
        page.metric(name, "counter", help);
        for (lane, _, refused) in lanes {
            page.sample(name, &[("kind", &lane)], refused);
        }
    }

    // If it doesn't answer, this server is about to end.
    let authority = p.authority.clone();
    let ask = move || {
        let (tally, instances) = (authority.tally(), authority.count_instances());
        Ok::<_, Refusal>((tally?, instances?, authority.has_open_alarm()?))
    };
    if let Ok(Ok((tally, instances, is_open))) = tokio::task::spawn_blocking(ask).await {
        let Tally {
            records,
            since_start,
        } = tally;
        let help = "Whether there was an alarm of the key keeper that nobody has looked into. \
                    Set security.alarms_since once somebody has.";
        page.one("iams_alarm_open", "gauge", help, u8::from(is_open));
        let help = "Instances of IAMS that this one hears of, with itself.";
        page.one("iams_instances", "gauge", help, instances.there);
        let help = "Instances that are there and don't hear which accounts were disabled here.";
        page.one("iams_instances_behind", "gauge", help, instances.behind);
        let help = "Records in the audit log. If there are ever fewer, somebody has cut it off.";
        page.one("iams_audit_log_records", "gauge", help, records);
        let name = "iams_events_total";
        let help = "What went into the audit log since the start.";
        page.metric(name, "counter", help);
        // Something that has never happened has to be there as well, or the first
        // time doesn't look like a change.
        let mut events: BTreeMap<_, u64> = ALWAYS_THERE
            .iter()
            .flat_map(|(actions, outcomes)| actions.iter().map(move |a| (a, outcomes)))
            .flat_map(|(a, outcomes)| outcomes.iter().map(|o| ((a.to_string(), *o), 0)))
            .collect();
        for (action, outcome, times) in since_start {
            events.insert((action, outcome), times);
        }
        for ((action, outcome), times) in events {
            let outcome = match outcome {
                Outcome::Success => "success",
                Outcome::Failure => "failure",
                Outcome::Denied => "denied",
            };
            page.sample(name, &[("action", &action), ("outcome", &outcome)], times);
        }
    }

    let authority = p.authority.clone();
    let outside = tokio::task::spawn_blocking(move || authority.outside_log());
    if let Ok(Ok(Some(OutsideLog {
        waiting,
        all_there_at,
    }))) = outside.await
    {
        let help = "Records of the audit log that its collector has not confirmed.";
        page.one("iams_audit_log_waiting", "gauge", help, waiting);
        let help = "When the collector last had the whole audit log, in Unix time.";
        let name = "iams_audit_log_outside_timestamp_seconds";
        page.one(name, "gauge", help, all_there_at);
    }

    let help = "Whether somebody is trying many passwords.";
    let is_attacked = u8::from(p.watch.under_attack(now));
    page.one("iams_under_attack", "gauge", help, is_attacked);
    let help = "Networks from which nobody can sign in with a browser that is new.";
    page.one("iams_paused_networks", "gauge", help, p.watch.paused(now));

    let rooms = m.rooms.get().map_or(&[][..], Vec::as_slice);
    let rooms: Vec<_> = rooms
        .iter()
        .filter_map(|(listener, room)| Some((listener, room.upgrade()?.taken())))
        .collect();
    page.metric("iams_connections", "gauge", "Open connections.");
    for (listener, (taken, _)) in &rooms {
        page.sample("iams_connections", &[("listener", listener)], taken);
    }
    let help = "Open connections at most. Those that do nothing have to go then.";
    page.metric("iams_connections_max", "gauge", help);
    for (listener, (_, most)) in &rooms {
        page.sample("iams_connections_max", &[("listener", listener)], most);
    }

    let name = "iams_http_requests_total";
    page.metric(name, "counter", "Requests that got an answer.");
    let requests = m.requests.lock().clone();
    let requests: BTreeMap<_, _> = requests.into_iter().collect();
    for (route, by_status) in requests {
        for (status, times) in by_status {
            page.sample(name, &[("route", &route), ("status", &status)], times);
        }
    }

    let name = "iams_http_request_duration_seconds";
    page.metric(name, "histogram", "How long they took.");
    let mut all = 0;
    let bucket = format!("{name}_bucket");
    for (most, took) in BUCKETS.iter().zip(&m.took) {
        all += took.load(Ordering::Relaxed);
        let most = Duration::from_millis(*most).as_secs_f64();
        page.sample(&bucket, &[("le", &most)], all);
    }
    all += m.took_longer.load(Ordering::Relaxed);
    page.sample(&bucket, &[("le", &"+Inf")], all);
    let sum = Duration::from_micros(m.took_micros.load(Ordering::Relaxed)).as_secs_f64();
    page.sample(&format!("{name}_sum"), &[], sum);
    page.sample(&format!("{name}_count"), &[], all);
    page.0
}

/// Where a server that has never seen the token finds what it is hashed to.
pub const HASH_ENV: &str = "IAMS_METRICS_TOKEN_HASH";

/// Only what the token is hashed to is kept.
#[derive(Debug, Clone)]
pub struct Token([u8; 32]);

impl Token {
    /// Whoever sends this may read the numbers.
    pub fn new(token: &str) -> Self {
        Self(sha256(token.as_bytes()))
    }

    /// For [`HASH_ENV`].
    pub fn hash(&self) -> String {
        b64::encode(self.0)
    }

    /// From [`Token::hash`].
    pub fn of_hash(hash: &str) -> Option<Self> {
        b64::decode(hash)?.try_into().ok().map(Self)
    }

    /// As configured. `is_set` finds a variable. If this server has a porter, the
    /// one with the token is gone.
    pub fn configured(
        cfg: &MetricsConfig,
        has_porter: bool,
        is_set: impl Fn(&str) -> Option<String>,
    ) -> Result<Option<Self>, ConfigError> {
        let hash = is_set(HASH_ENV).filter(|_| has_porter);
        if let Some(hash) = hash.and_then(|h| b64::decode(&h)) {
            return Ok(hash.try_into().ok().map(Self));
        }
        let token = cfg.token(is_set)?;
        Ok(token.as_deref().map(Self::new))
    }

    fn is(&self, sent: &str) -> bool {
        ct_eq(&self.0, &sha256(sent.as_bytes()))
    }
}

/// For the listener that serves this and nothing else.
pub fn router(state: Shared, token: Option<Token>) -> Router {
    let answer = move |State(s): State<Shared>, req: Request| {
        let token = token.clone();
        async move {
            let sent = authorization(req.headers()).and_then(|a| a.strip_prefix("Bearer "));
            if token.is_some_and(|t| !sent.is_some_and(|sent| t.is(sent))) {
                let ask = [(header::WWW_AUTHENTICATE, "Bearer")];
                return (StatusCode::UNAUTHORIZED, ask).into_response();
            }
            let kind = "text/plain; version=0.0.4; charset=utf-8";
            let headers = [
                (header::CONTENT_TYPE, kind),
                (header::CACHE_CONTROL, "no-store"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ];
            (headers, page(&s).await).into_response()
        }
    };
    Router::new()
        .route("/metrics", get(answer))
        .with_state(state)
}
