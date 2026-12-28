//! The collector at work: takes parcels, keeps an eye on who falls silent, and tells
//! somebody.

use std::io;
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use iams_audit::outside::{Answer, Collector, LONGEST, Trouble};
use iams_audit::{AuditLog, Outcome, Record, Sink};
use iams_core::{Clock, SystemClock};
use jiff::tz::TimeZone;
use parking_lot::Mutex;
use rustls::ServerConfig;
use serde::{Deserialize, Serialize};
use tokio::time::MissedTickBehavior;

use super::told::Told;
use super::{CollectorConfig, tls};
use crate::confine::{self, Needs};
use crate::connections::{Connections, Limits};
use crate::keystore::ensure_private_dir;
use crate::mail::Mailer;
use crate::sending::{ANSWERS_WITHIN, PARCELS};
use crate::when;

/// Where anybody finds the last signed state.
pub(super) const CHECKPOINT: &str = "/v1/checkpoint";
/// What shows that it goes on from an earlier one.
pub(super) const CONSISTENCY: &str = "/v1/consistency";
/// How long it takes at most until somebody hears that an instance is silent.
const LOOK_AROUND_EVERY: Duration = Duration::from_secs(5);
/// Time between two lines in the log about somebody who has no business here.
const STRANGERS_EVERY_SECS: u64 = 60;
/// For requests and mail that are on their way at the end.
const LAST_WITHIN: Duration = Duration::from_secs(10);

/// Everything that it takes files for, which are out of reach later.
#[derive(Debug)]
pub struct Opened {
    cfg: CollectorConfig,
    collector: Collector,
    listener: TcpListener,
    tls: Option<Arc<ServerConfig>>,
    zone: TimeZone,
}

/// A state, and what shows that it goes on from an earlier one.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct Later {
    pub(super) checkpoint: String,
    pub(super) path: Vec<String>,
}

#[derive(Debug)]
struct Site {
    collector: Mutex<Collector>,
    told: Mutex<Told>,
    zone: TimeZone,
    stranger_at: Mutex<u64>,
    /// Nothing can be written down any more.
    failed: tokio::sync::Notify,
}

impl Opened {
    /// Checks everything that is there already, which takes a while if that is much.
    pub fn new(cfg: CollectorConfig) -> Result<Self, String> {
        let zone = cfg.email.as_ref().map_or("UTC", |e| &e.time_zone);
        let zone = when::time_zone(zone).ok_or_else(|| format!("unknown time zone {zone}"))?;
        let key = cfg.signing_key()?;
        let dir = cfg.log_dir();
        ensure_private_dir(&dir).map_err(|e| e.to_string())?;
        let collector = Collector::open(&dir, cfg.settings(), key, SystemClock.now());
        let collector = collector.map_err(|e| format!("{}: {e}", dir.display()))?;
        let files = cfg.certificate.as_ref().zip(cfg.certificate_key.as_ref());
        let tls = files.map(|(certificate, key)| tls::settings(certificate, key));
        let listener = TcpListener::bind(cfg.bind);
        let listener = listener.map_err(|e| format!("cannot bind {}: {e}", cfg.bind))?;
        Ok(Self {
            tls: tls.transpose()?,
            cfg,
            collector,
            listener,
            zone,
        })
    }

    /// Where it listens.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Give up everything that it doesn't need any more. Call it while there is only one
    /// thread.
    pub fn confine(&self) -> Result<(), String> {
        let limits = confine::confine(&Needs::of_collector(
            &self.cfg.log_dir().join("signed"),
            self.cfg.email.as_ref(),
        ))?;
        for gap in limits.gaps() {
            tracing::warn!("whoever takes over the collector could {gap}");
        }
        Ok(())
    }

    /// Work until `stop`, or until nothing can be written down any more.
    pub async fn serve(self, stop: impl Future<Output = ()>) -> Result<(), String> {
        let text = |e: io::Error| e.to_string();
        let Self {
            cfg,
            collector,
            listener,
            tls,
            zone,
        } = self;
        let mailer = cfg.email.as_ref().map(|email| {
            let audit = AuditLog::new([0; 32], Box::new(Nowhere), None);
            let from = format!("https://{}/", cfg.name);
            Mailer::new(email, &from, Arc::new(audit), Arc::new(SystemClock))
        });
        let mailer = mailer.transpose().map_err(|e| e.to_string())?;
        if mailer.as_ref().is_none_or(|m| !m.has_contacts()) {
            tracing::warn!(
                "nobody gets mail if an instance falls silent: set security_contacts in [email]"
            );
        }
        if cfg.instances.is_empty() {
            tracing::warn!("there are no [[instances]] yet, so nobody can send anything");
        }
        tracing::info!(
            bind = %listener.local_addr().map_err(text)?,
            key = %collector.public_key(),
            instances = cfg.instances.len(),
            "collector listening"
        );
        listener.set_nonblocking(true).map_err(text)?;
        let listener = tokio::net::TcpListener::from_std(listener).map_err(text)?;
        let connections = Connections::new(listener, Limits::for_parcels(LONGEST, ANSWERS_WITHIN));
        let room = connections.room();
        let site = Arc::new(Site {
            collector: Mutex::new(collector),
            told: Mutex::default(),
            zone,
            stranger_at: Mutex::default(),
            failed: tokio::sync::Notify::new(),
        });
        let (stopping, stopped) = tokio::sync::watch::channel(false);
        let looking = tokio::spawn(look_around(site.clone(), mailer.clone(), stopped.clone()));
        let app = router(site.clone());
        let until_stopped = async move {
            let mut stopped = stopped;
            let _ = stopped.wait_for(|s| *s).await;
        };
        let serving = tokio::spawn(async move {
            match tls {
                Some(tls) => {
                    let listener = tls::Encrypted::new(connections, tls)?;
                    let served = axum::serve(listener, app);
                    served.with_graceful_shutdown(until_stopped).await
                }
                None => {
                    let served = axum::serve(connections, app);
                    served.with_graceful_shutdown(until_stopped).await
                }
            }
        });
        let has_failed = tokio::select! {
            () = stop => false,
            () = site.failed.notified() => true,
        };
        tracing::info!("shutting down");
        let _ = stopping.send(true);
        let _ = tokio::time::timeout(LAST_WITHIN / 2, serving).await;
        room.close();
        // Somebody may have gone away without waiting for the answer, and what they have
        // sent is still being written down. Nobody else can have the files before that is
        // done, and nothing may come after it.
        let closing = site.clone();
        let close = async {
            let _ = looking.await;
            let close = move || closing.collector.lock().close();
            tokio::task::spawn_blocking(close).await
        };
        match tokio::time::timeout(LAST_WITHIN, close).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(e))) => tracing::error!(error = %e, "cannot let go of the files"),
            Ok(Err(_)) | Err(_) => tracing::error!("the disk doesn't answer"),
        }
        if let Some(mailer) = mailer {
            site.tell(&mailer);
            mailer.drain(LAST_WITHIN).await;
        }
        match has_failed {
            true => Err("the disk has failed; the files have to be opened again".into()),
            false => Ok(()),
        }
    }
}

/// What becomes of the mail goes to the log of the system. There is no other here.
#[derive(Debug)]
struct Nowhere;

impl Sink for Nowhere {
    fn write(&self, record: &Record) -> io::Result<()> {
        if record.outcome != Outcome::Success {
            tracing::error!(details = ?record.details, "cannot send mail");
        }
        Ok(())
    }
}

async fn look_around(
    site: Arc<Site>,
    mailer: Option<Mailer>,
    mut stopped: tokio::sync::watch::Receiver<bool>,
) {
    let mut tick = tokio::time::interval(LOOK_AROUND_EVERY);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = stopped.wait_for(|s| *s) => return,
        }
        let looking = site.clone();
        let _ = tokio::task::spawn_blocking(move || looking.look_around()).await;
        if let Some(mailer) = &mailer {
            site.tell(mailer);
        }
    }
}

impl Site {
    fn look_around(&self) {
        let mut alarms = Vec::new();
        let mut collector = self.collector.lock();
        if let Err(e) = collector.look_around(SystemClock.now(), &mut alarms) {
            tracing::error!(error = %e, "cannot write down who is silent");
        }
        self.after(&collector, &alarms);
    }

    fn after(&self, collector: &Collector, alarms: &[iams_audit::outside::Alarm]) {
        let told = &mut *self.told.lock();
        alarms.iter().for_each(|alarm| told.add(alarm, &self.zone));
        if collector.has_failed() {
            self.failed.notify_one();
        }
    }

    fn tell(&self, mailer: &Mailer) {
        // Without contacts, it is in the log of the system.
        if mailer.has_contacts()
            && let Some((subject, text)) = self.told.lock().due(mailer.now())
        {
            mailer.tell_contacts(&subject, &text);
        }
    }

    fn take(&self, parcel: &str) -> Result<Answer, Trouble> {
        let mut alarms = Vec::new();
        let now = SystemClock.now();
        let mut collector = self.collector.lock();
        let taken = collector.take(parcel, now, &mut alarms);
        self.after(&collector, &alarms);
        drop(collector);
        match &taken {
            Err(Trouble::Refused(why)) => {
                let last = &mut *self.stranger_at.lock();
                if now >= last.saturating_add(STRANGERS_EVERY_SECS) {
                    *last = now;
                    tracing::warn!("somebody has sent something that is not taken: {why}");
                }
            }
            Err(Trouble::Io(e)) => tracing::error!(error = %e, "cannot take a parcel"),
            Ok(_) => {}
        }
        taken
    }
}

fn router(site: Arc<Site>) -> Router {
    Router::new()
        .route(PARCELS, post(take))
        .route(CHECKPOINT, get(checkpoint))
        .route(CONSISTENCY, get(consistency))
        .layer(DefaultBodyLimit::max(LONGEST))
        .with_state(site)
}

/// Not where anybody else has to wait for the disk.
async fn asked<T: Send + 'static>(
    site: Arc<Site>,
    what: impl FnOnce(&Site) -> T + Send + 'static,
) -> Result<T, Response> {
    let done = tokio::task::spawn_blocking(move || what(&site)).await;
    done.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn take(State(site): State<Arc<Site>>, parcel: String) -> Response {
    let taken = asked(site, move |site| site.take(&parcel)).await;
    match taken {
        Ok(Ok(answer)) => axum::Json(answer).into_response(),
        Ok(Err(Trouble::Refused(why))) => (StatusCode::FORBIDDEN, why.to_string()).into_response(),
        Ok(Err(Trouble::Io(_))) => {
            let what = "it can't be written down at the moment";
            (StatusCode::SERVICE_UNAVAILABLE, what).into_response()
        }
        Err(failed) => failed,
    }
}

async fn checkpoint(State(site): State<Arc<Site>>) -> Response {
    let note = asked(site, |site| site.collector.lock().checkpoint().to_string()).await;
    match note {
        Ok(note) => ([(header::CACHE_CONTROL, "no-store")], note).into_response(),
        Err(failed) => failed,
    }
}

#[derive(Debug, Deserialize)]
struct From {
    from: u64,
}

async fn consistency(State(site): State<Arc<Site>>, Query(From { from }): Query<From>) -> Response {
    let later = asked(site, move |site| {
        let collector = site.collector.lock();
        let checkpoint = collector.checkpoint().to_string();
        // Nothing shows it if there aren't that many.
        let path = collector.goes_on_from(from).unwrap_or_default();
        Later { checkpoint, path }
    });
    match later.await {
        Ok(later) => axum::Json(later).into_response(),
        Err(failed) => failed,
    }
}
