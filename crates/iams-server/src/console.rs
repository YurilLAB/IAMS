//! The administrator console: a page for the browser that uses the admin API.
//!
//! It gets no more rights than that has. What makes it worth a process of its own
//! is that everything an administrator does begins there: whoever could change
//! the page could do it in their name. So
//!
//! * the page comes from **another process** than sign-in and the API. That has one
//!   thing to say, the same to everybody. It doesn't see the configuration file, can't
//!   open files or connections, and nobody signs in to it;
//! * it has **an address of its own**, so that nothing in the browser is shared with
//!   the pages of the sign-in, and the admin API answers that address and no other;
//! * the page keeps its tokens to a key that the browser doesn't give away
//!   (RFC 9449), signs what it has shown to the administrator along with each
//!   request, and has a token for ten minutes and one area at a time.

use std::io::ErrorKind;
use std::net::{SocketAddr, TcpListener};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::get;
use base64::Engine;
use iams_crypto::hash::sha256;
use iams_oidc::authority::CONSOLE;
use iams_oidc::{SCOPE_ADMIN_CLIENTS, SCOPE_ADMIN_RECOVERY, SCOPE_ADMIN_ROLES, SCOPE_ADMIN_USERS};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::config::{ClientSeed, Config, ConsoleConfig};
use crate::html::esc;

const SCRIPT: &str = include_str!("console/page.js");
const STYLE: &str = include_str!("console/page.css");

/// How long to wait for the port.
const PATIENCE: Duration = Duration::from_secs(3);

/// The application that the console is for the tenant with this slug.
pub fn client_id(tenant: &str) -> String {
    format!("{CONSOLE}{tenant}")
}

/// What the page has to know. None of it is a secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// Where people sign in.
    pub issuer: String,
    /// Where the admin API is.
    pub api: String,
    /// The address of the console itself.
    pub url: String,
    /// The organisations, by slug and name.
    pub tenants: Vec<(String, String)>,
}

impl Settings {
    /// If there is to be a console.
    pub fn of(cfg: &Config) -> Option<Self> {
        let console = cfg.console.as_ref()?;
        let tenants = cfg.tenants.iter();
        Some(Self {
            issuer: cfg.server.issuer.clone(),
            api: api(cfg).into(),
            url: console.url.clone(),
            tenants: tenants.map(|t| (t.slug.clone(), t.name.clone())).collect(),
        })
    }
}

/// Where browsers find the admin API.
fn api(cfg: &Config) -> &str {
    let server = &cfg.server;
    server.admin_url.as_deref().unwrap_or(&server.issuer)
}

/// The application that a tenant needs for it.
pub fn client(console: &ConsoleConfig, tenant: &str) -> ClientSeed {
    let scopes = [
        "openid",
        "profile",
        SCOPE_ADMIN_USERS,
        SCOPE_ADMIN_RECOVERY,
        SCOPE_ADMIN_ROLES,
        SCOPE_ADMIN_CLIENTS,
    ];
    ClientSeed {
        client_id: client_id(tenant),
        name: "the IAMS console".into(),
        secret_hash: None,
        keys: Vec::new(),
        redirect_uris: vec![format!("{}/{tenant}", console.url)],
        scopes: scopes.map(String::from).into(),
        backchannel_logout_uri: None,
        post_logout_redirect_uris: Vec::new(),
        own_sign_in: true,
        networks: Vec::new(),
    }
}

/// Everything that can be asked for.
pub fn router(settings: Settings) -> Router {
    let only = match settings.tenants.as_slice() {
        [(slug, _)] => Some(slug.clone()),
        _ => None,
    };
    let headers = headers(&settings);
    let start = move || async move {
        match only {
            Some(slug) => Redirect::to(&format!("/{slug}")).into_response(),
            None => nowhere().await,
        }
    };
    Router::new()
        .route("/", get(start))
        .route("/{tenant}", get(page))
        .fallback(nowhere)
        .layer(axum::middleware::map_response(move |mut res: Response| {
            let headers = headers.clone();
            async move {
                res.headers_mut().extend(headers);
                res
            }
        }))
        .with_state(settings)
}

async fn page(State(s): State<Settings>, Path(tenant): Path<String>) -> Response {
    let Some((slug, name)) = s.tenants.iter().find(|(slug, _)| *slug == tenant) else {
        return nowhere().await;
    };
    let settings = json!({
        "issuer": s.issuer,
        "api": s.api,
        "client": client_id(slug),
        "here": format!("{}/{slug}", s.url),
        "tenant": name,
    });
    let title = format!("IAMS console: {name}");
    Html(whole(
        &title,
        &format!(
            "<body data-settings=\"{}\"><noscript><p>The console needs JavaScript.</p></noscript>\
             <script>{SCRIPT}</script></body>",
            esc(&settings.to_string()),
        ),
    ))
    .into_response()
}

async fn nowhere() -> Response {
    // Which organisations there are is not for everybody who comes by.
    let page = whole(
        "IAMS console",
        "<body><main><h1>IAMS console</h1><p>Nothing is here. The address of the console ends with \
         the short name of your organisation, as in the configuration file.</p></main></body>",
    );
    (StatusCode::NOT_FOUND, Html(page)).into_response()
}

fn whole(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <meta name=\"robots\" content=\"noindex\"><title>{}</title><style>{STYLE}</style></head>\
         {body}</html>",
        esc(title)
    )
}

/// The page can run this script, ask these two addresses, and nothing else.
/// Nothing on it can become a script, or part of one.
fn policy(settings: &Settings) -> String {
    let hash = |s: &str| base64::engine::general_purpose::STANDARD.encode(sha256(s));
    format!(
        "default-src 'none'; style-src 'sha256-{}'; script-src 'sha256-{}'; \
         connect-src {}/token {}/admin/v1/; form-action 'none'; frame-ancestors 'none'; \
         base-uri 'none'; require-trusted-types-for 'script'; trusted-types 'none'",
        hash(STYLE),
        hash(SCRIPT),
        settings.issuer,
        settings.api,
    )
}

fn headers(settings: &Settings) -> axum::http::HeaderMap {
    let policy = policy(settings);
    let mut all = vec![
        (header::CACHE_CONTROL, "no-store"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::CONTENT_SECURITY_POLICY, policy.as_str()),
        (
            HeaderName::from_static("cross-origin-opener-policy"),
            "same-origin",
        ),
        (
            HeaderName::from_static("cross-origin-resource-policy"),
            "same-origin",
        ),
        (
            HeaderName::from_static("permissions-policy"),
            "camera=(), microphone=(), geolocation=()",
        ),
    ];
    if settings.url.starts_with("https://") {
        all.push((header::STRICT_TRANSPORT_SECURITY, "max-age=31536000"));
    }
    let value = |v: &str| HeaderValue::from_str(v).ok();
    all.into_iter()
        .filter_map(|(name, v)| Some((name, value(v)?)))
        .collect()
}

/// Open its port. The console of a server that has just ended may still have it for
/// a moment.
pub fn bind(console: &ConsoleConfig) -> Result<TcpListener, String> {
    let at = console.bind;
    let since = Instant::now();
    loop {
        match TcpListener::bind(at) {
            Err(e) if e.kind() == ErrorKind::AddrInUse && since.elapsed() < PATIENCE => {
                std::thread::sleep(PATIENCE / 20);
            }
            other => return other.map_err(|e| format!("console: cannot bind {at}: {e}")),
        }
    }
}

/// Answer whoever comes, until the process ends.
pub async fn serve(listener: TcpListener, settings: Settings) -> std::io::Result<()> {
    use axum::serve::ListenerExt;

    use crate::connections::{Connections, Limits};

    listener.set_nonblocking(true)?;
    let listener = tokio::net::TcpListener::from_std(listener)?;
    let listener = Connections::new(listener, Limits::for_pages());
    axum::serve(
        listener.tap_io(|_| {}),
        router(settings).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
}

#[cfg(target_os = "linux")]
pub use process::{launch, run};

#[cfg(target_os = "linux")]
mod process {
    use std::io;
    use std::net::TcpListener;
    use std::os::fd::{AsFd, OwnedFd};
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::time::Duration;

    use rustix::process::{Pid, getppid};

    use super::Settings;
    use crate::confine::{self, Needs};
    use crate::porter::HARMLESS;

    /// The environment variable with the [`Settings`]. Other users of the machine can
    /// read what is on the command line.
    const SETTINGS: &str = "IAMS_CONSOLE";

    /// Start the process that has the console. It ends when the caller does, also
    /// if that becomes another program first.
    pub fn launch(listener: TcpListener, settings: &Settings) -> io::Result<()> {
        let kept = |(name, _): &(_, _)| HARMLESS.iter().any(|h| name == h);
        Command::new("/proc/self/exe")
            .arg0("iams")
            .arg("console")
            .arg(std::process::id().to_string())
            .env_clear()
            .envs(std::env::vars_os().filter(kept))
            // Not the configuration file, which has much more in it.
            .env(SETTINGS, serde_json::to_string(settings)?)
            .process_group(0)
            .stdin(OwnedFd::from(listener))
            .stdout(Stdio::null())
            .spawn()?;
        Ok(())
    }

    /// The life of that process: `iams console`, which only `iams serve` starts.
    pub fn run(parent: u32) -> Result<(), String> {
        let text = |e: io::Error| e.to_string();
        let _ = rustix::thread::set_name(c"iams-console");
        let settings = std::env::var(SETTINGS).map_err(|_| "only the server starts it")?;
        let settings: Settings = serde_json::from_str(&settings).map_err(|e| e.to_string())?;
        let is_parent = |pid: &Pid| u32::try_from(pid.as_raw_nonzero().get()) == Ok(parent);
        let Some(server) = getppid().filter(is_parent) else {
            // It has ended in the meantime.
            return Ok(());
        };
        let listener = io::stdin().as_fd().try_clone_to_owned().map_err(text)?;
        let listener = TcpListener::from(listener);
        let at = listener.local_addr().map_err(text)?;
        let nothing = std::fs::OpenOptions::new().write(true).open("/dev/null");
        let nothing = nothing.map_err(text)?;
        let limits = confine::confine(&Needs::of_server())?;
        for gap in limits.gaps() {
            tracing::warn!("whoever takes over the console could {gap}");
        }
        tracing::info!(bind = %at, url = %settings.url, "console listening");
        // From here on, only somebody who has taken it over has anything to say.
        rustix::stdio::dup2_stderr(&nothing).map_err(|e| text(e.into()))?;
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .and_then(|runtime| {
                runtime.block_on(async {
                    tokio::select! {
                        ended = super::serve(listener, settings) => ended,
                        () = end_of(server) => Ok(()),
                    }
                })
            })
            .map_err(text)
    }

    /// When the server has ended. The signal that the kernel can send for this doesn't
    /// arrive: a server that is confined can't send any, not even with its end.
    async fn end_of(server: Pid) {
        while getppid() == Some(server) {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
}
