//! `iams` command-line entry point.

use std::alloc::System;
use std::future::IntoFuture;
use std::io::BufRead;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use clap::{Parser, Subcommand};
use iams_core::Clock;
use iams_core::breached::{self, BreachedPasswords};
use iams_core::password::PasswordHasher;
use iams_core::policy::PasswordPolicy;
use iams_crypto::random;
use iams_server::config::{BreachedPasswordsMode, Config};
use iams_server::harden::{self, Protection};
use iams_server::hibp::{self, DownloadOptions};
use iams_server::mail::Mailer;
use iams_server::{admin_router, keystore, router, runtime};
use tracing_subscriber::EnvFilter;
use zeroizing_alloc::ZeroAlloc;

#[derive(Debug, Parser)]
#[command(
    name = "iams",
    version,
    about = "IAMS - open-source identity and access management"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the identity provider.
    Serve {
        /// Configuration file.
        #[arg(short, long, default_value = "iams.toml")]
        config: PathBuf,
    },
    /// Validate a configuration file and exit.
    CheckConfig {
        /// Configuration file.
        #[arg(short, long, default_value = "iams.toml")]
        config: PathBuf,
    },
    /// Read a password from stdin and print its Argon2id hash for the config file.
    HashPassword,
    /// Generate a client secret and its Argon2id hash.
    NewClientSecret,
    /// Download the whole Have I Been Pwned password list, free, for
    /// `security.breached_passwords_file`: about 12 GB, or 450 MB with
    /// `--min-count 100`. If it is interrupted, run it again to carry on.
    DownloadBreachedPasswords {
        /// File to create.
        output: PathBuf,
        /// Leave out passwords seen fewer times than this. 100 makes a much
        /// smaller file that still has the ones attackers try first.
        #[arg(long, default_value_t = 1)]
        min_count: u64,
        /// Downloads at the same time.
        #[arg(long, default_value_t = 64)]
        workers: usize,
        /// Where to download from.
        #[arg(long, default_value = hibp::DEFAULT_URL)]
        url: String,
    },
    /// Send a test message using the `[email]` settings.
    TestEmail {
        /// Configuration file.
        #[arg(short, long, default_value = "iams.toml")]
        config: PathBuf,
        /// Recipient.
        #[arg(long)]
        to: String,
    },
    /// Convert a list of leaked passwords for
    /// `security.breached_passwords_file`: either plain passwords, one per
    /// line, or the text file of Have I Been Pwned's own downloader, which
    /// becomes seven times smaller and much faster to search.
    ImportBreachedPasswords {
        /// Text list.
        input: PathBuf,
        /// File to create.
        output: PathBuf,
    },
    /// Signing key management.
    Keys {
        #[command(subcommand)]
        command: KeysCommand,
    },
    /// Audit log tools.
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
}

#[derive(Debug, Subcommand)]
enum KeysCommand {
    /// Generate a new active signing key. Older keys stay trusted for
    /// verification until their files are deleted. Restart to apply.
    Rotate {
        /// Configuration file.
        #[arg(short, long, default_value = "iams.toml")]
        config: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum AuditCommand {
    /// Verify the audit log's hash chain.
    Verify {
        /// Configuration file.
        #[arg(short, long, default_value = "iams.toml")]
        config: PathBuf,
    },
}

/// Wipes memory whenever any of it is given back. A password that arrives in a
/// request leaves copies in every parser and buffer it goes through.
#[global_allocator]
static WIPING: ZeroAlloc<System> = ZeroAlloc(System);

fn main() -> ExitCode {
    let protection = harden::protect_memory();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();
    match run(Cli::parse(), protection) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli, protection: Protection) -> Result<(), String> {
    match cli.command {
        Command::Serve { config } => {
            let cfg = Config::load(&config).map_err(|e| e.to_string())?;
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?
                .block_on(serve(cfg, protection))
        }
        Command::CheckConfig { config } => {
            let cfg = Config::load(&config).map_err(|e| e.to_string())?;
            println!(
                "ok: issuer {} with {} tenant(s)",
                cfg.server.issuer,
                cfg.tenants.len()
            );
            if !cfg.is_https() {
                println!("warning: issuer is not HTTPS - development use only");
            }
            if !cfg.supports_passkeys() {
                println!("warning: passkeys need an issuer with a domain name, not an IP address");
            }
            runtime::password_screen(&cfg).map_err(|e| e.to_string())?;
            match (
                &cfg.security.breached_passwords_file,
                cfg.security.breached_passwords,
            ) {
                (Some(path), _) => {
                    let about = BreachedPasswords::open(path)
                        .and_then(|list| list.describe())
                        .map_err(|e| format!("{}: {e}", path.display()))?;
                    println!(
                        "leaked passwords: refused, using {} ({about})",
                        path.display()
                    );
                    if let Some(advice) = runtime::outdated_list(&cfg, SystemTime::now()) {
                        println!("warning: {advice}");
                    }
                }
                (None, BreachedPasswordsMode::Online) => println!(
                    "leaked passwords: refused, asking {} (it is never told the password)",
                    cfg.security.breached_passwords_url
                ),
                (None, BreachedPasswordsMode::Off) => {
                    println!("warning: leaked passwords are not refused");
                }
            }
            match &cfg.email {
                Some(e) => println!(
                    "alerts: by e-mail through {}:{} (try it: iams test-email --to you@example.com)",
                    e.smtp_host,
                    e.port()
                ),
                None => println!("warning: no [email] section; nobody is told about break-ins"),
            }
            if !cfg.security.admin_require_mfa {
                println!("warning: the admin API accepts sign-ins with only a password");
            }
            for (role, users) in cfg.all_powerful_roles() {
                println!(
                    "note: role {role} ({users} user(s)) reaches every area of the admin API; \
                     keep it for emergencies and give everyday administrators narrower roles"
                );
            }
            Ok(())
        }
        Command::HashPassword => {
            let password = read_secret_line()?;
            if let Err(problem) = PasswordPolicy::default().check(&password, "") {
                eprintln!("warning: {problem}");
            }
            let hash = PasswordHasher::recommended()
                .hash(&password)
                .map_err(|e| e.to_string())?;
            println!("{hash}");
            Ok(())
        }
        Command::NewClientSecret => {
            let secret = random::token();
            let hash = PasswordHasher::recommended()
                .hash(&secret)
                .map_err(|e| e.to_string())?;
            println!("client_secret = {secret}   # give this to the application, then discard");
            println!("secret_hash   = \"{hash}\"   # put this in iams.toml");
            Ok(())
        }
        Command::DownloadBreachedPasswords {
            output,
            min_count,
            workers,
            url,
        } => download_list(
            &output,
            &DownloadOptions {
                url,
                workers,
                min_count,
                ranges: breached::PREFIXES,
                attempts: 8,
            },
        ),
        Command::TestEmail { config, to } => {
            let cfg = Config::load(&config).map_err(|e| e.to_string())?;
            let email = cfg.email.as_ref().ok_or("there is no [email] section")?;
            let unused = Arc::new(iams_audit::AuditLog::new(
                [0; 32],
                Box::new(Arc::new(iams_audit::MemorySink::default())),
                None,
            ));
            let clock = Arc::new(iams_core::SystemClock);
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?
                .block_on(async {
                    Mailer::new(email, &cfg.server.issuer, unused, clock)?
                        .send_test(&to)
                        .await
                })
                .map_err(|e| e.to_string())?;
            println!("ok: the mail server accepted the message; check that it arrived");
            Ok(())
        }
        Command::ImportBreachedPasswords { input, output } => {
            let describe = |p: &PathBuf, e: std::io::Error| format!("{}: {e}", p.display());
            let from = std::fs::File::open(&input).map_err(|e| describe(&input, e))?;
            // Never overwrite: `output` may be a list already in use.
            let to = std::fs::File::create_new(&output).map_err(|e| describe(&output, e))?;
            let len = from.metadata().map_err(|e| describe(&input, e))?.len();
            let passwords = breached::import(from, len, to).map_err(|e| {
                // Only what was created here, and it is of no use.
                let _ = std::fs::remove_file(&output);
                describe(&input, e)
            })?;
            println!(
                "ok: {passwords} passwords; set security.breached_passwords_file = {output:?}"
            );
            Ok(())
        }
        Command::Keys {
            command: KeysCommand::Rotate { config },
        } => {
            let cfg = Config::load(&config).map_err(|e| e.to_string())?;
            let secrets =
                keystore::load_secrets(&cfg.server.data_dir).map_err(|e| e.to_string())?;
            let kid = keystore::generate_signing_key(
                &cfg.server.data_dir,
                &secrets,
                cfg.server.signing_alg,
                iams_core::SystemClock.now(),
            )
            .map_err(|e| e.to_string())?;
            println!(
                "new {} signing key {kid}; restart iams to start using it",
                cfg.server.signing_alg
            );
            Ok(())
        }
        Command::Audit {
            command: AuditCommand::Verify { config },
        } => {
            let cfg = Config::load(&config).map_err(|e| e.to_string())?;
            let secrets =
                keystore::load_secrets(&cfg.server.data_dir).map_err(|e| e.to_string())?;
            let path = runtime::audit_path(&cfg.server.data_dir);
            let v = runtime::verify_audit_log(&path, &secrets.audit_key)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            println!(
                "ok: {} record(s) verified; last MAC {}",
                v.count,
                v.last.map_or_else(|| "-".into(), |r| r.mac)
            );
            Ok(())
        }
    }
}

fn download_list(output: &Path, opts: &DownloadOptions) -> Result<(), String> {
    let started = Instant::now();
    let mut first = None;
    let mut reported = 0;
    let passwords = hibp::download(output, opts, |done| {
        // Speed is measured from here, so resuming does not look fast.
        let first = *first.get_or_insert((done, started.elapsed()));
        let percent = u64::from(done) * 100 / u64::from(opts.ranges);
        if percent > reported {
            reported = percent;
            let ran = (started.elapsed() - first.1).as_secs_f64();
            let rate = f64::from(done - first.0) / ran.max(0.001);
            let left = f64::from(opts.ranges - done) / rate.max(0.001) / 60.0;
            eprintln!("{percent}% done, about {left:.0} min left");
        }
    })
    .map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => format!(
            "{}: {e}. Choose another name to download it afresh",
            output.display()
        ),
        std::io::ErrorKind::InvalidInput => {
            format!("{}: {e}", hibp::partial_path(output).display())
        }
        _ => format!(
            "{}: {e}. Run the same command again to carry on",
            output.display()
        ),
    })?;
    println!("ok: {passwords} passwords; set security.breached_passwords_file = {output:?}");
    Ok(())
}

fn read_secret_line() -> Result<String, String> {
    eprintln!("Enter the password and press Enter (input is read from stdin):");
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    let line = line.trim_end_matches(['\r', '\n']).to_string();
    if line.is_empty() {
        return Err("empty password".into());
    }
    Ok(line)
}

/// Ctrl-C, or the signal service managers and containers send.
async fn shutdown_requested() {
    #[cfg(unix)]
    if let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
        return;
    }
    let _ = tokio::signal::ctrl_c().await;
}

async fn serve(cfg: Config, protection: Protection) -> Result<(), String> {
    if !cfg.is_https() {
        tracing::warn!("issuer is not HTTPS: development mode only (cookies are not Secure)");
    }
    if cfg!(target_os = "linux") && !protection.private {
        tracing::warn!("crash dumps, which would contain passwords, could not be switched off");
    }
    if !protection.locked && harden::has_swap() {
        tracing::warn!(
            "memory, which passwords pass through, may be written to this machine's swap space; \
             allow iams to lock it (LimitMEMLOCK=infinity, or --ulimit memlock=-1)"
        );
    }
    let running = runtime::build(&cfg).await.map_err(|e| e.to_string())?;
    let state = Arc::new(running.state);

    let purge_state = state.clone();
    let settings = cfg.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        let mut minute = 0u64;
        loop {
            tick.tick().await;
            if minute.is_multiple_of(24 * 60)
                && let Some(advice) = runtime::outdated_list(&settings, SystemTime::now())
            {
                tracing::warn!("{advice}");
            }
            minute += 1;
            let p = &purge_state.provider;
            match p.purge_expired().await {
                Ok(0) => {}
                Ok(n) => tracing::debug!(removed = n, "purged expired records"),
                Err(e) => tracing::error!(error = %e, "purge failed"),
            }
        }
    });

    let bind = async |addr: SocketAddr| {
        tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|e| format!("cannot bind {addr}: {e}"))
    };
    let public = bind(cfg.server.bind).await?;
    let admin = match cfg.server.admin_bind {
        Some(addr) => Some(bind(addr).await?),
        None => None,
    };
    tracing::info!(
        issuer = %cfg.server.issuer,
        bind = %cfg.server.bind,
        admin_bind = ?cfg.server.admin_bind,
        "IAMS listening"
    );
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let run = |listener, app: axum::Router| {
        let mut stopped = stopped.clone();
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = stopped.wait_for(|s| *s).await;
        })
    };
    tokio::spawn(async move {
        shutdown_requested().await;
        tracing::info!("shutting down");
        let _ = stop.send(true);
    });
    let served = match admin {
        Some(listener) => tokio::try_join!(
            run(public, router(state.clone())).into_future(),
            run(listener, admin_router(state)).into_future(),
        )
        .map(|_| ()),
        None => run(public, router(state)).await,
    };
    if let Some(mailer) = running.mailer {
        mailer.drain(Duration::from_secs(10)).await;
    }
    served.map_err(|e| e.to_string())
}
