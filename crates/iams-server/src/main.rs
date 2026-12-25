//! `iams` command-line entry point.

use std::io::BufRead;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use iams_core::Clock;
use iams_core::breached;
use iams_core::password::PasswordHasher;
use iams_core::policy::PasswordPolicy;
use iams_crypto::random;
use iams_server::config::Config;
use iams_server::{keystore, router, runtime};
use tracing_subscriber::EnvFilter;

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
    /// Convert a plain list of leaked passwords (one per line) for
    /// `security.breached_passwords_file`. Not needed for a Have I Been
    /// Pwned download, which can be used as it is.
    ImportBreachedPasswords {
        /// Plain-text list.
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

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::Serve { config } => {
            let cfg = Config::load(&config).map_err(|e| e.to_string())?;
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?
                .block_on(serve(cfg))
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
            runtime::open_breached_passwords(&cfg).map_err(|e| e.to_string())?;
            if cfg.security.breached_passwords_file.is_none() {
                println!(
                    "note: no security.breached_passwords_file; leaked passwords are not refused"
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
        Command::ImportBreachedPasswords { input, output } => {
            let describe = |p: &PathBuf, e: std::io::Error| format!("{}: {e}", p.display());
            let from = std::fs::File::open(&input).map_err(|e| describe(&input, e))?;
            // Never overwrite: `output` may be a list already in use.
            let to = std::fs::File::create_new(&output).map_err(|e| describe(&output, e))?;
            let done = breached::import(from, to).map_err(|e| describe(&output, e))?;
            println!(
                "ok: {} passwords; set security.breached_passwords_file = {:?}",
                done.passwords, output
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

async fn serve(cfg: Config) -> Result<(), String> {
    if !cfg.is_https() {
        tracing::warn!("issuer is not HTTPS: development mode only (cookies are not Secure)");
    }
    let state = Arc::new(runtime::build(&cfg).await.map_err(|e| e.to_string())?);

    let purge_state = state.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            let p = &purge_state.provider;
            match p.store.purge_expired(p.now()).await {
                Ok(0) => {}
                Ok(n) => tracing::debug!(removed = n, "purged expired records"),
                Err(e) => tracing::error!(error = %e, "purge failed"),
            }
        }
    });

    let listener = tokio::net::TcpListener::bind(cfg.server.bind)
        .await
        .map_err(|e| format!("cannot bind {}: {e}", cfg.server.bind))?;
    tracing::info!(issuer = %cfg.server.issuer, bind = %cfg.server.bind, "IAMS listening");
    axum::serve(
        listener,
        router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
        tracing::info!("shutting down");
    })
    .await
    .map_err(|e| e.to_string())
}
