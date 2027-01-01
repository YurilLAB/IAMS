//! The front machine's end of the connection.
//!
//! `iams front` starts another process, the cable, which reads the key, connects to the
//! back machine and hands over lines that look as if key keeper and porter were in the
//! next room. After that the cable is as confined as the server, and passes on bytes that
//! it doesn't understand. So whoever takes over the server doesn't have the key, and can't
//! go on with it from somewhere else.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, ToSocketAddrs};
use std::num::NonZeroUsize;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use iams_core::{Clock, SystemClock};
use rustix::net::RecvFlags;
use serde::Deserialize;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::{MissedTickBehavior, interval, sleep, timeout};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use super::frames::{hear, say};
use super::{
    HEARD_EVERY, Hello, LANGUAGE, LinkKey, Opening, Peer, Reception, SILENCE, Sign, VERSION,
    Welcome, What,
};
use crate::config::Config;
use crate::confine::{self, Needs};
use crate::keeper::{self, Lane};
use crate::metrics::Token;
use crate::porter::{self, HARMLESS};
use crate::pulse;
use crate::runtime::{Found, Held};

/// One attempt to connect.
const CONNECTED_WITHIN: Duration = Duration::from_secs(5);
/// The back machine may be starting itself, or not have noticed yet that the one before
/// this has gone.
const PATIENCE: Duration = Duration::from_secs(45);
const AGAIN_AFTER: Duration = Duration::from_secs(2);
/// Rules and the names of organisations. It comes from the machine that is trusted.
const LONGEST_WELCOME: u32 = 64 * 1024 * 1024;

type Stream = TlsStream<TcpStream>;

/// The configuration file of a front machine. All the rest comes from the back machine.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrontConfig {
    /// Where that is: a name or an address, and a port.
    pub back: String,
    /// Its public key.
    pub back_key: Peer,
    /// The private key of this machine, from `iams link-key`. A relative path belongs to
    /// the folder of this file.
    #[serde(default = "default_key_file")]
    pub key_file: PathBuf,
    /// Listen here instead of at the address that the back machine has for all of them
    /// (`server.bind`).
    pub bind: Option<SocketAddr>,
    /// The same for `server.admin_bind`, if it has one,
    pub admin_bind: Option<SocketAddr>,
    /// for the numbers (`metrics.bind`),
    pub metrics_bind: Option<SocketAddr>,
    /// and for the administrator console (`console.bind`).
    pub console_bind: Option<SocketAddr>,
}

fn default_key_file() -> PathBuf {
    "link.key".into()
}

impl FrontConfig {
    /// Read it.
    pub fn load(path: &Path) -> Result<Self, String> {
        let failed = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
        let text = std::fs::read_to_string(path).map_err(|e| failed(&e))?;
        let mut cfg: Self = toml::from_str(&text).map_err(|e| failed(&e))?;
        let folder = path.parent().unwrap_or(Path::new(""));
        cfg.key_file = folder.join(&cfg.key_file);
        Ok(cfg)
    }

    /// What the back machine has said, with the addresses of this one.
    fn here(&self, view: Value) -> Result<Value, String> {
        let mut view = view;
        for (section, setting, name, here) in [
            ("server", "bind", "bind", self.bind),
            ("server", "admin_bind", "admin_bind", self.admin_bind),
            ("metrics", "bind", "metrics_bind", self.metrics_bind),
            ("console", "bind", "console_bind", self.console_bind),
        ] {
            let Some(here) = here else {
                continue;
            };
            let there = view.get_mut(section).and_then(Value::as_object_mut);
            // Without any, everything is at `bind`, and it can't be this machine that changes it.
            let there = there.filter(|s| setting != "admin_bind" || s.contains_key(setting));
            let there = there.ok_or_else(|| {
                format!("{name} is set here, and the back machine has no {section}.{setting}")
            })?;
            there.insert(setting.into(), here.to_string().into());
        }
        Ok(view)
    }
}

/// Everything that a server needs, from the back machine.
#[derive(Debug)]
pub struct Arrived {
    /// What it may know of the configuration.
    pub cfg: Config,
    /// What to ask for before showing any numbers.
    pub metrics: Option<Token>,
    /// The connection to the key keeper.
    pub held: Held,
    /// The connection to the porter.
    pub porter: porter::Hired,
    /// What the start has found out.
    pub found: Found,
    /// How many passwords can be checked at the same time.
    pub passwords_at_once: NonZeroUsize,
    /// Keep it until the server has nothing left to do.
    pub cable: Cable,
}

/// The process that has the connection. It ends when this is dropped.
#[derive(Debug)]
pub struct Cable {
    line: UnixStream,
    /// To the keeper and to the porter. The server lets go of them before it says goodbye, and
    /// the back machine takes it for lost when one of them ends.
    _lines: (keeper::Client, UnixStream),
}

impl Cable {
    /// Have it say goodbye to the back machine, which takes a server for lost that ends
    /// without that. Nobody may ask for anything afterwards. The lines are there until this is
    /// dropped.
    pub fn say_goodbye(&mut self) {
        let told = self.line.write_all(&[1]);
        let _ = told.and_then(|()| self.line.read(&mut [0]));
    }
}

/// Connect to the back machine. Call it while there is only one thread.
pub fn connect(file: &Path) -> Result<Arrived, String> {
    let text = |e: io::Error| e.to_string();
    let here = FrontConfig::load(file)?;
    let (mut line, theirs) = UnixStream::pair().map_err(text)?;
    let kept = |(name, _): &(_, _)| HARMLESS.iter().any(|h| name == h);
    // This very program, even if a newer one has been put in its place.
    let mut command = Command::new("/proc/self/exe");
    command
        .arg0("iams")
        .arg("cable")
        .arg("--config")
        .arg(file)
        .env_clear()
        .envs(std::env::vars_os().filter(kept))
        // Ctrl-C is for the server, which then has things to finish.
        .process_group(0)
        .stdin(OwnedFd::from(theirs))
        .stdout(Stdio::null());
    command
        .spawn()
        .map_err(|e| format!("cannot start a process for the connection: {e}"))?;
    // Closes our copy of its end, or we would not notice when it is gone.
    drop(command);

    let arranged = keeper::receive_bytes(&mut line, LONGEST_WELCOME).map_err(text)?;
    let arranged = arranged.ok_or("the process for the connection has ended early")?;
    let arranged: Result<Welcome, String> =
        serde_json::from_slice(&arranged).map_err(|e| e.to_string())?;
    let welcome = arranged?;
    let lines = keeper::take_over(&line).map_err(text)?;
    let mut lines = lines.into_iter().map(UnixStream::from);
    let (Some(keys), Some(log), Some(to_porter)) = (lines.next(), lines.next(), lines.next())
    else {
        return Err("the process for the connection has not passed on what it should".into());
    };
    let passwords: Vec<_> = lines.collect();
    let passwords_at_once = NonZeroUsize::new(passwords.len());
    let client = keeper::Client::from_afar(keys, log, passwords).map_err(text)?;
    let same_to_porter = to_porter.try_clone().map_err(text)?;
    Ok(Arrived {
        cfg: Config::from_view(here.here(welcome.config)?).map_err(|e| e.to_string())?,
        metrics: welcome.metrics.as_deref().and_then(Token::of_hash),
        held: client.held(&welcome.started)?,
        porter: porter::Hired::from_afar(to_porter),
        found: welcome.found,
        passwords_at_once: passwords_at_once.ok_or("there is no line for passwords")?,
        cable: Cable {
            line,
            _lines: (client, same_to_porter),
        },
    })
}

// ---------------------------------------------------------------------------
// The cable
// ---------------------------------------------------------------------------

/// Why there is no connection.
enum Trouble {
    /// It may work later.
    NotNow(String),
    /// Somebody has to do something about it.
    Never(String),
}

/// How to get there.
struct Way {
    to: Vec<SocketAddr>,
    tls: TlsConnector,
}

/// The life of that process: `iams cable`, which only `iams front` starts.
pub fn run(file: &Path) -> Result<(), String> {
    let text = |e: io::Error| e.to_string();
    let mut line = porter::line().map_err(text)?;
    if line.peer_addr().is_err() {
        return Err("`iams front` starts this by itself; there is no need to".into());
    }
    let _ = rustix::thread::set_name(c"iams-cable");
    keeper::ignore_signals()?;
    // Without any other thread, or some of them would escape the limits.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(text)?;
    let arranged = runtime.block_on(arrange(file, &line));
    let (welcome, control, lines) = match arranged {
        Ok(arranged) => arranged,
        Err(why) => {
            // The server reports it.
            let failed = serde_json::to_vec(&Err::<Welcome, _>(why)).map_err(|e| e.to_string())?;
            let _ = keeper::send_bytes(&mut line, &failed, LONGEST_WELCOME);
            return Ok(());
        }
    };
    let pairs: Vec<_> = lines.iter().map(|_| UnixStream::pair()).collect();
    let pairs = pairs.into_iter().collect::<io::Result<Vec<_>>>();
    let (ours, theirs): (Vec<_>, Vec<_>) = pairs.map_err(text)?.into_iter().unzip();
    let welcome = serde_json::to_vec(&Ok::<_, String>(welcome)).map_err(|e| e.to_string())?;
    keeper::send_bytes(&mut line, &welcome, LONGEST_WELCOME).map_err(text)?;
    let theirs: Vec<_> = theirs.into_iter().map(OwnedFd::from).collect();
    keeper::pass_on(&line, &theirs).map_err(text)?;
    drop(theirs);
    // Nothing has come from the server yet, and nothing will be passed on before this.
    let limits = confine::confine(&Needs::of_server())?;
    for gap in limits.gaps() {
        tracing::warn!("whoever takes over the process for the connection could {gap}");
    }
    runtime.block_on(pass_on(line, control, lines, ours))
}

/// Whether the server is gone. It says nothing before it has its lines.
fn has_ended(server: &UnixStream) -> bool {
    let flags = RecvFlags::PEEK | RecvFlags::DONTWAIT;
    matches!(rustix::net::recv(server, &mut [0; 1], flags), Ok((0, _)))
}

/// Connect, and get all the lines that a server needs: for keys, for the log, to the
/// porter, and for passwords.
async fn arrange(
    file: &Path,
    server: &UnixStream,
) -> Result<(Welcome, Stream, Vec<Stream>), String> {
    let cfg = FrontConfig::load(file)?;
    if !cfg.key_file.exists() {
        return Err(format!(
            "there is no key in {0}; make one with: iams link-key {0}",
            cfg.key_file.display()
        ));
    }
    let key = LinkKey::open(&cfg.key_file).map_err(|e| e.to_string())?;
    let tls = super::connects(&key, cfg.back_key).map_err(|e| e.to_string())?;
    let to = cfg.back.to_socket_addrs();
    let to = to.map_err(|e| format!("cannot find the back machine {:?}: {e}", cfg.back))?;
    let way = Arc::new(Way {
        to: to.collect(),
        tls: TlsConnector::from(Arc::new(tls)),
    });
    let since = Instant::now();
    let mut has_said_so = false;
    let (welcome, mut control) = loop {
        let why = match way.hello().await {
            Ok(there) => break there,
            Err(Trouble::Never(why)) => return Err(why),
            Err(Trouble::NotNow(why)) => why,
        };
        if since.elapsed() >= PATIENCE {
            return Err(why);
        }
        if !has_said_so {
            tracing::warn!("no connection to the back machine yet: {why}");
            has_said_so = true;
        }
        sleep(AGAIN_AFTER).await;
        if has_ended(server) {
            // Or this would take the place of the next one.
            return Err("nobody is waiting for this any more".into());
        }
    };
    let kinds = [
        What::Keeper(Lane::Keys),
        What::Keeper(Lane::Log),
        What::Porter,
    ];
    let passwords = What::Keeper(Lane::Passwords);
    let kinds = kinds
        .into_iter()
        .chain(std::iter::repeat_n(passwords, welcome.passwords));
    let mut opening = JoinSet::new();
    for (n, what) in kinds.enumerate() {
        let (way, session) = (way.clone(), welcome.session.clone());
        opening.spawn(async move { (n, way.line(session, what).await) });
    }
    let mut lines = Vec::new();
    while let Some(opened) = opening.join_next().await {
        let (n, line) = opened.map_err(|e| e.to_string())?;
        lines.push((n, line?));
        // This may take a while on a slow connection.
        let alive = async {
            say(&mut control, &Sign::Here).await?;
            hear::<Sign>(&mut control, 64).await
        };
        alive.await.map_err(|e| e.to_string())?;
    }
    lines.sort_by_key(|(n, _)| *n);
    let lines = lines.into_iter().map(|(_, line)| line).collect();
    Ok((welcome, control, lines))
}

/// What has gone wrong, in words that help.
fn what_failed(e: &io::Error) -> Trouble {
    use rustls::{AlertDescription, Error};
    let shown = e.get_ref().and_then(|e| e.downcast_ref::<Error>());
    match shown {
        Some(Error::InvalidCertificate(_)) => Trouble::Never(
            "whoever is there has another key than back_key says. Either the back machine has got \
             a new one (`iams link-key` shows it there), or that is somebody else"
                .into(),
        ),
        Some(Error::AlertReceived(
            AlertDescription::AccessDenied | AlertDescription::BadCertificate,
        )) => Trouble::Never(
            "the back machine doesn't know the key of this one: write what `iams link-key` \
             shows here into its section [back], as front, or into the list fronts"
                .into(),
        ),
        Some(other) => Trouble::Never(format!("there is no IAMS at the other end: {other}")),
        None => Trouble::NotNow(e.to_string()),
    }
}

impl Way {
    async fn connect(&self) -> io::Result<Stream> {
        let mut last = io::Error::from(io::ErrorKind::NotFound);
        for to in &self.to {
            let connected = async {
                let tcp = TcpStream::connect(to).await?;
                tcp.set_nodelay(true)?;
                self.tls.connect(super::name()?, tcp).await
            };
            match timeout(CONNECTED_WITHIN, connected).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(e)) => last = e,
                Err(e) => last = e.into(),
            }
        }
        Err(last)
    }

    async fn hello(&self) -> Result<(Welcome, Stream), Trouble> {
        let hello = Opening::Hello(Hello {
            version: VERSION.into(),
            language: LANGUAGE,
            now: SystemClock.now(),
        });
        let asked = async {
            let mut stream = self.connect().await?;
            say(&mut stream, &hello).await?;
            let answer = hear(&mut stream, LONGEST_WELCOME as usize).await?;
            Ok::<_, io::Error>((answer, stream))
        };
        let asked = timeout(2 * CONNECTED_WITHIN, asked).await;
        let asked = asked.map_err(|e| Trouble::NotNow(e.to_string()))?;
        match asked.map_err(|e| what_failed(&e))? {
            (Reception::Welcome(welcome), stream) => Ok((*welcome, stream)),
            (Reception::No(why), _) => Err(Trouble::Never(why)),
            (Reception::Taken, _) => Err(Trouble::NotNow(
                "another machine with the key of this one is connected there. If this one has \
                 just been started again, that is over in some seconds; if not, somebody uses its \
                 key somewhere else"
                    .into(),
            )),
        }
    }

    async fn line(&self, session: String, what: What) -> Result<Stream, String> {
        let opened = async {
            let mut stream = self.connect().await?;
            say(&mut stream, &Opening::Line { session, what }).await?;
            let is_open: bool = hear(&mut stream, 16).await?;
            Ok::<_, io::Error>((is_open, stream))
        };
        let opened = timeout(2 * CONNECTED_WITHIN, opened).await;
        let opened = opened.map_err(|e| e.to_string())?;
        let (is_open, stream) = opened.map_err(|e| match what_failed(&e) {
            Trouble::Never(why) | Trouble::NotNow(why) => why,
        })?;
        is_open
            .then_some(stream)
            .ok_or_else(|| "the back machine has refused a line".into())
    }
}

/// Pass on everything, in both directions, until one side goes away.
async fn pass_on(
    server: UnixStream,
    mut control: Stream,
    lines: Vec<Stream>,
    ends: Vec<UnixStream>,
) -> Result<(), String> {
    let text = |e: io::Error| e.to_string();
    pulse::of_this_process("the back machine").map_err(text)?;
    let here = |end: UnixStream| {
        end.set_nonblocking(true)?;
        tokio::net::UnixStream::from_std(end)
    };
    let mut server = here(server).map_err(text)?;
    let mut passing = JoinSet::new();
    for (mut line, end) in lines.into_iter().zip(ends) {
        let mut end = here(end).map_err(text)?;
        passing.spawn(async move { copy_bidirectional(&mut line, &mut end).await });
    }
    let mut leaving = [0];
    let lost = tokio::select! {
        // It says one thing only, and that at the end.
        said = server.read(&mut leaving) => match said {
            Ok(1) => None,
            _ => return Ok(()),
        },
        _ = passing.join_next() => Some("a line was cut off".to_string()),
        why = signs_of_life(&mut control) => Some(why),
    };
    if let Some(why) = lost {
        tracing::error!("lost the back machine: {why}");
        return Ok(());
    }
    let _ = timeout(CONNECTED_WITHIN, say(&mut control, &Sign::Leaving)).await;
    let _ = server.write_all(&[1]).await;
    // It is about to close its ends of the lines.
    tokio::select! {
        _ = server.read(&mut leaving) => {}
        _ = passing.join_next() => {}
    }
    Ok(())
}

/// Give and expect them, and say why there are none any more.
async fn signs_of_life(control: &mut Stream) -> String {
    let mut tick = interval(HEARD_EVERY);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        // The back machine answers each of them.
        let answered = async {
            say(control, &Sign::Here).await?;
            hear::<Sign>(control, 64).await
        };
        match timeout(SILENCE, answered).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return e.to_string(),
            Err(_) => return "nothing was heard of it any more".into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use iams_crypto::b64;

    use super::*;
    use crate::link::view;

    /// Each of several machines has addresses of its own, and everything else from the same file.
    #[test]
    fn a_front_machine_can_have_addresses_of_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("front.toml");
        let key = b64::encode([7; 32]);
        let here = |lines: &str| {
            let text = format!("back = \"b:1\"\nback_key = \"iams-link:{key}\"\n{lines}");
            std::fs::write(&file, text).unwrap();
            FrontConfig::load(&file).unwrap()
        };
        let all = "[server]\nissuer = \"https://id.example.com\"\nbind = \"10.0.0.1:443\"\n\
                   admin_bind = \"10.0.0.1:444\"\nadmin_url = \"https://admin.example.com\"\n\
                   [metrics]\nbind = \"127.0.0.1:9000\"";
        let view = |file: &str| view::of(file, 2).unwrap();
        let with = |lines: &str, file: &str| {
            let view = here(lines).here(view(file))?;
            Config::from_view(view).map_err(|e| e.to_string())
        };
        let cfg = with("", all).unwrap();
        assert_eq!(cfg.server.bind.to_string(), "10.0.0.1:443");
        let own = "bind = \"10.0.0.2:443\"\nadmin_bind = \"10.0.0.2:444\"\n\
                   metrics_bind = \"127.0.0.1:9001\"";
        let cfg = with(own, all).unwrap();
        assert_eq!(cfg.server.bind.to_string(), "10.0.0.2:443");
        assert_eq!(cfg.server.admin_bind.unwrap().to_string(), "10.0.0.2:444");
        assert_eq!(cfg.metrics.unwrap().bind.to_string(), "127.0.0.1:9001");
        // What there is, the back machine says.
        let small = "[server]\nissuer = \"https://id.example.com\"";
        assert!(with("bind = \"10.0.0.2:443\"", small).is_ok());
        for (line, missing) in [
            ("admin_bind", "server.admin_bind"),
            ("metrics_bind", "metrics.bind"),
            ("console_bind", "console.bind"),
        ] {
            let refused = with(&format!("{line} = \"10.0.0.2:5\""), small).unwrap_err();
            assert!(refused.contains(missing), "{refused}");
        }
    }
}
